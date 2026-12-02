-- Standalone Lua 5.1 / 5.4 regression tests for Stage 1 TCP/HTTP autorotation.
-- Run from repo root: lua assets/lua/autorotation_stage1_test.lua

local function eq(name, got, want)
    if got ~= want then
        error(string.format("%s: got %s, want %s", name, tostring(got), tostring(want)))
    end
end

local function assert_true(name, cond)
    if not cond then
        error(name .. ": expected true, got false/nil")
    end
end

-- Virtual filesystem + mocked time/stat so tests never touch real /tmp or /opt.
local vfs = {}
local write_counts = {}
local open_counts = {}
local mock_time = 1000
local orig_io_open = io.open
local orig_os_rename = os.rename
local orig_os_remove = os.remove
local orig_os_time = os.time

local function is_virtual_path(path)
    if type(path) ~= "string" then return false end
    return path:sub(1, 5) == "/tmp/" or path:sub(1, 11) == "/opt/zator/"
end

os.time = function()
    return mock_time
end

stat = function(path)
    local e = vfs[path]
    if not e then return nil end
    return { mtime = e.mtime, size = #e.data }
end

io.open = function(path, mode)
    if not is_virtual_path(path) then
        return orig_io_open(path, mode)
    end
    mode = mode or "r"
    if mode:sub(1, 1) == "r" then
        open_counts[path] = (open_counts[path] or 0) + 1
        local e = vfs[path]
        if not e then return nil end
        local pos = 1
        local data = e.data
        return {
            read = function(_, what)
                if pos > #data then return nil end
                if what == "*l" or what == "l" then
                    local nl = data:find("\n", pos, true)
                    if not nl then
                        local line = data:sub(pos)
                        pos = #data + 1
                        return line
                    end
                    local line = data:sub(pos, nl - 1)
                    pos = nl + 1
                    return line
                end
                local rest = data:sub(pos)
                pos = #data + 1
                return rest
            end,
            lines = function()
                return function()
                    if pos > #data then return nil end
                    local nl = data:find("\n", pos, true)
                    if not nl then
                        local line = data:sub(pos)
                        pos = #data + 1
                        return line
                    end
                    local line = data:sub(pos, nl - 1)
                    pos = nl + 1
                    return line
                end
            end,
            close = function() end,
        }
    elseif mode:sub(1, 1) == "w" then
        local buf = {}
        return {
            write = function(_, ...)
                local n = select("#", ...)
                for i = 1, n do
                    buf[#buf + 1] = tostring(select(i, ...))
                end
            end,
            close = function()
                vfs[path] = { data = table.concat(buf), mtime = mock_time }
            end,
        }
    end
    return nil
end

os.rename = function(src, dst)
    if not is_virtual_path(src) and not is_virtual_path(dst) then
        return orig_os_rename(src, dst)
    end
    local e = vfs[src]
    if not e then return nil end
    vfs[dst] = { data = e.data, mtime = mock_time }
    vfs[src] = nil
    write_counts[dst] = (write_counts[dst] or 0) + 1
    return true
end

os.remove = function(path)
    if not is_virtual_path(path) then
        return orig_os_remove(path)
    end
    vfs[path] = nil
    return true
end

-- Minimal nfqws2 stubs.
function DLOG() end
function DLOG_ERR() end
TH_RST = 0x04
VERDICT_PASS = 0
function bitand(a, b)
    local res, bitv = 0, 1
    while a > 0 and b > 0 do
        if a % 2 == 1 and b % 2 == 1 then res = res + bitv end
        bitv = bitv * 2
        a = math.floor(a / 2)
        b = math.floor(b / 2)
    end
    return res
end

local plan_cleared = 0
local execute_calls = 0
local mock_profile_locks = {}
local mock_host_locks = {}

function orchestrate() end
function plan_instance_pop(desync)
    if not desync.plan or #desync.plan == 0 then return nil end
    return table.remove(desync.plan, 1)
end
function plan_clear(desync)
    plan_cleared = plan_cleared + 1
    desync.plan = {}
end
function standard_failure_detector() return false end
function standard_success_detector() return false end
function automate_host_record(desync)
    desync.track._hrec = desync.track._hrec or {}
    return desync.track._hrec
end
function automate_conn_record(desync)
    desync.track._crec = desync.track._crec or {}
    return desync.track._crec
end
function automate_failure_counter(hrec, crec, fails)
    hrec._fails = (hrec._fails or 0) + 1
    if hrec._fails >= (fails or 1) then
        hrec._fails = 0
        return true
    end
    return false
end
function automate_failure_counter_reset(hrec) hrec._fails = 0 end
function standard_hostkey(desync) return desync.track and desync.track.hostname end
function desync_allow_nohost() return false end
function desync_hostname(desync) return desync.track and desync.track.hostname end
function desync_proto(desync) return desync.l7proto or "tls" end
function hostlist_has_host() return false end
function substring_hostlist_matches_desync() return false end
function locked_strategy_for_host(host, proto) return mock_host_locks[proto .. ":" .. host] end
function locked_strategy_for_profile(profile, proto) return mock_profile_locks[proto .. ":" .. tostring(profile)] end
function blob_override_execute()
    execute_calls = execute_calls + 1
    return VERDICT_PASS
end
function pos_get() return 1 end
function z2r_metrics_inc() end
function z2r_metrics_domain() end
function z2r_metrics_auto() end

local function resolve_lua_dir()
    local f = orig_io_open("assets/lua/strategy-lock-manager.lua", "r")
    if f then
        f:close()
        return "assets/lua/"
    end
    return "./"
end

local lua_dir = resolve_lua_dir()
dofile(lua_dir .. "strategy-lock-manager.lua")
dofile(lua_dir .. "combined-detector.lua")

-- 1. Regression: TLS record of 1800 bytes (byte[4] == 0x07) must NOT trigger HTTP/2 GOAWAY!
do
    local tls_1800 = string.char(0x16, 0x03, 0x03, 0x07, 0x08) ..
        string.rep("A", 8) .. string.char(0x00, 0x00, 0x00, 0x01) .. string.rep("B", 1783)
    local desync = {
        outgoing = false,
        l7proto = "unknown",
        l7payload = "unknown",
        arg = { key = "3" },
        dis = { tcp = { th_flags = 0x18 }, payload = tls_1800 },
        track = { hostname = "tls-goaway-regression.example", pos = { direct = {}, reverse = { pcounter = 2 } } },
    }
    eq("tls_1800_not_failure", combined_failure_detector(desync, {}), false)
end

-- 2. Real TLS Alert MUST trigger failure.
do
    local tls_alert = string.char(0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28)
    local desync = {
        outgoing = false,
        l7proto = "tls",
        l7payload = "tls_server_hello",
        arg = { key = "3" },
        dis = { tcp = { th_flags = 0x18 }, payload = tls_alert },
        track = { hostname = "alert.example", pos = { direct = {}, reverse = { pcounter = 2 } } },
    }
    eq("tls_alert_failure", combined_failure_detector(desync, {}), true)
end

-- 3. Block page detected on cleartext HTTP, ignored when marked as TLS.
do
    local block_body = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>blocked by eais.rkn.gov.ru</html>"
    local desync_http = {
        outgoing = false,
        l7proto = "http",
        l7payload = "http_reply",
        arg = { key = "9" },
        dis = { tcp = { th_flags = 0x18 }, payload = block_body },
        track = { hostname = "blocked.example", pos = { direct = {}, reverse = { pcounter = 2 } } },
    }
    eq("http_block_page_failure", combined_failure_detector(desync_http, {}), true)

    local desync_tls = {
        outgoing = false,
        l7proto = "tls",
        l7payload = "tls_server_hello",
        arg = { key = "3" },
        dis = { tcp = { th_flags = 0x18 }, payload = block_body },
        track = { hostname = "not-http.example", pos = { direct = {}, reverse = { pcounter = 2 } } },
    }
    eq("tls_ignores_http_block_markers", combined_failure_detector(desync_tls, {}), false)
end

-- 4. Deduplication: combined_failure_detector + combined_success_detector, plus standalone success_detector.
do
    local ok_http = "HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n" .. string.rep("x", 42)
    local crec = {}
    local desync = {
        outgoing = false,
        l7proto = "http",
        l7payload = "http_reply",
        arg = { key = "9" },
        dis = { tcp = { th_flags = 0x18 }, payload = ok_http },
        track = { hostname = "ok.example", pos = { direct = {}, reverse = { pcounter = 3 } } },
    }
    eq("dedup_fail_false", combined_failure_detector(desync, crec), false)
    assert_true("dedup_marker_set", crec._fail_checked_payload == ok_http)
    eq("dedup_success_true", combined_success_detector(desync, crec), true)

    -- Standalone combined_success_detector still blocks DPI block pages without prior failure call.
    local block_body = "HTTP/1.1 403 Forbidden\r\n\r\n<html>blocked by eais.rkn.gov.ru</html>"
    local desync_block = {
        outgoing = false,
        l7proto = "http",
        l7payload = "http_reply",
        arg = { key = "9" },
        dis = { tcp = { th_flags = 0x18 }, payload = block_body },
        track = { hostname = "standalone-block.example", pos = { direct = {}, reverse = { pcounter = 4 } } },
    }
    eq("standalone_success_rejects_block", combined_success_detector(desync_block, {}), false)
end

-- 5. circular_quality skips plan execution on incoming packets while still running detectors.
do
    plan_cleared = 0
    execute_calls = 0
    local desync_in = {
        outgoing = false,
        l7proto = "http",
        l7payload = "http_reply",
        arg = {
            key = "9",
            failure_detector = "combined_failure_detector",
            success_detector = "combined_success_detector",
        },
        dis = { tcp = { th_flags = 0x18 }, payload = "HTTP/1.1 200 OK\r\n\r\n" .. string.rep("z", 40) },
        plan = {
            { arg = { strategy = "1" } },
            { arg = { strategy = "2" } },
        },
        track = {
            hostname = "incoming-skip.example",
            pos = { direct = {}, reverse = { pcounter = 2 } },
            _hrec = { nstrategy = 1, ctstrategy = 2 },
        },
    }
    eq("cq_incoming_verdict", circular_quality(nil, desync_in), VERDICT_PASS)
    eq("cq_incoming_execute_0", execute_calls, 0)
    assert_true("cq_incoming_plan_cleared", plan_cleared >= 1)
end

-- 6. Transfer-seed priority for profiles 3/4/9 vs profile 2.
local function make_plan(n)
    local p = {}
    for i = 1, n do p[i] = { arg = { strategy = tostring(i) } } end
    return p
end

do
    SLM_AUTO_LOCKED["3"] = {
        default = {
            ["seed1.example"] = 15,
            ["seed2.example"] = 15,
            ["seed3.example"] = 7,
        },
    }
    SLM_AUTO_LOCKED["2"] = {
        default = {
            ["sn-aaa"] = 16,
            ["sn-bbb"] = 16,
        },
    }

    -- Profile 3 without default_strategy -> starts at strategy 1 (ignores profile lock and transfer seed).
    mock_profile_locks["tls:3"] = 12
    execute_calls = 0
    local d3 = {
        outgoing = true,
        l7proto = "tls",
        l7payload = "tls_client_hello",
        arg = { key = "3" },
        dis = { tcp = { th_flags = 0x18 }, payload = string.char(0x16, 0x03, 0x01, 0x00, 0x10) .. string.rep("x", 16) },
        plan = make_plan(20),
        track = { hostname = "brandnew-p3.example", pos = { direct = {}, reverse = {} } },
    }
    circular_quality(nil, d3)
    eq("p3_starts_at_one", d3.track._hrec.nstrategy, 1)
    eq("p3_executed_once", execute_calls, 1)

    -- Profile 3 WITH explicit default_strategy 5 -> uses default_strategy 5.
    local d3_def = {
        outgoing = true,
        l7proto = "tls",
        l7payload = "tls_client_hello",
        arg = { key = "3", default_strategy = "5" },
        dis = { tcp = { th_flags = 0x18 }, payload = string.char(0x16, 0x03, 0x01, 0x00, 0x10) .. string.rep("x", 16) },
        plan = make_plan(15),
        track = { hostname = "brandnew-p3-def.example", pos = { direct = {}, reverse = {} } },
    }
    circular_quality(nil, d3_def)
    eq("p3_explicit_default_strategy", d3_def.track._hrec.nstrategy, 5)

    -- Profile 2 keeps transfer seed > default_strategy.
    local d2 = {
        outgoing = true,
        l7proto = "tls",
        l7payload = "tls_client_hello",
        arg = { key = "2", default_strategy = "41" },
        dis = { tcp = { th_flags = 0x18 }, payload = string.char(0x16, 0x03, 0x01, 0x00, 0x10) .. string.rep("x", 16) },
        plan = make_plan(41),
        track = { hostname = "rr1---sn-ccc.googlevideo.com", pos = { direct = {}, reverse = {} } },
    }
    circular_quality(nil, d2)
    eq("p2_transfer_over_default", d2.track._hrec.nstrategy, 16)
end

-- 7. O(1) label-walking slm_is_blocked.
do
    BLOCKED_STRATEGIES = {}
    eq("blocked_empty", slm_is_blocked("3", "sub.example.com", 4), false)

    slm_preload_blocked("3", "example.com", { 4, 9 })
    eq("blocked_exact", slm_is_blocked("3", "example.com", 4), true)
    eq("blocked_sub", slm_is_blocked("3", "a.b.example.com", 9), true)
    eq("blocked_miss", slm_is_blocked("3", "a.b.example.com", 5), false)
    eq("blocked_suffix_trap", slm_is_blocked("3", "notexample.com", 4), false)

    -- Legacy flat format compatibility.
    BLOCKED_STRATEGIES["legacy.org"] = { 7 }
    eq("blocked_legacy_sub", slm_is_blocked("3", "cdn.legacy.org", 7), true)
end

-- 8. Debounce + mtime cache + validator_poll throttle.
do
    local live = "/tmp/auto_locked.tsv"
    local backup = "/opt/zator/state/orchestra/auto_locked.tsv"
    vfs = {}
    write_counts = {}
    open_counts = {}
    mock_time = 2000

    -- First auto lock writes immediately (leading edge) to /tmp only, NOT flash.
    assert_true("commit_1", slm_commit_auto_lock("3", "h1.example", 5, "test"))
    eq("debounce_leading_write", write_counts[live] or 0, 1)
    eq("no_flash_backup_from_lua", write_counts[backup] or 0, 0)

    -- Burst within 5s is deferred.
    mock_time = 2001
    assert_true("commit_2", slm_commit_auto_lock("3", "h2.example", 6, "test"))
    eq("debounce_coalesced", write_counts[live] or 0, 1)

    -- After 5s, slm_get_locked flushes trailing dirty state.
    mock_time = 2006
    eq("get_locked_returns_h2", slm_get_locked("3", "h2.example"), 6)
    eq("debounce_trailing_flush", write_counts[live] or 0, 2)

    -- mtime-cached merge: calling slm_merge_auto_locked_from_disk(false) across >5s intervals
    -- must NOT re-open /tmp/auto_locked.tsv when stat() mtime/size is unchanged.
    local opens_before = open_counts[live] or 0
    mock_time = 2020
    slm_merge_auto_locked_from_disk(false)
    mock_time = 2030
    slm_merge_auto_locked_from_disk(false)
    eq("mtime_cache_skips_reopen", open_counts[live] or 0, opens_before)

    -- External change updates mtime/size -> merge picks it up.
    mock_time = 2040
    vfs[live] = { data = vfs[live].data .. "3\texternal.example\t18\tlearned\n", mtime = mock_time }
    slm_merge_auto_locked_from_disk(false)
    eq("mtime_change_picked_up", slm_get_locked("3", "external.example"), 18)

    -- Fallback to direct write when os.rename fails (e.g. sticky /tmp edge cases).
    mock_time = 2050
    local saved_rename = os.rename
    os.rename = function() return nil end
    assert_true("commit_fallback", slm_commit_auto_lock("3", "fallback.example", 9, "test"))
    eq("fallback_tmp_cleaned", vfs[live .. ".tmp"], nil)
    assert_true("fallback_direct_write_saved", vfs[live] and vfs[live].data:find("fallback.example\t9", 1, true) ~= nil)
    assert_true("fallback_explicit_flush", slm_flush_auto_locked(true) == false)
    os.rename = saved_rename

    -- validator_poll throttles io.open to at most once per second.
    local res_path = "/tmp/z2r-strategy-validation/result.2040000001"
    mock_time = 3000
    local vdesync = {
        outgoing = false,
        l7proto = "tls",
        l7payload = "tls_server_hello",
        arg = { key = "3", validator = "/opt/zator/lua/strategy-validator.sh" },
        dis = { tcp = { th_flags = 0x18 }, payload = string.char(0x16, 0x03, 0x03, 0x00, 0x10) .. string.rep("a", 16) },
        plan = { { arg = { strategy = "5" } } },
        track = {
            hostname = "val.example",
            pos = { direct = {}, reverse = { pcounter = 1 } },
            _hrec = {
                nstrategy = 5,
                ctstrategy = 5,
                validator_pending = {
                    id = "2040000001", askey = "3", hostkey = "val.example",
                    strategy = 5, slm_askey = "3", scope = "default", deadline = 3030,
                },
            },
        },
    }
    circular_quality(nil, vdesync)
    vdesync.plan = { { arg = { strategy = "5" } } }
    circular_quality(nil, vdesync)
    eq("validator_poll_throttled_same_sec", open_counts[res_path] or 0, 1)

    mock_time = 3001
    vdesync.plan = { { arg = { strategy = "5" } } }
    circular_quality(nil, vdesync)
    eq("validator_poll_next_sec", open_counts[res_path] or 0, 2)
end

-- 9. z2r_metrics_auto emits events on rotate/validate_* and replace resets quality counters.
do
    local captured = {}
    local orig_auto = z2r_metrics_auto
    z2r_metrics_auto = function(host, profile, strategy, event, next_strategy, reason)
        table.insert(captured, {
            host = host, profile = profile, strategy = strategy,
            event = event, next_strategy = next_strategy, reason = reason,
        })
    end

    -- Trigger rotation on stall failure.
    mock_time = 4000
    local rdesync = {
        outgoing = true,
        l7proto = "tls",
        l7payload = "tls_client_hello",
        arg = { key = "3", fails = "1", time = "120", stall_out = "1", failure_detector = "combined_failure_detector", success_detector = "combined_success_detector", validator = "/opt/zator/lua/strategy-validator.sh" },
        dis = { tcp = { th_flags = 0x18 }, payload = string.char(0x16, 0x03, 0x01, 0x00, 0x10) .. string.rep("x", 16) },
        plan = make_plan(4),
        track = {
            hostname = "auto-evt.example",
            pos = { direct = { pcounter = 200 }, reverse = { pcounter = 0 } },
        },
    }
    circular_quality(nil, rdesync)
    mock_time = 4003
    rdesync.plan = make_plan(4)
    circular_quality(nil, rdesync)
    local rotate_evt
    for _, e in ipairs(captured) do
        if e.event == "rotate" then rotate_evt = e end
    end
    assert_true("auto_metric_rotate", rotate_evt ~= nil and rotate_evt.reason == "stall" and rotate_evt.strategy == 1 and rotate_evt.next_strategy == 2)
    assert_true("auto_metric_bg_probe_queued", captured[#captured] and captured[#captured].event == "bg_probe_queued" and captured[#captured].strategy == 1 and captured[#captured].next_strategy == 2)

    -- Trigger validator_enqueue (validate_start) -> validator OK -> validate_ok.
    mock_time = 4005
    local edesync = {
        outgoing = false,
        l7proto = "tls",
        l7payload = "tls_server_hello",
        arg = { key = "3", lock_successes = "1", lock_tests = "1", lock_rate = "0.5", soft_success_bytes = "1024", failure_detector = "combined_failure_detector", success_detector = "combined_success_detector", validator = "/opt/zator/lua/strategy-validator.sh" },
        dis = { tcp = { th_flags = 0x18 }, payload = string.rep("A", 1600) },
        plan = make_plan(4),
        track = {
            hostname = "val-evt.example",
            pos = { direct = { pcounter = 1 }, reverse = { pcounter = 2 } },
            _hrec = { nstrategy = 2, ctstrategy = 4 },
        },
    }
    circular_quality(nil, edesync)
    assert_true("auto_metric_validate_start", captured[#captured].event == "validate_start" and captured[#captured].strategy == 2)

    local pending_id = edesync.track._hrec.validator_pending.id
    vfs["/tmp/z2r-strategy-validation/result." .. pending_id] = {
        data = pending_id .. "\tOK\t3\tval-evt.example\t2\n",
        mtime = 4006,
    }
    mock_time = 4006
    edesync.plan = make_plan(4)
    circular_quality(nil, edesync)
    assert_true("auto_metric_validate_ok", captured[#captured].event == "validate_ok" and captured[#captured].strategy == 2)

    -- Trigger validator_fail on another pending check.
    mock_time = 4010
    local fdesync = {
        outgoing = false,
        l7proto = "tls",
        l7payload = "tls_server_hello",
        arg = { key = "3", validator = "/opt/zator/lua/strategy-validator.sh" },
        dis = { tcp = { th_flags = 0x18 }, payload = string.char(0x16, 0x03, 0x03, 0x00, 0x10) .. string.rep("a", 16) },
        plan = make_plan(4),
        track = {
            hostname = "val-fail.example",
            pos = { direct = {}, reverse = { pcounter = 1 } },
            _hrec = {
                nstrategy = 2,
                ctstrategy = 4,
                validator_pending = {
                    id = "4010000001", askey = "3", hostkey = "val-fail.example",
                    strategy = 2, slm_askey = "3", scope = "default", deadline = 4040,
                },
            },
        },
    }
    vfs["/tmp/z2r-strategy-validation/result.4010000001"] = {
        data = "4010000001\tFAIL\t3\tval-fail.example\t2\n",
        mtime = 4010,
    }
    circular_quality(nil, fdesync)
    assert_true("auto_metric_validate_fail", captured[#captured].event == "validate_fail" and captured[#captured].strategy == 2 and captured[#captured].next_strategy == 3)

    -- replace: stamp clears locked_strategy AND quality counters when host is removed from auto_locked.tsv.
    mock_time = 4020
    local live = "/tmp/auto_locked.tsv"
    local stamp = "/tmp/z2r-auto-locked.reload"
    vfs[live] = { data = "3\tother.example\t2\tlearned\n", mtime = mock_time }
    vfs[stamp] = { data = "replace:4020000\n", mtime = mock_time }
    slm_merge_auto_locked_from_disk(true)
    eq("replace_clears_lock", slm_get_locked("3", "val-evt.example"), nil)
    local qrec = SLM_QUALITY["3"] and SLM_QUALITY["3"]["val-evt.example"]
    eq("replace_clears_total_tests", qrec and qrec.total_tests or -1, 0)
    eq("replace_clears_successes", qrec and next(qrec.strategy_successes or {}), nil)

    z2r_metrics_auto = orig_auto
end

-- 10. Direct access check (strategy = 0) when direct_first == "1" vs "0".
do
    -- 10a. direct_first=1 starts at strategy 0, emits action="direct", passes without desync,
    -- and locks on 0 without creating validator request files.
    local orig_domain = z2r_metrics_domain
    local orig_auto = z2r_metrics_auto
    local domain_actions = {}
    local auto_events = {}
    z2r_metrics_domain = function(_, hostkey, _, _, strat, action)
        domain_actions[#domain_actions + 1] = { host = hostkey, strat = strat, action = action }
    end
    z2r_metrics_auto = function(host, profile, strat, ev, next_strat, reason)
        auto_events[#auto_events + 1] = {
            profile = profile, host = host, strat = strat, ev = ev, next_strat = next_strat, reason = reason
        }
    end

    local ok_http = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789"
    for c = 1, 2 do
        execute_calls = 0
        plan_cleared = 0
        local tr = {
            hostname = "direct-ok.example",
            pos = { direct = { pcounter = 1 }, reverse = { pcounter = 0 } },
        }
        local arg = {
            key = "3",
            direct_first = "1",
            lock_successes = "2",
            lock_tests = "2",
            lock_rate = "0.75",
            failure_detector = "combined_failure_detector",
            success_detector = "combined_success_detector",
            validator = "/opt/zator/lua/strategy-validator.sh",
        }
        local d_out = {
            outgoing = true,
            l7proto = "http",
            l7payload = "http_req",
            arg = arg,
            dis = { tcp = { th_flags = 0x18 }, payload = "GET / HTTP/1.1\r\nHost: direct-ok.example\r\n\r\n" },
            track = tr,
            plan = make_plan(4),
        }
        -- Pass 1: outgoing chooses #0 and returns VERDICT_PASS with plan_clear, no execute_calls
        local v_out = circular_quality(nil, d_out)
        eq("direct_ok_verdict_pass_" .. c, v_out, VERDICT_PASS)
        eq("direct_ok_no_desync_exec_" .. c, execute_calls, 0)
        assert_true("direct_ok_plan_cleared_" .. c, plan_cleared >= 1)

        -- Pass 2: incoming HTTP 200 success records result on #0
        tr.pos.reverse.pcounter = 2
        local d_in = {
            outgoing = false,
            l7proto = "http",
            l7payload = "http_reply",
            arg = arg,
            dis = { tcp = { th_flags = 0x18 }, payload = ok_http },
            track = tr,
            plan = make_plan(4),
        }
        circular_quality(nil, d_in)
    end

    eq("direct_ok_locked_0", slm_get_locked("3", "direct-ok.example"), 0)
    assert_true("direct_ok_action_direct", #domain_actions >= 1 and domain_actions[1].strat == 0 and domain_actions[1].action == "direct")
    local saw_direct_lock = false
    for _, ev in ipairs(auto_events) do
        if ev.host == "direct-ok.example" and ev.ev == "lock" and ev.strat == 0 and ev.reason == "direct" then
            saw_direct_lock = true
        end
    end
    assert_true("direct_ok_lock_event", saw_direct_lock)
    for path, entry in pairs(vfs) do
        if path:find("^/tmp/z2r%-strategy%-validation/request%.") and type(entry) == "table" and type(entry.data) == "string" and entry.data:find("direct-ok.example", 1, true) then
            error("direct_ok should not enqueue validator requests, found " .. path)
        end
    end

    -- 10b. Single failure on #0 immediately rotates to #1 even when fails=3.
    execute_calls = 0
    local track_fail = {
        hostname = "direct-fail.example",
        pos = { direct = { pcounter = 1 }, reverse = { pcounter = 2 } },
    }
    local arg_fail = {
        key = "3", direct_first = "1", fails = "3",
        failure_detector = "combined_failure_detector",
        success_detector = "combined_success_detector",
    }
    local d_f_out = {
        outgoing = true, l7proto = "tls", l7payload = "tls_client_hello",
        arg = arg_fail,
        dis = { tcp = { th_flags = 0x18 }, payload = "CH" },
        track = track_fail, plan = make_plan(4),
    }
    circular_quality(nil, d_f_out)
    local tls_alert = string.char(0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28)
    local d_f_in = {
        outgoing = false, l7proto = "tls", l7payload = "tls_server_hello",
        arg = arg_fail,
        dis = { tcp = { th_flags = 0x18 }, payload = tls_alert },
        track = track_fail, plan = make_plan(4),
    }
    circular_quality(nil, d_f_in)
    eq("direct_1fail_hrec_strategy", track_fail._hrec and track_fail._hrec.nstrategy, 1)
    local d_f_next = {
        outgoing = true, l7proto = "tls", l7payload = "tls_client_hello",
        arg = arg_fail,
        dis = { tcp = { th_flags = 0x18 }, payload = "CH2" },
        track = {
            hostname = "direct-fail.example",
            _hrec = track_fail._hrec,
            pos = { direct = { pcounter = 1 }, reverse = { pcounter = 0 } },
        },
        plan = make_plan(4),
    }
    execute_calls = 0
    circular_quality(nil, d_f_next)
    eq("direct_1fail_rotated_to_1_exec", execute_calls, 1)

    -- 10c. Pre-locked strategy 0 uses unlock_fails=3 with burst debounce (2s),
    -- a sliding time window (120s), and resets fail count on provisional_success.
    assert_true("direct_unlock_commit", slm_commit_auto_lock("3", "direct-unlock.example", 0, "direct"))
    eq("direct_unlock_prelocked_0", slm_get_locked("3", "direct-unlock.example"), 0)
    local arg_u = {
        key = "3", direct_first = "1", unlock_fails = "3", time = "120", unlock_cooldown = "2",
        failure_detector = "combined_failure_detector",
        success_detector = "combined_success_detector",
    }
    local hrec_u = {}
    local function send_u_fail()
        local du_in = {
            outgoing = false, l7proto = "tls", l7payload = "tls_server_hello",
            arg = arg_u, dis = { tcp = { th_flags = 0x18 }, payload = tls_alert },
            track = { hostname = "direct-unlock.example", _hrec = hrec_u, pos = { direct = { pcounter = 1 }, reverse = { pcounter = 2 } } },
            plan = make_plan(4),
        }
        circular_quality(nil, du_in)
    end
    -- Burst of 3 parallel failures at the same timestamp counts as 1.
    send_u_fail()
    send_u_fail()
    send_u_fail()
    eq("direct_unlock_burst_debounced_count", hrec_u.locked_fail_count, 1)
    eq("direct_unlock_stays_after_burst", slm_get_locked("3", "direct-unlock.example"), 0)
    -- Next spaced failure (>=2s) advances count to 2 and still keeps #0.
    mock_time = mock_time + 3
    send_u_fail()
    eq("direct_unlock_spaced_count_2", hrec_u.locked_fail_count, 2)
    eq("direct_unlock_stays_after_2_fails", slm_get_locked("3", "direct-unlock.example"), 0)
    -- Time window expires (>120s): fail counter restarts instead of unlocking on 3rd stale fail.
    mock_time = mock_time + 130
    send_u_fail()
    eq("direct_unlock_stays_after_window_reset", slm_get_locked("3", "direct-unlock.example"), 0)
    eq("direct_unlock_window_fail_count", hrec_u.locked_fail_count, 1)
    -- Provisional success (3 incoming TLS AppData packets) resets fail count on locked #0.
    local tls_appdata = string.char(0x17, 0x03, 0x03, 0x00, 0x20) .. string.rep("A", 32)
    local ok_tr_u = { hostname = "direct-unlock.example", _hrec = hrec_u, pos = { direct = { pcounter = 1 }, reverse = { pcounter = 0 } } }
    for i = 1, 3 do
        ok_tr_u.pos.reverse.pcounter = i
        circular_quality(nil, {
            outgoing = false, l7proto = "tls", l7payload = "tls_server_hello",
            arg = arg_u, dis = { tcp = { th_flags = 0x18 }, payload = tls_appdata },
            track = ok_tr_u, plan = make_plan(4),
        })
    end
    eq("direct_unlock_provisional_resets_fails", hrec_u.locked_fail_count, 0)
    -- Now 3 spaced failures within 120s unlock #0 and switch to #1.
    for _ = 1, 3 do
        mock_time = mock_time + 3
        send_u_fail()
    end
    eq("direct_unlock_cleared_after_3_fails", slm_get_locked("3", "direct-unlock.example"), nil)
    eq("direct_unlock_rotated_to_1", hrec_u.nstrategy, 1)

    -- 10d. When direct_first ~= "1", pre-locked strategy 0 is ignored and executes strategy 1 instead.
    assert_true("direct_off_commit", slm_commit_auto_lock("3", "direct-off.example", 0, "direct"))
    eq("direct_off_prelocked_0", slm_get_locked("3", "direct-off.example"), 0)
    execute_calls = 0
    local d_off = {
        outgoing = true, l7proto = "tls", l7payload = "tls_client_hello",
        arg = {
            key = "3", direct_first = "0",
            failure_detector = "combined_failure_detector",
            success_detector = "combined_success_detector",
        },
        dis = { tcp = { th_flags = 0x18 }, payload = "CH" },
        track = { hostname = "direct-off.example", pos = { direct = { pcounter = 1 }, reverse = { pcounter = 0 } } },
        plan = make_plan(4),
    }
    circular_quality(nil, d_off)
    eq("direct_off_ignores_lock_0", execute_calls, 1)

    -- 10e. Single retrans on #0 stays on #0 and switches to #1 only on the 2nd retrans.
    local orig_std_fail = standard_failure_detector
    standard_failure_detector = function() return true end
    local arg_retrans = {
        key = "3", direct_first = "1", fails = "3",
        failure_detector = "combined_failure_detector",
        success_detector = "combined_success_detector",
    }
    local hrec_rt = {}
    local function send_retrans()
        circular_quality(nil, {
            outgoing = true, l7proto = "tls", l7payload = "tls_client_hello",
            arg = arg_retrans,
            dis = { tcp = { th_flags = 0x18 }, payload = "CH" },
            track = { hostname = "direct-retrans.example", _hrec = hrec_rt, pos = { direct = { pcounter = 1 }, reverse = { pcounter = 0 } } },
            plan = make_plan(4),
        })
    end
    send_retrans()
    eq("direct_retrans_1_stays_0", hrec_rt.nstrategy, 0)
    send_retrans()
    eq("direct_retrans_2_switches_1", hrec_rt.nstrategy, 1)
    standard_failure_detector = orig_std_fail

    -- 10f. Reprobe #0 after direct_reprobe=4 bypass failures and resume at #5.
    auto_events = {}
    local arg_rp = {
        key = "3", direct_first = "1", fails = "1", direct_reprobe = "4",
        failure_detector = "combined_failure_detector",
        success_detector = "combined_success_detector",
    }
    local hrec_rp = {}
    local seq_strats = {}
    for step = 1, 6 do
        local is_out = (step == 1)
        circular_quality(nil, {
            outgoing = is_out,
            l7proto = "tls",
            l7payload = is_out and "tls_client_hello" or "tls_server_hello",
            arg = arg_rp,
            dis = { tcp = { th_flags = 0x18 }, payload = is_out and "CH" or tls_alert },
            track = { hostname = "direct-reprobe.example", _hrec = hrec_rp, pos = { direct = { pcounter = 1 }, reverse = { pcounter = 2 } } },
            plan = make_plan(6),
        })
        if is_out then
            -- First packet was outgoing #0 without fail; trigger failure on #0 now.
            circular_quality(nil, {
                outgoing = false, l7proto = "tls", l7payload = "tls_server_hello",
                arg = arg_rp, dis = { tcp = { th_flags = 0x18 }, payload = tls_alert },
                track = { hostname = "direct-reprobe.example", _hrec = hrec_rp, pos = { direct = { pcounter = 1 }, reverse = { pcounter = 2 } } },
                plan = make_plan(6),
            })
        end
        seq_strats[#seq_strats + 1] = hrec_rp.nstrategy
    end
    eq("reprobe_seq_1", seq_strats[1], 1)
    eq("reprobe_seq_2", seq_strats[2], 2)
    eq("reprobe_seq_3", seq_strats[3], 3)
    eq("reprobe_seq_4", seq_strats[4], 4)
    eq("reprobe_seq_5_back_to_0", seq_strats[5], 0)
    eq("reprobe_seq_6_resumes_5", seq_strats[6], 5)
    local saw_reprobe_event = false
    for _, ev in ipairs(auto_events) do
        if ev.host == "direct-reprobe.example" and ev.ev == "rotate" and ev.strat == 4 and ev.next_strat == 0 then
            saw_reprobe_event = true
        end
    end
    assert_true("reprobe_rotate_to_0_event", saw_reprobe_event)

    -- 10g. Client RST after provisional_success does NOT trigger tls_abort; client RST after 1 packet DOES.
    local crec_ok_rst = { tcp_in_count = 3, provisional_success = true }
    local d_rst_after_ok = {
        outgoing = true, l7proto = "tls", l7payload = "tls_client_hello",
        arg = { key = "3" },
        dis = { tcp = { th_flags = bit_rst_or_ack or TH_RST }, payload = "" },
        track = { hostname = "antig.example", pos = { direct = { pcounter = 2 }, reverse = { pcounter = 3 } } },
    }
    eq("tls_abort_ignored_after_provisional", combined_failure_detector(d_rst_after_ok, crec_ok_rst), false)

    local crec_early_rst = { tcp_in_count = 1 }
    eq("tls_abort_triggered_before_provisional", combined_failure_detector(d_rst_after_ok, crec_early_rst), true)
    eq("tls_abort_reason", crec_early_rst.fail_reason, "tls_abort")

    -- 10h. Validator ERROR clears hrec.validator_hostname so stuck sinkhole subdomains don't persist.
    mock_time = mock_time + 5
    local hrec_ve = {
        nstrategy = 1,
        ctstrategy = 4,
        validator_hostname = "clck.yandex.example",
        validator_pending = {
            id = "9001", askey = "3", hostkey = "yandex.example",
            strategy = 1, slm_askey = "3", scope = "default", deadline = mock_time + 30,
        },
    }
    vfs["/tmp/z2r-strategy-validation/result.9001"] = {
        data = "9001\tERROR\t3\tyandex.example\t1\n",
        mtime = mock_time,
    }
    circular_quality(nil, {
        outgoing = false, l7proto = "tls", l7payload = "tls_server_hello",
        arg = { key = "3", validator = "/opt/zator/lua/strategy-validator.sh" },
        dis = { tcp = { th_flags = 0x18 }, payload = string.char(0x16, 0x03, 0x03, 0x00, 0x10) .. string.rep("a", 16) },
        plan = make_plan(4),
        track = {
            hostname = "clck.yandex.example",
            pos = { direct = { pcounter = 1 }, reverse = { pcounter = 2 } },
            _hrec = hrec_ve,
        },
    })
    eq("validator_error_clears_hostname", hrec_ve.validator_hostname, nil)

    z2r_metrics_domain = orig_domain
    z2r_metrics_auto = orig_auto
end

-- 10i. User-excluded strategy in /tmp/auto_blocked.tsv hot-reloads on replace: stamp
-- and immediately moves active hrec.nstrategy off the excluded strategy without restart.
do
    local orig_auto = z2r_metrics_auto
    local blk_events = {}
    z2r_metrics_auto = function(host, profile, strat, event, next_strat, reason)
        table.insert(blk_events, {
            host = host, profile = profile, strat = strat,
            event = event, next_strat = next_strat, reason = reason,
        })
    end

    vfs["/tmp/auto_locked.tsv"] = { data = "3\tx.com\t1\tlearned\n", mtime = mock_time }
    vfs["/tmp/auto_blocked.tsv"] = { data = "", mtime = mock_time }
    vfs["/tmp/z2r-auto-locked.reload"] = { data = "replace:1\n", mtime = mock_time }
    mock_time = mock_time + 6
    slm_get_locked("3", "x.com")
    eq("user_block_prelocked_1", slm_get_locked("3", "x.com"), 1)
    eq("user_block_initially_allowed", slm_is_blocked("3", "x.com", 1), false)

    local hrec_blk = { nstrategy = 1, ctstrategy = 4 }

    -- Simulate user clicking "Подобрать другую": block #1, clear lock, bump replace: stamp.
    vfs["/tmp/auto_blocked.tsv"] = { data = "3\tdefault\tx.com\t1\n", mtime = mock_time }
    vfs["/tmp/auto_locked.tsv"] = { data = "", mtime = mock_time }
    vfs["/tmp/z2r-auto-locked.reload"] = { data = "replace:2\n", mtime = mock_time }
    mock_time = mock_time + 6

    local d_blk = {
        outgoing = true,
        l7proto = "tls",
        l7payload = "tls_client_hello",
        dis = { tcp = { th_flags = 0x18 }, payload = string.char(0x16, 0x03, 0x01, 0x00, 0x10) .. string.rep("x", 16) },
        plan = make_plan(4),
        track = {
            hostname = "x.com",
            _hrec = hrec_blk,
            pos = { direct = { pcounter = 1 }, reverse = {} },
        },
        arg = { key = "3", direct_first = "1", direct_reprobe = "4" },
    }
    circular_quality(nil, d_blk)

    eq("user_block_lock_cleared", slm_get_locked("3", "x.com"), nil)
    eq("user_block_is_blocked_1", slm_is_blocked("3", "x.com", 1), true)
    eq("user_block_sub_is_blocked_1", slm_is_blocked("3", "sub.x.com", 1), true)
    eq("user_block_2_allowed", slm_is_blocked("3", "x.com", 2), false)
    eq("user_block_hrec_switched_to_2", hrec_blk.nstrategy, 2)

    local got_blk_skip = false
    for _, e in ipairs(blk_events) do
        if e.host == "x.com" and e.event == "blocked_skip" and e.strat == 1 and e.next_strat == 2 then
            got_blk_skip = true
        end
    end
    eq("user_block_emits_blocked_skip", got_blk_skip, true)

    -- Clearing /tmp/auto_blocked.tsv + replace: unblocks strategy #1.
    vfs["/tmp/auto_blocked.tsv"] = { data = "", mtime = mock_time }
    vfs["/tmp/z2r-auto-locked.reload"] = { data = "replace:3\n", mtime = mock_time }
    mock_time = mock_time + 6
    slm_get_locked("3", "x.com")
    eq("user_block_cleared_allowed_1", slm_is_blocked("3", "x.com", 1), false)

    z2r_metrics_auto = orig_auto
end

-- 10j. slm_is_blocked fast early-exit skips slm_normalize_hostkey when both block tables are empty.
do
    local orig_user = SLM_USER_BLOCKED
    local orig_static = BLOCKED_STRATEGIES
    local orig_norm = slm_normalize_hostkey
    local norm_calls = 0

    SLM_USER_BLOCKED = {}
    BLOCKED_STRATEGIES = {}
    slm_normalize_hostkey = function(h)
        norm_calls = norm_calls + 1
        return orig_norm(h)
    end

    eq("is_blocked_fast_exit_false", slm_is_blocked("3", "sub.example.com", 1), false)
    eq("is_blocked_fast_exit_no_norm", norm_calls, 0)

    SLM_USER_BLOCKED = { ["3"] = { ["default"] = { ["example.com"] = { [1] = true } } } }
    eq("is_blocked_populated_true", slm_is_blocked("3", "sub.example.com", 1), true)
    assert_true("is_blocked_populated_calls_norm", norm_calls > 0)

    slm_normalize_hostkey = orig_norm
    SLM_USER_BLOCKED = orig_user
    BLOCKED_STRATEGIES = orig_static
end

-- 10k. SLM_MAX_AUTO_LOCKED caps entries per profile/scope and evicts oldest #0 direct locks first.
do
    local orig_max = SLM_MAX_AUTO_LOCKED
    SLM_MAX_AUTO_LOCKED = 10

    SLM_AUTO_LOCKED["99"] = nil
    SLM_QUALITY["99"] = nil
    SLM_AUTO_LOCKED_SOURCE["99"] = nil
    SLM_AUTO_LOCKED_SEQ["99"] = nil
    SLM_AUTO_LOCKED_COUNT["99"] = nil

    -- Insert 6 bypass locks (#1..#6) and 8 direct locks (#0): total 14 -> cap 10 must evict 4 oldest #0 locks.
    for i = 1, 6 do
        slm_commit_auto_lock("99", string.format("bypass-%d.example", i), i, "quality")
    end
    for i = 1, 8 do
        slm_commit_auto_lock("99", string.format("direct-%d.example", i), 0, "direct")
    end

    local total = 0
    for _ in pairs(SLM_AUTO_LOCKED["99"]["default"]) do
        total = total + 1
    end
    eq("cap_auto_locked_count_10", total, 10)

    for i = 1, 6 do
        eq("cap_preserves_bypass_" .. i, slm_get_locked("99", string.format("bypass-%d.example", i)), i)
    end
    for i = 1, 4 do
        eq("cap_evicted_oldest_direct_" .. i, SLM_AUTO_LOCKED["99"]["default"][string.format("direct-%d.example", i)], nil)
        eq("cap_cleaned_quality_" .. i, SLM_QUALITY["99"][string.format("direct-%d.example", i)], nil)
    end
    for i = 5, 8 do
        eq("cap_kept_newest_direct_" .. i, SLM_AUTO_LOCKED["99"]["default"][string.format("direct-%d.example", i)], 0)
    end

    SLM_MAX_AUTO_LOCKED = orig_max
    SLM_AUTO_LOCKED["99"] = nil
    SLM_QUALITY["99"] = nil
    SLM_AUTO_LOCKED_SOURCE["99"] = nil
    SLM_AUTO_LOCKED_SEQ["99"] = nil
    SLM_AUTO_LOCKED_COUNT["99"] = nil
end

-- 10l. Post-HTTP-302 TCP RST is ignored once crec.validated_success is set (keeps #0 direct).
do
    mock_time = 6000
    local orig_std_fail = standard_failure_detector
    standard_failure_detector = function(desync, crec)
        return desync.dis and desync.dis.tcp and bitand(desync.dis.tcp.th_flags or 0, TH_RST) ~= 0
    end

    local track_302 = {
        hostname = "rostelecom-test.ru",
        pos = { direct = { pcounter = 2 }, reverse = { pcounter = 1 } },
    }
    local arg_302 = {
        key = "9", direct_first = "1", fails = "2",
        failure_detector = "combined_failure_detector",
        success_detector = "combined_success_detector",
    }
    local d_out = {
        outgoing = true, l7proto = "http", l7payload = "http_req",
        arg = arg_302,
        dis = { tcp = { th_flags = 0x18 }, payload = "GET / HTTP/1.1\r\nHost: rostelecom-test.ru\r\n\r\n" },
        track = track_302, plan = make_plan(4),
    }
    circular_quality(nil, d_out)

    local d_302 = {
        outgoing = false, l7proto = "http", l7payload = "http_reply",
        arg = arg_302,
        dis = { tcp = { th_flags = 0x18 }, payload = "HTTP/1.1 302 Moved Temporarily\r\nLocation: https://example.com/\r\nConnection: close\r\n\r\n" },
        track = track_302, plan = make_plan(4),
    }
    circular_quality(nil, d_302)
    assert_true("http_302_sets_validated_success", track_302._crec and track_302._crec.validated_success)

    local d_rst = {
        outgoing = false, l7proto = "http", l7payload = "empty",
        arg = arg_302,
        dis = { tcp = { th_flags = TH_RST }, payload = "" },
        track = track_302, plan = make_plan(4),
    }
    eq("post_302_rst_not_failure", combined_failure_detector(d_rst, track_302._crec), false)
    circular_quality(nil, d_rst)
    eq("post_302_rst_keeps_direct_0", track_302._hrec and track_302._hrec.nstrategy, 0)

    standard_failure_detector = orig_std_fail
end

-- 10m. check_connection_stall requires silence duration >= stall_min_sec (default 2s)
-- and resets the timer on incoming payload progress.
do
    mock_time = 7000
    local crec_burst = {}
    local track_burst = { hostname = "pq-tls.example", _crec = crec_burst }
    local d_out = {
        outgoing = true, l7proto = "tls", l7payload = "tls_client_hello",
        arg = { key = "3", stall_out = "3", stall_min_sec = "2" },
        dis = { tcp = { th_flags = 0x18 }, payload = string.rep("x", 500) },
        track = track_burst,
    }
    -- 4 outgoing packets within the same second (elapsed = 0 < 2s): no stall.
    for i = 1, 4 do
        eq("stall_burst_same_sec_" .. i, combined_failure_detector(d_out, crec_burst), false)
    end
    eq("stall_burst_did_not_set_failure", crec_burst.stall_failure, nil)

    -- Incoming progress resets stall_first_out_ts; next burst at t=7001 also must not fire immediately.
    local d_in = {
        outgoing = false, l7proto = "tls", l7payload = "tls_server_hello",
        arg = { key = "3", stall_out = "3", stall_min_sec = "2" },
        dis = { tcp = { th_flags = 0x18 }, payload = string.char(0x16, 0x03, 0x03, 0x00, 0x10) .. string.rep("y", 16) },
        track = track_burst,
    }
    eq("stall_incoming_progress", combined_failure_detector(d_in, crec_burst), false)
    eq("stall_incoming_resets_ts", crec_burst.stall_first_out_ts, nil)

    mock_time = 7001
    for i = 1, 3 do
        eq("stall_after_in_same_sec_" .. i, combined_failure_detector(d_out, crec_burst), false)
    end

    -- After >= 2s of silence with >= 3 unacknowledged outgoing packets, stall fires.
    mock_time = 7003
    eq("stall_after_2s_silence_fires", combined_failure_detector(d_out, crec_burst), true)
    eq("stall_reason_after_silence", crec_burst.fail_reason, "stall")
end

-- 10n. Single stall on #0 does not rotate #0 -> #1 (requires 2 stalls), 2nd stall rotates to #1.
do
    mock_time = 8000
    local track_s0 = {
        hostname = "direct-stall.example",
        pos = { direct = { pcounter = 1 }, reverse = { pcounter = 0 } },
    }
    local arg_s0 = {
        key = "3", direct_first = "1", fails = "3", stall_out = "1", stall_min_sec = "2",
        failure_detector = "combined_failure_detector",
        success_detector = "combined_success_detector",
    }
    local function new_stall_pkt(conn_idx)
        return {
            outgoing = true, l7proto = "tls", l7payload = "tls_client_hello",
            arg = arg_s0,
            dis = { tcp = { th_flags = 0x18 }, payload = "CH" .. conn_idx },
            track = { hostname = track_s0.hostname, _hrec = track_s0._hrec, pos = track_s0.pos },
            plan = make_plan(4),
        }
    end

    -- First connection: start at t=8000 (#0), stall at t=8002 -> fail #1/2 stays on #0.
    local p1 = new_stall_pkt(1)
    circular_quality(nil, p1)
    track_s0._hrec = p1.track._hrec
    mock_time = 8002
    p1.plan = make_plan(4)
    circular_quality(nil, p1)
    eq("direct_single_stall_stays_0", track_s0._hrec and track_s0._hrec.nstrategy, 0)

    -- Second connection: start at t=8010 (#0), stall at t=8012 -> fail #2/2 rotates #0 -> #1.
    mock_time = 8010
    local p2 = new_stall_pkt(2)
    circular_quality(nil, p2)
    mock_time = 8012
    p2.plan = make_plan(4)
    circular_quality(nil, p2)
    eq("direct_second_stall_rotates_1", track_s0._hrec and track_s0._hrec.nstrategy, 1)
end

-- 10o. bg_probe socket isolation: probe_override.tsv applies override strategy ONLY to matching
-- (th_sport, ip_src) connection on P1/P3/P4 default scope without touching hrec/SLM/metrics,
-- while concurrent user connection on another sport uses normal hrec.nstrategy.
do
    mock_time = 9000
    vfs = {}
    local executed_strats = {}
    local orig_blob_exec = blob_override_execute
    blob_override_execute = function(desync, verdict, instance, ...)
        table.insert(executed_strats, tonumber(instance.arg.strategy))
        return orig_blob_exec(desync, verdict, instance, ...)
    end
    local orig_auto = z2r_metrics_auto
    local probe_metrics = {}
    z2r_metrics_auto = function(host, prof, strat, ev, next_s, reason)
        table.insert(probe_metrics, ev)
    end

    vfs["/tmp/z2r-strategy-validation/probe_override.tsv"] = {
        data = "3\tbg-iso.example\t17\t45123\t192.168.1.31\t9005\n",
        mtime = mock_time,
    }
    local function make_tls_plan_20()
        local p = {}
        for s = 1, 20 do
            p[#p + 1] = { func = function() end, arg = { strategy = tostring(s) } }
        end
        return p
    end
    local arg_iso = {
        key = "3", fails = "1", stall_out = "1", stall_min_sec = "2",
        failure_detector = "combined_failure_detector",
        success_detector = "combined_success_detector",
        validator = "/opt/zator/lua/strategy-validator.sh",
    }

    -- Probe socket (sport=45123, src=192.168.1.31) must execute strategy #17 even though hrec is uninitialized/at #1.
    local track_probe = { hostname = "bg-iso.example", pos = { direct = { pcounter = 1 }, reverse = { pcounter = 0 } } }
    local d_probe = {
        outgoing = true, l7proto = "tls", l7payload = "tls_client_hello",
        arg = arg_iso,
        dis = { tcp = { th_flags = 0x18, th_sport = 45123 }, ip = { ip_src = "192.168.1.31" }, payload = "CH_PROBE" },
        track = track_probe,
        plan = make_tls_plan_20(),
    }
    executed_strats = {}
    circular_quality(nil, d_probe)
    eq("bg_probe_executes_override_17", #executed_strats == 1 and executed_strats[1], 17)
    eq("bg_probe_does_not_init_hrec_nstrategy", track_probe._hrec and track_probe._hrec.nstrategy, nil)
    eq("bg_probe_no_metrics_emitted", #probe_metrics, 0)

    -- Incoming ServerHello on the same probe socket is also isolated (no plan execution, no SLM record).
    local d_probe_in = {
        outgoing = false, l7proto = "tls", l7payload = "tls_server_hello",
        arg = arg_iso,
        dis = { tcp = { th_flags = 0x18, th_sport = 80 }, ip = { ip_src = "1.2.3.4" }, payload = string.rep("S", 1600) },
        track = track_probe,
        plan = make_tls_plan_20(),
    }
    executed_strats = {}
    circular_quality(nil, d_probe_in)
    eq("bg_probe_incoming_isolated_count", #executed_strats, 0)
    eq("bg_probe_incoming_no_slm_success", slm_get_stats("3", "bg-iso.example", "default"), "no data")

    -- Concurrent user socket (different th_sport=55001) runs normal strategy #1 and does NOT pick up #17.
    local track_user = { hostname = "bg-iso.example", _hrec = track_probe._hrec, pos = { direct = { pcounter = 1 }, reverse = { pcounter = 0 } } }
    local d_user = {
        outgoing = true, l7proto = "tls", l7payload = "tls_client_hello",
        arg = arg_iso,
        dis = { tcp = { th_flags = 0x18, th_sport = 55001 }, ip = { ip_src = "192.168.1.31" }, payload = "CH_USER" },
        track = track_user,
        plan = make_tls_plan_20(),
    }
    executed_strats = {}
    circular_quality(nil, d_user)
    eq("user_socket_ignores_probe_override", #executed_strats == 1 and executed_strats[1], 1)

    -- Expired probe_override deadline must NOT match.
    mock_time = 9006
    local track_expired = { hostname = "bg-iso.example", pos = { direct = { pcounter = 1 }, reverse = { pcounter = 0 } } }
    local d_expired = {
        outgoing = true, l7proto = "tls", l7payload = "tls_client_hello",
        arg = arg_iso,
        dis = { tcp = { th_flags = 0x18, th_sport = 45123 }, ip = { ip_src = "192.168.1.31" }, payload = "CH_EXP" },
        track = track_expired,
        plan = make_tls_plan_20(),
    }
    executed_strats = {}
    circular_quality(nil, d_expired)
    eq("expired_probe_override_falls_back_to_1", #executed_strats == 1 and executed_strats[1], 1)

    blob_override_execute = orig_blob_exec
    z2r_metrics_auto = orig_auto
end

-- 10p. bg_probe_enqueue writes bgprobe.<id> only for P1/P3/P4 default scope, obeys 60s cooldown
-- and stops when bgprobe.disabled exists.
do
    local function count_bgprobe_files()
        local n, last_data = 0, nil
        for k, v in pairs(vfs) do
            if k:sub(1, 36) == "/tmp/z2r-strategy-validation/bgprobe" and not k:find("disabled", 1, true) then
                n = n + 1
                last_data = v.data
            end
        end
        return n, last_data
    end

    local function trigger_rotate(key, host, scope_ip, t)
        mock_time = t
        local orig_scope = desync_client_scope
        if scope_ip then
            desync_client_scope = function() return scope_ip end
        end
        local tr = { hostname = host, pos = { direct = { pcounter = 10 }, reverse = { pcounter = 0 } } }
        local arg_r = {
            key = key, fails = "1", stall_out = "1", stall_min_sec = "2",
            failure_detector = "combined_failure_detector",
            success_detector = "combined_success_detector",
            validator = "/opt/zator/lua/strategy-validator.sh",
        }
        local d1 = {
            outgoing = true, l7proto = "tls", l7payload = "tls_client_hello",
            arg = arg_r, dis = { tcp = { th_flags = 0x18 }, payload = "CH" },
            track = tr, plan = make_plan(4),
        }
        circular_quality(nil, d1)
        mock_time = t + 2
        d1.plan = make_plan(4)
        circular_quality(nil, d1)
        desync_client_scope = orig_scope
        return tr._hrec
    end

    -- P3 default scope -> creates bgprobe request file.
    vfs = {}
    local hrec3 = trigger_rotate("3", "queue-p3.example", nil, 10000)
    local cnt3, data3 = count_bgprobe_files()
    eq("bgprobe_enqueued_p3_count", cnt3, 1)
    assert_true("bgprobe_enqueued_p3_format", data3 and data3:find("\t3\tqueue-p3.example\tqueue-p3.example\t4\t2\t-\n", 1, true) ~= nil)

    -- Rotating again within 60s on same hrec must respect cooldown (no second file).
    mock_time = 10020
    local d_cd = {
        outgoing = true, l7proto = "tls", l7payload = "tls_client_hello",
        arg = {
            key = "3", fails = "1", stall_out = "1", stall_min_sec = "2",
            failure_detector = "combined_failure_detector",
            success_detector = "combined_success_detector",
            validator = "/opt/zator/lua/strategy-validator.sh",
        },
        dis = { tcp = { th_flags = 0x18 }, payload = "CH2" },
        track = { hostname = "queue-p3.example", _hrec = hrec3, pos = { direct = { pcounter = 10 }, reverse = { pcounter = 0 } } },
        plan = make_plan(4),
    }
    circular_quality(nil, d_cd)
    mock_time = 10022
    d_cd.plan = make_plan(4)
    circular_quality(nil, d_cd)
    local cnt_cd = count_bgprobe_files()
    eq("bgprobe_cooldown_blocks_duplicate", cnt_cd, 1)

    -- P2 and P9 must NOT enqueue bgprobe.
    vfs = {}
    trigger_rotate("2", "sn-test.googlevideo.com", nil, 10200)
    trigger_rotate("9", "http-test.example", nil, 10300)
    local cnt_29 = count_bgprobe_files()
    eq("bgprobe_skips_p2_and_p9", cnt_29, 0)

    -- Non-default client scope must NOT enqueue bgprobe.
    vfs = {}
    trigger_rotate("3", "scoped.example", "192.168.1.99", 10400)
    local cnt_sc = count_bgprobe_files()
    eq("bgprobe_skips_non_default_scope", cnt_sc, 0)

    -- bgprobe.disabled prevents enqueueing.
    vfs = {
        ["/tmp/z2r-strategy-validation/bgprobe.disabled"] = { data = "1\n", mtime = 10500 },
    }
    trigger_rotate("4", "discord-test.example", nil, 10500)
    local cnt_dis = count_bgprobe_files()
    eq("bgprobe_disabled_blocks_enqueue", cnt_dis, 0)
end

print("ok")
