-- Lightweight in-memory DPI metrics collector for nfqws2.
-- Zero packet-path allocations when disabled; flushes atomic snapshots to
-- /tmp/z2r-metrics/snapshot.tsv only while WebUI lease is active.

local Z2R_M_DIR = "/tmp/z2r-metrics"
local Z2R_M_ENABLED = Z2R_M_DIR .. "/enabled"
local Z2R_M_LEASE = Z2R_M_DIR .. "/lease"
local Z2R_M_SNAP = Z2R_M_DIR .. "/snapshot.tsv"
local Z2R_M_SNAP_TMP = Z2R_M_SNAP .. ".tmp"

local Z2R_M_RING_MAX = 128
local Z2R_M_AUTO_RING_MAX = 64
local Z2R_M_CHECK_INTERVAL = 2
local Z2R_M_FLUSH_INTERVAL = 2
local Z2R_M_LEASE_TTL = 20

Z2R_METRICS = Z2R_METRICS or {
  active = false,
  last_check = 0,
  last_flush = 0,
  seq = 0,
  dirty = false,
  lease_ok = false,
  counters = {},
  strings = {},
  profiles = {},
  ring = {},
  ring_head = 0,
  ring_count = 0,
  auto_ring = {},
  auto_head = 0,
  auto_count = 0,
}

local function m_sanitize_host(s)
  if type(s) ~= "string" or s == "" then return nil end
  s = string.lower(s)
  s = s:gsub("[^%w%.%-_:]", "")
  s = s:gsub("^%.+", ""):gsub("%.+$", "")
  if #s > 128 then s = s:sub(1, 128) end
  if s == "" then return nil end
  return s
end

local function m_sanitize_tok(s, maxlen)
  if type(s) ~= "string" then
    s = tostring(s or "")
  end
  s = string.lower(s):gsub("[^%w_%-]", "")
  if #s > (maxlen or 24) then s = s:sub(1, maxlen or 24) end
  return s
end

local function m_sanitize_ip(s)
  if type(s) ~= "string" or s == "" then return nil end
  s = string.lower(s):gsub("[^0-9a-f:.]", "")
  if #s > 45 then s = s:sub(1, 45) end
  if s == "" or (not s:find(".", 1, true) and not s:find(":", 1, true)) then
    return nil
  end
  return s
end

local function m_sanitize_scope(s)
  if type(s) ~= "string" or #s > 16 then return "" end
  local id = s:match("^mark:(%d+)$")
  if not id then return "" end
  local num = tonumber(id)
  if not num or num < 1 then return "" end
  return "mark:" .. id
end

local function m_extract_client_ip(desync)
  if type(desync) ~= "table" then return "" end
  local track = desync.track
  local track_state = type(track) == "table" and track.lua_state
  if type(track_state) == "table" and type(track_state.z2r_m_client_ip) == "string" and track_state.z2r_m_client_ip ~= "" then
    return track_state.z2r_m_client_ip
  end
  -- On incoming packets (e.g. rst_guard), ip_src is the remote server, not the LAN client.
  if desync.outgoing == false then return "" end
  if type(desync.dis) ~= "table" or type(ntop) ~= "function" then return "" end
  local raw = (desync.dis.ip and desync.dis.ip.ip_src) or (desync.dis.ip6 and desync.dis.ip6.ip6_src)
  if type(raw) ~= "string" or raw == "" then return "" end
  local ok, ip = pcall(ntop, raw)
  if not ok then return "" end
  local clean = m_sanitize_ip(ip)
  if not clean then return "" end
  if type(track) == "table" then
    track.lua_state = track.lua_state or {}
    track.lua_state.z2r_m_client_ip = clean
  end
  return clean
end

local function m_extract_scope(desync)
  if type(desync) ~= "table" or type(desync.track) ~= "table" then return "" end
  local track_state = desync.track.lua_state
  if type(track_state) ~= "table" then return "" end
  return m_sanitize_scope(track_state.client_scope)
end

local function m_reset_state()
  local m = Z2R_METRICS
  m.dirty = false
  m.counters = {}
  m.strings = {}
  m.profiles = {}
  m.ring = {}
  m.ring_head = 0
  m.ring_count = 0
  m.auto_ring = {}
  m.auto_head = 0
  m.auto_count = 0
end

local function m_read_lease_fresh(now)
  if type(stat) == "function" then
    local st = stat(Z2R_M_LEASE)
    if st and st.mtime then
      return (now - st.mtime) <= Z2R_M_LEASE_TTL
    end
  end
  local lf = io.open(Z2R_M_LEASE, "r")
  if not lf then return false end
  local line = lf:read("*l")
  lf:close()
  local ts = tonumber(line)
  if not ts then return false end
  return (now - ts) <= Z2R_M_LEASE_TTL
end

local function m_poll_impl(now)
  now = now or os.time() or 0
  local m = Z2R_METRICS
  if (now - m.last_check) < Z2R_M_CHECK_INTERVAL then
    return m.active
  end
  m.last_check = now
  local ef = io.open(Z2R_M_ENABLED, "r")
  if not ef then
    if m.active then
      m.active = false
      m.lease_ok = false
      m_reset_state()
    end
    return false
  end
  ef:close()
  m.active = true
  m.lease_ok = m_read_lease_fresh(now)
  return true
end

function z2r_metrics_poll(now)
  local ok, res = pcall(m_poll_impl, now)
  return ok and res == true
end

local function m_flush(now)
  local m = Z2R_METRICS
  if not m.active or not m.dirty or not m.lease_ok then return end
  if (now - m.last_flush) < Z2R_M_FLUSH_INTERVAL then return end

  local f = io.open(Z2R_M_SNAP_TMP, "w")
  if not f then return end

  m.seq = m.seq + 1
  f:write("# v=1 ts=", tostring(now), " seq=", tostring(m.seq), "\n")

  for k, v in pairs(m.counters) do
    if type(v) == "number" and v > 0 then
      f:write("c\t", k, "\t", tostring(v), "\n")
    end
  end

  for k, v in pairs(m.strings) do
    if type(v) == "string" and v ~= "" then
      f:write("s\t", k, "\t", v, "\n")
    end
  end

  for prof, p in pairs(m.profiles) do
    f:write("p\t", tostring(prof), "\t",
      tostring(p.hits or 0), "\t",
      tostring(p.desynced or 0), "\t",
      tostring(p.excluded or 0), "\t",
      tostring(p.last_strat or 0), "\n")
  end

  local count = m.ring_count
  if count > Z2R_M_RING_MAX then count = Z2R_M_RING_MAX end
  for offset = 0, count - 1 do
    local idx = ((m.ring_head - 1 - offset) % Z2R_M_RING_MAX) + 1
    local rec = m.ring[idx]
    if rec then
      f:write("d\t",
        tostring(rec.ts or now), "\t",
        rec.host, "\t",
        tostring(rec.profile or 0), "\t",
        rec.proto or "tls", "\t",
        tostring(rec.strategy or 0), "\t",
        rec.action or "desync", "\t",
        rec.event or "ok", "\t",
        tostring(rec.count or 1), "\t",
        rec.source or "", "\t",
        rec.client_ip or "", "\t",
        rec.scope or "", "\n")
    end
  end

  local acount = m.auto_count or 0
  if acount > Z2R_M_AUTO_RING_MAX then acount = Z2R_M_AUTO_RING_MAX end
  local ahead = m.auto_head or 0
  local aring = m.auto_ring or {}
  for offset = 0, acount - 1 do
    local idx = ((ahead - 1 - offset) % Z2R_M_AUTO_RING_MAX) + 1
    local arec = aring[idx]
    if arec then
      f:write("a\t",
        tostring(arec.ts or now), "\t",
        arec.host, "\t",
        tostring(arec.profile or 0), "\t",
        tostring(arec.strategy or 0), "\t",
        tostring(arec.next_strategy or 0), "\t",
        arec.event or "rotate", "\t",
        arec.reason or "", "\t",
        tostring(arec.count or 1), "\n")
    end
  end

  f:close()
  if os.rename(Z2R_M_SNAP_TMP, Z2R_M_SNAP) then
    m.last_flush = now
    m.dirty = false
  else
    os.remove(Z2R_M_SNAP_TMP)
  end
end

local function m_inc_impl(counter_name, delta)
  local now = os.time() or 0
  if not m_poll_impl(now) then return end
  local key = m_sanitize_tok(counter_name, 32)
  if key == "" then return end
  local m = Z2R_METRICS
  m.counters[key] = (m.counters[key] or 0) + (tonumber(delta) or 1)
  m.dirty = true
  m_flush(now)
end

function z2r_metrics_inc(counter_name, delta)
  pcall(m_inc_impl, counter_name, delta)
end

local function m_set_str_impl(key, val)
  local now = os.time() or 0
  if not m_poll_impl(now) then return end
  local k = m_sanitize_tok(key, 32)
  local v = m_sanitize_host(val)
  if k == "" or not v then return end
  local m = Z2R_METRICS
  if m.strings[k] ~= v then
    m.strings[k] = v
    m.dirty = true
    m_flush(now)
  end
end

function z2r_metrics_set_str(key, val)
  pcall(m_set_str_impl, key, val)
end

local function m_domain_impl(desync, host, profile, proto, strategy, action, event, source)
  local now = os.time() or 0
  if not m_poll_impl(now) then return end

  local pnum = tonumber(profile) or 0
  local strat = tonumber(strategy) or 0
  local act = m_sanitize_tok(action, 20)
  if act == "" then act = "desync" end
  local evt = m_sanitize_tok(event, 24)
  if evt == "" then evt = "ok" end
  local src = m_sanitize_tok(source, 16)

  local m = Z2R_METRICS
  local track_state = desync and desync.track and desync.track.lua_state
  local logged = track_state and track_state.z2r_m_logged

  if pnum >= 1 and pnum <= 99 and not logged then
    local pr = m.profiles[pnum]
    if not pr then
      pr = { hits = 0, desynced = 0, excluded = 0, last_strat = 0 }
      m.profiles[pnum] = pr
    end
    pr.hits = pr.hits + 1
    if act == "excluded" or act == "disabled" then
      pr.excluded = pr.excluded + 1
    else
      pr.desynced = pr.desynced + 1
    end
    if strat > 0 then pr.last_strat = strat end
    m.dirty = true
  end

  local clean_host = m_sanitize_host(host)
  if not clean_host then
    if m.dirty then m_flush(now) end
    return
  end

  local client_ip = m_extract_client_ip(desync)
  local client_scope = m_extract_scope(desync)

  if logged and logged.host == clean_host then
    local changed = false
    if (logged.client_ip or "") == "" and client_ip ~= "" then
      logged.client_ip = client_ip
      changed = true
    end
    if (logged.scope or "") == "" and client_scope ~= "" then
      logged.scope = client_scope
      changed = true
    end
    if evt ~= "ok" and logged.event ~= evt then
      logged.event = evt
      changed = true
    end
    if changed then
      logged.ts = now
      m.dirty = true
      m_flush(now)
    end
    return
  end

  local pr_str = m_sanitize_tok(proto, 12)
  if pr_str == "" then pr_str = "tls" end

  local prev = m.ring_count > 0 and m.ring[m.ring_head] or nil
  if prev and prev.host == clean_host and prev.profile == pnum and prev.proto == pr_str
      and prev.strategy == strat and prev.action == act and prev.event == evt
      and (prev.source or "") == src
      and (prev.client_ip or "") == client_ip
      and (prev.scope or "") == client_scope then
    prev.count = (prev.count or 1) + 1
    prev.ts = now
    if desync and desync.track then
      desync.track.lua_state = desync.track.lua_state or {}
      desync.track.lua_state.z2r_m_logged = prev
    end
    m.dirty = true
    m_flush(now)
    return
  end

  local idx = (m.ring_head % Z2R_M_RING_MAX) + 1
  local rec = m.ring[idx]
  if not rec then
    rec = {}
    m.ring[idx] = rec
  end
  rec.ts = now
  rec.host = clean_host
  rec.profile = pnum
  rec.proto = pr_str
  rec.strategy = strat
  rec.action = act
  rec.event = evt
  rec.count = 1
  rec.source = src
  rec.client_ip = client_ip
  rec.scope = client_scope

  m.ring_head = idx
  if m.ring_count < Z2R_M_RING_MAX then
    m.ring_count = m.ring_count + 1
  end

  if desync and desync.track then
    desync.track.lua_state = desync.track.lua_state or {}
    desync.track.lua_state.z2r_m_logged = rec
  end

  m.dirty = true
  m_flush(now)
end

function z2r_metrics_domain(desync, host, profile, proto, strategy, action, event, source)
  pcall(m_domain_impl, desync, host, profile, proto, strategy, action, event, source)
end

local function m_auto_impl(host, profile, strategy, event, next_strategy, reason)
  local now = os.time() or 0
  if not m_poll_impl(now) then return end

  local clean_host = m_sanitize_host(host)
  if not clean_host then return end
  local evt = m_sanitize_tok(event, 24)
  if evt == "" then return end

  local pnum = tonumber(profile) or 0
  local strat = tonumber(strategy) or 0
  local next_strat = tonumber(next_strategy) or 0
  local rsn = m_sanitize_tok(reason, 32)

  local m = Z2R_METRICS
  m.auto_ring = m.auto_ring or {}
  local head = m.auto_head or 0
  local count = m.auto_count or 0
  local prev = count > 0 and m.auto_ring[head] or nil
  if prev and prev.host == clean_host and prev.profile == pnum
      and prev.strategy == strat and prev.next_strategy == next_strat
      and prev.event == evt and prev.reason == rsn then
    prev.count = (prev.count or 1) + 1
    prev.ts = now
    m.dirty = true
    m_flush(now)
    return
  end

  local idx = (head % Z2R_M_AUTO_RING_MAX) + 1
  local rec = m.auto_ring[idx]
  if not rec then
    rec = {}
    m.auto_ring[idx] = rec
  end
  rec.ts = now
  rec.host = clean_host
  rec.profile = pnum
  rec.strategy = strat
  rec.next_strategy = next_strat
  rec.event = evt
  rec.reason = rsn
  rec.count = 1

  m.auto_head = idx
  if count < Z2R_M_AUTO_RING_MAX then
    m.auto_count = count + 1
  end

  m.dirty = true
  m_flush(now)
end

function z2r_metrics_auto(host, profile, strategy, event, next_strategy, reason)
  pcall(m_auto_impl, host, profile, strategy, event, next_strategy, reason)
end

pcall(m_poll_impl, os.time() or 0)
