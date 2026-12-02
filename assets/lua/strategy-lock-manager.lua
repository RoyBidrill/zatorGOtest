-- Strategy Lock Manager - centralized locked/blocked strategy management
-- Single source of truth for hostname normalization
--
-- Usage: require("strategy-lock-manager") in mega_circular.lua
-- All other modules should use slm_* functions for hostname operations

-- ==================== GLOBAL TABLES ====================
-- These tables are the single source of truth for strategy state

-- Strategies that WORK for a hostname (LOCK)
-- Key: normalized hostname, Value: strategy number
SLM_LOCKED = SLM_LOCKED or {}

-- Strategies that DON'T WORK for a hostname (BLOCK)
-- Key: normalized hostname, Value: table of blocked strategy numbers
SLM_BLOCKED = SLM_BLOCKED or {}

-- Strategies currently being tested (in-flight)
-- Key: normalized hostname, Value: {strategy=N, start_time=T}
SLM_TESTING = SLM_TESTING or {}

-- Auto-locked strategies (persisted to disk, auto-learned only)
-- SLM_AUTO_LOCKED[askey][scope][host] = strategy_number
-- SLM_AUTO_LOCKED_SOURCE[askey][scope][host] = "seed"|"learned"
SLM_AUTO_LOCKED = SLM_AUTO_LOCKED or {}
SLM_AUTO_LOCKED_SOURCE = SLM_AUTO_LOCKED_SOURCE or {}
SLM_AUTO_LOCKED_SEQ = SLM_AUTO_LOCKED_SEQ or {}
SLM_AUTO_LOCKED_COUNT = SLM_AUTO_LOCKED_COUNT or {}
SLM_MAX_AUTO_LOCKED = SLM_MAX_AUTO_LOCKED or 512
SLM_MAX_QUALITY = SLM_MAX_QUALITY or 512
-- Рабочий файл часто меняется, поэтому держим его в tmpfs. Копия в /opt
-- нужна только для восстановления после перезапуска и обновляется с паузой,
-- чтобы не изнашивать flash-накопитель роутера частыми мелкими записями.
local SLM_AUTO_LOCKED_PATH = "/tmp/auto_locked.tsv"
local SLM_AUTO_LOCKED_BACKUP_PATH = "/opt/zator/state/orchestra/auto_locked.tsv"
local SLM_AUTO_LOCKED_SAVE_INTERVAL = 5
local SLM_AUTO_LOCKED_LAST_SAVE = 0
local SLM_AUTO_LOCKED_DIRTY = false
local SLM_AUTO_LOCKED_LAST_MERGE = 0
local SLM_AUTO_LOCKED_MERGE_INTERVAL = 5
local SLM_AUTO_LOCKED_DISK_MTIME = nil
local SLM_AUTO_LOCKED_DISK_SIZE = nil
SLM_USER_BLOCKED = SLM_USER_BLOCKED or {}
local SLM_AUTO_BLOCKED_PATH = "/tmp/auto_blocked.tsv"
local SLM_AUTO_LOCKED_RELOAD_STAMP = "/tmp/z2r-auto-locked.reload"
local SLM_AUTO_LOCKED_LAST_STAMP = ""
local SLM_AUTO_LOCKED_DISABLED_PATH = "/opt/zator/state/orchestra/auto_locked.disabled"
local SLM_AUTO_LOCKED_DISABLED = false
local SLM_AUTO_LOCKED_DISABLED_CHECKED = 0

local function slm_record_disk_stat(path)
    if type(stat) == "function" then
        local st = stat(path)
        if st then
            SLM_AUTO_LOCKED_DISK_MTIME = st.mtime
            SLM_AUTO_LOCKED_DISK_SIZE = st.size
            return
        end
    end
    SLM_AUTO_LOCKED_DISK_MTIME = nil
    SLM_AUTO_LOCKED_DISK_SIZE = nil
end

local function slm_is_auto_locked_disabled()
    local now = os.time()
    if SLM_AUTO_LOCKED_DISABLED_CHECKED > 0
        and now - SLM_AUTO_LOCKED_DISABLED_CHECKED < SLM_AUTO_LOCKED_MERGE_INTERVAL then
        return SLM_AUTO_LOCKED_DISABLED
    end
    SLM_AUTO_LOCKED_DISABLED_CHECKED = now
    local f = io.open(SLM_AUTO_LOCKED_DISABLED_PATH, "r")
    if f then
        f:close()
        SLM_AUTO_LOCKED_DISABLED = true
    else
        SLM_AUTO_LOCKED_DISABLED = false
    end
    return SLM_AUTO_LOCKED_DISABLED
end

-- ==================== SEPARATE SUBDOMAINS ====================
-- Domains that should NOT be grouped by NLD (need separate strategies)
-- These are subdomains that behave differently from their parent domain

local SEPARATE_SUBDOMAINS = {
    ["updates.discord.com"] = true,      -- Discord/app updates
    ["clients.google.com"] = true,       -- Google clients API
    ["update.googleapis.com"] = true,    -- Google update API
    ["dl.google.com"] = true,            -- Downloads
    ["redirector.googlevideo.com"] = true, -- Different from regular googlevideo.com
}

-- ==================== NORMALIZATION FUNCTIONS ====================
-- ЕДИНСТВЕННОЕ место для hostname:lower() - все остальные модули должны использовать это

--- Check if hostname should be kept as full subdomain (not NLD-cut)
--- @param hostname string The hostname to check
--- @return boolean True if hostname should NOT be cut to NLD
function slm_should_keep_full_hostname(hostname)
    if not hostname then return false end
    local key = slm_normalize_hostkey(hostname)
    if not key then return false end
    return SEPARATE_SUBDOMAINS[key] == true
end

--- Extract per-POP hostkey for googlevideo media SNI.
--- Canonical: ^rr\d+---sn-[a-z0-9-]+\.googlevideo\.com$
--- Also accepts sn-<id>.googlevideo.com → sn-<id>
--- so rr1/rr2/rr18 of the same POP share one quality/auto-lock record.
--- @param hostname string
--- @return string|nil
function slm_googlevideo_hostkey(hostname)
    local key = slm_normalize_hostkey(hostname)
    if not key then return nil end
    local sn = key:match("^rr%d+%-%-%-sn%-([a-z0-9%-]+)%.googlevideo%.com$")
    if sn and sn ~= "" then
        return "sn-" .. sn
    end
    sn = key:match("^sn%-([a-z0-9%-]+)%.googlevideo%.com$")
    if sn and sn ~= "" then
        return "sn-" .. sn
    end
    return nil
end

--- circular_quality hostkey callback (desync → sn-<id> or normalized host).
--- @param desync table
--- @return string|nil
function slm_desync_googlevideo_hostkey(desync)
    local host = nil
    if desync and desync.track and desync.track.hostname and desync.track.hostname ~= "" then
        host = desync.track.hostname
    elseif type(desync_hostname) == "function" then
        host = desync_hostname(desync)
    end
    if not host or host == "" then
        return nil
    end
    local gk = slm_googlevideo_hostkey(host)
    if gk then
        return gk
    end
    return slm_normalize_hostkey(host)
end

--- Normalize hostname to consistent key format
--- This is THE ONLY place where hostname:lower() should be called
--- @param hostname string The hostname to normalize
--- @return string|nil Normalized hostname or nil if invalid
function slm_normalize_hostkey(hostname)
    if not hostname then return nil end
    if type(hostname) ~= "string" then return nil end
    if hostname == "" then return nil end

    -- Single point of lowercase conversion
    local normalized = hostname:lower()

    -- Remove trailing dots (DNS root)
    normalized = normalized:gsub("%.+$", "")

    -- Remove leading dots (malformed)
    normalized = normalized:gsub("^%.+", "")

    -- Skip if empty after cleanup
    if normalized == "" then return nil end

    return normalized
end

--- Add a hostname to SEPARATE_SUBDOMAINS dynamically
--- @param hostname string The hostname to add
function slm_add_separate_subdomain(hostname)
    if not hostname then return end
    local key = slm_normalize_hostkey(hostname)
    if key then
        SEPARATE_SUBDOMAINS[key] = true
    end
end

-- ==================== TO BE CONTINUED ====================
-- Next parts will add:
-- - slm_lock_strategy(hostname, strategy)
-- - slm_block_strategy(hostname, strategy)
-- - slm_get_locked(hostname)
-- - slm_get_blocked(hostname)
-- - slm_clear_testing(hostname)
-- - Persistence functions for learned-strategies.lua integration

-- ==================== BLOCKED СТРАТЕГИИ ====================
-- BLOCKED_STRATEGIES заполняется из learned-strategies.lua (генерируется Python)
-- Two-level structure: BLOCKED_STRATEGIES[askey][hostname] = {strat1, strat2, ...}
-- For backward compatibility, also supports flat: BLOCKED_STRATEGIES[hostname] = {strat1, ...}

local function slm_bucket_has_blocked(bucket, key, strategy, require_number_array)
    if type(bucket) ~= "table" then return false end
    local d = key
    while d and d ~= "" do
        local strategies = bucket[d]
        if type(strategies) == "table" then
            local valid = not require_number_array or (#strategies > 0 and type(strategies[1]) == "number")
            if valid then
                if strategies[strategy] == true then
                    return true
                end
                for i = 1, #strategies do
                    if strategies[i] == strategy then
                        return true
                    end
                end
            end
        end
        d = d:match("^[^%.]+%.(.+)$")
    end
    return false
end

--- Check if strategy is blocked for hostname
--- ВАЖНО: нормализует hostname через slm_normalize_hostkey()
--- @param askey string Ключ autostate (tls, http, quic, etc.) - optional, defaults to "default"
--- @param hostname string The hostname to check
--- @param strategy number The strategy number to check
--- @return boolean True if strategy is blocked for this hostname
local function slm_scope_key(scope)
    if scope == nil or scope == "" then return "default" end
    return tostring(scope)
end

local function slm_match_user_blocked(utbl, key, strat)
    if not utbl or not key or strat == nil then return false end
    local cur = key
    while cur and cur ~= "" do
        local s = utbl[cur]
        if s and s[strat] then
            return true
        end
        local dot = string.find(cur, ".", 1, true)
        if not dot then break end
        cur = string.sub(cur, dot + 1)
    end
    return false
end

function slm_is_blocked(askey, hostname, strategy, scope)
    if not hostname or strategy == nil then return false end

    local has_user = SLM_USER_BLOCKED and next(SLM_USER_BLOCKED) ~= nil
    local has_static = BLOCKED_STRATEGIES and next(BLOCKED_STRATEGIES) ~= nil
    if not has_user and not has_static then return false end

    -- Нормализуем askey
    askey = askey or "default"

    local key = slm_normalize_hostkey(hostname)
    if not key then return false end

    if has_user then
        local strat_num = tonumber(strategy)
        if strat_num ~= nil then
            local sk = slm_scope_key(scope)
            local u_askey = SLM_USER_BLOCKED[tostring(askey)] or SLM_USER_BLOCKED[askey] or SLM_USER_BLOCKED["default"]
            if u_askey then
                if slm_match_user_blocked(u_askey[sk], key, strat_num) then
                    return true
                end
                if sk ~= "default" and slm_match_user_blocked(u_askey["default"], key, strat_num) then
                    return true
                end
            end
        end
    end

    if not has_static then return false end

    -- Check two-level structure first: BLOCKED_STRATEGIES[askey][hostname]
    local as_blocked = BLOCKED_STRATEGIES[askey]
    if scope and scope ~= "default" and type(as_blocked) == "table" then
        as_blocked = as_blocked[tostring(scope)]
    end
    if slm_bucket_has_blocked(as_blocked, key, strategy, false) then
        return true
    end

    -- Backward compatibility: flat structure BLOCKED_STRATEGIES[hostname] = {strat1, ...}
    return slm_bucket_has_blocked(BLOCKED_STRATEGIES, key, strategy, true)
end

-- ==================== SKIP PASS (стратегия 1 запрещена) ====================
-- Домены и IP где pass не работает (заблокированные сервисы)
-- Скопировано из strategy-stats.lua для централизации

-- Домены где стратегия pass (1) не работает
local SLM_SKIP_PASS_DOMAINS = {
    -- Discord (TLS for discord.com, UDP for voice servers)
    ["discord.com"] = true,
    ["discordapp.com"] = true,
    ["discord.gg"] = true,
    ["discord.media"] = true,
    ["discordapp.net"] = true,
    -- YouTube / Google Video
    ["youtube.com"] = true,
    ["googlevideo.com"] = true,
    ["ytimg.com"] = true,
    ["yt3.ggpht.com"] = true,
    ["youtu.be"] = true,
    -- Google (часто блокируется)
    ["google.com"] = true,
    ["googleapis.com"] = true,
    ["gstatic.com"] = true,
    -- Twitch
    ["twitch.tv"] = true,
    ["twitchcdn.net"] = true,
    -- Twitter/X
    ["twitter.com"] = true,
    ["x.com"] = true,
    ["twimg.com"] = true,
    -- Instagram
    ["instagram.com"] = true,
    ["cdninstagram.com"] = true,
    ["igcdn.com"] = true,
    ["ig.me"] = true,
    -- Facebook / Meta
    ["facebook.com"] = true,
    ["fbcdn.net"] = true,
    ["fb.com"] = true,
    ["fb.me"] = true,
    ["messenger.com"] = true,
    ["meta.com"] = true,
    -- Telegram
    ["telegram.org"] = true,
    ["t.me"] = true,
    -- Spotify
    ["spotify.com"] = true,
    ["spotifycdn.com"] = true,
    ["scdn.co"] = true,
    -- Roblox
    ["roblox.com"] = true,
    ["rbxcdn.com"] = true,
    ["robloxcdn.com"] = true,
    ["rbx.com"] = true,
    -- Torrents / Rutracker
    ["rutracker.org"] = true,
    ["rutracker.net"] = true,
    ["rutracker.cc"] = true,
    ["rutor.info"] = true,
    ["rutor.is"] = true,
    ["nnmclub.to"] = true,
    ["nnm-club.me"] = true,
    ["kinozal.tv"] = true,
    ["kinozal.me"] = true,
    ["thepiratebay.org"] = true,
    ["1337x.to"] = true,
    ["rarbg.to"] = true,
    -- Amazon
    ["amazon.com"] = true,
    ["amazon.co.uk"] = true,
    ["amazon.de"] = true,
    ["amazonaws.com"] = true,
    ["amazonvideo.com"] = true,
    ["primevideo.com"] = true,
    ["amazon-adsystem.com"] = true,
    -- Cloudflare
    ["cloudflare.com"] = true,
    ["cloudflare-dns.com"] = true,
    ["cloudflareinsights.com"] = true,
    ["cloudflareclient.com"] = true,
    ["one.one"] = true,
    ["1.1.1.1"] = true,
}

-- IP ranges that should NEVER use strategy 1 (pass)
-- Loaded from ipset files in lists/ folder
-- Format: {start_ip_num, end_ip_num} for CIDR ranges
local SLM_SKIP_PASS_IP_RANGES = {}
local slm_skip_pass_ips_loaded = false

-- Convert IP string to number for range comparison
local function slm_ip_to_number(ip)
    if not ip then return nil end
    local a, b, c, d = ip:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if not a then return nil end
    a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
    if not a or not b or not c or not d then return nil end
    if a > 255 or b > 255 or c > 255 or d > 255 then return nil end
    return a * 16777216 + b * 65536 + c * 256 + d
end

-- Parse CIDR notation (e.g., "34.0.48.0/24") into start and end IP numbers
local function slm_parse_cidr(cidr)
    local ip, mask = cidr:match("^([%d%.]+)/(%d+)$")
    if not ip or not mask then
        -- Single IP without mask
        local ip_num = slm_ip_to_number(cidr)
        if ip_num then
            return ip_num, ip_num
        end
        return nil, nil
    end

    local ip_num = slm_ip_to_number(ip)
    if not ip_num then return nil, nil end

    mask = tonumber(mask)
    if not mask or mask < 0 or mask > 32 then return nil, nil end

    -- Calculate range
    local host_bits = 32 - mask
    local range_size = 2 ^ host_bits
    local start_ip = ip_num
    local end_ip = ip_num + range_size - 1

    return start_ip, end_ip
end

-- Load IP ranges from ipset files
local function slm_load_skip_pass_ips()
    if slm_skip_pass_ips_loaded then return end
    slm_skip_pass_ips_loaded = true

    -- List of ipset files to load. Ранее относительные (CWD nfqws2 = /opt/zapret2),
    -- теперь lists живут в /opt/zator, поэтому открываем по абсолютному пути,
    -- с fallback на относительный для совместимости.
    local ipset_files = {
        "lists/ipset-discord.txt",
        "lists/ipset-youtube.txt",
        "lists/ipset-telegram.txt",
        "lists/ipset-cloudflare.txt",
        "lists/ipset-cloudflare1.txt",
        "lists/ipset-roblox.txt",
        "lists/ipset-rutracker.txt",
        "lists/ipset-amazon.txt",
        "lists/ipset-whatsapp.txt",
        "lists/russia-discord-ipset.txt",
    }

    local total_ranges = 0

    for _, filename in ipairs(ipset_files) do
        local file = io.open("/opt/zator/" .. filename, "r") or io.open(filename, "r")
        if file then
            for line in file:lines() do
                -- Lua 5.4 (новые сборки nfqws2) запрещает присваивание
                -- переменной цикла, тримим в отдельную переменную
                local trimmed = line:match("^%s*(.-)%s*$")
                if trimmed and #trimmed > 0 and not trimmed:match("^#") then
                    local start_ip, end_ip = slm_parse_cidr(trimmed)
                    if start_ip and end_ip then
                        table.insert(SLM_SKIP_PASS_IP_RANGES, {start_ip, end_ip})
                        total_ranges = total_ranges + 1
                    end
                end
            end
            file:close()
        end
    end

    if total_ranges > 0 and DLOG then
        DLOG("strategy-lock-manager: loaded " .. total_ranges .. " IP ranges for SKIP_PASS")
    end
end

-- Check if IP is in skip_pass ranges (internal)
local function slm_ip_in_skip_pass_ranges(ip)
    if not ip then return false end

    -- Load ranges on first call
    slm_load_skip_pass_ips()

    local ip_num = slm_ip_to_number(ip)
    if not ip_num then return false end

    for _, range in ipairs(SLM_SKIP_PASS_IP_RANGES) do
        if ip_num >= range[1] and ip_num <= range[2] then
            return true
        end
    end

    return false
end

-- Helper: check if string is an IP address (not a hostname)
local function slm_is_ip_address(str)
    if not str then return false end
    return str:match("^%d+%.%d+%.%d+%.%d+$") ~= nil
end

--- Check if hostname/IP should skip strategy 1 (pass)
--- Checks domains, subdomains, and IP ranges from ipset files
--- @param hostname string The hostname or IP to check
--- @return boolean True if strategy 1 (pass) should be skipped
function slm_should_skip_pass(hostname)
    if not hostname then return false end

    -- Normalize hostname
    local key = slm_normalize_hostkey(hostname)
    if not key then return false end

    -- For IP addresses: check against ipset ranges
    if slm_is_ip_address(key) then
        return slm_ip_in_skip_pass_ranges(key)
    end

    -- Check exact domain match
    if SLM_SKIP_PASS_DOMAINS[key] then
        return true
    end

    -- Check if it's a subdomain of a skip_pass domain
    -- e.g., "cdn.discord.com" should match "discord.com"
    for domain, _ in pairs(SLM_SKIP_PASS_DOMAINS) do
        -- Check if hostname ends with .domain or equals domain
        if key == domain or key:sub(-#domain - 1) == "." .. domain then
            return true
        end
    end

    return false
end

--- Public function to check if IP is in skip_pass ranges
--- @param ip string IP address to check
--- @return boolean True if IP should skip pass strategy
function slm_ip_in_skip_pass(ip)
    return slm_ip_in_skip_pass_ranges(ip)
end

-- ==================== LOCKED СТРАТЕГИИ (Quality Tracker) ====================
-- Отслеживает успешность стратегий и лочит лучшую
-- Логика адаптирована из combined-detector.lua

-- Global table for strategy quality scores (per askey, per scope, per host key).
-- Legacy callers still use SLM_QUALITY[askey][hostkey] for the default scope;
-- scoped callers use SLM_QUALITY[askey][scope][hostkey].
-- askey: "tls", "http", "quic", "discord", "wireguard", "mtproto", "dns", "stun", or "default"
SLM_QUALITY = SLM_QUALITY or {}
SLM_QUALITY_COUNT = SLM_QUALITY_COUNT or {}
local SLM_SEQ = 0

local function slm_next_seq()
    SLM_SEQ = SLM_SEQ + 1
    return SLM_SEQ
end

local function slm_get_quality_bucket(askey, scope)
    local bucket = SLM_QUALITY[askey]
    if not bucket then return nil end
    scope = slm_scope_key(scope)
    if scope ~= "default" then return bucket[scope] end
    return bucket
end

local function slm_evict_quality_if_needed(askey, scope, bucket)
    local limit = tonumber(SLM_MAX_QUALITY) or 512
    if limit <= 0 or not bucket then return end
    local counts = SLM_QUALITY_COUNT[askey]
    local cnt = counts and counts[scope] or 0
    while cnt > limit do
        local victim, victim_seq
        for h, rec in pairs(bucket) do
            if type(rec) == "table" and rec.strategy_tests ~= nil
                and rec.locked_strategy == nil and not rec.is_user_lock then
                local s = rec._seq or 0
                if not victim or s < victim_seq then
                    victim, victim_seq = h, s
                end
            end
        end
        if not victim then break end
        bucket[victim] = nil
        cnt = cnt - 1
    end
    if counts then counts[scope] = cnt end
end

local function slm_remove_quality_entry(askey, scope, hostkey)
    local bucket = slm_get_quality_bucket(askey, scope)
    if not bucket then return end
    local rec = bucket[hostkey]
    if rec and type(rec) == "table" and not rec.is_user_lock then
        bucket[hostkey] = nil
        local counts = SLM_QUALITY_COUNT[askey]
        if counts and (counts[scope] or 0) > 0 then
            counts[scope] = counts[scope] - 1
        end
    end
end

-- Приватная функция: получить/создать запись качества для хоста
-- @param askey string Ключ autostate (tls, http, quic, etc.) - optional, defaults to "default"
-- @param hostkey string Нормализованный ключ хоста
-- @return table Quality record
local function slm_get_quality_record(askey, hostkey, scope)
    askey = askey or "default"
    scope = slm_scope_key(scope)

    if not SLM_QUALITY[askey] then
        SLM_QUALITY[askey] = {}
        SLM_QUALITY_COUNT[askey] = {}
    end

    local bucket = SLM_QUALITY[askey]
    if scope ~= "default" then
        if not bucket[scope] then
            bucket[scope] = {}
            SLM_QUALITY_COUNT[askey] = SLM_QUALITY_COUNT[askey] or {}
            SLM_QUALITY_COUNT[askey][scope] = 0
        end
        bucket = bucket[scope]
    end
    if not bucket[hostkey] then
        bucket[hostkey] = {
            strategy_successes = {},  -- strategy_id -> success count
            strategy_tests = {},      -- strategy_id -> total test count
            total_tests = 0,
            locked_strategy = nil,
            lock_reason = nil,
            is_user_lock = false,     -- true if user manually locked this strategy
            _seq = slm_next_seq(),
        }
        SLM_QUALITY_COUNT[askey] = SLM_QUALITY_COUNT[askey] or {}
        SLM_QUALITY_COUNT[askey][scope] = (SLM_QUALITY_COUNT[askey][scope] or 0) + 1
        slm_evict_quality_if_needed(askey, scope, bucket)
    else
        bucket[hostkey]._seq = slm_next_seq()
    end
    return bucket[hostkey]
end

-- Parse one auto_locked TSV line → askey, scope, host, strat, source|nil
local function slm_parse_auto_locked_line(line)
    if not line or line == "" or string.match(line, "^%s*#") then return nil end
    local askey, scope, host, strat, source
    askey, scope, host, strat, source = line:match("^([^\t]+)\t([^\t]+)\t([^\t]+)\t(%d+)\t([^\t]+)$")
    if not askey then
        askey, host, strat, source = line:match("^([^\t]+)\t([^\t]+)\t(%d+)\t([^\t]+)$")
        scope = "default"
    end
    if not askey then
        askey, scope, host, strat = line:match("^([^\t]+)\t([^\t]+)\t([^\t]+)\t(%d+)$")
    end
    if not askey then
        askey, host, strat = line:match("^([^\t]+)\t([^\t]+)\t(%d+)$")
        scope = "default"
    end
    if not askey or not host or not strat then return nil end
    local n = tonumber(strat)
    if not n then return nil end
    source = source and string.lower(source) or nil
    if source ~= "seed" and source ~= "learned" then source = nil end
    return askey, scope, host, n, source
end

local function slm_ensure_auto_locked_scope(askey, scope)
    if not SLM_AUTO_LOCKED[askey] then
        SLM_AUTO_LOCKED[askey] = {}
        SLM_AUTO_LOCKED_SOURCE[askey] = {}
        SLM_AUTO_LOCKED_SEQ[askey] = {}
        SLM_AUTO_LOCKED_COUNT[askey] = {}
    end
    if not SLM_AUTO_LOCKED[askey][scope] then
        SLM_AUTO_LOCKED[askey][scope] = {}
    end
    SLM_AUTO_LOCKED_SOURCE[askey] = SLM_AUTO_LOCKED_SOURCE[askey] or {}
    SLM_AUTO_LOCKED_SOURCE[askey][scope] = SLM_AUTO_LOCKED_SOURCE[askey][scope] or {}
    SLM_AUTO_LOCKED_SEQ[askey] = SLM_AUTO_LOCKED_SEQ[askey] or {}
    SLM_AUTO_LOCKED_SEQ[askey][scope] = SLM_AUTO_LOCKED_SEQ[askey][scope] or {}
    SLM_AUTO_LOCKED_COUNT[askey] = SLM_AUTO_LOCKED_COUNT[askey] or {}
    if SLM_AUTO_LOCKED_COUNT[askey][scope] == nil then
        local c = 0
        for _ in pairs(SLM_AUTO_LOCKED[askey][scope]) do c = c + 1 end
        SLM_AUTO_LOCKED_COUNT[askey][scope] = c
    end
end

local function slm_evict_auto_locked_if_needed(askey, scope, protect_host)
    local limit = tonumber(SLM_MAX_AUTO_LOCKED) or 512
    if limit <= 0 then return end
    local counts = SLM_AUTO_LOCKED_COUNT[askey]
    local cnt = counts and counts[scope] or 0
    if cnt <= limit then return end

    local hosts = SLM_AUTO_LOCKED[askey] and SLM_AUTO_LOCKED[askey][scope]
    if not hosts then return end
    local srcs = SLM_AUTO_LOCKED_SOURCE[askey] and SLM_AUTO_LOCKED_SOURCE[askey][scope]
    local seqs = SLM_AUTO_LOCKED_SEQ[askey] and SLM_AUTO_LOCKED_SEQ[askey][scope]
    local qbucket = slm_get_quality_bucket(askey, scope)

    while cnt > limit do
        local v0, v0_seq
        local vseed, vseed_seq
        local vany, vany_seq
        for h, st in pairs(hosts) do
            if h ~= protect_host then
                local qrec = qbucket and qbucket[h]
                if not (qrec and qrec.is_user_lock) then
                    local s = (seqs and seqs[h]) or 0
                    local src = srcs and srcs[h]
                    if st == 0 then
                        if not v0 or s < v0_seq then
                            v0, v0_seq = h, s
                        end
                    elseif src == "seed" then
                        if not vseed or s < vseed_seq then
                            vseed, vseed_seq = h, s
                        end
                    else
                        if not vany or s < vany_seq then
                            vany, vany_seq = h, s
                        end
                    end
                end
            end
        end
        local victim = v0 or vseed or vany
        if not victim then break end
        hosts[victim] = nil
        if srcs then srcs[victim] = nil end
        if seqs then seqs[victim] = nil end
        cnt = cnt - 1
        slm_remove_quality_entry(askey, scope, victim)
    end
    counts[scope] = cnt
end

-- Ingest disk row into memory. Disk learned wins over seed; never drop unknown keys.
local function slm_ingest_auto_locked(askey, scope, host, strat, source, preload)
    if not askey or not host or not strat then return end
    scope = slm_scope_key(scope)
    local key = slm_normalize_hostkey(host)
    if not key then return end
    slm_ensure_auto_locked_scope(askey, scope)
    local cur = SLM_AUTO_LOCKED[askey][scope][key]
    local cur_src = SLM_AUTO_LOCKED_SOURCE[askey][scope][key]
    if cur == nil then
        SLM_AUTO_LOCKED[askey][scope][key] = strat
        SLM_AUTO_LOCKED_SOURCE[askey][scope][key] = source or "learned"
        SLM_AUTO_LOCKED_SEQ[askey][scope][key] = slm_next_seq()
        SLM_AUTO_LOCKED_COUNT[askey][scope] = (SLM_AUTO_LOCKED_COUNT[askey][scope] or 0) + 1
        slm_evict_auto_locked_if_needed(askey, scope, key)
        if preload then slm_preload_locked(askey, key, strat, false, scope) end
        return
    end
    SLM_AUTO_LOCKED_SEQ[askey][scope][key] = slm_next_seq()
    -- Disk learned overrides in-memory seed; same strat refreshes source.
    if source == "learned" and cur_src == "seed" then
        SLM_AUTO_LOCKED[askey][scope][key] = strat
        SLM_AUTO_LOCKED_SOURCE[askey][scope][key] = "learned"
        if preload then slm_preload_locked(askey, key, strat, false, scope) end
    elseif cur == strat and source and not cur_src then
        SLM_AUTO_LOCKED_SOURCE[askey][scope][key] = source
    elseif cur ~= strat and cur_src == "seed" and (source == "seed" or source == nil) then
        -- Go seed refresh of unlocked/seed entry
        SLM_AUTO_LOCKED[askey][scope][key] = strat
        SLM_AUTO_LOCKED_SOURCE[askey][scope][key] = source or "seed"
        if preload then slm_preload_locked(askey, key, strat, false, scope) end
    end
end

local function slm_merge_auto_locked_file(path, preload)
    local f = io.open(path, "r")
    if not f then return false end
    for line in f:lines() do
        local askey, scope, host, strat, source = slm_parse_auto_locked_line(line)
        if askey then
            slm_ingest_auto_locked(askey, scope, host, strat, source, preload)
        end
    end
    f:close()
    return true
end

-- Полностью синхронизировать auto_locked с диском (при удалении/сбросе локов),
-- очищая удалённые non-user автолоки и в памяти SLM_QUALITY без рестарта nfqws2.
local function slm_parse_auto_blocked_line(line)
    if not line or line == "" or string.sub(line, 1, 1) == "#" then
        return nil
    end
    local askey, scope, host, strat = line:match("^([^\t]+)\t([^\t]*)\t([^\t]+)\t(%d+)%s*$")
    if not askey then return nil end
    host = slm_normalize_hostkey(host)
    strat = tonumber(strat)
    if not host or not strat or strat < 0 then return nil end
    return askey, slm_scope_key(scope), host, strat
end

local function slm_replace_auto_blocked_from_file(path)
    local fresh = {}
    local f = io.open(path, "r")
    if f then
        for line in f:lines() do
            local askey, sk, host, strat = slm_parse_auto_blocked_line(line)
            if askey then
                fresh[askey] = fresh[askey] or {}
                fresh[askey][sk] = fresh[askey][sk] or {}
                fresh[askey][sk][host] = fresh[askey][sk][host] or {}
                fresh[askey][sk][host][strat] = true
            end
        end
        f:close()
    end
    SLM_USER_BLOCKED = fresh
end

function slm_load_auto_blocked()
    slm_replace_auto_blocked_from_file(SLM_AUTO_BLOCKED_PATH)
end

local function slm_replace_auto_locked_from_file(path)
    local f = io.open(path, "r")
    if not f then return false end
    f:close()
    local old_auto = SLM_AUTO_LOCKED
    SLM_AUTO_LOCKED = { _loaded = true }
    SLM_AUTO_LOCKED_SOURCE = {}
    SLM_AUTO_LOCKED_SEQ = {}
    SLM_AUTO_LOCKED_COUNT = {}
    slm_merge_auto_locked_file(path, true)
    for askey, scopes in pairs(old_auto) do
        if type(scopes) == "table" and askey ~= "_loaded" then
            for scope, hosts in pairs(scopes) do
                if type(hosts) == "table" then
                    for host in pairs(hosts) do
                        local still = SLM_AUTO_LOCKED[askey]
                            and SLM_AUTO_LOCKED[askey][scope]
                            and SLM_AUTO_LOCKED[askey][scope][host]
                        if not still then
                            local bucket = slm_get_quality_bucket(askey, scope)
                            local qrec = bucket and bucket[host]
                            if qrec and not qrec.is_user_lock then
                                qrec.locked_strategy = nil
                                qrec.lock_reason = nil
                                qrec.strategy_successes = {}
                                qrec.strategy_tests = {}
                                qrec.total_tests = 0
                            end
                        end
                    end
                end
            end
        end
    end
    return true
end

-- Подтянуть Go-seed / внешние записи с диска без полного wipe памяти.
function slm_merge_auto_locked_from_disk(force)
    local now = os.time()
    if not force and SLM_AUTO_LOCKED_LAST_MERGE > 0
        and now >= SLM_AUTO_LOCKED_LAST_MERGE
        and now - SLM_AUTO_LOCKED_LAST_MERGE < SLM_AUTO_LOCKED_MERGE_INTERVAL then
        return
    end
    local stamp_f = io.open(SLM_AUTO_LOCKED_RELOAD_STAMP, "r")
    local stamp = stamp_f and stamp_f:read("*l") or ""
    if stamp_f then stamp_f:close() end
    local stamp_changed = stamp ~= "" and stamp ~= SLM_AUTO_LOCKED_LAST_STAMP
    if not force and not stamp_changed then
        if type(stat) == "function" then
            local st = stat(SLM_AUTO_LOCKED_PATH)
            if (not st and SLM_AUTO_LOCKED_DISK_MTIME == nil)
                or (st and st.mtime == SLM_AUTO_LOCKED_DISK_MTIME and st.size == SLM_AUTO_LOCKED_DISK_SIZE) then
                SLM_AUTO_LOCKED_LAST_MERGE = now
                return
            end
        elseif SLM_AUTO_LOCKED_LAST_MERGE > 0 then
            SLM_AUTO_LOCKED_LAST_MERGE = now
            return
        end
    end
    if stamp ~= "" then
        SLM_AUTO_LOCKED_LAST_STAMP = stamp
    end
    SLM_AUTO_LOCKED_LAST_MERGE = now
    if stamp_changed and string.sub(stamp, 1, 8) == "replace:" then
        slm_replace_auto_locked_from_file(SLM_AUTO_LOCKED_PATH)
        slm_replace_auto_blocked_from_file(SLM_AUTO_BLOCKED_PATH)
    else
        slm_merge_auto_locked_file(SLM_AUTO_LOCKED_PATH, true)
    end
    slm_record_disk_stat(SLM_AUTO_LOCKED_PATH)
end

-- Serializes the whole SLM_AUTO_LOCKED table to `path`. Returns true on
-- success, false if the file couldn't be opened for writing.
local function slm_write_auto_locked_to(path)
    local f = io.open(path, "w")
    if not f then return false end
    for askey, scopes in pairs(SLM_AUTO_LOCKED) do
        if type(scopes) == "table" and askey ~= "_loaded" then
            for scope, hosts in pairs(scopes) do
                if type(hosts) == "table" then
                    for host, strat in pairs(hosts) do
                        if type(strat) == "number" then
                            local src = SLM_AUTO_LOCKED_SOURCE[askey]
                                and SLM_AUTO_LOCKED_SOURCE[askey][scope]
                                and SLM_AUTO_LOCKED_SOURCE[askey][scope][host]
                            if not src or src == "" then src = "learned" end
                            if scope == "default" then
                                if src == "learned" then
                                    f:write(askey, "\t", host, "\t", tostring(strat), "\n")
                                else
                                    f:write(askey, "\t", host, "\t", tostring(strat), "\t", src, "\n")
                                end
                            else
                                f:write(askey, "\t", scope, "\t", host, "\t", tostring(strat), "\t", src, "\n")
                            end
                        end
                    end
                end
            end
        end
    end
    f:close()
    return true
end

-- Atomically replaces `path`, so readers never see a partially written TSV.
local function slm_write_auto_locked_atomic(path)
    local tmp_path = path .. ".tmp"
    if slm_write_auto_locked_to(tmp_path) then
        if os.rename(tmp_path, path) then
            return true
        end
        os.remove(tmp_path)
    else
        os.remove(tmp_path)
    end
    -- Fallback when target exists in sticky /tmp with another owner but is writable.
    return slm_write_auto_locked_to(path)
end

-- The active state is written to /tmp (tmpfs) with leading+trailing debounce so
-- rapid bursts of auto-locks coalesce into a single write. Persistent flash
-- backups (/opt/...) are owned by the background Go daemon; Lua touches flash
-- here only as an emergency fallback if /tmp is unavailable.
function slm_flush_auto_locked(force)
    if not SLM_AUTO_LOCKED_DIRTY then
        return false
    end
    local now = os.time()
    if not force and SLM_AUTO_LOCKED_LAST_SAVE > 0
        and now >= SLM_AUTO_LOCKED_LAST_SAVE
        and (now - SLM_AUTO_LOCKED_LAST_SAVE) < SLM_AUTO_LOCKED_SAVE_INTERVAL then
        return false
    end

    slm_merge_auto_locked_from_disk(false)
    local active_saved = slm_write_auto_locked_atomic(SLM_AUTO_LOCKED_PATH)
    if active_saved then
        SLM_AUTO_LOCKED_DIRTY = false
        SLM_AUTO_LOCKED_LAST_SAVE = now
        slm_record_disk_stat(SLM_AUTO_LOCKED_PATH)
        return true
    end

    if DLOG then
        DLOG("slm_quality: failed to write active auto locks to " .. SLM_AUTO_LOCKED_PATH)
    end
    if slm_write_auto_locked_atomic(SLM_AUTO_LOCKED_BACKUP_PATH) then
        SLM_AUTO_LOCKED_DIRTY = false
        SLM_AUTO_LOCKED_LAST_SAVE = now
        return true
    elseif DLOG then
        DLOG("slm_quality: failed to back up auto locks to " .. SLM_AUTO_LOCKED_BACKUP_PATH)
    end
    return false
end

local function slm_save_auto_locked()
    SLM_AUTO_LOCKED_DIRTY = true
    slm_flush_auto_locked(false)
end

local function slm_set_auto_locked(askey, hostkey, strategy_id, scope, source)
    if not askey or not hostkey or not strategy_id then return end
    scope = slm_scope_key(scope)
    source = source or "learned"
    slm_ensure_auto_locked_scope(askey, scope)
    local is_new = (SLM_AUTO_LOCKED[askey][scope][hostkey] == nil)
    if not is_new
        and SLM_AUTO_LOCKED[askey][scope][hostkey] == strategy_id
        and SLM_AUTO_LOCKED_SOURCE[askey][scope][hostkey] == source then
        SLM_AUTO_LOCKED_SEQ[askey][scope][hostkey] = slm_next_seq()
        return
    end
    SLM_AUTO_LOCKED[askey][scope][hostkey] = strategy_id
    SLM_AUTO_LOCKED_SOURCE[askey][scope][hostkey] = source
    SLM_AUTO_LOCKED_SEQ[askey][scope][hostkey] = slm_next_seq()
    if is_new then
        SLM_AUTO_LOCKED_COUNT[askey][scope] = (SLM_AUTO_LOCKED_COUNT[askey][scope] or 0) + 1
        slm_evict_auto_locked_if_needed(askey, scope, hostkey)
    end
    slm_save_auto_locked()
end

local function slm_clear_auto_locked(askey, hostkey, scope)
    if not askey or not hostkey then return end
    local sk = slm_scope_key(scope)
    local hosts = SLM_AUTO_LOCKED[askey] and SLM_AUTO_LOCKED[askey][sk]
    if hosts and hosts[hostkey] ~= nil then
        hosts[hostkey] = nil
        if SLM_AUTO_LOCKED_SOURCE[askey] and SLM_AUTO_LOCKED_SOURCE[askey][sk] then
            SLM_AUTO_LOCKED_SOURCE[askey][sk][hostkey] = nil
        end
        if SLM_AUTO_LOCKED_SEQ[askey] and SLM_AUTO_LOCKED_SEQ[askey][sk] then
            SLM_AUTO_LOCKED_SEQ[askey][sk][hostkey] = nil
        end
        local counts = SLM_AUTO_LOCKED_COUNT[askey]
        if counts and (counts[sk] or 0) > 0 then
            counts[sk] = counts[sk] - 1
        end
        slm_save_auto_locked()
    end
end

--- Commits an automatic lock and persists it in auto_locked.tsv.
--- Unlike slm_set_locked, this never creates a user/manual lock.
function slm_commit_auto_lock(askey, hostkey, strategy_id, reason, scope)
    if not hostkey or not strategy_id then return false end
    askey = askey or "default"
    if tostring(askey) == "2" and slm_is_auto_locked_disabled() then return false end

    local key = slm_normalize_hostkey(hostkey)
    if not key or slm_is_blocked(askey, key, strategy_id, scope) then return false end

    local qrec = slm_get_quality_record(askey, key, scope)
    if qrec.is_user_lock then return false end

    qrec.locked_strategy = strategy_id
    qrec.lock_reason = reason or "auto"
    qrec.is_user_lock = false
    slm_set_auto_locked(askey, key, strategy_id, scope, "learned")
    if DLOG then
        DLOG("slm_commit_auto_lock: [" .. askey .. "] " .. key .. " -> strat=" .. strategy_id ..
             " reason=" .. qrec.lock_reason)
    end
    return true
end

--- Записать результат теста стратегии
--- @param askey string Ключ autostate (tls, http, quic, etc.) - optional, defaults to "default"
--- @param hostkey string Имя хоста (будет нормализовано)
--- @param strategy_id number ID стратегии
--- @param success boolean Успех или провал
function slm_record_result(askey, hostkey, strategy_id, success, scope)
    if not hostkey or not strategy_id then return end

    -- Нормализуем askey
    askey = askey or "default"

    -- Нормализуем hostkey
    local key = slm_normalize_hostkey(hostkey)
    if not key then return end

    local qrec = slm_get_quality_record(askey, key, scope)

    -- Initialize counters for this strategy
    if not qrec.strategy_successes[strategy_id] then
        qrec.strategy_successes[strategy_id] = 0
        qrec.strategy_tests[strategy_id] = 0
    end

    qrec.strategy_tests[strategy_id] = qrec.strategy_tests[strategy_id] + 1
    qrec.total_tests = qrec.total_tests + 1

    if success then
        qrec.strategy_successes[strategy_id] = qrec.strategy_successes[strategy_id] + 1
        if DLOG then
            DLOG("slm_quality: [" .. askey .. "] " .. key .. " strat=" .. strategy_id ..
                 " SUCCESS " .. qrec.strategy_successes[strategy_id] .. "/" .. qrec.strategy_tests[strategy_id])
        end
    else
        if DLOG then
            DLOG("slm_quality: [" .. askey .. "] " .. key .. " strat=" .. strategy_id ..
                 " FAIL " .. qrec.strategy_successes[strategy_id] .. "/" .. qrec.strategy_tests[strategy_id])
        end
    end
end

--- Найти лучшую стратегию по успешности
--- @param askey string Ключ autostate (tls, http, quic, etc.) - optional, defaults to "default"
--- @param hostkey string Имя хоста (будет нормализовано)
--- @param skip_strategy number|nil ID стратегии для пропуска (например, 1 для pass)
--- @return number|nil best_id Лучшая стратегия или nil
--- @return number successes Количество успехов
--- @return number tests Количество тестов
function slm_get_best(askey, hostkey, skip_strategy, scope)
    if not hostkey then return nil, 0, 0 end

    -- Нормализуем askey
    askey = askey or "default"

    -- Нормализуем hostkey
    local key = slm_normalize_hostkey(hostkey)
    if not key then return nil, 0, 0 end

    local as_table = slm_get_quality_bucket(askey, scope)
    if not as_table then return nil, 0, 0 end

    local qrec = as_table[key]
    if not qrec then return nil, 0, 0 end

    local best_id = nil
    local best_successes = 0
    local best_tests = 0

    -- Collect and sort strategy ids first so iteration order (and therefore
    -- any tie-break between equally-good strategies) is deterministic.
    -- Plain pairs() order over a Lua table is unspecified and can vary
    -- between runs/reloads even for identical data, which previously made
    -- "best strategy" picks non-reproducible on ties.
    local strat_ids = {}
    for strat_id in pairs(qrec.strategy_successes) do
        strat_ids[#strat_ids + 1] = strat_id
    end
    table.sort(strat_ids)

    for _, strat_id in ipairs(strat_ids) do
        local successes = qrec.strategy_successes[strat_id]
        -- Skip strategy (e.g., 1 = pass - it's not a real bypass strategy)
        if skip_strategy and strat_id == skip_strategy then
            if DLOG then
                DLOG("slm_get_best: skipping strategy " .. strat_id .. " (pass)")
            end
        -- Skip blocked strategies using slm_is_blocked
        elseif slm_is_blocked(askey, key, strat_id, scope) then
            if DLOG then
                DLOG("slm_get_best: skipping strategy " .. strat_id .. " (blocked for [" .. askey .. "] " .. key .. ")")
            end
        else
            local tests = qrec.strategy_tests[strat_id] or 0
            -- Prefer strategy with more successes
            -- If equal successes, prefer one with higher success RATE
            if successes > best_successes or
               (successes == best_successes and tests > 0 and best_tests > 0 and
                successes/tests > best_successes/best_tests) then
                best_id = strat_id
                best_successes = successes
                best_tests = tests
            end
        end
    end

    return best_id, best_successes, best_tests
end

--- Проверить нужно ли лочить стратегию
--- @param askey string Ключ autostate (tls, http, quic, etc.) - optional, defaults to "default"
--- @param hostkey string Имя хоста (будет нормализовано)
--- @param desync_arg table|nil Параметры: lock_successes, lock_tests, lock_rate, skip_strategy
--- @return boolean should_lock Нужно ли лочить
--- @return number|nil strategy_id ID стратегии для лока
function slm_should_lock(askey, hostkey, desync_arg, scope)
    if not hostkey then return false, nil end

    -- Нормализуем askey
    askey = askey or "default"

    -- Нормализуем hostkey
    local key = slm_normalize_hostkey(hostkey)
    if not key then return false, nil end

    local as_table = slm_get_quality_bucket(askey, scope)
    if not as_table then return false, nil end

    local qrec = as_table[key]
    if not qrec then return false, nil end

    -- Already locked? Check if still valid (not blocked)
    if qrec.locked_strategy then
        -- If locked strategy is now blocked, unlock and find new one
        if slm_is_blocked(askey, key, qrec.locked_strategy, scope) then
            if DLOG then
                DLOG("slm_quality: UNLOCK [" .. askey .. "] " .. key .. " strat=" .. qrec.locked_strategy .. " (now blocked)")
            end
            qrec.locked_strategy = nil
            qrec.lock_reason = nil
            -- Continue to find new best strategy below
        else
            return true, qrec.locked_strategy
        end
    end

    local min_successes = tonumber(desync_arg and desync_arg.lock_successes) or 3
    local min_tests = tonumber(desync_arg and desync_arg.lock_tests) or 5
    local min_rate = tonumber(desync_arg and desync_arg.lock_rate) or 0.6
    local skip_strategy = tonumber(desync_arg and desync_arg.skip_strategy)

    -- Not enough tests yet
    if qrec.total_tests < min_tests then
        return false, nil
    end

    -- Find best strategy (excluding skip_strategy and blocked strategies)
    local best_id, best_successes, best_tests = slm_get_best(askey, hostkey, skip_strategy, scope)

    if not best_id then
        return false, nil
    end

    -- Check if best strategy meets lock criteria
    local success_rate = best_tests > 0 and (best_successes / best_tests) or 0

    -- Require the WINNING strategy itself to have at least min_tests
    -- attempts, not just the host's total_tests summed across every
    -- strategy that was ever tried. Otherwise, with several strategies
    -- rotating, total_tests can reach the threshold while the strategy
    -- that happens to be "best" so far only has 1-2 tests of its own -
    -- locking onto it prematurely based on a short lucky streak instead of
    -- a statistically meaningful sample.
    if best_tests < min_tests then
        return false, nil
    end

    if best_successes >= min_successes and success_rate >= min_rate then
        local reason = string.format("successes=%d tests=%d rate=%.0f%%",
                                     best_successes, best_tests, success_rate * 100)
        if desync_arg and desync_arg.validator then
            return true, best_id
        end
        if slm_commit_auto_lock(askey, key, best_id, reason, scope) then
            return true, best_id
        end
    end

    return false, nil
end

--- Наиболее частая auto-locked стратегия для askey (transfer learning между sn-*).
--- @param askey string Например "2" для googlevideo
--- @param scope string|nil Скоуп (default)
--- @return number|nil strategy_id
--- @return number count Сколько hostkey держат эту стратегию
function slm_transfer_seed(askey, scope)
    askey = askey or "default"
    scope = slm_scope_key(scope)
    local hosts = SLM_AUTO_LOCKED[askey] and SLM_AUTO_LOCKED[askey][scope]
    if type(hosts) ~= "table" then
        return nil, 0
    end
    local counts = {}
    local best_id, best_n = nil, 0
    for _, strat in pairs(hosts) do
        if type(strat) == "number" and strat >= 1 then
            counts[strat] = (counts[strat] or 0) + 1
            local n = counts[strat]
            if n > best_n or (n == best_n and best_id and strat < best_id) then
                best_id, best_n = strat, n
            elseif best_id == nil then
                best_id, best_n = strat, n
            end
        end
    end
    return best_id, best_n
end

--- Получить залоченную стратегию для хоста
--- @param askey string Ключ autostate (tls, http, quic, etc.) - optional, defaults to "default"
--- @param hostkey string Имя хоста (будет нормализовано)
--- @return number|nil strategy_id Залоченная стратегия или nil
function slm_get_locked(askey, hostkey, scope)
    if not hostkey then return nil end

    -- Нормализуем askey
    askey = askey or "default"

    -- Сбросить отложенные автолоки в /tmp, если окно debounce истекло.
    if SLM_AUTO_LOCKED_DIRTY then
        slm_flush_auto_locked(false)
    end

    -- Подтянуть Go-seed с диска (не чаще MERGE_INTERVAL / по stamp).
    if type(slm_merge_auto_locked_from_disk) == "function" then
        slm_merge_auto_locked_from_disk(false)
    end

    -- Нормализуем hostkey
    local key = slm_normalize_hostkey(hostkey)
    if not key then return nil end

    local sk = slm_scope_key(scope)
    local as_table = slm_get_quality_bucket(askey, scope)
    local qrec = as_table and as_table[key] or nil
    if qrec and qrec.locked_strategy then
        qrec._seq = slm_next_seq()
        if SLM_AUTO_LOCKED_SEQ[askey] and SLM_AUTO_LOCKED_SEQ[askey][sk] and SLM_AUTO_LOCKED_SEQ[askey][sk][key] ~= nil then
            SLM_AUTO_LOCKED_SEQ[askey][sk][key] = qrec._seq
        end
        return qrec.locked_strategy
    end
    -- Fallback: auto_locked table (в т.ч. только что смёрженный seed)
    local auto = SLM_AUTO_LOCKED[askey] and SLM_AUTO_LOCKED[askey][sk] and SLM_AUTO_LOCKED[askey][sk][key]
    if auto then
        if not qrec then
            qrec = slm_get_quality_record(askey, key, scope)
        end
        if qrec and not qrec.is_user_lock then
            qrec.locked_strategy = auto
            qrec.lock_reason = (SLM_AUTO_LOCKED_SOURCE[askey]
                and SLM_AUTO_LOCKED_SOURCE[askey][sk]
                and SLM_AUTO_LOCKED_SOURCE[askey][sk][key]) or "auto"
        end
        if SLM_AUTO_LOCKED_SEQ[askey] and SLM_AUTO_LOCKED_SEQ[askey][sk] then
            SLM_AUTO_LOCKED_SEQ[askey][sk][key] = slm_next_seq()
        end
        return auto
    end
    return nil
end

--- Return only explicitly verified auto locks; proposal rows (`source=seed`)
--- must never silently become active strategy locks.
function slm_get_verified_auto_locked(askey, hostname, scope)
    if not askey or not hostname then return nil end
    if tostring(askey) == "2" and slm_is_auto_locked_disabled() then return nil end
    if type(slm_merge_auto_locked_from_disk) == "function" then
        slm_merge_auto_locked_from_disk(false)
    end
    local key = slm_googlevideo_hostkey(hostname) or slm_normalize_hostkey(hostname)
    if not key then return nil end
    local sk = slm_scope_key(scope)
    local strat = SLM_AUTO_LOCKED[askey]
        and SLM_AUTO_LOCKED[askey][sk]
        and SLM_AUTO_LOCKED[askey][sk][key]
    local source = SLM_AUTO_LOCKED_SOURCE[askey]
        and SLM_AUTO_LOCKED_SOURCE[askey][sk]
        and SLM_AUTO_LOCKED_SOURCE[askey][sk][key]
    strat = tonumber(strat)
    if source == "learned" and strat and strat >= 1 then
        return strat
    end
    return nil
end

--- Проверить, является ли лок пользовательским (защищён от auto-unlock)
--- @param askey string Ключ autostate (tls, http, quic, etc.) - optional, defaults to "default"
--- @param hostkey string Имя хоста (будет нормализовано)
--- @return boolean True если это user lock
function slm_is_user_lock(askey, hostkey, scope)
    if not hostkey then return false end

    -- Нормализуем askey
    askey = askey or "default"

    -- Нормализуем hostkey
    local key = slm_normalize_hostkey(hostkey)
    if not key then return false end

    local as_table = slm_get_quality_bucket(askey, scope)
    if not as_table then return false end

    local qrec = as_table[key]
    return qrec and qrec.is_user_lock == true
end

--- Установить лок на стратегию вручную
--- @param askey string Ключ autostate (tls, http, quic, etc.) - optional, defaults to "default"
--- @param hostkey string Имя хоста (будет нормализовано)
--- @param strategy_id number ID стратегии
--- @param reason string|nil Причина лока
--- @return boolean Успех установки лока
function slm_set_locked(askey, hostkey, strategy_id, reason, scope)
    if not hostkey or not strategy_id then return false end

    -- Нормализуем askey
    askey = askey or "default"

    -- Нормализуем hostkey
    local key = slm_normalize_hostkey(hostkey)
    if not key then return false end

    -- Проверка что стратегия не заблокирована
    if slm_is_blocked(askey, key, strategy_id, scope) then
        if DLOG then
            DLOG("slm_set_locked: REJECTED [" .. askey .. "] " .. key .. " strat=" .. strategy_id .. " (blocked)")
        end
        return false
    end

    local qrec = slm_get_quality_record(askey, key, scope)
    qrec.locked_strategy = strategy_id
    qrec.lock_reason = reason or "manual"
    qrec.is_user_lock = true

    if DLOG then
        DLOG("slm_set_locked: [" .. askey .. "] " .. key .. " -> strat=" .. strategy_id .. " reason=" .. (reason or "manual"))
    end
    return true
end

--- Сбросить качество для хоста (для переобучения)
--- @param askey string Ключ autostate (tls, http, quic, etc.) - optional, defaults to "default"
--- @param hostkey string Имя хоста (будет нормализовано)
function slm_reset(askey, hostkey, scope)
    if not hostkey then return end

    -- Нормализуем askey
    askey = askey or "default"

    -- Нормализуем hostkey
    local key = slm_normalize_hostkey(hostkey)
    if not key then return end

    local as_table = slm_get_quality_bucket(askey, scope)
    if not as_table then return end

    local qrec = as_table[key]
    if not qrec then return end

    if not qrec.is_user_lock then
        slm_clear_auto_locked(askey, key, scope)
    end

    as_table[key] = nil
    if DLOG then
        DLOG("slm_quality: RESET [" .. askey .. "] " .. key)
    end
end

--- Получить статистику по стратегиям для логов
--- @param askey string Ключ autostate (tls, http, quic, etc.) - optional, defaults to "default"
--- @param hostkey string Имя хоста (будет нормализовано)
--- @return string Статистика в виде строки
function slm_get_stats(askey, hostkey, scope)
    if not hostkey then return "no host" end

    -- Нормализуем askey
    askey = askey or "default"

    -- Нормализуем hostkey
    local key = slm_normalize_hostkey(hostkey)
    if not key then return "invalid host" end

    local as_table = slm_get_quality_bucket(askey, scope)
    if not as_table then return "no data" end

    local qrec = as_table[key]
    if not qrec then return "no data" end

    local parts = {}
    for strat_id, successes in pairs(qrec.strategy_successes) do
        local tests = qrec.strategy_tests[strat_id] or 0
        local rate = tests > 0 and math.floor(successes / tests * 100) or 0
        table.insert(parts, string.format("#%d:%d/%d(%d%%)", strat_id, successes, tests, rate))
    end

    if #parts == 0 then return "empty" end

    table.sort(parts)
    local result = table.concat(parts, " ")

    if qrec.locked_strategy then
        result = result .. " [LOCK=#" .. qrec.locked_strategy .. "]"
    end

    return result
end

-- ==================== PRELOAD (вызывается из Python) ====================
-- Эти функции вызываются из learned-strategies.lua (генерируется Python)

--- Предзагрузка залоченной стратегии
--- @param askey string Ключ протокола (tls, http, quic, discord, wireguard, mtproto, dns, stun)
--- @param hostname string Имя хоста
--- @param strategy number Номер стратегии
--- @param is_user_lock boolean|nil True если это пользовательский лок (защищён от auto-unlock)
--- @return boolean Успех загрузки
function slm_preload_locked(askey, hostname, strategy, is_user_lock, scope)
    -- Default askey to "tls" for backward compatibility
    if not askey or askey == "" then askey = "tls" end
    if not hostname then return false end
    if not strategy then return false end

    -- Нормализуем hostname
    local key = slm_normalize_hostkey(hostname)
    if not key then return false end

    -- Проверяем что стратегия не заблокирована
    if slm_is_blocked(askey, key, strategy, scope) then
        if DLOG then
            DLOG("slm_preload_locked: SKIP [" .. askey .. "] " .. key .. " strat=" .. strategy .. " (blocked)")
        end
        return false
    end

    -- Создаём запись качества и устанавливаем лок
    -- Передаём askey для правильного размещения в SLM_QUALITY[askey][hostkey]
    local qrec = slm_get_quality_record(askey, key, scope)
    qrec.locked_strategy = strategy
    qrec.is_user_lock = is_user_lock or false

    -- Формируем lock_reason в зависимости от типа лока
    if is_user_lock then
        qrec.lock_reason = "user"
    else
        qrec.lock_reason = "preload"
    end

    if DLOG then
        local lock_type = is_user_lock and "USER" or "preload"
        DLOG("slm_preload_locked: [" .. askey .. "] " .. key .. " -> strat=" .. strategy .. " lock=" .. lock_type)
    end

    return true
end

local function slm_load_auto_locked()
    if SLM_AUTO_LOCKED._loaded then return end
    SLM_AUTO_LOCKED._loaded = true

    -- Normally reuse the current /tmp state (it may already have been created
    -- by another nfqws2 process). After reboot /tmp is empty, so restore from
    -- the persistent backup and immediately recreate the active file.
    local source_path = SLM_AUTO_LOCKED_PATH
    local f = io.open(source_path, "r")
    local restored_from_backup = false
    if not f then
        source_path = SLM_AUTO_LOCKED_BACKUP_PATH
        f = io.open(source_path, "r")
        restored_from_backup = f ~= nil
    end
    if not f then return end
    f:close()
    local stamp_f = io.open(SLM_AUTO_LOCKED_RELOAD_STAMP, "r")
    if stamp_f then
        SLM_AUTO_LOCKED_LAST_STAMP = stamp_f:read("*l") or ""
        stamp_f:close()
    end
    slm_merge_auto_locked_file(source_path, true)
    SLM_AUTO_LOCKED_LAST_MERGE = os.time()

    if restored_from_backup and not slm_write_auto_locked_atomic(SLM_AUTO_LOCKED_PATH) and DLOG then
        DLOG("slm_quality: failed to restore active auto locks to " .. SLM_AUTO_LOCKED_PATH)
    end
    slm_record_disk_stat(SLM_AUTO_LOCKED_PATH)
end

--- Предзагрузка заблокированных стратегий для хоста
--- Создает two-level структуру: BLOCKED_STRATEGIES[askey][hostname] = {strat1, strat2, ...}
--- @param askey string Ключ протокола (tls, http, quic, discord, wireguard, mtproto, dns, stun)
--- @param hostname string Имя хоста
--- @param strategies table Массив номеров заблокированных стратегий {1, 2, 3, ...}
--- @return boolean Успех загрузки
function slm_preload_blocked(askey, hostname, strategies, scope)
    -- Default askey to "default" for backward compatibility
    if not askey or askey == "" then askey = "default" end
    if not hostname then return false end
    if not strategies then return false end
    if type(strategies) ~= "table" then return false end

    -- Нормализуем hostname
    local key = slm_normalize_hostkey(hostname)
    if not key then return false end

    -- Инициализируем BLOCKED_STRATEGIES если не существует
    if not BLOCKED_STRATEGIES then
        BLOCKED_STRATEGIES = {}
    end

    -- Инициализируем askey уровень если не существует
    if not BLOCKED_STRATEGIES[askey] then
        BLOCKED_STRATEGIES[askey] = {}
    end

    local blocked_bucket = BLOCKED_STRATEGIES[askey]
    if scope and scope ~= "default" then
        blocked_bucket[tostring(scope)] = blocked_bucket[tostring(scope)] or {}
        blocked_bucket = blocked_bucket[tostring(scope)]
    end

    -- Инициализируем массив для хоста или добавляем к существующему
    if not blocked_bucket[key] then
        blocked_bucket[key] = {}
    end

    -- Добавляем стратегии (избегая дубликатов)
    local existing = {}
    for _, s in ipairs(blocked_bucket[key]) do
        existing[s] = true
    end

    local added = 0
    for _, strat in ipairs(strategies) do
        if type(strat) == "number" and not existing[strat] then
            table.insert(blocked_bucket[key], strat)
            existing[strat] = true
            added = added + 1
        end
    end

    if DLOG then
        DLOG("slm_preload_blocked: [" .. askey .. "] " .. key .. " added " .. added .. " strategies")
    end

    return true
end

--- Загрузка таблицы BLOCKED_STRATEGIES (DEPRECATED - для обратной совместимости)
--- Использует flat структуру BLOCKED_STRATEGIES[hostname] = {strat1, strat2, ...}
--- ВНИМАНИЕ: Эта функция устарела, используйте slm_preload_blocked(askey, hostname, strategies)
--- @param blocked_table table Таблица { ["hostname"] = {strat1, strat2, ...}, ... }
--- @return number Количество загруженных записей
function slm_preload_blocked_flat(blocked_table)
    if not blocked_table then return 0 end
    if type(blocked_table) ~= "table" then return 0 end

    local count = 0

    for hostname, strategies in pairs(blocked_table) do
        if type(strategies) == "table" then
            -- Нормализуем hostname
            local key = slm_normalize_hostkey(hostname)
            if key then
                -- Инициализируем BLOCKED_STRATEGIES если не существует
                if not BLOCKED_STRATEGIES then
                    BLOCKED_STRATEGIES = {}
                end

                -- Копируем массив стратегий
                BLOCKED_STRATEGIES[key] = {}
                for _, strat in ipairs(strategies) do
                    if type(strat) == "number" then
                        table.insert(BLOCKED_STRATEGIES[key], strat)
                    end
                end

                count = count + 1
            end
        end
    end

    if DLOG then
        DLOG("slm_preload_blocked_flat: loaded " .. count .. " hosts (DEPRECATED)")
    end

    return count
end

--- Предзагрузка истории успехов/неудач
--- @param askey string Ключ протокола (tls, http, quic, discord, wireguard, mtproto, dns, stun)
--- @param hostname string Имя хоста
--- @param strategy number Номер стратегии
--- @param successes number Количество успехов
--- @param failures number Количество неудач
--- @return boolean Успех загрузки
function slm_preload_history(askey, hostname, strategy, successes, failures, scope)
    -- Default askey to "tls" for backward compatibility
    if not askey or askey == "" then askey = "tls" end
    if not hostname then return false end
    if not strategy then return false end

    successes = tonumber(successes) or 0
    failures = tonumber(failures) or 0

    -- Нормализуем hostname
    local key = slm_normalize_hostkey(hostname)
    if not key then return false end

    -- Создаём запись качества
    -- Передаём askey для правильного размещения в SLM_QUALITY[askey][hostkey]
    local qrec = slm_get_quality_record(askey, key, scope)

    -- Устанавливаем счётчики
    qrec.strategy_successes[strategy] = successes
    qrec.strategy_tests[strategy] = successes + failures
    qrec.total_tests = (qrec.total_tests or 0) + successes + failures

    if DLOG then
        DLOG("slm_preload_history: [" .. askey .. "] " .. key .. " strat=" .. strategy ..
             " successes=" .. successes .. " failures=" .. failures)
    end

    return true
end

-- Load auto-learned locks and user-excluded strategies from disk on startup.
slm_load_auto_locked()
slm_load_auto_blocked()
