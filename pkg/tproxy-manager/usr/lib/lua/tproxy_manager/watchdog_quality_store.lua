-- History of checks for the "stable" mode of the Watchdog and what it knows about the link
-- at work. The calculations are in watchdog_quality.lua, this file only keeps and fetches.
--
-- Everything lives in $DIR, a directory of root in tmpfs, and is gone after a reboot:
--   history  "tpmq1 <context>", then a line for every link:
--            "<hash> <strategy> <summary> <observations>"; an observation is
--            "<uptime>:<answered>/<asked>,<ms>,<source>". One file for all links, because a
--            file for each would take a page of memory for every one of them.
--   state    "<key> <value>": the series of the link at work and the last decision
--   journal  the last decisions, one line each
--   index    hashes and protocols of the list, made again when the list changes
-- Links, addresses and answers never get here: hashes, numbers and codes only.
--
-- Two operations of the Watchdog may finish at the same time under locks of their own, so
-- every change is made under a lock of this directory. It is the last one taken, held for
-- the time of a few file operations, and nobody waits for it longer than LOCK_WAIT.

local Q = require "tproxy_manager.watchdog_quality"
local nixio = require "nixio"
local fs = require "nixio.fs"

local M = {}
M.DIR = os.getenv("TPM_QUALITY_DIR") or "/var/run/tproxy-manager.quality"
M.SCHEMA = "tpmq1"
M.LIMIT = 1400 * 1024      -- bytes of the history; a change needs as much again
M.JOURNAL = 50
M.LOCK_WAIT = 1
local STATE_FILE = "/tmp/tproxy-manager-watchdog.state"
local LINK_STATES = "/tmp/tproxy-manager-watchdog-links/"
local COUNTRIES = "/etc/tproxy-manager/watchdog.countries"
local STRATEGIES = os.getenv("TPM_DPI_STORE") or "/etc/tproxy-manager/dpi-strategies"
local LIVE = os.getenv("TPM_DPI_LIVE") or "/etc/tproxy-manager/dpi-live"
local WATCHDOG = "/usr/bin/tproxy-manager-watchdog.sh"
local HOT_SWITCH = "/usr/libexec/tproxy-manager/hot-switch"

local function read(path)
  local fh = io.open(path, "rb")
  local text = fh and fh:read("*a")
  if fh then fh:close() end
  return text
end

local function quote(value) return "'" .. tostring(value):gsub("'", "'\\''") .. "'" end

local function output(command)
  local pipe = io.popen(command .. " 2>/dev/null")
  local text = pipe and pipe:read("*a") or ""
  if pipe then pipe:close() end
  return text
end

local function is_hash(value) return type(value) == "string" and #value == 32 and not value:find("[^0-9a-f]") end

-- Seconds since boot: the clock of the router jumps when it gets the time.
function M.uptime()
  return math.floor(tonumber((read(os.getenv("TPM_UPTIME_FILE") or "/proc/uptime") or ""):match("^[%d.]+")) or 0)
end

-- A short name for a text. Not a checksum for security: it only tells contexts apart
-- without keeping the check addresses. Below 2^31, the integers of Lua on a router.
local function digest(text)
  local a, b = 5381, 52711
  for i = 1, #text do
    local c = text:byte(i)
    a, b = (a * 33 + c) % 2147483647, (b * 65599 + c) % 2147483629
  end
  return string.format("%08x%08x", a, b)
end

--------------------------------------------------------------------------
-- The directory
--------------------------------------------------------------------------

-- Refuses anything but a directory of root closed for the others: what somebody else put
-- there is neither read nor removed.
local function safe_dir(create)
  local st = fs.lstat(M.DIR)
  if not st and create then
    fs.mkdir(M.DIR, "0700")
    st = fs.lstat(M.DIR)
  end
  return st ~= nil and st.type == "dir" and st.uid == 0 and tonumber(st.modedec) == 700
end

local function kept(name)
  local st = fs.lstat(M.DIR .. "/" .. name)
  if not st or st.type ~= "reg" or st.uid ~= 0 then return nil end
  return read(M.DIR .. "/" .. name)
end

local function write(name, text)
  local new = M.DIR .. "/" .. name .. ".new"
  os.remove(new)
  local fh = nixio.open(new, nixio.open_flags("wronly", "creat", "excl"), "0600")
  if not fh then return false end
  local ok = #text == 0 or fh:writeall(text) == #text
  fh:close()
  ok = ok and os.rename(new, M.DIR .. "/" .. name)
  if not ok then os.remove(new) end
  return ok and true or false
end

-- Runs fn with the directory to itself. nil and a reason when that is not possible.
local function locked(fn)
  if not safe_dir(true) then return nil, "STORE_UNSAFE" end
  local lock = nixio.open(M.DIR .. "/lock", nixio.open_flags("rdwr", "creat"), "0600")
  if not lock then return nil, "STORE_FAILED" end
  local tries = M.LOCK_WAIT * 20
  while not lock:lock("tlock") do
    tries = tries - 1
    if tries <= 0 then lock:close(); return nil, "STORE_BUSY" end
    nixio.nanosleep(0, 50000000)
  end
  local ok, result, why = pcall(fn)
  lock:lock("ulock")
  lock:close()
  if not ok then return nil, "STORE_FAILED" end
  return result, why
end

--------------------------------------------------------------------------
-- Settings and context
--------------------------------------------------------------------------

local ENGINES
local function engine_field(engine, field)
  if not ENGINES then
    ENGINES = {}
    local conf = read(os.getenv("TPM_ENGINES_CONF") or "/usr/share/tproxy-manager/engines.conf") or ""
    for id, name, value in conf:gmatch("ENGINE_(%l+)_([%l_]+)='([^'\n]*)'") do ENGINES[id .. "." .. name] = value end
  end
  return ENGINES[engine .. "." .. field]
end

local function plain(value) return type(value) == "string" and value ~= "" and value or nil end

function M.config()
  local u = require("uci").cursor():get_all("tproxy-manager", "main") or {}
  local raw = {}
  for _, s in ipairs(Q.SETTINGS) do raw[s.key] = u["watchdog_quality_" .. s.key] end
  raw.interval = u.watchdog_interval
  raw.background = u.watchdog_background_check_enabled == "1" and (tonumber(u.watchdog_background_check_interval) or 1800) or 0
  local cfg, bad = Q.settings(raw)
  -- All settings, not only those read here: a change of any of them calls a decision off.
  local all = {}
  for key, value in pairs(u) do
    if key:sub(1, 1) ~= "." then all[#all + 1] = key .. "=" .. (type(value) == "table" and table.concat(value, "\n") or tostring(value)) end
  end
  table.sort(all)
  cfg.settings = digest(table.concat(all, "\n"))
  cfg.stable, cfg.bad = u.watchdog_selection_mode == "stable", bad
  local engine = plain(u.proxy_engine) or "xray"
  if engine == "sing-box" or engine == "sing_box" then engine = "singbox" end
  if not engine_field(engine, "protocols") then engine = "xray" end
  cfg.engine = engine
  cfg.check_url = plain(u.watchdog_check_url) or "https://ifconfig.me/ip"
  cfg.proxy_url = plain(u.watchdog_proxy_url) or engine_field("xray", "proxy_url") or ""
  cfg.links_file = plain(u.watchdog_links_file) or "/etc/tproxy-manager/watchdog.links"
  cfg.exclude_dead, cfg.prefer_country = u.watchdog_exclude_dead == "1", u.watchdog_prefer_country == "1"
  cfg.dpi = u.watchdog_dpi_enabled == "1" and engine == "xray"
  cfg.templates = {}
  if engine == "xray" then
    cfg.working_file = plain(u.watchdog_outbound_file) or engine_field("xray", "outbound_file")
    cfg.templates = { plain(u.watchdog_template_file) or "/etc/tproxy-manager/watchdog-outbound.template.jsonc" }
  else
    -- The same choice as in load_config of the Watchdog, which writes this file.
    local older = engine == "mihomo" and "managed_provider_file" or "managed_outbounds_file"
    cfg.working_file = plain(u[engine .. "_profile_managed_file"]) or plain(u[engine .. "_profile_" .. older]) or engine_field(engine, older)
  end
  return cfg
end

-- What makes two results comparable: the engine, the addresses that are asked, the entrance
-- to the working proxy and the file the engine takes its server from.
function M.context(engine, urls, proxy_url, working_file)
  local list = {}
  for url in urls:gmatch("%S+") do list[#list + 1] = url end
  table.sort(list)
  return digest(table.concat({ Q.VERSION, engine, proxy_url, working_file or "", table.concat(list, "\n") }, "\n"))
end

local function own_context(cfg) return M.context(cfg.engine, cfg.check_url, cfg.proxy_url, cfg.working_file) end

-- The context of the operation that hands over results: a check that began with other
-- settings says nothing about the present ones.
local function callers_context(cfg)
  local engine, urls, proxy = os.getenv("QUALITY_ENGINE"), os.getenv("QUALITY_URLS"), os.getenv("QUALITY_PROXY")
  if not engine or not urls or not proxy then return own_context(cfg) end
  return M.context(engine, urls, proxy, os.getenv("QUALITY_FILE") or cfg.working_file)
end

-- The strategy of every link that has one, as a short name. The options are taken in the
-- form the checks and the traffic get them, however they are written in the file.
local function short_name(args)
  local known = require("tproxy_manager.dpi_strategies").check(args)
  return known and digest(known) or "-"
end
local function strategies(cfg)
  local out, names = {}, {}
  if not cfg.dpi then return out end
  for hash, args in (read(STRATEGIES) or ""):gmatch("link\t(%x+)\t([^\n]+)") do
    names[args] = names[args] or short_name(args)
    out[hash] = names[args]
  end
  return out
end

-- The one the traffic of this link goes with now. It is another one while a new strategy
-- waits to be applied, or when the link stopped working without the old one: then the
-- scheduled checks go one way and the checks of the link by itself another.
local function live_strategy(cfg, hash)
  local owner, args = (cfg.dpi and read(LIVE) or ""):match("^(%x+) %d+ %d+ %d+ %d+ ([^\n]+)")
  return owner == hash and short_name(args) or "-"
end

--------------------------------------------------------------------------
-- History
--------------------------------------------------------------------------

local function outcome(ok, total) return ok == 0 and "failed" or ok == total and "full" or "partial" end

local function parse(text)
  local out = {}
  for t, ok, total, ms, src in text:gmatch("(%d+):(%d+)/(%d+),(%d*),(%l)") do
    t, ok, total = tonumber(t), tonumber(ok), tonumber(total)
    if total > 0 and ok <= total and (#out == 0 or t >= out[#out].t) then
      out[#out + 1] = { t = t, ok = ok, total = total, ms = tonumber(ms), src = src, out = outcome(ok, total) }
    end
  end
  return out
end

local function show(list)
  local out = {}
  for i, o in ipairs(list) do
    out[i] = string.format("%d:%d/%d,%s,%s", o.t, o.ok, o.total, o.ms and string.format("%d", o.ms) or "", o.src)
  end
  return table.concat(out, " ")
end

-- The rating without its age, so that a page or a choice among a thousand links does not
-- have to go through all their observations.
local function summary(list)
  local r = Q.rate(list)
  local function n(value) return value and string.format("%.6g", value) or "" end
  return table.concat({ r.n, r.s, r.timed, n(r.C), n(r.L), n(r.J), n(r.score), list[#list].t, list[1].t }, ",")
end

local function from_summary(text, now, cfg)
  local v = {}
  for part in (text .. ","):gmatch("([^,]*),") do v[#v + 1] = tonumber(part) or false end
  if #v ~= 9 or not v[1] or not v[8] or not v[9] or now - v[9] > Q.C.TTL or v[8] > now then return nil end
  local r = { n = v[1], s = v[2] or 0, timed = v[3] or 0, C = v[4] or nil, L = v[5] or nil, J = v[6] or nil, score = v[7] or nil }
  if r.n == 0 or r.n > cfg.window then return nil end
  r.R, r.age = r.s / r.n, now - v[8]
  r.state = r.age > Q.fresh_for(cfg) and "stale" or (r.n < Q.C.MIN or not r.score) and "few" or "ok"
  return r
end

-- lines: hash -> the rest of its line. An unknown version or another context means that
-- there is no history, and so does another strategy of a link.
local function load(cfg)
  local lines, text = {}, kept("history") or ""
  local version, of = text:match("^(%S+) (%x+)\n")
  if version ~= M.SCHEMA or of ~= own_context(cfg) then return lines end
  local tags = strategies(cfg)
  for hash, tag, rest in text:gmatch("\n(%x+) (%S+)( [^\n]+)") do
    if #hash == 32 and tag == (tags[hash] or "-") then lines[hash] = tag .. rest end
  end
  return lines
end

local function fields(rest) return rest:match("^(%S+) (%S+) (.+)$") end

local function save(context, lines)
  local out, size = { M.SCHEMA .. " " .. context }, 0
  for hash, rest in pairs(lines) do
    out[#out + 1] = hash .. " " .. rest
    size = size + #rest + 34
  end
  if size > M.LIMIT then
    -- Too much for the memory it may take: shorter histories, and of the links checked
    -- longest ago none at all.
    local all, share = {}, M.LIMIT / size
    for hash, rest in pairs(lines) do
      local tag, _, text = fields(rest)
      local list = parse(text or "")
      while #list > math.max(Q.C.MIN, math.floor(#list * share)) do
        local keep = math.max(Q.C.MIN, math.floor(#list * share))
        for _ = 1, #list - keep do table.remove(list, 1) end
        break
      end
      if #list > 0 then all[#all + 1] = { t = list[#list].t, line = hash .. " " .. tag .. " " .. summary(list) .. " " .. show(list) } end
    end
    table.sort(all, function(a, b) return a.t > b.t end)
    out, size = { out[1] }, 0
    for _, item in ipairs(all) do
      size = size + #item.line + 1
      if size > M.LIMIT then break end
      out[#out + 1] = item.line
    end
  end
  return write("history", table.concat(out, "\n") .. "\n")
end

-- Adds observations to one link. Those of another strategy, too old or from before the
-- router was started go away.
local function merge(rest, tag, new, now, size)
  local list = {}
  local old_tag, _, text = fields(rest or "")
  if old_tag == tag then list = parse(text) end
  for _, o in ipairs(new) do
    -- A result that comes late goes to its place, the same one again nowhere.
    local at, same = #list + 1, false
    while at > 1 and list[at - 1].t > o.t do at = at - 1 end
    for i = at - 1, 1, -1 do
      if list[i].t ~= o.t then break end
      if list[i].src == o.src then same = true end
    end
    if not same then table.insert(list, at, o) end
  end
  local out = {}
  for _, o in ipairs(list) do
    if now - o.t <= Q.C.TTL and o.t <= now then out[#out + 1] = o end
  end
  while #out > size do table.remove(out, 1) end
  if #out == 0 then return nil end
  return tag .. " " .. summary(out) .. " " .. show(out)
end

--------------------------------------------------------------------------
-- The list of links and what is known about each of them elsewhere
--------------------------------------------------------------------------

local function facts(path)
  local st = path and fs.stat(path)
  return st and table.concat({ st.ino, st.size, st.mtime, st.ctime }, ".") or "-"
end

-- Hashes in the order of the list and their protocols; nil when the list cannot be read,
-- which is not the same as an empty one.
function M.index(cfg)
  local key = facts(cfg.links_file)
  if key == "-" then return nil end
  local order, protocol = {}, {}
  local text = safe_dir() and kept("index") or ""
  if text:match("^([^\n]*)\n") == key then
    for hash, name in text:gmatch("\n(%x+) (%w+)") do order[#order + 1] = hash; protocol[hash] = name end
    return order, protocol
  end
  text = read(cfg.links_file)
  if not text then return nil end
  local links = require "tproxy_manager.proxy_links"
  local part, out = {}, { key }
  local function flush() links.prime_hashes(table.concat(part, "\n")); part = {} end
  local lines = {}
  for line in (text .. "\n"):gmatch("([^\n]*)\n") do
    lines[#lines + 1] = line
    part[#part + 1] = line
    -- In portions: each link is a file in tmpfs while the checksums are counted.
    if #part == 200 then flush() end
  end
  flush()
  for _, line in ipairs(lines) do
    local link = links.parse_link_line(line)
    if link and is_hash(link.hash) and not protocol[link.hash] then
      order[#order + 1] = link.hash; protocol[link.hash] = link.protocol
      out[#out + 1] = link.hash .. " " .. link.protocol
    end
  end
  if safe_dir(true) then write("index", table.concat(out, "\n") .. "\n") end
  return order, protocol
end

local function state_value(text, key) return text and ("\n" .. text):match("\n" .. key .. "=([^\n]*)") end

-- For the choice of another link: may it be used at all? The time of a pause is that of
-- the clock, as the rest of the Watchdog writes it.
local function usable(hash, protocol, cfg)
  if not protocol or not (" " .. engine_field(cfg.engine, "protocols") .. " "):find(" " .. protocol .. " ", 1, true) then return false end
  local text = read(LINK_STATES .. hash .. ".state")
  if not text then return true end
  if state_value(text, "LAST_STATUS") == "unsupported" then return false end
  return not (cfg.exclude_dead and (tonumber(state_value(text, "COOLDOWN_UNTIL_TS")) or 0) > os.time())
end

local function countries(cfg)
  local of = {}
  if not cfg.prefer_country then return of end
  for hash, code in ("\n" .. (read(COUNTRIES) or "")):gmatch("\n(%w+) (%u%u)") do of[hash] = code end
  return of
end

-- Every link of the list for decide() and plan(); what costs time is fetched when asked for.
local function candidates(cfg, lines, now, active)
  local order, protocol = M.index(cfg)
  if not order then return nil end
  local country = countries(cfg)
  local home = country.home or country[active or ""]
  local lazy = { __index = function(link, key)
    local value
    if key == "obs" then
      local _, _, text = fields(lines[link.hash] or "")
      value = parse(text or "")
    elseif key == "rating" then
      local _, short = fields(lines[link.hash] or "")
      value = short and from_summary(short, now, cfg) or Q.rating(link.obs, now, cfg)
    elseif key == "last" then
      local r = link.rating
      value = r.age and now - r.age or -math.huge
    elseif key == "usable" then value = usable(link.hash, protocol[link.hash], cfg)
    end
    rawset(link, key, value)
    return value
  end }
  local links = {}
  for _, hash in ipairs(order) do
    links[hash] = setmetatable({ hash = hash, country_ok = not home or country[hash] == home }, lazy)
  end
  return links, order
end

--------------------------------------------------------------------------
-- State and journal
--------------------------------------------------------------------------

local NUMBERS = {}
for name in ("since failed_at away tick slow base slow_from severe loss loss_from"):gmatch("%S+") do NUMBERS[name] = true end

local function load_state()
  local state, extra, slots, asked = Q.new_state(), {}, {}, {}
  for key, value in (kept("state") or ""):gmatch("([%w_]+) ([^\n]+)") do
    if NUMBERS[key] then state[key] = tonumber(value) or state[key]
    elseif key == "active" or key == "preferred" then state[key] = is_hash(value) and value or nil
    elseif key == "slot" then
      local t, kind = value:match("^(%d+) (%l+)$")
      if t then slots[#slots + 1] = { t = tonumber(t), kind = kind } end
    elseif key == "asked" then
      local hash, t = value:match("^(%x+) (%d+)$")
      if is_hash(hash) then asked[hash] = tonumber(t) end
    else extra[key] = value end
  end
  if state.active and not state.since then state.active = nil end
  return state, extra, slots, asked
end

local function save_state(state, extra, slots, asked, now)
  local out = {}
  local function put(key, value) if value ~= nil then out[#out + 1] = key .. " " .. tostring(value) end end
  for key in pairs(NUMBERS) do put(key, state[key]) end
  put("active", state.active); put("preferred", state.preferred)
  for _, slot in ipairs(slots) do if now - slot.t < Q.C.SLOTS_IN then put("slot", slot.t .. " " .. slot.kind) end end
  for hash, t in pairs(asked) do if now - t < Q.C.TTL then put("asked", hash .. " " .. t) end end
  for key, value in pairs(extra) do put(key, value) end
  return write("state", table.concat(out, "\n") .. "\n")
end

-- A decision goes to the journal when it differs from the one before.
local function note(now, d, active)
  local text = kept("journal") or ""
  local line = table.concat({ now, d.reason, active or "-", d.target or d.best or "-", d.score or "-", d.best_score or "-",
    d.need or "-", d.hold_left or "-", d.wanted or "-" }, "\t")
  local lines = {}
  for old in text:gmatch("[^\n]+") do lines[#lines + 1] = old end
  lines[#lines + 1] = line
  while #lines > M.JOURNAL do table.remove(lines, 1) end
  write("journal", table.concat(lines, "\n") .. "\n")
end

local function remember(extra, d, now)
  for key in pairs(extra) do if key:match("^d_") then extra[key] = nil end end
  extra.d_t = now
  for _, key in ipairs({ "reason", "target", "score", "best", "best_score", "need", "hold_left", "returned", "wanted" }) do
    if d[key] ~= nil then extra["d_" .. key] = d[key] end
  end
end

--------------------------------------------------------------------------
-- Which link has the traffic
--------------------------------------------------------------------------

-- The hash, or nil when it is not certain, and what tells whether the way has changed. The
-- answer for Xray and Mihomo comes from comparing configurations, which takes processes, so
-- it is kept until one of the files changes. "None of the list" is an answer as well; when
-- there was no way to find out, as with a full RAM disk, it is asked again next time.
-- applied: the link to look at first, else the last applied one.
local function working(cfg, extra, applied)
  local way = facts(cfg.working_file)
  if cfg.engine == "singbox" then
    local tag = output(HOT_SWITCH .. " current singbox " .. quote(cfg.working_file)):match("^tpm%-(%x+)%s*$")
    if tag then return is_hash(tag) and tag or nil, way .. " " .. tag end
  end
  applied = applied or state_value(read(STATE_FILE), "LAST_APPLIED_HASH") or ""
  if not is_hash(applied) then applied = "-" end
  local key = table.concat({ way, facts("/etc/config/tproxy-manager"), facts(cfg.links_file), facts(STRATEGIES), applied,
    facts(cfg.templates[1]) }, ",")
  if extra.who_key ~= key then
    local hash, code = output("{ " .. WATCHDOG .. " quality-active " .. applied .. "; echo rc=$?; }"):match("^(%x*)%s*rc=(%d+)%s*$")
    extra.who = is_hash(hash) and hash or "-"
    extra.who_key = (is_hash(hash) or code == "1") and key or nil
  end
  return is_hash(extra.who) and extra.who or nil, way .. " " .. extra.who
end

--------------------------------------------------------------------------
-- Commands of the Watchdog
--------------------------------------------------------------------------

local function result_of(code, ms, urls)
  local ok, total = tostring(urls or ""):match("^(%d+)/(%d+)$")
  ok, total = tonumber(ok), tonumber(total)
  if not total or total == 0 then ok, total = (code == "200" or code == "204") and 1 or 0, 1 end
  ms = tonumber(ms)
  return ok, total, ok > 0 and ms and ms > 0 and ms or nil
end

local COMMANDS = {}

-- The results of an operation: "<uptime> <hash> <code> <ms> <answered/asked> <strategy>",
-- separated by tabs. Failures count only with the internet of the router proved to work.
-- prune: the list has just been read, links that are not in it are forgotten.
function COMMANDS.record(source, wan, prune)
  if not source or not source:match("^%l$") then return 2 end
  local cfg = M.config()
  local context, now = own_context(cfg), M.uptime()
  if callers_context(cfg) ~= context then return 0, "CONTEXT_CHANGED" end
  local new, answered, count = {}, 0, 0
  for line in io.lines() do
    local t, hash, code, ms, urls, strategy = line:match("^(%d+)\t(%x+)\t(%d+)\t(%d*)\t([%d/]*)\t(.*)$")
    if is_hash(hash) then
      local ok, total, time = result_of(code, ms, urls)
      if not new[hash] then count = count + 1 end
      -- Equal links are checked once, and so counts a check that had to be repeated.
      new[hash] = { t = tonumber(t), ok = ok, total = total, ms = time, src = source, out = outcome(ok, total), tag = strategy ~= "" and digest(strategy) or "-" }
    end
  end
  for _, o in pairs(new) do if o.ok > 0 then answered = answered + 1 end end
  -- Not one answer from several servers says more about the check address than about them.
  local failures = wan == "up" and not (count >= 3 and answered == 0)
  local order = prune == "prune" and M.index(cfg) or nil
  return locked(function()
    local lines, tags = load(cfg), strategies(cfg)
    if order then
      local listed = {}
      for _, hash in ipairs(order) do listed[hash] = true end
      for hash in pairs(lines) do if not listed[hash] then lines[hash] = nil end end
    end
    for hash, o in pairs(new) do
      local tag = tags[hash] or "-"
      if o.tag == tag and (o.ok > 0 or failures) then lines[hash] = merge(lines[hash], tag, { o }, now, cfg.window) end
    end
    return save(context, lines) and 0 or 1
  end)
end

-- A scheduled check of the working proxy. result: its line, or why it says nothing about
-- the server; blocked: why nothing may be changed now; probe: "probe" when there is room
-- for an extra check. Prints what to do.
function COMMANDS.tick(result, blocked, probe)
  local cfg = M.config()
  if not cfg.stable then return 0 end
  local now, context = M.uptime(), own_context(cfg)
  if safe_dir(true) ~= true then return 1, "REASON=STORE_UNSAFE" end
  local _, known = load_state()
  local hash, way = working(cfg, known)
  local rc, why = locked(function()
    local state, extra, slots, asked = load_state()
    extra.who_key, extra.who = known.who_key, known.who
    if extra.context ~= context then state, slots, asked, extra.way = Q.new_state(), {}, {}, nil end
    extra.context = context
    Q.set_preferred(state, cfg.preferred, now)
    local steady = extra.way == way
    extra.way = way
    if hash then Q.set_active(state, hash, now) end

    local lines, o = load(cfg), nil
    local tag = hash and strategies(cfg)[hash] or "-"
    if hash and live_strategy(cfg, hash) ~= tag then steady, blocked = false, blocked ~= "" and blocked or "UNCERTAIN_ACTIVE" end
    local code, ms, urls = result:match("^(%d+)\t(%d*)\t[^\t]*\t?([%d/]*)")
    if hash and code and callers_context(cfg) == context then
      local ok, total, time = result_of(code, ms, urls)
      -- The way was the same before and after the check, so the result belongs to it.
      if steady then
        o = { t = now, ok = ok, total = total, ms = time, src = "s", out = outcome(ok, total) }
        lines[hash] = merge(lines[hash], tag, { o }, now, cfg.window)
        save(context, lines)
      end
    end
    local links, order = { }, {}
    if hash then
      local _, _, text = fields(lines[hash] or "")
      links[hash] = { obs = parse(text or "") }
    end
    Q.tick(state, hash and links[hash].obs or {}, o, now, cfg)

    if #cfg.bad > 0 and extra.bad ~= table.concat(cfg.bad, ",") then io.write("BAD=", table.concat(cfg.bad, ","), "\n") end
    extra.bad = #cfg.bad > 0 and table.concat(cfg.bad, ",") or nil
    blocked = blocked ~= "" and blocked or not hash and "UNCERTAIN_ACTIVE" or nil
    if hash and (cfg.adaptive or Q.needs_links(state, cfg)) then
      links, order = candidates(cfg, lines, now, hash)
      if not links then links, order, blocked = {}, {}, blocked or "LIST_UNREADABLE" end
    end
    local snapshot = { state = state, cfg = cfg, links = links, order = order, blocked = blocked, answered = o ~= nil and o.out ~= "failed" }
    -- A result that was left out says nothing against the server.
    if not steady and code and result_of(code, ms, urls) > 0 then snapshot.blocked = blocked or "COLD_START" end
    local d = Q.decide(snapshot, now)
    if d.best_score or d.reason == "NO_BETTER_BACKUP" then d.need = cfg.margin end
    -- What came of a change is noted when it is over.
    if d.reason ~= extra.d_reason and d.action ~= "switch" then note(now, d, hash) end
    remember(extra, d, now)
    if d.action == "switch" then
      io.write("SWITCH=", d.target, "\nFROM=", hash, "\nSETTINGS=", cfg.settings, "\n")
    elseif probe == "probe" then
      local ask, kind = Q.plan(snapshot, slots, asked, now)
      if ask then
        slots[#slots + 1], asked[ask] = { t = now, kind = kind }, now
        io.write("PROBE=", ask, "\n")
      end
    end
    io.write("REASON=", d.reason, "\n")
    return save_state(state, extra, slots, asked, now) and 0 or 1
  end)
  return rc or 1, why and "REASON=" .. why
end

-- A link got the traffic: by hand, after a failure or by a decision.
function COMMANDS.applied(hash, reason)
  if not is_hash(hash) or not (reason or ""):match("^[A-Z_]+$") then return 2 end
  local cfg = M.config()
  local now, _, known = M.uptime(), load_state()
  local seen, way = working(cfg, known)
  return locked(function()
    local state, extra, slots, asked = load_state()
    extra.who_key, extra.who, extra.way = known.who_key, known.who, way
    extra.context = own_context(cfg)
    local from = state.active
    Q.set_preferred(state, cfg.preferred, now)
    Q.set_active(state, seen or hash, now, true)
    note(now, { reason = reason, target = hash, score = tonumber(extra.d_score), best_score = tonumber(extra.d_best_score), hold_left = cfg.hold }, from)
    extra.d_reason, extra.d_t, extra.last_switch, extra.last_from = reason, now, now .. " " .. reason, from
    return save_state(state, extra, slots, asked, now) and 0 or 1
  end)
end

-- A decision that did not work out: the next one has to wait, unless it was only called off.
function COMMANDS.failed(hash, reason)
  if not is_hash(hash) or not (reason or ""):match("^[A-Z_]+$") then return 2 end
  local now, _, known = M.uptime(), load_state()
  local _, way = working(M.config(), known)
  return locked(function()
    local state, extra, slots, asked = load_state()
    -- The files were written on the way there and back, the server is the same.
    extra.who_key, extra.who, extra.way = known.who_key, known.who, way
    if reason ~= "SWITCH_CANCELLED" then state.failed_at = now end
    note(now, { reason = reason, target = hash }, state.active)
    extra.d_reason, extra.d_t = reason, now
    return save_state(state, extra, slots, asked, now) and 0 or 1
  end)
end

-- Does the traffic go through this link, and is it still in the list and allowed? Asked
-- right before a change, with what the decision was made from, and without a target right
-- after one.
function COMMANDS.verify(active, target, reason, settings)
  local cfg = M.config()
  local _, known = load_state()
  if (working(cfg, known, not target and active or nil)) ~= active then return 1, "ACTIVE_CHANGED" end
  if not target then return 0 end
  local allowed = cfg.proactive
  if reason == "PREFERRED_RECOVERED" then allowed = cfg.failback and cfg.preferred == target end
  if not cfg.stable or not allowed then return 1, "MODE_CHANGED" end
  if callers_context(cfg) ~= own_context(cfg) then return 1, "CONTEXT_CHANGED" end
  if settings ~= cfg.settings then return 1, "SETTINGS_CHANGED" end
  local order, protocol = M.index(cfg)
  if not order or not protocol[target] then return 1, "NOT_IN_LIST" end
  if not usable(target, protocol[target], cfg) then return 1, "NOT_USABLE" end
  return 0
end

-- Candidates of a rotation, "<hash> <the rest>" separated by a tab, in the order to try.
-- active is the one to leave. Equal links are tried once.
function COMMANDS.order(active)
  local cfg, now = M.config(), M.uptime()
  local hashes, text, ratings, rated = {}, {}, {}, 0
  for line in io.lines() do
    local hash = line:match("^(%x+)\t")
    if hash and not text[hash] then hashes[#hashes + 1] = hash; text[hash] = line end
  end
  local lines = safe_dir() and load(cfg) or {}
  for _, hash in ipairs(hashes) do
    local _, short, obs = fields(lines[hash] or "")
    ratings[hash] = short and (from_summary(short, now, cfg) or Q.rating(parse(obs), now, cfg)) or nil
    if ratings[hash] and ratings[hash].state == "ok" then rated = rated + 1 end
  end
  for _, hash in ipairs(Q.order(hashes, ratings)) do
    if hash ~= active then print(text[hash]) end
  end
  if active and text[active] then print(text[active]) end
  io.stderr:write(rated, "\n")
  return 0
end

--------------------------------------------------------------------------
-- For the status and the pages: only read, nothing is asked or changed
--------------------------------------------------------------------------

local function saved(cfg)
  if not safe_dir() then return {}, Q.new_state(), {} end
  local state, extra = load_state()
  if extra.context ~= own_context(cfg) then state, extra = Q.new_state(), {} end
  return load(cfg), state, extra
end

-- hash -> its rating as Q.rating() gives it, for a whole list at once.
function M.ratings(cfg)
  cfg = cfg or M.config()
  local lines, now = saved(cfg), M.uptime()
  return setmetatable({}, { __index = function(all, hash)
    local _, short, text = fields(lines[hash] or "")
    local r = short and (from_summary(short, now, cfg) or Q.rating(parse(text), now, cfg)) or { n = 0, s = 0, state = "none" }
    rawset(all, hash, r)
    return r
  end })
end

-- The observations of one link, the oldest first, each with its age.
function M.history(hash, cfg)
  cfg = cfg or M.config()
  local lines, now = saved(cfg), M.uptime()
  local _, _, text = fields(lines[hash] or "")
  local list = Q.window(parse(text or ""), now, cfg.window)
  for _, o in ipairs(list) do o.age = now - o.t end
  return list, Q.rating(list, now, cfg)
end

-- What the mode is doing now. listed: the hashes of the list as keys, when the caller has
-- them already.
function M.overview(cfg, listed)
  cfg = cfg or M.config()
  local lines, state, extra = saved(cfg)
  local now = M.uptime()
  if not listed then
    local _, protocol = M.index(cfg)
    listed = protocol or {}
  end
  local out = { stable = cfg.stable, bad = cfg.bad, active = state.active, reason = extra.d_reason, decision = {}, journal = {},
    slow = state.slow, loss = state.loss, preferred = cfg.preferred ~= "" and cfg.preferred or nil }
  if out.preferred then out.preferred_available = listed[out.preferred] ~= nil end
  for key, value in pairs(extra) do
    local name = key:match("^d_(.+)$")
    if name then out.decision[name] = tonumber(value) and not is_hash(value) and tonumber(value) or value end
  end
  if out.decision.t then out.decision.age = math.max(0, now - out.decision.t) end
  local changed, why = (extra.last_switch or ""):match("^(%d+) ([A-Z_]+)$")
  if changed then out.changed = { age = math.max(0, now - tonumber(changed)), reason = why } end
  local _, _, text = fields(lines[state.active or ""] or "")
  out.rating = Q.rating(parse(text or ""), now, cfg)
  out.hold_left = state.active and Q.hold_left(state, now, cfg) or 0
  if out.preferred and state.preferred == out.preferred and state.preferred ~= state.active then
    local _, _, seen = fields(lines[out.preferred] or "")
    seen = parse(seen or "")
    out.returned, out.returned_score, out.return_needs = Q.returned(seen, state, now, cfg), Q.rating(seen, now, cfg).score, Q.return_needs(out.rating)
  end
  for line in (safe_dir() and kept("journal") or ""):gmatch("[^\n]+") do
    local v = {}
    for part in (line .. "\t"):gmatch("([^\t]*)\t") do v[#v + 1] = part ~= "-" and part or false end
    if #v == 9 and tonumber(v[1]) and v[2] then
      table.insert(out.journal, 1, { age = math.max(0, now - tonumber(v[1])), reason = v[2], active = v[3] or nil, target = v[4] or nil,
        score = tonumber(v[5]), best_score = tonumber(v[6]), need = tonumber(v[7]), hold_left = tonumber(v[8]), wanted = v[9] or nil })
    end
  end
  return out
end

local function show_keys(keys)
  for _, pair in ipairs(keys) do
    local value = pair[2]
    if type(value) == "boolean" then value = value and 1 or 0
    elseif type(value) == "number" and value % 1 ~= 0 then value = string.format("%.3f", value) end
    print(pair[1] .. "=" .. tostring(value == nil and "" or value))
  end
end

-- The new lines of "status".
function COMMANDS.summary()
  local o = M.overview()
  show_keys({
    { "QUALITY_STATE", o.active and o.rating.state or "unknown" }, { "QUALITY_SCORE", o.rating.state == "ok" and o.rating.score or nil },
    { "QUALITY_SAMPLES", o.rating.n }, { "QUALITY_REASON", o.reason }, { "QUALITY_HOLD_LEFT", o.hold_left },
    { "PREFERRED_AVAILABLE", o.preferred_available },
  })
  return 0
end

-- One link with its observations, without a hash the one at work.
function COMMANDS.status(hash)
  local cfg = M.config()
  if not hash or hash == "" then hash = M.overview(cfg).active end
  if not is_hash(hash) then return 1, "QUALITY_STATE=unknown" end
  local list, r = M.history(hash, cfg)
  show_keys({
    { "HASH", hash }, { "QUALITY_STATE", r.state }, { "QUALITY_SCORE", r.score }, { "QUALITY_SAMPLES", r.n }, { "ANSWERED", r.s },
    { "RELIABILITY", r.R }, { "COVERAGE", r.C }, { "MEDIAN_MS", r.L }, { "SPREAD_MS", r.J }, { "AGE", r.age },
  })
  for i = #list, 1, -1 do
    local o = list[i]
    print(string.format("OBSERVATION=%d %s %d/%d %s %s", o.age, o.out, o.ok, o.total, o.ms and string.format("%d", o.ms) or "-", o.src))
  end
  return 0
end

-- The last decision, what it was based on, and the decisions before it.
function COMMANDS.explain()
  local cfg = M.config()
  local o = M.overview(cfg)
  local d = o.decision
  show_keys({
    { "SELECTION_STABLE", o.stable }, { "PROACTIVE", cfg.proactive }, { "ADAPTIVE", cfg.adaptive }, { "FAILBACK", cfg.failback },
    { "BAD_SETTINGS", table.concat(cfg.bad, ",") }, { "ACTIVE", o.active }, { "QUALITY_REASON", o.reason }, { "DECIDED_AGO", d.age },
    { "SCORE", d.score }, { "BEST", d.best or d.target }, { "BEST_SCORE", d.best_score }, { "MARGIN", d.need }, { "WANTED", d.wanted },
    { "QUALITY_HOLD_LEFT", o.hold_left }, { "SLOW_CHECKS", o.slow }, { "LOSS_CHECKS", o.loss }, { "PREFERRED", o.preferred },
    { "PREFERRED_AVAILABLE", o.preferred_available }, { "PREFERRED_GOOD_CHECKS", o.returned },
  })
  for _, e in ipairs(o.journal) do
    print(string.format("EVENT=%d %s %s %s %s %s %s", e.age, e.reason, e.active or "-", e.target or "-", e.score or "-", e.best_score or "-", e.need or "-"))
  end
  return 0
end

function COMMANDS.active()
  local _, known = load_state()
  local hash = working(M.config(), known)
  return hash and 0 or 1, hash
end

-- Links that the working configuration may have been made from: their server, port and
-- secret are all in it. A choice only, the Watchdog compares the whole connection.
M.CANDIDATES = 40
function COMMANDS.candidates()
  local cfg = M.config()
  local text = (read(cfg.working_file) or ""):gsub("\\", ""):lower()
  local parse, links = require "tproxy_manager.proxy_parse", require "tproxy_manager.proxy_links"
  local found, seen = {}, {}
  local function has(value)
    value = tostring(value or ""):gsub("\\", ""):lower()
    return value == "" or text:find(value, 1, true) ~= nil
  end
  for line in (read(cfg.links_file) or ""):gmatch("[^\r\n]+") do
    local ok, one = pcall(parse.parse, line)
    if ok and one and tostring(one.address or "") ~= "" and has(one.address) and has(one.port)
      and has(one.uuid) and has(one.password) and has(one.auth) then
      local hash = links.hash((links.split_link_comment(line)))
      if is_hash(hash) and not seen[hash] then seen[hash] = true; found[#found + 1] = hash end
      if #found == M.CANDIDATES then break end
    end
  end
  return 0, #found > 0 and table.concat(found, "\n") or nil
end

function COMMANDS.clear()
  return locked(function()
    for _, name in ipairs({ "history", "state", "journal" }) do os.remove(M.DIR .. "/" .. name) end
    return 0
  end)
end

function M.main(args)
  local command = COMMANDS[args[1] or ""]
  if not command then return 2 end
  local rc, text = command(unpack(args, 2))
  if text then print(text) end
  return rc or 1
end

return M
