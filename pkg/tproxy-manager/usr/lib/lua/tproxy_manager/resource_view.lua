-- The page "Resource routing": what it shows and what its buttons do. Nothing here sends a
-- request to a resource. A change goes to the router only as a trial of Safe Apply.

local fs = require "nixio.fs"
local jsonc = require "luci.jsonc"
local sys = require "luci.sys"
local utils = require "luci.model.cbi.tproxy_manager.utils"
local engines = require "tproxy_manager.engines"
local model = require "tproxy_manager.resource_model"
local build = require "tproxy_manager.resource_build"
local net = require "tproxy_manager.resource_net"
local nixio = require "nixio"
local text = require "tproxy_manager.resource_text"

local M = {}

local function reader()
  local all = require("uci").cursor():get_all("tproxy-manager", "main") or {}
  return function(k) return all[k] end
end

-- Reasons with the name of what they are about instead of its id.
function M.readable(errors, config, _)
  local names, out = {}, {}
  for _i, kind in ipairs({ "lists", "devices", "profiles", "policies" }) do
    for _j, item in ipairs(type(config) == "table" and type(config[kind]) == "table" and config[kind] or {}) do
      if type(item) == "table" and type(item.id) == "string" then names[item.id] = tostring(item.name or "") end
    end
  end
  -- The same said about several rules is said once.
  local groups = {}
  for _i, e in ipairs(errors) do
    local id = e[2]
    local label = id and names[id] and names[id] ~= "" and "«" .. names[id] .. "»" or id
    local detail = e[3] and names[e[3]] and "«" .. names[e[3]] .. "»" or e[3]
    local key = e[1] .. "\n" .. tostring(detail)
    if not groups[key] then groups[key] = { e[1], {}, detail }; out[#out + 1] = groups[key] end
    if label then table.insert(groups[key][2], tostring(label)) end
  end
  for i, g in ipairs(out) do out[i] = text.reason({ g[1], #g[2] > 0 and table.concat(g[2], ", ") or nil, g[3] }, _) end
  return out
end

--------------------------------------------------------------------------
-- What changes
--------------------------------------------------------------------------

local KINDS = { "policies", "lists", "devices", "profiles" }
-- Everything of an item but its revision, as text.
local function body(item)
  local copy = {}
  for k, v in pairs(item) do if k ~= "rev" then copy[k] = v end end
  return build.item_text(copy)
end

-- Revisions follow the content: an item keeps its own until something in it changes.
function M.revise(new, old)
  for _, kind in ipairs(KINDS) do
    local before = model.by_id(old[kind])
    for _i, item in ipairs(new[kind]) do
      local was = before[item.id]
      item.rev = not was and 1 or body(was) == body(item) and was.rev or was.rev + 1
    end
  end
  return new
end

-- Lines for the page: { sign, text }.
function M.diff(old, new, _)
  local names = { policies = _("Rule"), lists = _("List"), devices = _("Device"), profiles = _("Profile") }
  local out = {}
  if (old.enabled or false) ~= (new.enabled or false) then
    out[1] = new.enabled and { "+", _("Resource routing is switched on") } or { "-", _("Resource routing is switched off") }
  end
  for _i, k in ipairs({ { "stats", _("Counting of traffic") }, { "names", _("Names of resources in the log of Xray") }, { "probes", _("Regular checks") }, { "comeback", _("Return to the profile by itself") } }) do
    if (old[k[1]] or false) ~= (new[k[1]] or false) then out[#out + 1] = { new[k[1]] and "+" or "-", k[2] } end
  end
  for _i, kind in ipairs(KINDS) do
    local before, after = model.by_id(old[kind]), model.by_id(new[kind])
    for _j, item in ipairs(new[kind]) do
      local was = before[item.id]
      if not was then out[#out + 1] = { "+", names[kind] .. ": " .. item.name }
      elseif body(was) ~= body(item) then
        local more = ""
        if kind == "lists" then
          local had, plus, minus = {}, 0, 0
          for _k, e in ipairs(was.entries) do had[e] = true end
          for _k, e in ipairs(item.entries) do if had[e] then had[e] = nil else plus = plus + 1 end end
          for _k in pairs(had) do minus = minus + 1 end
          if plus + minus > 0 then more = string.format(" (+%d, -%d)", plus, minus) end
        elseif kind == "policies" and was.mode ~= item.mode then
          more = " (" .. M.mode_name(was.mode, _) .. " → " .. M.mode_name(item.mode, _) .. ")"
        elseif kind == "profiles" then
          local groups = {}
          for _k, p in ipairs(new.policies) do if p.profile == item.id then groups[#groups + 1] = p.name end end
          if #groups > 0 then more = " (" .. _("used by") .. ": " .. table.concat(groups, ", ") .. ")" end
        end
        out[#out + 1] = { "~", names[kind] .. ": " .. item.name .. more }
      end
    end
    for _j, item in ipairs(old[kind]) do if not after[item.id] then out[#out + 1] = { "-", names[kind] .. ": " .. item.name } end end
  end
  local function order(c, other)
    local ids, have = {}, model.by_id(other.policies)
    for _j, p in ipairs(c.policies) do if have[p.id] then ids[#ids + 1] = p.id end end
    return table.concat(ids, " ")
  end
  if order(old, new) ~= order(new, old) then out[#out + 1] = { "~", _("The order of the rules") } end
  return out
end

function M.mode_name(mode, _)
  return ({ direct = _("Directly"), zapret = _("Only through zapret2"), zapret_proxy = _("Zapret2, the proxy in reserve"), proxy = _("Only through the proxy") })[mode] or mode
end

--------------------------------------------------------------------------
-- What the page shows
--------------------------------------------------------------------------

-- Clients the router knows: leases with their time, and the addresses each MAC uses now.
function M.clients()
  local by, out = {}, {}
  local function client(mac)
    mac = mac:lower()
    if not by[mac] then by[mac] = { mac = mac, name = "", addresses = {} }; out[#out + 1] = by[mac] end
    return by[mac]
  end
  for line in utils.read_file("/tmp/dhcp.leases"):gmatch("[^\n]+") do
    local ends, mac, ip, host = line:match("^(%d+)%s+(%x[%x:]+)%s+(%S+)%s+(%S+)")
    if mac and #mac == 17 then
      local c = client(mac)
      c.name, c.lease, c.ends = host ~= "*" and host or "", ip, tonumber(ends)
    end
  end
  for line in sys.exec("ip neigh show 2>/dev/null; ip -6 neigh show 2>/dev/null"):gmatch("[^\n]+") do
    local ip, mac = line:match("^(%S+) .-lladdr (%x[%x:]+)")
    if mac and not ip:match("^fe80:") and not line:find("FAILED", 1, true) then
      local c, known = client(mac), false
      for _, a in ipairs(c.addresses) do known = known or a == ip end
      if not known and #c.addresses < 16 then c.addresses[#c.addresses + 1] = ip end
    end
  end
  table.sort(out, function(a, b) return (a.lease or "~") .. a.mac < (b.lease or "~") .. b.mac end)
  return out
end

function M.state(_)
  local get = reader()
  local config, bad = build.load()
  local applied, damaged = build.applied()
  local s = { rev = config.rev, config = config, limits = model.LIMITS, engine = engines.def(engines.normalize(get("proxy_engine"))).label,
    interfaces = build.tproxy(get).ifaces, clients = M.clients(), zapret = fs.access(build.ZAPRET .. "/nfq2/nfqws2", "x") or false, notes = {}, state = "off" }
  local function note(level, words) s.notes[#s.notes + 1] = { level, words } end
  if bad then note("err", _("The saved settings cannot be read:") .. " " .. table.concat(M.readable(bad, nil, _), "; ")) end
  if damaged then s.state = "broken"; note("err", text.reason({ "record" }, _))
  elseif applied then
    local gone = build.missing()
    s.state = gone == "" and "on" or "broken"
    if gone ~= "" then note("err", _("Not everything works. What must not go directly is refused.") .. " (" .. (text.parts(gone, _) or gone) .. ")") end
    if body(applied.config) ~= body(config) then note("warn", _("The saved settings differ from those that work. Apply them.")) end
    if applied.core and applied.core ~= build.core_mark(get) then
      note("warn", _("The config of Xray has changed since. Press \"Apply config\" on its page: until then its rules here are the earlier ones."))
    end
    if applied.tproxy ~= build.tproxy_mark(get) then note("warn", _("The settings of TPROXY have changed since. Apply the rules again.")) end
    local dir = build.assets()
    if applied.geo and (applied.geo.ip ~= build.md5(dir .. "/geoip.dat") or applied.geo.site ~= build.md5(dir .. "/geosite.dat")) then
      note("warn", _("The GEO files have been updated since. Addresses decided before TPROXY are the earlier ones until the rules are applied again."))
    end
  elseif config.enabled then note("warn", _("The settings are saved and do not work yet. Apply them.")) end
  M.live(s, config, applied)
  s.strategies = {}
  for _i, one in ipairs(require("tproxy_manager.dpi_strategies").load().list) do s.strategies[#s.strategies + 1] = one.args end
  return s
end

--------------------------------------------------------------------------
-- The buttons
--------------------------------------------------------------------------

local function errors(list, config, _) return { errors = M.readable(list, config, _) } end
local RAM = build.RAM
local function ram(name) local t = jsonc.parse(utils.read_file(RAM .. "/" .. name)); return type(t) == "table" and t or nil end
-- What the process of resource routing knows now: the ways, the traffic, the checks.
function M.live(s, config, applied)
  if not applied then return end
  local notes = require("tproxy_manager.resource_notes").load()
  s.live, s.hidden = ram("state.json"), notes.hidden
  s.last = {}
  for name in fs.dir(RAM .. "/last") or function() end do if name:match("^r%d+$") or name:match("^t%d+%-%d+%-%d+$") then s.last[name] = ram("last/" .. name) end end
  local traffic = ram("stats.json")
  if traffic and traffic.hour then
    local hidden, rules = {}, model.by_id(applied.config.policies)
    for _, h in ipairs(notes.hidden) do hidden[h] = true end
    s.advice = require("tproxy_manager.resource_stats").advice(traffic.day.rows, { rules = rules, hidden = hidden, address = function(n) return net.ip(n) ~= nil end })
    -- A check of the past that says something about this resource, here and now.
    local watch = require "tproxy_manager.resource_watch"
    local line, program
    for _, a in ipairs(s.advice) do
      for _i, k in ipairs(notes.known) do
        if k.name == a.name then
          line, program = line or watch.line(), program or watch.program()
          if k.line == line and k.program == program then a.proved = k.args; a.proved_at = k.at; break end
        end
      end
    end
    for _, w in ipairs({ "hour", "day" }) do
      local rows = traffic[w].rows
      traffic[w].more = #rows > 100 and #rows - 100 or nil
      while #rows > 100 do rows[#rows] = nil end
    end
    s.traffic = traffic
  end
end

-- A name nobody else has: several requests may come in one second, also to one process.
local asked = 0
function M.unique()
  asked = asked + 1
  return string.format("%d-%d-%d", os.time(), nixio.getpid(), asked)
end
-- Tells the process what the user wants. Returns nil or a reason.
local function tell(q)
  if not fs.stat(RAM .. "/ask") then return "not_running" end
  local name, data = RAM .. "/ask/" .. M.unique(), jsonc.stringify(q)
  local new = name .. ".new"
  if not fs.writefile(new, data) or fs.readfile(new) ~= data or not fs.rename(new, name) then
    fs.remove(new)
    return "not_asked"
  end
end
local function control(action, q, _)
  local applied = build.applied()
  if not applied then return errors({ { "not_running" } }, nil, _) end
  local why
  if action == "clear" or action == "cancel" then why = tell({ act = action })
  elseif action == "hide" or action == "unhide" then
    local name = net.name(q.name or "")
    if not name then why = "unreadable"
    elseif not require("tproxy_manager.resource_notes").hide(name, action == "hide") then why = "not_written" end
  elseif action == "way" then
    local p = model.by_id(applied.config.policies)[q.name]
    if not p or p.mode ~= "zapret_proxy" or q.way ~= "reserve" and q.way ~= "profile" then why = "unreadable" else why = tell({ act = "way", id = p.id, way = q.way }) end
  elseif action == "test" then
    -- Read the same way as in a rule.
    local config = model.empty()
    config.lists[1] = { id = "l1", name = "x", entries = { "full:x.example" } }
    config.profiles[1] = { id = "p1", name = "x", tcp = true, args = "--payload=tls_client_hello --lua-desync=multisplit:pos=1" }
    config.policies[1] = { id = "r1", name = "x", mode = "zapret", list = "l1", profile = "p1", check = { url = q.url, status = (q.status or "") ~= "" and (tonumber(q.status) or 0) or nil, marker = q.marker } }
    local checked, bad = model.normalize(config)
    if not checked then return errors({ { bad[1][1] } }, nil, _) end
    local check = checked.policies[1].check
    if not check then return errors({ { "check_url" } }, nil, _) end
    if q.agreed ~= "1" then return errors({ { "not_agreed" } }, nil, _) end
    local name = check.url:match("^https?://([^/:]+)")
    local id = "t" .. M.unique()
    -- Only the last few answers are kept.
    local old = {}
    for file in fs.dir(RAM .. "/last") or function() end do if file:match("^t%d+") then old[#old + 1] = file end end
    table.sort(old)
    for i = 1, #old - 4 do fs.remove(RAM .. "/last/" .. old[i]) end
    why = tell({ act = "test", id = id, check = check, family = tonumber(q.family), direct = q.direct == "1",
      order = require("tproxy_manager.resource_notes").order(applied.config.profiles, require("tproxy_manager.resource_notes").load().known, name) })
    if not why then return { id = id } end
  end
  if why then return errors({ { why } }, nil, _) end
  return { done = true }
end


-- raw: the settings from the page, already parsed. Returns the answer for the page.
function M.act(action, raw, q, _)
  if action == "import" then
    local r, why = model.import(q.text or "")
    if not r then return errors({ { why } }, nil, _) end
    local bad = {}
    for i, b in ipairs(r.bad) do if i <= 200 then bad[i] = { b[1], b[2], text.reason({ b[3] }, _) } end end
    return { entries = r.entries, accepted = r.accepted, repeated = r.repeated, unsupported = r.unsupported, wrong = #r.bad - r.unsupported, bad = bad }
  end
  if action == "clear" or action == "cancel" or action == "hide" or action == "unhide" or action == "way" or action == "test" then return control(action, q, _) end
  local config, bad = model.normalize(raw)
  if not config then return errors(bad, raw, _) end
  if action == "why" then
    local said, wrong = text.explain(config, build.geo(), { source = q.source, address = q.address, name = q.name, proto = q.proto, mac = M.mac_of(q.source) }, _)
    if not said then return errors(wrong, config, _) end
    return { text = said }
  end
  local saved, unread = build.load()
  if unread then unread[#unread + 1] = { "saved", nil, build.CONFIG }; return errors(unread, nil, _) end
  if config.rev ~= saved.rev then return errors({ { "edited" } }, nil, _) end
  local applied = build.applied()
  M.revise(config, saved)
  local answer = { diff = M.diff(applied and applied.config or model.empty(), config, _) }
  config.rev = saved.rev + 1
  if action == "check" then
    local made, wrong = build.generate(config, reader())
    if not made then answer.errors = M.readable(wrong, config, _); return answer end
    answer.warnings, answer.counted = M.readable(made.warnings, config, _), made.counted
    return answer
  elseif action == "prepare" then
    local t, code, why = require("tproxy_manager.safe_apply").prepare({ resources = config })
    if not t then
      answer.errors = type(why) == "table" and M.readable(why, config, _) or { require("tproxy_manager.safe_apply_view").error_text(code, why, _) }
      return answer
    end
    answer.ready, answer.warnings = true, M.readable(t.warnings or {}, config, _)
    return answer
  end
  return errors({ { "unreadable" } }, nil, _)
end

-- The MAC address a client uses now, for a forecast about a device named by it.
function M.mac_of(address)
  for _, c in ipairs(M.clients()) do
    if c.lease == address then return c.mac end
    for _i, a in ipairs(c.addresses) do if a == address then return c.mac end end
  end
end

-- What the banner of a trial says about it: lines of the diff, or nil.
function M.trial_lines(copy, _)
  local new = model.normalize(build.parse(utils.read_file(copy)))
  if not new then return nil end
  local applied = build.applied()
  return M.diff(applied and applied.config or model.empty(), new, _)
end

return M
