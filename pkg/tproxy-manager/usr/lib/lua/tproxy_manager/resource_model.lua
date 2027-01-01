-- Resource routing: lists of resources, devices, handler profiles and policies. One model:
-- the page shows what decide() says, resource_compile.lua turns the same model into rules.
-- Nothing here touches the network or the router.
--
-- How a connection is decided, among those that TPROXY intercepts:
--
--   1. before the engine ("early"), by addresses only. Policies go in their order,
--      "proxy only" first. The first one whose addresses match decides: an early one
--      acts here, any other hands the connection to the engine;
--   2. in the engine (Xray), by names and addresses, after the blocking rules of the user.
--      The first policy that matches decides;
--   3. nothing matched: everything goes on as without resource routing. If a "proxy only"
--      list has names and this connection told none, it may be the protected resource, so
--      it goes on without the direct ways out ("guarded").
--
-- An exclusion takes away a match of its own list only.

local net = require "tproxy_manager.resource_net"

local M = {}

M.VERSION = 1
M.MODES = { direct = true, zapret = true, zapret_proxy = true, proxy = true }
M.SWITCHES = { "enabled", "stats", "names", "probes", "comeback" }
M.LIMITS = {
  lists = 256, devices = 128, profiles = 32, policies = 256,
  list_entries = 20000, entries = 40000, addresses = 64, macs = 64,
  file = 2 * 1024 * 1024, import = 1024 * 1024,
  -- A category of a geo file, networks and names.
  networks = 60000, names = 20000,
}

--------------------------------------------------------------------------
-- Entries of a list
--------------------------------------------------------------------------

-- "example.com" is that name alone, "domain:example.com" is the name and everything under
-- it; also full:, keyword:, regexp:, geosite:, geoip:, include: and addresses. "!" excludes.
-- Returns the entry as it is kept, or nil and a reason.
function M.entry(text)
  local mark, rest = text:match("^(!?)%s*(.-)%s*$")
  local kind, value = rest:match("^(%a+):(.*)$")
  if kind and kind:lower() ~= "include" and #rest > 253 + 8 then return nil, "long" end
  kind = kind and kind:lower()
  local out
  if kind == "domain" or kind == "full" then
    local name = net.name(value)
    if not name then return nil, "name" end
    out = kind .. ":" .. name
  elseif kind == "geosite" or kind == "geoip" then
    local name, attr = value:match("^([%w%-_!.]+)(@?[%w%-_!]*)$")
    if not name or attr == "@" or kind == "geoip" and (attr ~= "" or name:sub(1, 1) == "!") then return nil, "category" end
    out = kind .. ":" .. name:lower() .. attr:lower()
  elseif kind == "keyword" then
    if not value:lower():match("^[%w%-_.]+$") or #value < 3 then return nil, "keyword" end
    out = "keyword:" .. value:lower()
  elseif kind == "regexp" then
    -- What has no letters to hold on to matches everything.
    if value:find("[%c%z]") or #value > 200 or #(value:gsub("\\.", ""):gsub("%b[]", ""):gsub("[^%w]", "")) < 3 then return nil, "regexp" end
    out = "regexp:" .. value
  elseif kind == "include" then
    if not value:match("^l%d+$") then return nil, "include" end
    out = "include:" .. value
  elseif rest:sub(1, 2) == "*." or rest:sub(1, 1) == "." then return nil, "wildcard"
  elseif rest:find("://", 1, true) then return nil, "unsupported"
  elseif rest:find("/", 1, true) or net.ip(rest) then
    local r, fam, bits = net.cidr(rest)
    if not r then return nil, fam end
    if bits == 0 then return nil, "everything" end
    out = net.show(r[1]) .. (bits == #r[1] * 4 and "" or "/" .. bits)
  elseif kind then return nil, "unsupported"
  else
    local name = net.name(rest)
    if not name then return nil, "name" end
    out = "full:" .. name
  end
  if mark == "!" and (kind == "keyword" or kind == "regexp" or kind == "include") then return nil, "exclude_kind" end
  return mark .. out
end

-- Text of many lines -> { entries, accepted, repeated, bad = { { line, text, reason } } }.
function M.import(text)
  if #text > M.LIMITS.import then return nil, "import_large" end
  local out, seen, n = { entries = {}, accepted = 0, repeated = 0, bad = {}, unsupported = 0 }, {}, 0
  for line in (text:gsub("\r\n?", "\n") .. "\n"):gmatch("([^\n]*)\n") do
    n = n + 1
    local body = line:gsub("^%s*#.*$", ""):gsub("%s+#.*$", ""):gsub("^%s+", ""):gsub("%s+$", "")
    if body ~= "" then
      local entry, why = M.entry(body)
      if not entry then
        if why == "unsupported" then out.unsupported = out.unsupported + 1 end
        out.bad[#out.bad + 1] = { n, body:sub(1, 120):gsub("[%c\127]", "?"), why }
      elseif seen[entry] then out.repeated = out.repeated + 1
      else
        seen[entry] = true
        out.entries[#out.entries + 1] = entry
        if #out.entries > M.LIMITS.list_entries then return nil, "list_large" end
      end
    end
  end
  out.accepted = #out.entries
  table.sort(out.entries)
  return out
end

-- An entry as the user writes it.
function M.entry_text(entry) return (entry:gsub("^(!?)full:", "%1")) end

--------------------------------------------------------------------------
-- The whole configuration
--------------------------------------------------------------------------

function M.empty()
  return { version = M.VERSION, rev = 0, next = 1, lists = {}, devices = {}, profiles = {}, policies = {} }
end

local function text(value, limit)
  if type(value) ~= "string" then return nil end
  value = value:gsub("[%c\127]", " "):gsub("^%s+", ""):gsub("%s+$", "")
  return value ~= "" and #value <= limit and value or nil
end
local function flag(value) return value == true or nil end

local function by_id(list)
  local out = {}
  for _, item in ipairs(list) do out[item.id] = item end
  return out
end
M.by_id = by_id

-- Reads a configuration that came from anywhere: only known fields are kept, and one that is
-- there has to have a value it may have. A wrong one is never read as "any", "on" or "off";
-- one that is not there has its default. Returns the configuration, or nil and a list of
-- { what, id, detail }.
function M.normalize(raw)
  if type(raw) ~= "table" or raw.version ~= M.VERSION then return nil, { { "version" } } end
  local bad, out = {}, M.empty()
  local function wrong(...) bad[#bad + 1] = { ... } end
  local function refuse(id, key, value)
    local kind = type(value)
    wrong("value", id, key .. ": " .. (kind == "string" and '"' .. value:sub(1, 60) .. '"' or kind == "table" and "{ }" or tostring(value)))
  end
  local function switch(from, id, key)
    if from[key] ~= nil and type(from[key]) ~= "boolean" then refuse(id, key, from[key]) end
    return flag(from[key])
  end
  local function whole(from, id, key, least, default)
    local v = from[key]
    if v == nil then return default end
    if type(v) ~= "number" or v ~= math.floor(v) or v < least or v > 2 ^ 52 then refuse(id, key, v); return default end
    return v
  end
  -- One of the values, by what is written.
  local function one_of(from, id, key, values, default)
    local v = from[key]
    if v == nil then return default end
    for _, value in ipairs(values) do if v == value then return v end end
    refuse(id, key, v)
    return default
  end
  -- An empty list may come as an object: both are the same table here.
  local function array(from, id, key, texts)
    local v = from[key]
    if v == nil then return {} end
    local count = 0
    for k in pairs(type(v) == "table" and v or { x = true }) do
      if type(k) ~= "number" then refuse(id, key, v); return {} end
      count = count + 1
    end
    if count ~= #v then refuse(id, key, v); return {} end
    for _, item in ipairs(texts and v or {}) do if type(item) ~= "string" then refuse(id, key, item); return {} end end
    return v
  end
  out.rev, out.next = whole(raw, nil, "rev", 0, 0), whole(raw, nil, "next", 1, 1)
  for _, name in ipairs(M.SWITCHES) do out[name] = switch(raw, nil, name) end
  local seen = {}
  local function items(kind, prefix, fn)
    local list = array(raw, nil, kind)
    if #list > M.LIMITS[kind] then wrong("too_many", kind, M.LIMITS[kind]); return end
    for i, item in ipairs(list) do
      local id = type(item) == "table" and item.id
      local n = type(id) == "string" and tonumber(id:match("^" .. prefix .. "([1-9]%d*)$"))
      if not n or n > 1e9 or seen[id] then wrong("id", kind, i)
      else
        seen[id] = true
        if n >= out.next then out.next = n + 1 end
        local one = { id = id, name = text(item.name, 100), rev = whole(item, id, "rev", 1, 1) }
        if not one.name then wrong("name", id) end
        fn(item, one)
        out[kind][#out[kind] + 1] = one
      end
    end
  end

  local total = 0
  items("lists", "l", function(item, one)
    one.entries, one.dedicated, one.dns = {}, {}, switch(item, one.id, "dns")
    local have = {}
    for _, e in ipairs(array(item, one.id, "entries", true)) do
      local entry, why = M.entry(tostring(e))
      if not entry then wrong("entry", one.id, tostring(e):sub(1, 120) .. " " .. why)
      elseif not have[entry] then have[entry] = true; one.entries[#one.entries + 1] = entry end
      if #one.entries > M.LIMITS.list_entries then wrong("list_large", one.id); break end
    end
    total = total + #one.entries
    table.sort(one.entries)
    for _, d in ipairs(array(item, one.id, "dedicated", true)) do
      if d == "*" then one.dedicated = { "*" }; break end
      local entry, why = M.entry(tostring(d))
      if not entry or not entry:match("^[%x.:]+/?%d*$") then wrong("dedicated", one.id, tostring(d):sub(1, 80) .. " " .. (why or "address"))
      else one.dedicated[#one.dedicated + 1] = entry end
      if #one.dedicated > 1000 then wrong("list_large", one.id); break end
    end
    if #one.entries == 0 then wrong("list_empty", one.id) end
  end)
  if total > M.LIMITS.entries then wrong("entries_many", nil, M.LIMITS.entries) end

  items("devices", "d", function(item, one)
    one.addresses, one.macs = {}, {}
    local have = {}
    for _, a in ipairs(array(item, one.id, "addresses", true)) do
      local entry = M.entry(tostring(a))
      if not entry or not entry:match("^[%x.:]+/?%d*$") then wrong("device_address", one.id, tostring(a):sub(1, 80))
      elseif not have[entry] then have[entry] = true; one.addresses[#one.addresses + 1] = entry end
    end
    for _, m in ipairs(array(item, one.id, "macs", true)) do
      local mac = tostring(m):lower():gsub("-", ":")
      if not mac:match("^%x%x:%x%x:%x%x:%x%x:%x%x:%x%x$") or tonumber(mac:sub(2, 2), 16) % 2 == 1 or mac == "00:00:00:00:00:00" then
        wrong("device_mac", one.id, tostring(m):sub(1, 40))
      elseif not have[mac] then have[mac] = true; one.macs[#one.macs + 1] = mac end
    end
    table.sort(one.addresses); table.sort(one.macs)
    if #one.addresses > M.LIMITS.addresses or #one.macs > M.LIMITS.macs then wrong("device_large", one.id) end
    if #one.addresses + #one.macs == 0 then wrong("device_empty", one.id) end
  end)

  items("profiles", "p", function(item, one)
    local args, why = require("tproxy_manager.dpi_strategies").check(type(item.args) == "string" and item.args or "")
    if not args then wrong("profile_args", one.id, why) end
    one.args = args or ""
    one.tcp, one.udp = switch(item, one.id, "tcp"), switch(item, one.id, "udp")
    if not one.tcp and not one.udp then wrong("profile_protocol", one.id) end
  end)

  local lists, devices, profiles = by_id(out.lists), by_id(out.devices), by_id(out.profiles)
  items("policies", "r", function(item, one)
    switch(item, one.id, "on")
    one.on = item.on ~= false
    one.mode = M.MODES[item.mode] and item.mode or nil
    if not one.mode then wrong("mode", one.id) end
    one.list = item.list
    if not lists[one.list] then wrong("no_list", one.id) end
    -- No device is every device, so nothing but its absence may mean that.
    if item.device ~= nil and item.device ~= "" then
      if type(item.device) ~= "string" then refuse(one.id, "device", item.device)
      elseif not devices[item.device] then wrong("no_device", one.id)
      else one.device = item.device end
    end
    one.proto = one_of(item, one.id, "proto", { "any", "tcp", "udp" }, "any")
    one.family = one_of(item, one.id, "family", { "any", 4, 6 }, "any")
    local test, comeback = switch(item, one.id, "test"), switch(item, one.id, "comeback")
    local early, unblocked = switch(item, one.id, "early"), switch(item, one.id, "unblocked")
    if one.mode == "zapret" or one.mode == "zapret_proxy" then
      one.profile = item.profile
      if not profiles[one.profile] then wrong("no_profile", one.id) end
      one.test, one.comeback = test, comeback
    elseif one.mode == "direct" then one.test = test end
    one.early, one.unblocked = one.mode ~= "proxy" and early or nil, unblocked
    if item.check ~= nil and type(item.check) ~= "table" then refuse(one.id, "check", item.check)
    elseif item.check and item.check.url ~= nil and item.check.url ~= "" then
      if item.check.marker ~= nil and type(item.check.marker) ~= "string" then refuse(one.id, "marker", item.check.marker) end
      local url = tostring(item.check.url)
      local host, port, path = url:match("^https?://([%w%.%-_]+):?(%d*)(/?[%w%-%._~/%%]*)$")
      if not host or #url > 300 or not net.name(host) or port ~= "" and (tonumber(port) < 1 or tonumber(port) > 65535) then wrong("check_url", one.id)
      else
        one.check = { url = url:gsub("^%a+", string.lower), status = whole(item.check, one.id, "status", 0, 200),
          marker = text(item.check.marker, 100) }
        if one.check.status < 100 or one.check.status > 599 then wrong("check_status", one.id) end
        -- An error page may come with the same status.
        if not one.check.marker and one.check.status ~= 204 then wrong("check_marker", one.id) end
      end
      if path and path:find("..", 1, true) then wrong("check_url", one.id) end
    end
  end)
  if #bad > 0 then return nil, bad end
  return out
end

--------------------------------------------------------------------------
-- What a list means
--------------------------------------------------------------------------

local function add_name(map, value) map[value] = true end

-- Puts everything a list refers to together. geo: { ip = function(name), site =
-- function(name, attr) } or nil, then the categories stay names. need.names: the names of
-- the categories are wanted too, for decide() and for exclusions.
-- Returns { full, domain, keyword, regexp, sites, nets, geoips, no = { full, domain, nets },
-- has_names, has_nets, has_no_names } or nil, a reason and a detail.
function M.expand(lists, id, geo, need)
  need = need or {}
  local out = { full = {}, domain = {}, keyword = {}, regexp = {}, sites = {}, geoips = {},
    nets = { [4] = {}, [6] = {} }, no = { full = {}, domain = {}, nets = { [4] = {}, [6] = {} } } }
  local path = {}
  local function site(into, name, exclude)
    local value, attr = name:match("^([^@]+)@?(.*)$")
    local found, why = geo.site(value, attr ~= "" and attr or nil)
    if not found then return nil, why, "geosite:" .. name end
    for _, item in ipairs(found) do
      if item[1] == "full" or item[1] == "domain" then add_name(into[item[1]], item[2])
      elseif exclude then return nil, "exclude_pattern", "geosite:" .. name
      else into[item[1]][#into[item[1]] + 1] = item[2] end
    end
    return true
  end
  local function walk(lid)
    if path[lid] then return nil, "cycle", lid end
    local list = lists[lid]
    if not list then return nil, "no_list", lid end
    path[lid] = true
    for _, entry in ipairs(list.entries) do
      local mark, body = entry:match("^(!?)(.*)$")
      local into = mark == "!" and out.no or out
      if mark == "!" and lid ~= id then return nil, "include_excludes", lid end
      local kind, value = body:match("^(%l+):(.*)$")
      if kind == "include" then
        local ok, why, what = walk(value)
        if not ok then return nil, why, what end
      elseif kind == "full" or kind == "domain" then add_name(into[kind], value)
      elseif kind == "keyword" or kind == "regexp" then into[kind][#into[kind] + 1] = value
      elseif kind == "geosite" then
        if mark == "" then out.sites[#out.sites + 1] = value end
        out.has_sites = true
        if mark == "!" or need.names then
          if not geo then return nil, "geo_missing", body end
          local ok, why, what = site(into, value, mark == "!")
          if not ok then return nil, why, what end
        end
      elseif kind == "geoip" then
        if mark == "" then out.geoips[#out.geoips + 1] = value end
        if mark == "!" or need.nets then
          if not geo then return nil, "geo_missing", body end
          local found, why = geo.ip(value)
          if not found then return nil, why, body end
          for _, fam in ipairs({ 4, 6 }) do
            for _, r in ipairs(found[fam]) do into.nets[fam][#into.nets[fam] + 1] = { r[1], r[2] } end
          end
        end
      else
        local r, fam = net.cidr(body)
        into.nets[fam][#into.nets[fam] + 1] = r
      end
    end
    path[lid] = nil
    return true
  end
  local ok, why, what = walk(id)
  if not ok then return nil, why, what end
  for _, one in ipairs({ out, out.no }) do
    for _, fam in ipairs({ 4, 6 }) do one.nets[fam] = net.merge(one.nets[fam]) end
  end
  out.has_nets = #out.nets[4] + #out.nets[6] + #out.geoips > 0
  out.has_names = next(out.full) ~= nil or next(out.domain) ~= nil or #out.keyword + #out.regexp + #out.sites > 0
  out.has_no_names = next(out.no.full) ~= nil or next(out.no.domain) ~= nil
  out.has_no_nets = #out.no.nets[4] + #out.no.nets[6] > 0
  return out
end

-- The entry of a set that has the name, or nil.
local function name_in(set, name)
  if set.full[name] then return "full:" .. name end
  local rest = name
  while rest do
    if set.domain[rest] then return "domain:" .. rest end
    rest = rest:match("^[^.]+%.(.*)$")
  end
  for _, word in ipairs(set.keyword or {}) do if name:find(word, 1, true) then return "keyword:" .. word end end
  return nil
end

-- Dedicated networks of a list: ranges by family, or "*".
function M.dedicated(list)
  if list.dedicated[1] == "*" then return "*" end
  local out = { [4] = {}, [6] = {} }
  for _, entry in ipairs(list.dedicated) do
    local r, fam = net.cidr(entry)
    out[fam][#out[fam] + 1] = r
  end
  out[4], out[6] = net.merge(out[4]), net.merge(out[6])
  return out
end

--------------------------------------------------------------------------
-- The decision
--------------------------------------------------------------------------

-- Policies in the order they are looked at: "proxy only" cannot be overruled.
function M.ordered(config)
  local out = {}
  for _, strict in ipairs({ true, false }) do
    for _, p in ipairs(config.policies) do
      if p.on and (p.mode == "proxy") == strict then out[#out + 1] = p end
    end
  end
  return out
end

-- Whether two rules may be about the same connection. A device told by its MAC address and
-- another one told by an IP address may be one and the same.
local function overlap(model, a, b)
  if a.proto ~= "any" and b.proto ~= "any" and a.proto ~= b.proto then return false end
  if a.family ~= "any" and b.family ~= "any" and a.family ~= b.family then return false end
  local x, y = a.device and model.devices[a.device], b.device and model.devices[b.device]
  if not x or not y or x == y then return true end
  if #x.macs > 0 and #y.addresses > 0 or #x.addresses > 0 and #y.macs > 0 then return true end
  for _, m in ipairs(x.macs) do for _, n in ipairs(y.macs) do if m == n then return true end end end
  for _, m in ipairs(x.addresses) do
    local r, fam = net.cidr(m)
    for _, n in ipairs(y.addresses) do
      local q, other = net.cidr(n)
      if fam == other and r[1] <= q[2] and q[1] <= r[2] then return true end
    end
  end
  return false
end

-- The rule before an early one that tells the same connections by names, or nil. An address
-- from an answer of the DNS is no proof of the name, so such a rule has to be asked first.
-- Two rules that both take addresses from the DNS do not hinder each other: an address given
-- for names of both belongs to neither. early(other) tells whether a rule is one of those.
function M.names_first(model, p, early)
  early = early or function(o) return o.early and model.lists[o.list].dns and not M.names_first(model, o) end
  for _, other in ipairs(model.order) do
    if other.id == p.id then return nil end
    if model.lists[other.list].has_names and overlap(model, other, p) and not early(other) then return other.id end
  end
end

-- Whether a device sent the connection.
function M.device_match(device, flow)
  if not device then return true end
  for _, mac in ipairs(device.macs) do if flow.mac == mac then return true end end
  for _, address in ipairs(device.addresses) do
    local r, fam = net.cidr(address)
    if fam == flow.family and flow.source >= r[1] and flow.source <= r[2] then return true end
  end
  return false
end

-- A profile for TCP says nothing about QUIC: such a connection takes the allowed reserve
-- or is refused.
function M.way(model, p, proto)
  if p.mode == "direct" or p.mode == "proxy" then return p.mode end
  if model.profiles[p.profile][proto] then return "zapret" end
  return p.mode == "zapret" and "refuse" or "proxy"
end

-- What a check of a rule is about. It asks by HTTP over TCP and says nothing about UDP: nil
-- when the profile gets no TCP here, "tcp" when it gets nothing else, "part" when it gets
-- both and only the way of TCP may follow from a check.
function M.checked(p, profile)
  if not profile or not profile.tcp or p.proto == "udp" then return nil end
  return profile.udp and p.proto ~= "tcp" and "part" or "tcp"
end

-- flow: { source, mac, address, family, proto, name, resolved = { [list id] = true } },
-- addresses in hex; resolved: lists whose DNS set has the address now. An early rule after
-- names takes nothing from the DNS.
-- model: { config, lists = { [id] = expanded }, devices = by id, core = true when names can
-- be told apart }. Returns { layer = "router"|"engine"|"none", action, policy, source,
-- guarded, unsure = { ids }, excluded = { ids }, way }. way: "direct", "zapret", "proxy",
-- "refuse" or "as_before", what happens while everything works.
local function decide(model, flow)
  local order = model.order or M.ordered(model.config)
  local unsure, excluded = {}, {}
  local function applies(p)
    return (p.proto == "any" or p.proto == flow.proto) and (p.family == "any" or p.family == flow.family)
      and M.device_match(p.device and model.devices[p.device], flow)
  end
  local function net_match(set)
    if net.inside(set.no.nets[flow.family], flow.address) then return nil end
    local r = net.inside(set.nets[flow.family], flow.address)
    return r and net.nft_range(r)
  end
  local function result(layer, p, source, extra)
    local out = { layer = layer, action = p.mode, policy = p.id, source = source, unsure = unsure, excluded = excluded }
    for k, v in pairs(extra or {}) do out[k] = v end
    return out
  end

  for _, p in ipairs(order) do
    if applies(p) then
      local set = model.lists[p.list]
      local source = net_match(set)
      local by_dns = p.early and flow.resolved and flow.resolved[p.list] and net.inside(set.pool[flow.family], flow.address) and not M.names_first(model, p)
      -- What its profile cannot do is left to the engine and its way to the proxy.
      if p.early and M.way(model, p, flow.proto) ~= "proxy" then
        if source then return result("router", p, source) end
        if by_dns then return result("router", p, "dns", { by_dns = true }) end
      elseif by_dns then break
      elseif source then break end
    end
  end
  if model.core == false then return { layer = "none", action = "as_before", unsure = unsure, excluded = excluded } end

  local guard
  for _, p in ipairs(order) do
    if applies(p) then
      local set = model.lists[p.list]
      local out_net = net.inside(set.no.nets[flow.family], flow.address)
      local out_name = flow.name and name_in(set.no, flow.name)
      local by_name, by_net = flow.name and name_in(set, flow.name), net_match(set)
      if flow.name and not by_name and #set.regexp > 0 then
        -- Regular expressions of Go are not evaluated here.
        if model.regexp then by_name = model.regexp(set.regexp, flow.name)
        else unsure[#unsure + 1] = p.id end
      end
      if out_name or out_net then
        -- An excluded address is not of this list, whatever the name is.
        if by_name or net.inside(set.nets[flow.family], flow.address) then excluded[#excluded + 1] = p.id end
      elseif by_name then return result("engine", p, by_name)
      elseif not flow.name and by_net and set.has_no_names then
        unsure[#unsure + 1] = p.id
        if p.mode == "proxy" then guard = guard or p.id end
      elseif by_net and p.mode == "proxy" then return result("engine", p, by_net)
      elseif by_net then
        if not guard then return result("engine", p, by_net) end
        return result("engine", p, by_net, { action = "proxy", guarded = guard })
      elseif not flow.name and set.has_names then
        unsure[#unsure + 1] = p.id
        if p.mode == "proxy" then guard = guard or p.id end
      end
    end
  end
  return { layer = "none", action = "as_before", guarded = guard, unsure = unsure, excluded = excluded }
end

function M.decide(model, flow)
  local out = decide(model, flow)
  if out.action == "as_before" then out.way = "as_before"
  elseif out.guarded then out.way = "proxy"
  else out.way = M.way(model, model.policies[out.policy], flow.proto) end
  return out
end

-- Expands the lists that the policies use.
function M.build(config, geo, need)
  local model = { config = config, lists = {}, devices = by_id(config.devices), profiles = by_id(config.profiles),
    policies = by_id(config.policies), order = M.ordered(config) }
  local lists = by_id(config.lists)
  for _, p in ipairs(model.order) do
    if p.device ~= nil and not model.devices[p.device] then return nil, { { "no_device", p.id } } end
    if not model.lists[p.list] then
      local set, why, what = M.expand(lists, p.list, geo, need)
      if not set then return nil, { { why, p.list, what } } end
      local pool = M.dedicated(lists[p.list])
      set.dedicated, set.dns = pool, lists[p.list].dns
      set.pool = pool == "*" and { [4] = {}, [6] = {} } or pool
      model.lists[p.list] = set
    end
  end
  return model
end

return M
