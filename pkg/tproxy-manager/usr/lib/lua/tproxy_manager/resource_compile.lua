-- Turns the model of resource routing into what works: a part of the TPROXY table, a table
-- of its own for the handlers and for the refusals, and an addition to the Xray config.
-- Texts only, nothing is applied here.
--
-- The router decides by addresses, at the first packet of a connection, and keeps the
-- decision in the mark of the connection. What it cannot decide goes to Xray. An address
-- that belongs to a policy of the engine enters Xray through a port of its own ("class"),
-- so the engine needs no addresses and the sniffing of the user stays as it is. Names are
-- decided by Xray, after the blocking rules of the user.

local net = require "tproxy_manager.resource_net"
local model = require "tproxy_manager.resource_model"
local json = require "tproxy_manager.json_tree"

local M = {}

M.TABLE = "tproxy_mgr_res"
M.MAX_PROFILES = 4
M.GENERATIONS = 5
M.MAX_CLASSES = 256
M.FIRST_PACKETS = 20
M.OVERLAY = "zy-tproxy-manager-resources_tail.json"
M.PREFIX = "tpm-res-"
M.KNOWN = "regexp:."

--------------------------------------------------------------------------
-- The mark
--------------------------------------------------------------------------
-- numbers: { bits = { five free bits }, own = bit, aside, gen = 0..4, queues = { [k] = n },
-- ports = { [class] = n } }. The field holds 0 for "not decided", 31 for "not for us" and
-- 1 + 6 * generation + code otherwise.
local CODE = { engine = 0, direct = 1 }     -- a profile k is k + 1

local function spread(bits, value)
  local out = 0
  for i = 1, 5 do
    if value % 2 == 1 then out = out + bits[i] end
    value = math.floor(value / 2)
  end
  return out
end
function M.field(numbers)
  local sum = 0
  for i = 1, 5 do sum = sum + numbers.bits[i] end
  return sum
end
function M.value(numbers, code, gen) return spread(numbers.bits, 1 + 6 * (gen or numbers.gen) + code) end
function M.outside(numbers) return spread(numbers.bits, 31) end
-- What a value of the mark means: "none", "outside", or the code and its generation.
function M.meaning(numbers, mark)
  local value = 0
  for i = 1, 5 do if math.floor(mark / numbers.bits[i]) % 2 == 1 then value = value + 2 ^ (i - 1) end end
  if value == 0 then return "none" end
  if value == 31 then return "outside" end
  return (value - 1) % 6, math.floor((value - 1) / 6)
end
-- In halves: the Lua of OpenWrt formats no more than 31 bits.
local function hex(n) return string.format("0x%04x%04x", math.floor(n / 65536), n % 65536) end
M.hex = hex

--------------------------------------------------------------------------
-- Names for Xray
--------------------------------------------------------------------------

-- Labels that are none of the given ones, as a regular expression without lookahead.
local function other_label(labels)
  local function rest(set)
    local empty, by, chars = set[""], {}, {}
    for text in pairs(set) do
      if text ~= "" then
        local c = text:sub(1, 1)
        if not by[c] then by[c] = {}; chars[#chars + 1] = c end
        by[c][text:sub(2)] = true
      end
    end
    table.sort(chars)
    if #chars == 0 then return empty and "[^.]+" or "[^.]*" end
    -- "-" goes last inside the brackets.
    local class = table.concat(chars):gsub("%-", "") .. (by["-"] and "-" or "")
    local ways = { "[^." .. class .. "][^.]*" }
    for _, c in ipairs(chars) do ways[#ways + 1] = c .. rest(by[c]) end
    return "(?:" .. table.concat(ways, "|") .. ")" .. (empty and "" or "?")
  end
  local set = { [""] = true }
  for _, label in ipairs(labels) do set[label] = true end
  return rest(set)
end

local function quote(name) return (name:gsub("%.", "\\.")) end

-- Everything under `name` and the name itself but the exclusions.
local function without(name, no, out)
  local tree, found = {}, false
  local function put(full, kind)
    if full == name then tree[kind] = true; found = true; return end
    if full:sub(-#name - 1) ~= "." .. name then return end
    found = true
    local node, labels = tree, {}
    for label in full:sub(1, -#name - 2):gmatch("[^.]+") do table.insert(labels, 1, label) end
    for _, label in ipairs(labels) do
      node.sub = node.sub or {}
      node.sub[label] = node.sub[label] or {}
      node = node.sub[label]
    end
    node[kind] = true
  end
  for full in pairs(no.full) do put(full, "full") end
  for full in pairs(no.domain) do put(full, "domain") end
  if not found then out[#out + 1] = "domain:" .. name; return end
  local function walk(node, suffix)
    if node.domain then return end
    if not node.full then out[#out + 1] = "full:" .. suffix end
    local labels = {}
    for label in pairs(node.sub or {}) do labels[#labels + 1] = label end
    table.sort(labels)
    out[#out + 1] = "regexp:^(?:.+\\.)?" .. (#labels > 0 and other_label(labels) or "[^.]+") .. "\\." .. quote(suffix) .. "$"
    for _, label in ipairs(labels) do walk(node.sub[label], label .. "." .. suffix) end
  end
  walk(tree, name)
end

local function excluded(no, name)
  if no.full[name] then return true end
  while name do
    if no.domain[name] then return true end
    name = name:match("^[^.]+%.(.*)$")
  end
  return false
end

-- The "domain" condition of a rule. nil and a reason when it cannot be exact.
function M.domains(set)
  local out = {}
  if set.has_no_names then
    if #set.keyword + #set.regexp > 0 then return nil, "exclude_pattern" end
    local count = 0
    for _ in pairs(set.no.full) do count = count + 1 end
    for _ in pairs(set.no.domain) do count = count + 1 end
    if count > 500 then return nil, "exclude_many" end
  else
    for _, name in ipairs(set.sites) do out[#out + 1] = "geosite:" .. name end
    for _, word in ipairs(set.keyword) do out[#out + 1] = "keyword:" .. word end
    for _, text in ipairs(set.regexp) do out[#out + 1] = "regexp:" .. text end
  end
  local names = {}
  for name in pairs(set.full) do if not excluded(set.no, name) then names[#names + 1] = name end end
  table.sort(names)
  for _, name in ipairs(names) do out[#out + 1] = "full:" .. name end
  names = {}
  for name in pairs(set.domain) do if not set.has_no_names or not excluded({ full = {}, domain = set.no.domain }, name) then names[#names + 1] = name end end
  table.sort(names)
  for _, name in ipairs(names) do without(name, set.no, out) end
  return out
end

--------------------------------------------------------------------------
-- The plan
--------------------------------------------------------------------------

-- env: { config, geo = { ip, site }, engine, tproxy = { ifaces, ipv6, port_tcp, port_udp,
-- mode, ports = bool, bypass = nets, src_mode, src_only, src_bypass }, core = JSON tree of
-- the Xray config without our addition, pools = networks of addresses that a DNS gives out
-- instead of the real ones, offload = bool, answers = false when the answers of the DNS of
-- the router cannot be read }.
-- Returns the plan and warnings, or nil and errors: lists of { code, id, detail }.
function M.plan(env)
  local bad, warn = {}, {}
  local function wrong(...) bad[#bad + 1] = { ... } end
  local function note(...) warn[#warn + 1] = { ... } end
  local config = env.config
  local need_names = false
  local built, why = model.build(config, env.geo, { nets = true })
  if not built then return nil, why end
  -- Exclusions of names are exact only when the categories are opened.
  for id, set in pairs(built.lists) do if (set.has_no_names or set.dns) and #set.sites > 0 then need_names = id end end
  if need_names then
    local again
    again, why = model.build(config, env.geo, { nets = true, names = true })
    if not again then return nil, why end
    for id, set in pairs(again.lists) do if set.has_no_names or set.dns then built.lists[id] = set end end
  end

  local xray = env.engine == "xray"
  local plan = { model = built, policies = {}, pool = {}, classes = {}, sets = {} }
  local pool_of, strict_names, before_early, by_dns = {}, {}, {}, {}
  for _, p in ipairs(built.order) do
    local set = built.lists[p.list]
    local one = { p = p, set = set, names = set.has_names, nets = {} }
    for _, fam in ipairs({ 4, 6 }) do
      one.nets[fam] = (p.family == "any" or p.family == fam) and net.subtract(set.nets[fam], set.no.nets[fam]) or {}
    end
    one.has_nets = #one.nets[4] + #one.nets[6] > 0
    if set.has_no_names and set.has_nets or set.has_no_nets and set.has_names then wrong("mixed_excludes", p.id, p.list) end
    if one.names then
      local domains, reason = M.domains(set)
      if not domains then wrong(reason, p.id, p.list)
      elseif #domains == 0 then one.names = false
      else one.domains = domains end
    end
    if not one.names and not one.has_nets and not p.early then wrong("nothing_left", p.id, p.list) end
    if p.profile then
      one.profile = built.profiles[p.profile]
      if not pool_of[p.profile] then
        plan.pool[#plan.pool + 1] = one.profile
        pool_of[p.profile] = #plan.pool
      end
      one.slot = pool_of[p.profile]
      for _, proto in ipairs({ "tcp", "udp" }) do
        if (p.proto == "any" or p.proto == proto) and not one.profile[proto] then
          if p.proto == proto then wrong("profile_other_protocol", p.id, proto) else note("no_" .. proto, p.id, p.mode) end
        end
      end
    end

    local strict = p.mode == "proxy"
    if not xray and (strict or p.mode == "zapret_proxy" or not p.early or one.names) then
      wrong("engine_cannot", p.id, strict and "proxy" or p.mode == "zapret_proxy" and "reserve" or one.names and "names" or "engine_level")
    end
    -- An interception that skips a protected address would let it out directly.
    local fams = p.family == "any" and { 4, 6 } or { p.family }
    for _, fam in ipairs(fams) do
      if fam == 6 and not env.tproxy.ipv6 then
        if strict and p.family == "any" then wrong("strict_ipv6", p.id) elseif p.family == 6 then wrong("unreachable_ipv6", p.id) end
      end
      local hit = net.intersect(one.nets[fam], env.tproxy.bypass[fam])
      if #hit > 0 then
        if strict then wrong("strict_bypass", p.id, net.nft_range(hit[1]))
        elseif #net.subtract(one.nets[fam], env.tproxy.bypass[fam]) == 0 and not one.names then wrong("unreachable", p.id, net.nft_range(hit[1]))
        else note("bypass", p.id, net.nft_range(hit[1])) end
      end
    end
    if strict and p.family ~= "any" then note("other_family", p.id, p.family == 4 and 6 or 4) end
    if strict and (env.tproxy.ports or env.tproxy.mode == "only") then note("strict_ports", p.id) end
    if strict and env.tproxy.src_mode ~= "off" then note("strict_sources", p.id) end

    if p.early then
      if env.offload then wrong("offload", p.id) end
      -- One answer of a DNS does not make an address the resource's own.
      if set.dns then
        if #set.pool[4] + #set.pool[6] == 0 then wrong("dns_pool", p.id, p.list) end
        if set.has_no_names then wrong("dns_excludes", p.id, p.list) end
        if not next(set.full) and not next(set.domain) then wrong("dns_names", p.id, p.list)
        elseif #set.keyword + #set.regexp > 0 then note("dns_patterns", p.id, p.list) end
      end
      if not one.has_nets and not set.dns then wrong("early_addresses", p.id, p.list) end
      for _, fam in ipairs({ 4, 6 }) do
        if set.dedicated ~= "*" then
          local rest = net.subtract(one.nets[fam], set.dedicated[fam])
          if #rest > 0 then wrong("early_dedicated", p.id, net.nft_range(rest[1])) end
        end
        local fake = env.pools and net.intersect(one.nets[fam], env.pools[fam]) or {}
        if #fake > 0 then wrong("early_fakeip", p.id, net.nft_range(fake[1])) end
      end
      -- What the user confirms is about the networks they wrote themselves.
      if #before_early > 0 and one.has_nets then
        local names = false
        for _, other in ipairs(before_early) do
          if other.p.mode == "proxy" and not p.unblocked then wrong("early_strict_names", p.id, other.p.id) end
          names = other.p.id
        end
        note("early_before_names", p.id, names)
      end
      -- An address from the DNS says nothing of the name a connection is made with. When an
      -- earlier rule or a ban of the user goes by names, only the engine keeps their order.
      if set.dns then
        local first = model.names_first(built, p, function(other) return by_dns[other.id] end)
        local ban = not first and xray and env.core and M.unseen_ban(env, one)
        one.dns = not first and not ban
        by_dns[p.id] = one.dns
        if first then note("dns_after_names", p.id, first) elseif ban then note("dns_after_bans", p.id, ban) end
        if one.dns and env.answers == false then wrong("dns_unsupported", p.id) end
      end
    elseif one.names then before_early[#before_early + 1] = one end
    if one.names and strict then strict_names[#strict_names + 1] = one end
    if p.mode ~= "proxy" then note("direct_shows_address", p.id) end
    plan.policies[#plan.policies + 1] = one
    plan.policies[p.id] = one
  end
  if #plan.pool > M.MAX_PROFILES then wrong("too_many_profiles", nil, M.MAX_PROFILES) end
  for _, one in ipairs(plan.policies) do if one.p.mode == "proxy" then plan.strict = true end end
  plan.strict_names = strict_names

  -- Classes: whose device, which family, which address. Only what the names need is told
  -- apart.
  local macs, by_family = {}, false
  for _, one in ipairs(plan.policies) do
    if one.names then
      by_family = by_family or one.p.family ~= "any"
      local device = one.p.device and built.devices[one.p.device]
      for _, mac in ipairs(device and device.macs or {}) do
        macs[mac] = macs[mac] or {}
        macs[mac][device.id] = true
      end
    end
  end
  local sigs, sig_list = {}, {}
  for mac, ids in pairs(macs) do
    local list = {}
    for id in pairs(ids) do list[#list + 1] = id end
    table.sort(list)
    local key = table.concat(list, "+")
    if not sigs[key] then sigs[key] = { key = key, ids = ids, macs = {} }; sig_list[#sig_list + 1] = sigs[key] end
    table.insert(sigs[key].macs, mac)
  end
  table.sort(sig_list, function(a, b) return a.key < b.key end)
  for _, sig in ipairs(sig_list) do table.sort(sig.macs) end
  plan.sigs, plan.by_family = sig_list, by_family
  local function class(sig, fam, one)
    local key = (one and one.p.id or "any") .. (fam and "." .. fam or "") .. (sig and "." .. sig.key or "")
    if key == "any" then return nil end
    if not plan.classes[key] then
      local c = { key = key, sig = sig, fam = fam, one = one }
      plan.classes[key] = c
      plan.classes[#plan.classes + 1] = c
    end
    return plan.classes[key]
  end
  plan.class = function(sig, fam, one) return plan.classes[(one and one.p.id or "any") .. (by_family and fam == 6 and ".6" or "") .. (sig and "." .. sig.key or "")] end
  for _, one in ipairs(plan.policies) do
    one.classed = xray and (one.has_nets or one.dns) and (not one.p.early or one.p.mode == "zapret_proxy") or false
  end
  for _, one in ipairs(plan.policies) do
    if one.classed then
      for _, fam in ipairs(by_family and { false, 6 } or { false }) do
        class(nil, fam, one)
        for _, sig in ipairs(sig_list) do class(sig, fam, one) end
      end
    end
  end
  if xray then
    if by_family then class(nil, 6) end
    for _, sig in ipairs(sig_list) do class(sig, false); if by_family then class(sig, 6) end end
  end
  if #plan.classes > M.MAX_CLASSES then wrong("too_many_classes", nil, #plan.classes) end

  if xray and #plan.policies > 0 then
    local core = false
    for _, one in ipairs(plan.policies) do if one.names or one.classed then core = true end end
    -- Xray tells the names of resources only in its more detailed log.
    plan.named = config.stats and config.names or false
    core = core or plan.named
    if core then
      if not env.core then wrong("core_config") else M.read_core(env, plan, wrong, note) end
    end
    plan.needs_core = core
    -- The reserve is checked through a port for the router alone.
    plan.probe = core and #plan.pool > 0
  end
  if #bad > 0 then return nil, bad, warn end
  return plan, warn
end

--------------------------------------------------------------------------
-- The Xray config of the user
--------------------------------------------------------------------------

local banned_name
local NOT_A_PROXY = { freedom = true, blackhole = true, dns = true, loopback = true }

local function in_port(node, port)
  for _, part in ipairs(json.words(node)) do
    local from, to = part:match("^(%d+)%-?(%d*)$")
    if from and port >= tonumber(from) and port <= (tonumber(to) or tonumber(from)) then return true end
  end
  return false
end

-- Whether a condition of a ban has a name in common with a list. What cannot be compared
-- (a regular expression) is left to the confirmation of the user.
function banned_name(set, item, geo)
  local kind, value = item:match("^(%a+):(.*)$")
  if not kind then kind, value = "keyword", item end
  value = value:lower()
  local function under(name, map)
    while name do
      if map[name] then return true end
      name = name:match("^[^.]+%.(.+)$")
    end
    return false
  end
  local function hits(full, domain)
    for _, map in ipairs({ set.full, set.domain }) do for name in pairs(map) do if full[name] or under(name, domain) then return true end end end
    for _, map in ipairs({ full, domain }) do for name in pairs(map) do if under(name, set.domain) then return true end end end
    return false
  end
  if kind == "full" then return hits({ [value] = true }, {}) end
  if kind == "domain" then return hits({}, { [value] = true }) end
  if kind == "keyword" then
    for _, map in ipairs({ set.full, set.domain }) do for name in pairs(map) do if name:find(value, 1, true) then return true end end end
    -- Anything may be under a whole domain.
    return false
  end
  if kind == "geosite" and geo then
    local name, attr = value:match("^([^@]+)@?(.*)$")
    local found = geo.site(name, attr ~= "" and attr or nil)
    if not found then return true end
    local full, domain = {}, {}
    for _, e in ipairs(found) do
      if e[1] == "full" then full[e[2]] = true elseif e[1] == "domain" then domain[e[2]] = true end
    end
    return hits(full, domain)
  end
  return false
end

-- The input of TPROXY for a protocol.
local function input(env, proto)
  for _, inbound in ipairs(json.get(env.core, "inbounds") or {}) do
    local protocol = json.text(json.get(inbound, "protocol"))
    local networks = {}
    for _, n in ipairs(json.words(json.get(inbound, "settings", "network") or json.get(inbound, "settings", "allowedNetwork"))) do networks[n] = true end
    if not next(networks) then networks.tcp = true end
    if (protocol == "dokodemo-door" or protocol == "tunnel") and networks[proto] and in_port(json.get(inbound, "port"), env.tproxy["port_" .. proto])
      and json.text(json.get(inbound, "settings", "followRedirect")) == "true" then return inbound end
  end
end

-- A ban of the user that an address cannot answer for: by a name, a protocol, a port. A ban
-- by addresses alone can be compared with the dedicated networks, and is. Returns what the
-- ban is about, or nil.
function M.unseen_ban(env, one)
  local tags, out = {}, {}
  for _, proto in ipairs({ "tcp", "udp" }) do
    local inbound = (one.p.proto == "any" or one.p.proto == proto) and input(env, proto)
    if inbound then tags[json.text(json.get(inbound, "tag")) or ""] = true end
  end
  for _, o in ipairs(json.get(env.core, "outbounds") or {}) do out[json.text(json.get(o, "tag")) or ""] = json.text(json.get(o, "protocol")) end
  for i, rule in ipairs(json.get(env.core, "routing", "rules") or {}) do
    local from = json.words(json.get(rule, "inboundTag"))
    local ours = #from == 0
    for _, tag in ipairs(from) do ours = ours or tags[tag] or false end
    if ours and out[json.text(json.get(rule, "outboundTag")) or ""] == "blackhole" then
      local ip, apart = json.words(json.get(rule, "ip")), true
      for _, item in ipairs(ip) do
        local r, fam = net.cidr(item)
        local nets = r and { [fam] = { r } } or env.geo and item:match("^geoip:[%w%-_]+$") and env.geo.ip(item:sub(7)) or nil
        for _, f in ipairs({ 4, 6 }) do apart = apart and nets ~= nil and #net.intersect(one.set.pool[f], nets and nets[f] or {}) == 0 end
      end
      if #ip == 0 or not apart then
        local about = json.words(json.get(rule, "domain") or json.get(rule, "domains"))[1] or ip[1]
        for _, key in ipairs({ "protocol", "port", "network", "source" }) do about = about or json.words(json.get(rule, key))[1] and key .. " " .. json.words(json.get(rule, key))[1] end
        return about or tostring(i)
      end
    end
  end
end

function M.read_core(env, plan, wrong, note)
  local core = { tags = {}, inbounds = {}, rules = {}, ways = {} }
  plan.core = core
  for _, proto in ipairs({ "tcp", "udp" }) do
    core.inbounds[proto] = input(env, proto)
    local inbound = core.inbounds[proto]
    local tag = inbound and json.text(json.get(inbound, "tag"))
    if not inbound then wrong("core_inbound", nil, proto)
    elseif not tag or tag == "" then wrong("core_inbound_tag", nil, proto)
    else
      core.tags[tag] = true
      local sniff = json.text(json.get(inbound, "sniffing", "enabled")) == "true"
      local kinds = {}
      for _, k in ipairs(json.words(json.get(inbound, "sniffing", "destOverride"))) do kinds[k] = true end
      if proto == "tcp" and not (sniff and kinds.tls and kinds.http) or proto == "udp" and not (sniff and kinds.quic) then
        for _, one in ipairs(plan.policies) do
          if one.names and (one.p.proto == "any" or one.p.proto == proto) then
            -- Names cannot be told apart: what is protected would go on as unknown, the rest would not match at all.
            wrong("core_sniffing", one.p.id, proto)
          end
        end
      end
    end
  end

  local protocols, first = {}, nil
  for _, outbound in ipairs(json.get(env.core, "outbounds") or {}) do
    local tag = json.text(json.get(outbound, "tag")) or ""
    first = first or tag
    protocols[tag] = json.text(json.get(outbound, "protocol"))
    if tag:sub(1, #M.PREFIX) == M.PREFIX then wrong("core_tag_taken", nil, tag) end
  end
  core.default = first
  if first == "" or not first then if #plan.strict_names > 0 then wrong("core_default") end end
  local needs_proxy, reserve = plan.strict, false
  for _, one in ipairs(plan.policies) do if one.p.mode == "zapret_proxy" then needs_proxy, reserve = true, true end end
  if needs_proxy and (not protocols.proxy or NOT_A_PROXY[protocols.proxy]) then wrong("core_no_proxy", nil, protocols.proxy or "") end
  if reserve then
    core.api = json.text(json.get(env.core, "api", "listen"))
    if not core.api then wrong("core_api") end
  end

  -- Where the policies go: after the last rule that blocks, and nothing may be allowed
  -- before it.
  local routing = json.get(env.core, "routing")
  local rules = json.get(routing, "rules") or {}
  local allowed, last = nil, 0
  for i, rule in ipairs(rules) do
    local tags = json.words(json.get(rule, "inboundTag"))
    local ours = #tags == 0
    for _, tag in ipairs(tags) do ours = ours or core.tags[tag] or false end
    local out = json.text(json.get(rule, "outboundTag"))
    local ban = out ~= nil and protocols[out] == "blackhole"
    core.rules[i] = { rule = rule, ours = ours, ban = ban, all = #tags == 0 }
    if ours then
      if ban then
        last = i
        if allowed then wrong("core_block_order", nil, allowed .. " " .. i); break end
        core.bans = true
      else allowed = allowed or i end
    end
  end
  core.after = last
  for _, one in ipairs(plan.policies) do
    if one.p.early and (one.has_nets or one.dns) and core.bans and not one.p.unblocked then wrong("early_bans", one.p.id) end
    if one.p.early then
      for i = 1, last do
        for _, item in ipairs(json.words(json.get(core.rules[i].rule, "ip"))) do
          local r, fam = net.cidr(item)
          if r and #net.intersect(one.nets[fam], { r }) > 0 then wrong("early_banned", one.p.id, item) end
        end
        -- Such a list asks for what the user has banned.
        local rule = core.rules[i]
        for _, item in ipairs(one.set.dns and rule.ban and json.words(json.get(rule.rule, "domain") or json.get(rule.rule, "domains")) or {}) do
          if banned_name(one.set, item, env.geo) then wrong("early_banned", one.p.id, item) end
        end
      end
    end
  end
  core.strategy = json.text(json.get(routing, "domainStrategy")) or "AsIs"
  if #plan.strict_names > 0 and core.strategy:lower() == "ipifnonmatch" then wrong("core_strategy", plan.strict_names[1].p.id) end
  if #plan.strict_names > 0 then note("unknown_names", plan.strict_names[1].p.id) end
end

--------------------------------------------------------------------------
-- The addition to the Xray config
--------------------------------------------------------------------------

function M.outbound(one) return M.PREFIX .. one.p.id .. "." end
-- UDP has one of its own where a check of TCP may move TCP alone.
function M.balancer(one, proto)
  return M.PREFIX .. one.p.id .. (proto == "udp" and model.checked(one.p, one.profile) == "part" and "-udp" or "")
end
function M.inbound(class, proto) return M.PREFIX .. "in-" .. class.key .. "-" .. proto end

function M.overlay(env, plan, numbers)
  local core = plan.core
  if not plan.needs_core then return nil end
  local routing = json.copy(json.get(env.core, "routing") or json.node({ rules = { list = true } }))
  local root = { kind = "object", keys = {}, map = {} }

  -- The ports of the classes are copies of the port of the user.
  local inbounds = { list = true }
  for _, class in ipairs(plan.classes) do
    for _, proto in ipairs({ "tcp", "udp" }) do
      local copy = json.copy(core.inbounds[proto])
      json.set(copy, "tag", M.inbound(class, proto))
      json.set(copy, "port", numbers.ports[class.key])
      local settings = json.get(copy, "settings")
      json.drop(settings, "allowedNetwork")
      json.set(settings, "network", proto)
      -- The address is what the decision was made by, so it is what is connected to.
      if class.one and (class.one.p.mode == "direct" or class.one.p.mode == "zapret") and json.get(copy, "sniffing") then
        json.set(json.get(copy, "sniffing"), "routeOnly", true)
      end
      inbounds[#inbounds + 1] = copy
    end
  end
  if plan.probe then
    inbounds[#inbounds + 1] = { tag = M.PREFIX .. "probe", listen = "127.0.0.1", port = numbers.ports.probe, protocol = "socks", settings = { auth = "noauth", udp = false } }
  end
  json.set(root, "inbounds", inbounds)

  local outbounds, balancers = { list = true }, json.get(routing, "balancers") or json.node({ list = true })
  local block = false
  for _, one in ipairs(plan.policies) do
    if one.p.mode ~= "proxy" and (one.names or one.classed) then
      local code = one.p.mode == "direct" and CODE.direct or one.slot + 1
      outbounds[#outbounds + 1] = { tag = M.outbound(one), protocol = "freedom", settings = { domainStrategy = "AsIs" },
        streamSettings = { sockopt = { mark = M.value(numbers, code, 0) + (one.slot and numbers.aside or 0) } } }
      if one.p.mode == "zapret_proxy" then
        balancers[#balancers + 1] = json.node({ tag = M.balancer(one), selector = { M.outbound(one) } })
        if M.balancer(one, "udp") ~= M.balancer(one) then balancers[#balancers + 1] = json.node({ tag = M.balancer(one, "udp"), selector = { M.outbound(one) } }) end
      end
      if one.p.mode == "zapret" and not (one.profile.tcp and one.profile.udp) then block = true end
    end
  end
  if block then outbounds[#outbounds + 1] = { tag = M.PREFIX .. "refuse", protocol = "blackhole" } end
  json.set(root, "outbounds", outbounds)
  if #balancers > 0 then json.set(routing, "balancers", balancers) end

  if core.api then
    local api, have = json.copy(json.get(env.core, "api")), {}
    local services = json.get(api, "services") or json.node({ list = true })
    for _, name in ipairs(json.words(services)) do have[name] = true end
    if not have.RoutingService then services[#services + 1] = json.str("RoutingService") end
    json.set(api, "services", services)
    json.set(root, "api", api)
  end

  if plan.named then
    local log = json.copy(json.get(env.core, "log") or json.node({}))
    if json.text(json.get(log, "loglevel")) ~= "debug" then json.set(log, "loglevel", "info") end
    json.set(root, "log", log)
  end

  -- Rules.
  local rules = { list = true }
  local base = {}
  for tag in pairs(core.tags) do base[#base + 1] = tag end
  table.sort(base)
  local function tags_of(test)
    local out = {}
    if test(nil) then for _, tag in ipairs(base) do out[#out + 1] = tag end end
    for _, class in ipairs(plan.classes) do
      if test(class) then out[#out + 1] = M.inbound(class, "tcp"); out[#out + 1] = M.inbound(class, "udp") end
    end
    return out
  end
  -- The list of ports in a rule may be long and be repeated in many rules: kept as text.
  local texts = {}
  local function packed(list)
    local out = {}
    for i, tag in ipairs(list) do out[i] = json.str(tag).text end
    local text = "[" .. table.concat(out, ",") .. "]"
    texts[text] = texts[text] or { kind = "raw", text = text }
    return texts[text]
  end
  local all = packed(tags_of(function() return true end))
  for i, one in ipairs(plan.policies) do one.at = i end
  -- The connections a policy is about, as conditions of rules: any of them. "left" leaves
  -- out the ports of the policies before it: their connections are decided by then.
  local function scope(one, only, left)
    local p, out = one.p, {}
    local function family(class)
      if p.family == "any" then return true end
      return (class and class.fam or false) == (p.family == 6 and 6 or false)
    end
    local function add(test, source)
      local tags = tags_of(function(class) return family(class) and (not only or class and class.one == only) and not (left and class and class.one and class.one.at < one.at) and test(class) end)
      if #tags > 0 then out[#out + 1] = { inboundTag = packed(tags), source = source } end
    end
    local device = p.device and plan.model.devices[p.device]
    if not device then add(function() return true end)
    else
      if #device.macs > 0 then add(function(class) return class ~= nil and class.sig ~= nil and class.sig.ids[device.id] == true end) end
      if #device.addresses > 0 then add(function() return true end, device.addresses) end
    end
    return out
  end
  local count = {}
  local function emit(one, conditions, extra)
    local p = one.p
    for _, proto in ipairs(p.profile and { "tcp", "udp" } or { "both" }) do
      if p.proto == "any" or proto == "both" or p.proto == proto then
        local way = p.profile and model.way(plan.model, p, proto) or p.mode
        for _, c in ipairs(conditions) do
          count[p.id] = (count[p.id] or 0) + 1
          local rule = { type = "field", ruleTag = M.PREFIX .. p.id .. "-" .. count[p.id], inboundTag = c.inboundTag, source = c.source,
            network = proto ~= "both" and proto or p.proto ~= "any" and p.proto or "tcp,udp" }
          for k, v in pairs(extra or {}) do rule[k] = v end
          if way == "proxy" then rule.outboundTag = "proxy"
          elseif way == "refuse" then rule.outboundTag = M.PREFIX .. "refuse"
          elseif p.mode == "zapret_proxy" then rule.balancerTag = M.balancer(one, proto)
          else rule.outboundTag = M.outbound(one) end
          rules[#rules + 1] = rule
        end
      end
    end
  end
  local function guards(only)
    -- Policies for the same connections need one rule.
    local seen = {}
    for _, one in ipairs(plan.strict_names) do
      for _, c in ipairs(scope(one, only)) do
        local network = one.p.proto == "any" and "tcp,udp" or one.p.proto
        local key = network .. " " .. table.concat(c.source or {}, ",") .. " " .. c.inboundTag.text
        if not seen[key] then
          seen[key], count.guard = true, (count.guard or 0) + 1
          rules[#rules + 1] = { type = "field", ruleTag = M.PREFIX .. "unknown-" .. count.guard, inboundTag = c.inboundTag, source = c.source,
            network = network, outboundTag = "proxy" }
        end
      end
    end
  end
  -- A rule of the user, for the copies of the port as well.
  local function widened(entry, only_ours)
    local copy = json.copy(entry.rule)
    if entry.ours and (not entry.all or only_ours) then
      local tags, have = { list = true }, {}
      for _, tag in ipairs(entry.all and base or json.words(json.get(entry.rule, "inboundTag"))) do
        if not only_ours or core.tags[tag] then tags[#tags + 1] = tag end
        for _, proto in ipairs({ "tcp", "udp" }) do
          if tag == json.text(json.get(core.inbounds[proto], "tag")) and not have[proto] then
            have[proto] = true
            for _, class in ipairs(plan.classes) do tags[#tags + 1] = M.inbound(class, proto) end
          end
        end
      end
      json.set(copy, "inboundTag", packed(tags))
    end
    return copy
  end

  if plan.probe then rules[1] = { type = "field", ruleTag = M.PREFIX .. "probe", inboundTag = { M.PREFIX .. "probe" }, outboundTag = "proxy" } end
  for i = 1, core.after do rules[#rules + 1] = widened(core.rules[i]) end
  for _, one in ipairs(plan.policies) do
    if one.names then emit(one, scope(one, nil, true), { domain = one.domains }) end
    if one.classed then
      local tags = packed(tags_of(function(class) return class ~= nil and class.one == one end))
      if one.p.mode ~= "proxy" and #plan.strict_names > 0 then
        emit(one, { { inboundTag = tags } }, { domain = { M.KNOWN } })
        guards(one)
      end
      emit(one, { { inboundTag = tags } })
    end
  end
  if #plan.strict_names > 0 then
    -- A name that is not told may be a protected one. Rules of the user first serve the
    -- connections that told theirs, then the protected scope goes to the proxy, then the
    -- rest is served as before.
    for i = core.after + 1, #core.rules do
      local entry = core.rules[i]
      if entry.ours then
        local copy = widened(entry, true)
        if not json.get(copy, "domain") and not json.get(copy, "domains") then json.set(copy, "domain", { M.KNOWN }) end
        json.drop(copy, "ruleTag")
        rules[#rules + 1] = copy
      end
    end
    rules[#rules + 1] = { type = "field", ruleTag = M.PREFIX .. "known", inboundTag = all, domain = { M.KNOWN }, outboundTag = core.default }
    guards()
  end
  for i = core.after + 1, #core.rules do rules[#rules + 1] = widened(core.rules[i]) end
  json.set(routing, "rules", rules)
  json.set(root, "routing", routing)
  return json.write(root) .. "\n"
end

--------------------------------------------------------------------------
-- The rules of the router
--------------------------------------------------------------------------

local function name_of(id, fam) return "res_" .. id .. "_" .. fam end

-- What tproxy-manager.sh puts into its table: a line is "<where><family><text>", where "h"
-- goes to the head of the chain and "-" beside it, family "6" is left out without IPv6.
-- @TCP@, @UDP@ are the marks of TPROXY. state: { [policy] = "reserve" }, what is switched.
function M.fragment(plan, numbers, state)
  local out = {}
  local field = hex(M.field(numbers))
  local function add(text, fam) out[#out + 1] = "-" .. (fam == 6 and "6" or "-") .. text end
  local function mark(value) return "ct mark set ct mark & " .. hex(0xffffffff - M.field(numbers)) .. " | " .. hex(value) end
  local function values(code)
    local v = {}
    for gen = 0, M.GENERATIONS - 1 do v[#v + 1] = hex(M.value(numbers, code, gen)) end
    return "{ " .. table.concat(v, ", ") .. " }"
  end
  local function set(name, fam, ranges)
    local items = {}
    for _, r in ipairs(ranges) do items[#items + 1] = net.nft_range(r) end
    add("  set " .. name .. " { type " .. (fam == 4 and "ipv4_addr" or "ipv6_addr") .. "; flags interval;", fam)
    if #items > 0 then
      add("    elements = {", fam)
      for i = 1, #items, 8 do add("      " .. table.concat(items, ", ", i, math.min(i + 7, #items)) .. (i + 8 <= #items and "," or ""), fam) end
      add("    }", fam)
    end
    add("  }", fam)
  end

  out[#out + 1] = "h-ct state new ct mark & " .. field .. " == 0 " .. mark(M.outside(numbers))
  local done = {}
  for _, one in ipairs(plan.policies) do
    local list, p = one.set, one.p
    for _, fam in ipairs({ 4, 6 }) do
      local nets = net.subtract(list.nets[fam], list.no.nets[fam])
      if #nets > 0 and not done[p.list .. fam] then set(name_of(p.list, fam), fam, nets); done[p.list .. fam] = true end
      if one.dns and not done[p.list .. fam .. "dns"] then
        done[p.list .. fam .. "dns"] = true
        set(name_of(p.list, "pool" .. fam), fam, list.pool[fam])
        -- Filled by resource-names, each address with the time its answer is valid for.
        add("  set " .. name_of(p.list, "dns" .. fam) .. " { type " .. (fam == 4 and "ipv4_addr" or "ipv6_addr") .. "; size 4096; flags timeout; timeout 1s; }", fam)
      end
    end
    local device = p.device and plan.model.devices[p.device]
    if device and not done[p.device] then
      done[p.device] = true
      local by = { [4] = {}, [6] = {} }
      for _, address in ipairs(device.addresses) do local r, fam = net.cidr(address); by[fam][#by[fam] + 1] = r end
      for _, fam in ipairs({ 4, 6 }) do if #by[fam] > 0 then set(name_of(p.device, fam), fam, net.merge(by[fam])) end end
      if #device.macs > 0 then add("  set " .. name_of(p.device, "mac") .. " { type ether_addr; elements = { " .. table.concat(device.macs, ", ") .. " }; }") end
    end
  end

  -- The conditions of a policy: any of them.
  local function conditions(one, fam)
    local p, froms, tos = one.p, {}, {}
    if p.family ~= "any" and p.family ~= fam then return {} end
    local ip = fam == 4 and "ip" or "ip6"
    local device = p.device and plan.model.devices[p.device]
    if not device then froms[1] = ""
    else
      if #device.macs > 0 then froms[1] = "ether saddr @" .. name_of(p.device, "mac") .. " " end
      for _, address in ipairs(device.addresses) do
        if select(2, net.cidr(address)) == fam then froms[#froms + 1] = ip .. " saddr @" .. name_of(p.device, fam) .. " "; break end
      end
    end
    if #one.nets[fam] > 0 then tos[1] = ip .. " daddr @" .. name_of(p.list, fam) .. " " end
    if one.dns then
      tos[#tos + 1] = ip .. " daddr @" .. name_of(p.list, "pool" .. fam) .. " " .. ip .. " daddr @" .. name_of(p.list, "dns" .. fam) .. " "
    end
    local out_ = {}
    for _, from in ipairs(froms) do
      for _, to in ipairs(tos) do out_[#out_ + 1] = (p.proto ~= "any" and "meta l4proto " .. p.proto .. " " or "") .. from .. to end
    end
    return out_
  end

  -- To a port of a class. A class of a device or of IPv6 comes first.
  local function into(one, fam)
    local lines = {}
    local function to(class, from)
      local port = numbers.ports[class.key]
      for _, proto in ipairs({ "tcp", "udp" }) do
        lines[#lines + 1] = from .. "meta l4proto " .. proto .. " meta mark set @" .. proto:upper() .. "@ tproxy " ..
          (fam == 4 and "ip to 127.0.0.1:" or "ip6 to :") .. port .. " accept"
      end
    end
    local ip = "meta nfproto ipv" .. fam .. " "
    for _, sig in ipairs(plan.sigs) do
      local class = plan.class(sig, fam, one)
      if class then to(class, ip .. "ether saddr { " .. table.concat(sig.macs, ", ") .. " } ") end
    end
    local class = plan.class(nil, fam, one)
    if class then to(class, ip) end
    return lines
  end

  for _, one in ipairs(plan.policies) do
    local p = one.p
    if one.classed then
      add("  chain res_to_" .. p.id .. " {")
      for _, fam in ipairs({ 4, 6 }) do for _, line in ipairs(into(one, fam)) do add("    " .. line, fam) end end
      -- Nobody listens while Xray restarts. The mark alone would bring the connection to
      -- the web server of the router; without an answer the client asks again.
      add("    meta l4proto { tcp, udp } ct state new drop")
      add("  }")
    end
  end
  add("  chain res_engine {")
  add("    " .. mark(M.value(numbers, CODE.engine)))
  for _, one in ipairs(plan.policies) do
    if one.has_nets or one.dns then
      for _, fam in ipairs({ 4, 6 }) do
        for _, c in ipairs(conditions(one, fam)) do add("    " .. c .. (one.classed and "goto res_to_" .. one.p.id or "return"), fam) end
      end
    end
  end
  for _, fam in ipairs({ 4, 6 }) do for _, line in ipairs(into(nil, fam)) do add("    " .. line, fam) end end
  add("  }")

  for _, one in ipairs(plan.policies) do
    if one.p.early then
      add("  chain res_do_" .. one.p.id .. " {")
      for _, line in ipairs(M.early_body(plan, numbers, one, (state or {})[one.p.id])) do add("    " .. line) end
      add("  }")
    end
  end
  add("  chain resources {")
  local mine = { hex(M.value(numbers, CODE.direct)) .. " : accept" }
  for k = 1, #plan.pool do mine[#mine + 1] = hex(M.value(numbers, k + 1)) .. " : accept" end
  add("    ct mark & " .. field .. " vmap { " .. table.concat(mine, ", ") .. " }")
  add("    ct mark & " .. field .. " " .. values(CODE.engine) .. " goto res_engine")
  -- Opened before there were any decisions: it is the engine's.
  add("    ct state != new ct mark & " .. field .. " == 0 goto res_engine")
  for _, one in ipairs(plan.policies) do
    if one.has_nets or one.dns then
      for _, fam in ipairs({ 4, 6 }) do
        for _, c in ipairs(conditions(one, fam)) do add("    " .. c .. "goto " .. (one.p.early and "res_do_" .. one.p.id or "res_engine"), fam) end
      end
    end
  end
  add("    goto res_engine")
  add("  }")
  return table.concat(out, "\n") .. "\n"
end

-- What resource-names has to know: the names whose addresses go to the sets, an exact name
-- ("full") apart from a zone ("domain"), and the networks they may be in. nil when nothing
-- is decided by answers of the DNS.
function M.names(plan, tproxy)
  local out, done = {}, {}
  for _, one in ipairs(plan.policies) do
    local p, set = one.p, one.set
    if one.dns and not done[p.list] then
      done[p.list] = true
      out[#out + 1] = "list " .. p.list
      for _, fam in ipairs({ 4, 6 }) do
        if fam == 4 or tproxy.ipv6 then for _, r in ipairs(set.pool[fam]) do out[#out + 1] = "pool " .. fam .. " " .. r[1] .. " " .. r[2] end end
      end
      for _, kind in ipairs({ "full", "domain" }) do
        local names = {}
        for name in pairs(set[kind]) do names[#names + 1] = name end
        table.sort(names)
        for _, name in ipairs(names) do out[#out + 1] = kind .. " " .. name end
      end
    end
  end
  if #out == 0 then return nil end
  return "table " .. tproxy.table .. "\nifaces " .. table.concat(tproxy.ifaces, " ") .. "\n" .. table.concat(out, "\n") .. "\n"
end

-- The way of new connections of an early policy; the chain is replaced when it changes.
-- how: nil, "reserve", "reserve-tcp" (UDP stays with the profile) or "refuse".
function M.early_body(plan, numbers, one, how)
  local function set(code)
    return "ct mark set ct mark & " .. hex(0xffffffff - M.field(numbers)) .. " | " .. hex(M.value(numbers, code)) .. " accept"
  end
  if one.p.mode == "direct" then return { set(CODE.direct) } end
  local refuse = "counter reject with icmpx admin-prohibited"
  if how == "refuse" then return { refuse } end
  if how == "reserve" then return { "goto res_engine" } end
  local out = {}
  for _, proto in ipairs({ "tcp", "udp" }) do
    if proto == "tcp" and how == "reserve-tcp" then out[#out + 1] = "meta l4proto tcp goto res_engine"
    elseif one.profile[proto] then out[#out + 1] = "meta l4proto " .. proto .. " " .. set(one.slot + 1) end
  end
  if #out < 2 then out[#out + 1] = one.p.mode == "zapret" and refuse or "goto res_engine" end
  return out
end

-- The table of its own. It stays when TPROXY is rebuilt, and refuses what must not go
-- directly while TPROXY is not there.
function M.table(plan, numbers, tproxy)
  local field, own = hex(M.field(numbers)), hex(numbers.own)
  local out = {}
  local function add(text) out[#out + 1] = text end
  local ifaces = {}
  for _, name in ipairs(tproxy.ifaces) do ifaces[#ifaces + 1] = '"' .. name .. '"' end
  add("table inet " .. M.TABLE .. " { }")
  add("delete table inet " .. M.TABLE)
  add("table inet " .. M.TABLE .. " {")
  add("  comment \"resource routing of tproxy-manager\"")
  for k = 1, #plan.pool do add("  counter queued" .. k .. " { }") end
  add("  counter refused { }")
  add("  counter escaped { }")
  local strict = {}
  local function set(name, fam, ranges)
    local items = {}
    for _, r in ipairs(ranges) do items[#items + 1] = net.nft_range(r) end
    add("  set " .. name .. " { type " .. (fam == 4 and "ipv4_addr" or "ipv6_addr") .. "; flags interval;")
    add("    elements = {")
    for i = 1, #items, 8 do add("      " .. table.concat(items, ", ", i, math.min(i + 7, #items)) .. (i + 8 <= #items and "," or "")) end
    add("    }")
    add("  }")
  end
  for _, one in ipairs(plan.policies) do
    local p = one.p
    if p.mode == "proxy" then
      local froms = {}
      local device = p.device and plan.model.devices[p.device]
      if not device then froms[1] = { "" }
      else
        if #device.macs > 0 then froms[1] = { "ether saddr { " .. table.concat(device.macs, ", ") .. " } " } end
        local by = { [4] = {}, [6] = {} }
        for _, address in ipairs(device.addresses) do local _, fam = net.cidr(address); table.insert(by[fam], address) end
        for _, fam in ipairs({ 4, 6 }) do
          if #by[fam] > 0 then froms[#froms + 1] = { (fam == 4 and "ip" or "ip6") .. " saddr { " .. table.concat(by[fam], ", ") .. " } ", fam } end
        end
      end
      for _, fam in ipairs({ 4, 6 }) do
        if #one.nets[fam] > 0 then set("strict_" .. p.id .. "_" .. fam, fam, one.nets[fam]) end
        for _, from in ipairs(froms) do
          if (not from[2] or from[2] == fam) and (p.family == "any" or p.family == fam) and (fam == 4 or tproxy.ipv6) then
            -- Names are not seen here, so everything of the device is refused.
            local to = one.names and "meta nfproto ipv" .. fam .. " "
              or #one.nets[fam] > 0 and (fam == 4 and "ip" or "ip6") .. " daddr @strict_" .. p.id .. "_" .. fam .. " " or nil
            if to then strict[#strict + 1] = from[1] .. "meta l4proto " .. (p.proto == "any" and "{ tcp, udp }" or p.proto) .. " " .. to .. "counter name escaped drop" end
          end
        end
      end
    end
  end
  -- Emptied by tproxy-manager.sh when the user stops TPROXY.
  add("  set guarded { type ifname; elements = { " .. table.concat(ifaces, ", ") .. " }; }")
  add("  chain guard {")
  if #strict > 0 then
    local v = {}
    for gen = 0, M.GENERATIONS - 1 do v[#v + 1] = hex(M.value(numbers, CODE.engine, gen)) end
    -- Belongs to the engine and yet leaves: the way to the engine is broken.
    add("    ct mark & " .. field .. " { " .. table.concat(v, ", ") .. " } counter name escaped drop")
    -- Without a decision TPROXY is not there.
    add("    ct mark & " .. field .. " != 0 return")
    add("    ct state != new return")
    for _, line in ipairs(strict) do add("    " .. line) end
  end
  add("  }")
  add("  chain forward {")
  add("    type filter hook forward priority filter - 5; policy accept;")
  add("    iifname != { " .. table.concat(ifaces, ", ") .. " } accept")
  if numbers.aside ~= 0 and #plan.pool > 0 then
    -- zapret2 of the user leaves such packets alone.
    local v = {}
    for k = 1, #plan.pool do v[#v + 1] = hex(M.value(numbers, k + 1)) end
    add("    ct mark & " .. field .. " { " .. table.concat(v, ", ") .. " } meta mark set meta mark | " .. hex(numbers.aside))
  end
  add("    iifname @guarded jump guard")
  add("  }")
  if #plan.pool > 0 then
    add("  chain raw {")
    add("    type filter hook output priority raw; policy accept;")
    add("    meta mark & " .. own .. " == " .. own .. " notrack")
    add("  }")
  end
  add("  chain output {")
  add("    type filter hook output priority mangle; policy accept;")
  add("    meta mark & " .. own .. " == " .. own .. " accept")
  local clear = "ct mark set ct mark & " .. hex(0xffffffff - M.field(numbers)) .. " | "
  add("    meta mark & " .. field .. " == " .. hex(M.value(numbers, CODE.direct, 0)) .. " " .. clear .. hex(M.value(numbers, CODE.direct)) .. " accept")
  for k = 1, #plan.pool do
    add("    meta mark & " .. field .. " == " .. hex(M.value(numbers, k + 1, 0)) .. " " .. clear .. hex(M.value(numbers, k + 1)) .. " accept")
  end
  -- A mark of ours that means nothing now belongs to a config that is being replaced.
  add("    meta mark & " .. field .. " != 0 counter name refused drop")
  add("  }")
  if #plan.pool > 0 then
    -- After NAT, so that packets made by a handler have the final addresses. Without
    -- "bypass": when a handler is not there, nothing goes out past it.
    add("  chain post {")
    add("    type filter hook postrouting priority 101; policy accept;")
    add("    meta mark & " .. own .. " == " .. own .. " accept")
    add("    ct direction reply accept")
    -- Of another generation: its rules are being replaced, and its handler is not here.
    local old = {}
    for gen = 0, M.GENERATIONS - 1 do
      if gen ~= numbers.gen then for k = 1, M.MAX_PROFILES do old[#old + 1] = hex(M.value(numbers, k + 1, gen)) end end
    end
    add("    ct mark & " .. field .. " { " .. table.concat(old, ", ") .. " } counter name refused drop")
    add("    ct original packets > " .. M.FIRST_PACKETS .. " accept")
    for k = 1, #plan.pool do
      add("    ct mark & " .. field .. " == " .. hex(M.value(numbers, k + 1)) .. " counter name queued" .. k .. " queue num " .. numbers.queues[k])
    end
    add("  }")
  end
  add("}")
  return table.concat(out, "\n") .. "\n"
end

return M
