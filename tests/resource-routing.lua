-- Resource routing, its model only: parsing, import, limits and the decision. The second
-- half compares decide() with another implementation that works on the raw entries, bit by
-- bit, and shares no code with the module.
local net = require "tproxy_manager.resource_net"
local M = require "tproxy_manager.resource_model"
local pass, fail = 0, 0
local function t(name, got, want)
  if got == want then pass = pass + 1; print(string.format("  %-66s PASS", name))
  else fail = fail + 1; print(string.format("  %-66s FAIL  <- got %s, want %s", name, tostring(got), tostring(want))) end
end
local function group(name) print("\n== " .. name .. " ==") end

local BASE = os.getenv("TPM_TEST_BASE") or "/tmp/tpm-resource-test"
os.execute("mkdir -p " .. BASE)

group("ADDRESSES")
for text, want in pairs({
  ["203.0.113.7"] = "203.0.113.7", ["203.0.113.256"] = "nil", ["203.0.113.07"] = "nil", ["1.2.3"] = "nil", ["1.2.3.4.5"] = "nil",
  ["2001:DB8::1"] = "2001:db8::1", ["::"] = "::", ["1:2:3:4:5:6:7:8"] = "1:2:3:4:5:6:7:8", ["1:2:3:4:5:6:7::"] = "1:2:3:4:5:6:7:0",
  ["1:2:3:4:5:6:7:8:9"] = "nil", ["1::2::3"] = "nil", [":::"] = "nil", ["::ffff:1.2.3.4"] = "1.2.3.4", ["12345::"] = "nil", ["1:2"] = "nil", [""] = "nil",
}) do
  local hex = net.ip(text)
  t("'" .. text .. "'", hex and net.show(hex) or "nil", want)
end
for text, want in pairs({ ["10.0.0.0/8"] = "ok 8", ["10.0.0.1/8"] = "host_bits", ["10.0.0.0/33"] = "mask", ["10.0.0.0/"] = "mask",
  ["2001:db8::/32"] = "ok 32", ["2001:db8::1/64"] = "host_bits", ["::ffff:1.2.3.0/120"] = "mask", ["10.0.0.128/25"] = "ok 25", ["10.0.0.64/25"] = "host_bits" }) do
  local r, why, bits = net.cidr(text)
  t("network " .. text, r and "ok " .. bits or why, want)
end

group("SETS OF NETWORKS")
local function ranges(...) local out = {}; for _, c in ipairs({ ... }) do out[#out + 1] = (net.cidr(c)) end; return net.merge(out) end
t("neighbours are joined", table.concat(net.cidrs(ranges("10.0.0.0/25", "10.0.0.128/25", "10.0.1.0/24")), " "), "10.0.0.0/23")
t("a hole in a network", table.concat(net.cidrs(net.subtract(ranges("10.0.0.0/30"), ranges("10.0.0.1"))), " "), "10.0.0.0/32 10.0.0.2/31")
t("a hole at the edge", table.concat(net.cidrs(net.subtract(ranges("10.0.0.0/30"), ranges("10.0.0.0/31"))), " "), "10.0.0.2/31")
t("everything is taken away", #net.subtract(ranges("10.0.0.0/30"), ranges("10.0.0.0/8")), 0)
t("the end of the address space", table.concat(net.cidrs(net.subtract(ranges("255.255.255.252/30"), ranges("255.255.255.255"))), " "), "255.255.255.252/31 255.255.255.254/32")
t("IPv6", table.concat(net.cidrs(net.subtract(ranges("2001:db8::/126"), ranges("2001:db8::3"))), " "), "2001:db8::/127 2001:db8::2/128")
t("intersection", table.concat(net.cidrs(net.intersect(ranges("10.0.0.0/8", "192.0.2.0/24"), ranges("10.1.0.0/16", "192.0.2.128/25"))), " "), "10.1.0.0/16 192.0.2.128/25")

group("ENTRIES")
for text, want in pairs({
  ["Example.COM."] = "full:example.com", ["full:a.example"] = "full:a.example", ["domain:Example.com"] = "domain:example.com", ["пример.рф"] = "full:xn--e1afmkfd.xn--p1ai",
  ["bücher.example"] = "full:xn--bcher-kva.example", ["*.example.com"] = "wildcard", [".example.com"] = "wildcard", ["DOMAIN-SUFFIX,example.com"] = "name",
  ["https://example.com/x"] = "unsupported", ["ext:file.dat:x"] = "unsupported", ["a b.example"] = "name", ["-a.example"] = "name",
  ["0.0.0.0/0"] = "everything", ["::/0"] = "everything", ["10.0.0.0/8"] = "10.0.0.0/8", ["10.0.0.0/33"] = "mask", ["10.0.0.7/32"] = "10.0.0.7",
  ["!example.com"] = "!full:example.com", ["! 10.0.0.0/8"] = "!10.0.0.0/8", ["keyword:ab"] = "keyword", ["keyword:Abc"] = "keyword:abc", ["!keyword:abc"] = "exclude_kind",
  ["regexp:.*"] = "regexp", ["regexp:^cdn\\d+\\.example$"] = "regexp:^cdn\\d+\\.example$", ["geosite:Video@!CN"] = "geosite:video@!cn", ["geosite:"] = "category",
  ["geoip:ru"] = "geoip:ru", ["geoip:!ru"] = "category", ["geoip:ru@a"] = "category", ["include:l2"] = "include:l2", ["include:/etc/passwd"] = "include", ["!"] = "name",
  ["domain:com;drop"] = "name", ["domain:$(reboot)"] = "name", ["a.example\"}"] = "name", ["localhost"] = "full:localhost",
}) do
  local entry, why = M.entry(text)
  t("'" .. text .. "'", entry or why, want)
end

group("IMPORT")
local r = M.import("# comment\r\nExample.com\nexample.com.  # again\n\ndomain:b.example\n*.c.example\n10.0.0.0/40\next:x.dat:y\n!10.1.0.0/16\n")
t("accepted", r.accepted, 3)
t("repeated", r.repeated, 1)
t("not supported", r.unsupported, 1)
local lines = {}
for _, b in ipairs(r.bad) do lines[#lines + 1] = b[1] .. " " .. b[3] end
t("lines with a reason", table.concat(lines, ", "), "6 wildcard, 7 mask, 8 unsupported")
t("an exact name is not widened", table.concat(r.entries, " "), "!10.1.0.0/16 domain:b.example full:example.com")
t("too large", select(2, M.import(string.rep("x", M.LIMITS.import + 1))), "import_large")
local many = {}
for i = 1, M.LIMITS.list_entries + 1 do many[i] = "n" .. i .. ".example" end
t("too many entries", select(2, M.import(table.concat(many, "\n"))), "list_large")
t("exactly the limit", M.import(table.concat(many, "\n", 1, M.LIMITS.list_entries)).accepted, M.LIMITS.list_entries)

group("CONFIGURATION")
local function config(extra)
  local c = { version = 1, rev = 4, lists = { { id = "l1", name = "One", entries = { "a.example" } } }, devices = {}, profiles = {}, policies = {} }
  for k, v in pairs(extra or {}) do c[k] = v end
  return c
end
local function reason(c)
  local ok, bad = M.normalize(c)
  if ok then return "ok" end
  local out = {}
  for _, b in ipairs(bad) do out[#out + 1] = b[1] end
  return table.concat(out, " ")
end
t("everything is off by default", tostring(M.normalize(config()).enabled) .. tostring(M.normalize(config()).stats) .. tostring(M.normalize(config()).probes), "nilnilnil")
t("another version", reason(config({ version = 2 })), "version")
t("ids go on after the largest", M.normalize(config({ lists = { { id = "l41", name = "x", entries = { "a.example" } } } })).next, 42)
t("the same id twice", reason(config({ lists = { { id = "l1", name = "x", entries = { "a.example" } }, { id = "l1", name = "y", entries = { "b.example" } } } })), "id")
t("a policy without its list", reason(config({ policies = { { id = "r1", name = "x", list = "l9", mode = "direct" } } })), "no_list")
t("a removed device does not become everybody", reason(config({ policies = { { id = "r1", name = "x", list = "l1", device = "d1", mode = "direct" } } })), "no_device")
t("a removed profile", reason(config({ policies = { { id = "r1", name = "x", list = "l1", mode = "zapret", profile = "p1" } } })), "no_profile")
t("an unknown mode", reason(config({ policies = { { id = "r1", name = "x", list = "l1", mode = "whatever" } } })), "mode")
t("a multicast MAC", reason(config({ devices = { { id = "d1", name = "x", macs = { "01:00:5e:00:00:01" } } } })), "device_mac device_empty")
t("a device of nothing", reason(config({ devices = { { id = "d1", name = "x" } } })), "device_empty")
t("a profile with a foreign option", reason(config({ profiles = { { id = "p1", name = "x", tcp = true, args = "--lua-init=@/tmp/x" } } })), "profile_args")
t("a check without an expected text", reason(config({ policies = { { id = "r1", name = "x", list = "l1", mode = "direct", check = { url = "https://a.example/x", status = 200 } } } })), "check_marker")
t("a check with a query", reason(config({ policies = { { id = "r1", name = "x", list = "l1", mode = "direct", check = { url = "https://a.example/x?token=1", status = 204 } } } })), "check_url")
local renamed = M.normalize(config({ lists = { { id = "l1", name = "Another", entries = { "a.example" } } }, policies = { { id = "r1", name = "x", list = "l1", mode = "proxy" } } }))
t("a renamed list keeps its policies", renamed.policies[1].list, "l1")
t("a switched off policy is not looked at", #M.ordered(M.normalize(config({ policies = { { id = "r1", name = "x", list = "l1", mode = "proxy", on = false } } }))), 0)

group("LISTS IN LISTS")
local function expand(entries, more, geo, need)
  local lists = { l1 = { id = "l1", entries = entries, dedicated = {} } }
  for id, e in pairs(more or {}) do lists[id] = { id = id, entries = e, dedicated = {} } end
  return M.expand(lists, "l1", geo, need)
end
t("included", expand({ "include:l2" }, { l2 = { "full:a.example" } }).full["a.example"], true)
t("a cycle", select(2, expand({ "include:l2" }, { l2 = { "include:l1" } })), "cycle")
t("itself", select(2, expand({ "include:l1" })), "cycle")
t("the same list by two ways is no cycle", expand({ "include:l2", "include:l3" }, { l2 = { "include:l4" }, l3 = { "include:l4" }, l4 = { "full:a.example" } }).full["a.example"], true)
t("exclusions of an included list", select(2, expand({ "include:l2" }, { l2 = { "full:a.example", "!full:b.example" } })), "include_excludes")

group("GEO FILES")
local function vint(n) local out = ""; repeat local b = n % 128; n = (n - b) / 128; out = out .. string.char(n > 0 and b + 128 or b) until n == 0; return out end
local function len(field, body) return vint(field * 8 + 2) .. vint(#body) .. body end
local function int(field, n) return vint(field * 8) .. vint(n) end
local function write(name, body) local fh = io.open(BASE .. "/" .. name, "wb"); fh:write(body); fh:close(); return BASE .. "/" .. name end
local function domain(kind, value, attr) return len(2, (kind > 0 and int(1, kind) or "") .. len(2, value) .. (attr and len(3, len(1, attr) .. int(2, 1)) or "")) end
local site = write("site.dat", len(1, len(1, "VIDEO") .. domain(2, "video.example") .. domain(3, "Full.example") .. domain(2, "ads.example", "ads")) ..
  len(1, len(1, "WORDS") .. domain(0, "track") .. domain(1, "^cdn[0-9]+\\.example$")) .. len(1, len(1, "BIG") .. string.rep(domain(2, "x.example"), 300)))
local function network(bytes, bits) return len(2, len(1, bytes) .. int(2, bits)) end
local ip = write("ip.dat", len(1, len(1, "AA") .. network("\203\0\113\0", 25) .. network("\203\0\113\128", 25) .. network("\32\1\13\184" .. string.rep("\0", 12), 32)) ..
  len(1, len(1, "BB") .. network("\198\51\100\0", 24) .. int(3, 1)) .. len(1, len(1, "CC") .. network("\203\0\113\7", 24)))
local si, ii = net.geo_index(site), net.geo_index(ip)
local names = net.geosite(site, si, "video", nil, 100)
t("names of a category", #names .. " " .. names[1][1] .. ":" .. names[1][2] .. " " .. names[2][1] .. ":" .. names[2][2], "3 domain:video.example full:full.example")
t("an attribute", net.geosite(site, si, "video", "ads", 100)[1][2], "ads.example")
t("an attribute that nobody has", select(2, net.geosite(site, si, "video", "none", 100)), "geo_empty")
t("a category that is not there", select(2, net.geosite(site, si, "nothing", nil, 100)), "geo_category")
t("a category over the limit", select(2, net.geosite(site, si, "big", nil, 299)), "geo_large")
t("exactly the limit", #net.geosite(site, si, "big", nil, 300), 300)
t("networks", table.concat(net.cidrs(net.geoip(ip, ii, "aa", 9)[6], net.cidrs(net.geoip(ip, ii, "aa", 9)[4])), " "), "203.0.113.0/24 2001:db8::/32")
t("an inverted category", select(2, net.geoip(ip, ii, "bb", 9)), "geo_reverse")
t("host bits in the file", table.concat(net.cidrs(net.geoip(ip, ii, "cc", 9)[4]), " "), "203.0.113.0/24")
t("no file", select(2, net.geo_index(BASE .. "/none.dat")), "geo_missing")
local whole = io.open(ip, "rb"):read("*a")
local silent = 0
for cut = 1, #whole - 1 do
  local path = write("cut.dat", whole:sub(1, cut))
  -- Cut between two categories, the file is a proper shorter one.
  local index = net.geo_index(path)
  if index and index.AA and index.BB and index.CC then silent = silent + 1 end
end
t("a cut file is never taken for the whole one", silent, 0)
t("not a geo file", select(2, net.geo_index(write("text.dat", "<html>not found</html>"))), "geo_damaged")
local geo = {
  ip = function(name) return net.geoip(ip, ii, name, 1000) end,
  site = function(name, attr) return net.geosite(site, si, name, attr, 1000) end,
}

--------------------------------------------------------------------------
-- The reference
--------------------------------------------------------------------------
-- Addresses are strings of "0" and "1", a network is a prefix of them.
local function bits_of(text)
  local addr, len_ = text:match("^([^/]+)/?(%d*)$")
  local out = ""
  local function add(n, width) for i = width - 1, 0, -1 do out = out .. (math.floor(n / 2 ^ i) % 2) end end
  if addr:find(":", 1, true) then
    local left, right = addr, ""
    if addr:find("::", 1, true) then left, right = addr:match("^(.-)::(.*)$") end
    local a, b = {}, {}
    for g in left:gmatch("%x+") do a[#a + 1] = g end
    for g in right:gmatch("%x+") do b[#b + 1] = g end
    while #a + #b < 8 do a[#a + 1] = "0" end
    for _, g in ipairs(a) do add(tonumber(g, 16), 16) end
    for _, g in ipairs(b) do add(tonumber(g, 16), 16) end
  else for n in addr:gmatch("%d+") do add(tonumber(n), 8) end end
  return len_ ~= "" and out:sub(1, tonumber(len_)) or out, addr:find(":", 1, true) and 6 or 4
end
-- "yes", "no" or "?" for one entry.
local function entry_says(entry, flow)
  local kind, value = entry:match("^(%l+):(.*)$")
  if kind == "full" or kind == "domain" or kind == "keyword" then
    if not flow.name then return "?" end
    if kind == "keyword" then return flow.name:find(value, 1, true) and "yes" or "no" end
    if flow.name == value then return "yes" end
    return kind == "domain" and flow.name:sub(-#value - 1) == "." .. value and "yes" or "no"
  end
  local prefix, fam = bits_of(entry)
  local own, own_fam = bits_of(flow.address)
  return fam == own_fam and own:sub(1, #prefix) == prefix and "yes" or "no"
end
-- What a list says of the connection: names and addresses are "or".
local function list_says(list, flow, what)
  local out = "no"
  for _, entry in ipairs(list.entries) do
    local named = entry:gsub("^!", ""):match("^%l+:") ~= nil
    if (entry:sub(1, 1) == "!") == (what == "no") then
      local says = entry_says((entry:gsub("^!", "")), flow)
      if says == "yes" then return "yes", named end
      if says == "?" then out = "?" end
    end
  end
  return out
end
local function reference(c, flow)
  local function way(p)
    if not p.mode:match("^zapret") then return p.mode end
    for _, one in ipairs(c.profiles) do if one.id == p.profile and one[flow.proto] then return "zapret" end end
    return p.mode == "zapret" and "refuse" or "proxy"
  end
  local lists, devices = {}, {}
  for _, l in ipairs(c.lists) do lists[l.id] = l end
  for _, d in ipairs(c.devices) do devices[d.id] = d end
  local queue = {}
  for _, p in ipairs(c.policies) do if p.mode == "proxy" then queue[#queue + 1] = p end end
  for _, p in ipairs(c.policies) do if p.mode ~= "proxy" then queue[#queue + 1] = p end end
  local mine = {}
  for _, p in ipairs(queue) do
    local ok = p.on ~= false and (p.proto == "any" or p.proto == flow.proto) and (p.family == "any" or p.family == flow.family)
    if ok and p.device then
      ok = false
      for _, a in ipairs(devices[p.device].addresses or {}) do if entry_says(a, { address = flow.source }) == "yes" then ok = true end end
      for _, m in ipairs(devices[p.device].macs or {}) do if m == flow.mac then ok = true end end
    end
    if ok then mine[#mine + 1] = p end
  end
  -- The router knows no names.
  local blind = { address = flow.address }
  local function only(list, want_names)
    local out = { entries = {} }
    for _, e in ipairs(list.entries) do if (e:gsub("^!", ""):match("^%l+:") ~= nil) == want_names then out.entries[#out.entries + 1] = e end end
    return out
  end
  for _, p in ipairs(mine) do
    local l = only(lists[p.list], false)
    if list_says(l, blind, "yes") == "yes" and list_says(l, blind, "no") == "no" then
      if p.early and way(p) ~= "proxy" then return "router " .. p.mode .. " " .. p.id .. " " .. way(p) end
      break
    end
  end
  local guard = false
  for _, p in ipairs(mine) do
    local yes, no = list_says(lists[p.list], flow, "yes"), list_says(lists[p.list], flow, "no")
    if yes == "yes" and no == "no" then
      -- "Proxy only" is what the guard asks for anyway.
      if p.mode == "proxy" then return "engine proxy " .. p.id .. " proxy" end
      return "engine " .. (guard and "proxy" or p.mode) .. " " .. p.id .. " " .. (guard and "proxy guarded" or way(p))
    end
    if p.mode == "proxy" and no ~= "yes" and yes ~= "no" then guard = true end
  end
  return "none as_before - as_before" .. (guard and " guarded" or "")
end

group("A THOUSAND CASES AGAINST THE REFERENCE")
local seed = 20261230
local function rnd(n) seed = (seed * 16807) % 2147483647; return seed % n + 1 end
local function pick(list) return list[rnd(#list)] end
local NAMES = { "a.example", "b.example", "www.a.example", "x.www.a.example", "track.example", "aa.example", "c.other" }
local NETS = { "203.0.113.0/24", "203.0.113.64/26", "203.0.113.65", "198.51.100.0/24", "198.51.100.7", "2001:db8:1::/48", "2001:db8:1::7", "2001:db8:2::/64" }
local ADDRS = { "203.0.113.1", "203.0.113.65", "203.0.113.66", "203.0.113.200", "198.51.100.7", "198.51.100.8", "192.0.2.1", "2001:db8:1::7", "2001:db8:1::8", "2001:db8:2::1", "2001:db8:3::1" }
local MACS = { "02:00:00:00:00:01", "02:00:00:00:00:02" }
local ARGS = "--lua-desync=multisplit:pos=1"
local function entry(exclude)
  local k = rnd(10)
  local e = k <= 3 and "full:" .. pick(NAMES) or k <= 5 and "domain:" .. pick(NAMES) or k == 6 and not exclude and "keyword:track" or pick(NETS)
  return exclude and "!" .. e or e
end
local kinds, wrong = {}, 0
local first
for case = 1, 1000 do
  local c = { version = 1, lists = {}, devices = { { id = "d1", name = "d", macs = { MACS[1] } }, { id = "d2", name = "e", addresses = { "192.168.1.0/28", "2001:db8:1::101" } } },
    profiles = { { id = "p1", name = "p", tcp = true, udp = true, args = ARGS }, { id = "p2", name = "p", tcp = true, args = ARGS } }, policies = {} }
  for i = 1, 3 do
    local e = {}
    for _ = 1, rnd(3) do e[#e + 1] = entry(false) end
    for _ = 1, rnd(3) - 1 do e[#e + 1] = entry(true) end
    c.lists[i] = { id = "l" .. i, name = "l", entries = e }
  end
  for i = 1, rnd(5) do
    local mode = pick({ "direct", "zapret", "zapret_proxy", "proxy" })
    c.policies[i] = { id = "r" .. i, name = "r", list = "l" .. rnd(3), mode = mode, profile = mode:match("^zapret") and pick({ "p1", "p2" }) or nil,
      device = pick({ false, false, "d1", "d2" }) or nil, proto = pick({ "any", "any", "tcp", "udp" }), family = pick({ "any", "any", 4, 6 }),
      early = mode ~= "proxy" and rnd(3) == 1 or nil, on = rnd(8) ~= 1 }
  end
  local norm, bad = M.normalize(c)
  if not norm then wrong = wrong + 1; first = first or "case " .. case .. ": " .. tostring(bad[1][1])
  else
    local model = assert(M.build(norm))
    for _ = 1, 4 do
      local address = pick(ADDRS)
      local raw = { address = address, family = address:find(":", 1, true) and 6 or 4, proto = pick({ "tcp", "udp" }), mac = pick(MACS), name = pick({ false, pick(NAMES), pick(NAMES) }) or nil }
      raw.source = raw.family == 4 and pick({ "192.168.1.5", "192.168.1.200" }) or pick({ "2001:db8:1::101", "2001:db8:1::102" })
      local d = M.decide(model, { source = (net.ip(raw.source)), address = (net.ip(address)), family = raw.family, proto = raw.proto, mac = raw.mac, name = raw.name })
      local got = d.layer .. " " .. d.action .. " " .. (d.policy or "-") .. " " .. d.way .. (d.guarded and " guarded" or "")
      local want = reference(c, raw)
      kinds[want:match("^%l+") .. " " .. (want:match(" (%l+_?%l* guarded)$") or want:match(" (%l+_?%l*)$"))] = true
      if got ~= want then wrong = wrong + 1; first = first or string.format("case %d, %s %s: got '%s', want '%s'", case, address, tostring(raw.name), got, want) end
    end
  end
end
t("4000 connections, the same decision", first or wrong, 0)
local seen = {}
for k in pairs(kinds) do seen[#seen + 1] = k end
table.sort(seen)
print("  met: " .. table.concat(seen, ", "))
t("every kind of decision was met", #seen >= 10, true)

--------------------------------------------------------------------------
-- The compiled rules, read by a second program
--------------------------------------------------------------------------
-- It knows only the texts: what nft and Xray would do with them.
local C = require "tproxy_manager.resource_compile"
local json = require "tproxy_manager.json_tree"
local jsonc = require "luci.jsonc"

-- The part of regular expressions that is used, by backtracking.
local function regexp(pattern, text)
  local parse_alt
  local function parse_atom(at)
    local c = pattern:sub(at, at)
    if pattern:sub(at, at + 2) == "(?:" then
      local node, stop = parse_alt(at + 3)
      return { "group", node }, stop + 1
    elseif c == "[" then
      local stop = pattern:find("]", at + 3, true)
      local set = {}
      for ch in pattern:sub(at + 2, stop - 1):gmatch(".") do set[ch] = true end
      assert(pattern:sub(at + 1, at + 1) == "^", "only negated classes are expected")
      return { "not", set }, stop + 1
    elseif c == "\\" then return { "char", pattern:sub(at + 1, at + 1) }, at + 2
    elseif c == "." then return { "any" }, at + 1
    elseif c == "^" or c == "$" then return { c }, at + 1 end
    return { "char", c }, at + 1
  end
  function parse_alt(at)
    local ways, way = {}, {}
    while at <= #pattern and pattern:sub(at, at) ~= ")" do
      if pattern:sub(at, at) == "|" then ways[#ways + 1] = way; way = {}; at = at + 1
      else
        local atom
        atom, at = parse_atom(at)
        local q = pattern:sub(at, at)
        if q == "?" or q == "*" or q == "+" then atom.q = q; at = at + 1 end
        way[#way + 1] = atom
      end
    end
    ways[#ways + 1] = way
    return ways, at
  end
  local match_way
  local function one(atom, pos, k)
    local kind = atom[1]
    if kind == "group" then
      for _, way in ipairs(atom[2]) do if match_way(way, 1, pos, k) then return true end end
      return false
    end
    if kind == "^" then return pos == 1 and k(pos) end
    if kind == "$" then return pos == #text + 1 and k(pos) end
    local c = text:sub(pos, pos)
    if c == "" or kind == "char" and c ~= atom[2] or kind == "not" and atom[2][c] then return false end
    return k(pos + 1)
  end
  function match_way(way, i, pos, k)
    local atom = way[i]
    if not atom then return k(pos) end
    local function rest(p) return match_way(way, i + 1, p, k) end
    if not atom.q then return one(atom, pos, rest) end
    if atom.q ~= "+" and rest(pos) then return true end
    if atom.q == "?" then return one(atom, pos, rest) end
    local function more(p) return rest(p) or p > pos and one(atom, p, more) end
    return one(atom, pos, more)
  end
  local ways = parse_alt(1)
  for start = 1, #text + 1 do
    for _, way in ipairs(ways) do if match_way(way, 1, start, function() return true end) then return true end end
  end
  return false
end
t("the matcher of the test", tostring(regexp("^(?:.+\\.)?(?:[^.a][^.]*|a[^.]*)\\.x$", "q.b.x")) .. tostring(regexp("^a?b+$", "abbc")), "truefalse")

local function in_range(item, address)
  local fam = address:find(":", 1, true) and 6 or 4
  local a, b = item:match("^([^-]+)-(.+)$")
  if not a then
    if (item:find(":", 1, true) and 6 or 4) ~= fam then return false end
    local prefix = bits_of(item)
    return bits_of(address):sub(1, #prefix) == prefix
  end
  if (a:find(":", 1, true) and 6 or 4) ~= fam then return false end
  local x = bits_of(address)
  return bits_of(a) <= x and x <= bits_of(b)
end
local function band(a, b)
  local out, bit = 0, 1
  while a > 0 and b > 0 do
    if a % 2 == 1 and b % 2 == 1 then out = out + bit end
    a, b, bit = math.floor(a / 2), math.floor(b / 2), bit * 2
  end
  return out
end
local function bor(a, b) return a + b - band(a, b) end

-- Runs the part of the TPROXY table. Returns "accept" and the mark, "port" and its number,
-- "return" or "reject".
local function run_nft(text, flow, mark, state)
  local sets, chains, set, chain, head = {}, {}, nil, nil, {}
  for line in text:gmatch("[^\n]+") do
    local where, fam, body = line:match("^(.)(.)%s*(.-)%s*$")
    assert(where == "-" or where == "h", line)
    if fam == "6" and flow.family == 4 and false then body = "" end
    if where == "h" then head[#head + 1] = body
    elseif body:match("^set ") then
      local name = body:match("^set (%S+)")
      sets[name] = {}
      local inline = body:match("elements = {(.-)}")
      for item in (inline or ""):gmatch("[^,%s]+") do table.insert(sets[name], item) end
      set = not body:match("}$") and name or nil
    elseif set then
      if body == "}" then if chain == "elements" then chain = nil else set = nil end
      elseif body == "elements = {" then chain = "elements"
      else for item in body:gmatch("[^,%s]+") do table.insert(sets[set], item) end end
    elseif body:match("^chain ") then chain = body:match("^chain (%S+)"); chains[chain] = {}
    elseif body == "}" then chain = nil
    else table.insert(chains[chain], body) end
  end
  local fwmark
  local function value(word) return tonumber(word) end
  local run
  -- One rule: a verdict or nil.
  local function rule(body)
    local s = body
    local function eat(p) local r = { s:match("^" .. p) }; if r[1] then s = s:gsub("^" .. p, "", 1); return unpack(r) end end
    while s ~= "" do
      local a, b, c
      a = eat("ct state (.-) ct ")
      if a then s = "ct " .. s; if (a == "new") ~= (state == "new") and a == "new" or a == "!= new" and state == "new" then return nil end
      else
        a, b = eat("ct mark & (0x%x+) vmap {(.-)}%s*")
        if a then
          for k, v in b:gmatch("(0x%x+) : (%l+)") do if band(mark, value(a)) == value(k) then return v end end
          return nil
        end
        a, b = eat("ct mark & (0x%x+) {(.-)}%s*")
        if a then
          local hit = false
          for v in b:gmatch("0x%x+") do hit = hit or band(mark, value(a)) == value(v) end
          if not hit then return nil end
        else
          a, b = eat("ct mark & (0x%x+) == (%w+)%s*")
          if a then if band(mark, value(a)) ~= value(b) then return nil end
          else
            a, b = eat("ct mark set ct mark & (0x%x+) | (0x%x+)%s*")
            if a then mark = bor(band(mark, value(a)), value(b))
            else
              a = eat("meta l4proto (%l+)%s*")
              if a then if a ~= flow.proto then return nil end
              else
                a = eat("meta nfproto ipv(%d)%s*")
                if a then if tonumber(a) ~= flow.family then return nil end
                else
                  a, b, c = eat("(%w+) ([sd]addr) @(%S+)%s*")
                  if a then
                    local subject = a == "ether" and flow.mac or b == "saddr" and flow.source or flow.address
                    if a ~= "ether" and (a == "ip" and 4 or 6) ~= flow.family then return nil end
                    local hit = false
                    for _, item in ipairs(assert(sets[c], "no set " .. c)) do hit = hit or (a == "ether" and item == subject or a ~= "ether" and in_range(item, subject)) end
                    if not hit then return nil end
                  else
                    a = eat("ether saddr {(.-)}%s*")
                    if a then if not a:find(flow.mac, 1, true) then return nil end
                    else
                      a = eat("meta mark set (@%u+@)%s*")
                      if a then fwmark = a
                      else
                        a, b = eat("tproxy (ip6?) to [%d.]*:(%d+) accept$")
                        if a then
                          assert(fwmark == "@" .. flow.proto:upper() .. "@" and (a == "ip" and 4 or 6) == flow.family, body)
                          return "port", tonumber(b)
                        end
                        a = eat("goto (%S+)$")
                        if a then local v, x = run(a); return v or "return", x end
                        if eat("(counter reject with icmpx admin%-prohibited)$") then return "reject" end
                        if s == "accept" or s == "return" then return s end
                        error("unknown rule: " .. body .. " <- " .. s)
                      end
                    end
                  end
                end
              end
            end
          end
        end
      end
    end
  end
  function run(name)
    for _, body in ipairs(assert(chains[name], "no chain " .. name)) do
      local v, x = rule(body)
      if v then return v, x end
    end
  end
  for _, body in ipairs(head) do rule(body) end
  local v, x = run("resources")
  return v or "return", x, mark
end

local function run_xray(config, flow, tag, balancer)
  for i, r in ipairs(config.routing.rules) do
    local ok = true
    local function any(field, test)
      local list = r[field]
      if not ok or list == nil then return end
      if type(list) == "string" then local l = {}; for w in list:gmatch("[^,%s]+") do l[#l + 1] = w end; list = l end
      local hit = false
      for _, item in ipairs(list) do hit = hit or test(item) end
      ok = hit
    end
    any("inboundTag", function(x) return x == tag end)
    any("network", function(x) return x == flow.proto end)
    any("source", function(x) return in_range(x, flow.source) end)
    -- The name takes the place of the address once it is known.
    any("ip", function(x) return not flow.name and in_range(x, flow.address) end)
    any("domain", function(x)
      if not flow.name then return false end
      local kind, value = x:match("^(%l+):(.*)$")
      if kind == "regexp" then return regexp(value, flow.name) end
      return entry_says(x, flow) == "yes"
    end)
    if ok then return r.outboundTag or balancer[r.balancerTag] or "no balancer", i end
  end
  return config.first
end

local USER = [[{
 "api": { "tag": "api", "listen": "@x", "services": ["HandlerService"] },
 "inbounds": [
  { "tag": "socks", "port": 10808, "protocol": "socks" },
  { "tag": "redirect", "port": 61219, "protocol": "dokodemo-door", "settings": { "network": "tcp", "followRedirect": true },
    "streamSettings": { "sockopt": { "tproxy": "tproxy" } }, "sniffing": { "enabled": true, "destOverride": ["http", "tls"] } },
  { "tag": "tproxy", "port": "61219", "protocol": "dokodemo-door", "settings": { "network": "udp", "followRedirect": true },
    "streamSettings": { "sockopt": { "tproxy": "tproxy" } }, "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"] } } ],
 "outbounds": [ { "tag": "proxy", "protocol": "vless", "settings": {} }, { "tag": "block", "protocol": "blackhole" }, { "tag": "direct", "protocol": "freedom" } ],
 "routing": { "rules": [
  { "type": "field", "inboundTag": ["socks"], "outboundTag": "direct" },
  { "type": "field", "inboundTag": ["redirect", "tproxy"], "domain": ["full:aa.example"], "outboundTag": "block" },
  { "type": "field", "inboundTag": ["redirect", "tproxy"], "ip": ["198.51.100.8"], "outboundTag": "block" },
  { "type": "field", "inboundTag": ["redirect", "tproxy"], "domain": ["domain:other"], "outboundTag": "direct" },
  { "type": "field", "ip": ["198.51.100.0/24", "2001:db8:2::/64"], "outboundTag": "direct" },
  { "type": "field", "inboundTag": ["redirect", "tproxy"], "outboundTag": "proxy" } ] } }]]
local user = jsonc.parse(USER)
user.first = "proxy"
local NUMBERS = { bits = { 0x08000000, 0x04000000, 0x01000000, 0x00800000, 0x00200000 }, own = 0x00100000, aside = 0x40000000, gen = 2, queues = { 61010, 61011, 61012, 61013 }, ports = {} }
local function numbered(plan)
  local n = {}
  for k, v in pairs(NUMBERS) do n[k] = v end
  n.ports = {}
  for i, class in ipairs(plan.classes) do n.ports[class.key] = 61300 + i end
  n.ports.probe = plan.probe and 61399 or nil
  return n
end
local function environment(config)
  return { config = config, engine = "xray", core = json.parse(USER), tproxy = { table = "tp_mgr", ifaces = { "br-lan" }, ipv6 = true, port_tcp = 61219, port_udp = 61219, mode = "bypass",
    bypass = { [4] = {}, [6] = {} }, src_mode = "off" } }
end

group("THE MARK OF A CONNECTION")
local values, twice = {}, false
for gen = 0, C.GENERATIONS - 1 do
  for code = 0, 5 do
    local v = C.value(NUMBERS, code, gen)
    twice = twice or values[v] ~= nil or v == 0 or v == C.outside(NUMBERS)
    values[v] = true
    local c, g = C.meaning(NUMBERS, v + 0x00000003)
    twice = twice or c ~= code or g ~= gen
  end
end
t("every value has one meaning", twice, false)

group("NAMES WITHOUT THE EXCLUDED ONES")
local trials, off = 0, nil
local LABELS = { "a", "b", "ab", "abc", "a-b", "w1", "-" }
for case = 1, 300 do
  local function name(depth) local l = {}; for i = 1, depth do l[i] = LABELS[rnd(6)] end; l[#l + 1] = "example"; return table.concat(l, ".") end
  local set = { full = {}, domain = {}, keyword = {}, regexp = {}, sites = {}, no = { full = {}, domain = {} }, has_no_names = true }
  for _ = 1, 2 do set.domain[name(rnd(2) - 1)] = true end
  set.full[name(2)] = true
  for _ = 1, rnd(4) do set.no[pick({ "full", "domain" })][name(rnd(4) - 1)] = true end
  local rules = C.domains(set)
  for _ = 1, 40 do
    local flow = { name = name(rnd(5) - 1) }
    local function says(from) for kind, list in pairs(from) do for n in pairs(list) do if entry_says(kind .. ":" .. n, flow) == "yes" then return true end end end return false end
    local want = says({ full = set.full, domain = set.domain }) and not says({ full = set.no.full, domain = set.no.domain })
    local got = false
    for _, r in ipairs(rules) do
      local kind, value = r:match("^(%l+):(.*)$")
      if kind == "regexp" and regexp(value, flow.name) or kind ~= "regexp" and entry_says(r, flow) == "yes" then got = true end
    end
    trials = trials + 1
    if got ~= want then off = off or flow.name .. " by " .. table.concat(rules, " ") end
  end
end
t(trials .. " names, the same answer", off or "same", "same")

group("A THOUSAND COMPILED CONFIGURATIONS")
local compiled, refused, mismatch, ways, reasons = 0, 0, nil, {}, {}
local probes, probe_bad = 0, 0
local case = 0
while compiled < 1000 and case < 4000 do
  case = case + 1
  local c = { version = 1, lists = {}, devices = { { id = "d1", name = "d", macs = { MACS[1] } }, { id = "d2", name = "e", addresses = { "192.168.1.0/28", "2001:db8:1::101" }, macs = rnd(2) == 1 and { MACS[2] } or nil } },
    profiles = { { id = "p1", name = "p", tcp = true, udp = true, args = ARGS }, { id = "p2", name = "p", tcp = true, args = ARGS } }, policies = {} }
  for i = 1, 4 do
    local e = {}
    local names = i > 2
    for _ = 1, rnd(3) do e[#e + 1] = names and pick({ "full:", "domain:" }) .. pick(NAMES) or pick(NETS) end
    if rnd(3) == 1 then e[#e + 1] = "!" .. (names and pick({ "full:", "domain:" }) .. pick(NAMES) or pick(NETS)) end
    if rnd(4) == 1 and #e == 1 then e[#e + 1] = names and pick(NETS) or "full:" .. pick(NAMES) end
    c.lists[i] = { id = "l" .. i, name = "l", entries = e, dedicated = { "*" } }
  end
  for i = 1, rnd(5) do
    local mode = pick({ "direct", "zapret", "zapret_proxy", "proxy" })
    c.policies[i] = { id = "r" .. i, name = "r", list = "l" .. rnd(4), mode = mode, profile = mode:match("^zapret") and pick({ "p1", "p2" }) or nil,
      device = pick({ false, false, "d1", "d2" }) or nil, proto = pick({ "any", "any", "tcp" }), family = pick({ "any", "any", "any", 4, 6 }),
      early = mode ~= "proxy" and rnd(3) == 1 or nil, unblocked = true }
  end
  local norm = M.normalize(c)
  local env = environment(norm)
  local plan, bad = C.plan(env)
  if not plan then refused = refused + 1; for _, b in ipairs(bad) do reasons[b[1]] = true end
  else
    compiled = compiled + 1
    local numbers = numbered(plan)
    local nft = C.fragment(plan, numbers)
    local overlay = C.overlay(env, plan, numbers)
    local core = overlay and assert(jsonc.parse(overlay)) or { routing = user.routing, inbounds = {}, outbounds = {} }
    core.first = "proxy"
    local tags, marks, balancer = {}, {}, {}
    for _, i in ipairs(core.inbounds) do
      if i.protocol == "socks" then
        local first = core.routing.rules[1]
        if i.listen ~= "127.0.0.1" or not i.port or #first.inboundTag ~= 1 or first.inboundTag[1] ~= i.tag or first.outboundTag ~= "proxy" then probe_bad = probe_bad + 1 end
        probes = probes + 1
      else tags[i.port .. i.settings.network] = i.tag end
    end
    for _, o in ipairs(core.outbounds) do marks[o.tag] = o.streamSettings and o.streamSettings.sockopt.mark end
    for _, b in ipairs(core.routing.balancers or {}) do balancer[b.tag] = b.selector[1] end
    for _ = 1, 6 do
      local address = pick(ADDRS)
      local flow = { address = address, family = address:find(":", 1, true) and 6 or 4, proto = pick({ "tcp", "udp" }), mac = pick(MACS), name = pick({ false, pick(NAMES), pick(NAMES) }) or nil }
      flow.source = flow.family == 4 and pick({ "192.168.1.5", "192.168.1.200" }) or pick({ "2001:db8:1::101", "2001:db8:1::102" })
      local want = M.decide(plan.model, { source = (net.ip(flow.source)), address = (net.ip(address)), family = flow.family, proto = flow.proto, mac = flow.mac, name = flow.name })
      local expect, slot = want.way, want.policy and plan.policies[want.policy].slot
      if expect == "zapret" then expect = "zapret " .. slot end
      if want.layer ~= "router" then
        -- The blocks of the user go first, and what nobody claims is as it was.
        local before = run_xray(user, flow, flow.proto == "tcp" and "redirect" or "tproxy", {})
        if before == "block" then expect = "block" elseif expect == "as_before" then expect = want.guarded and "proxy" or before == "direct" and "user direct" or before end
      end
      local verdict, port, mark = run_nft(nft, flow, 0x00000004, "new")
      local got
      if verdict == "accept" or verdict == "reject" then
        local code = C.meaning(numbers, mark)
        got = verdict == "reject" and "refuse" or code == 1 and "direct" or "zapret " .. (code - 1)
        if mark % 8 ~= 4 then got = got .. ", a foreign bit of the mark is lost" end
      else
        local tag = verdict == "port" and tags[port .. flow.proto] or flow.proto == "tcp" and "redirect" or "tproxy"
        local out, rule = run_xray(core, flow, tag, balancer)
        got = out == "direct" and "user direct" or out == "tpm-res-refuse" and "refuse" or out
        if marks[out] then
          local code = C.meaning(numbers, marks[out] % 0x40000000)
          got = code == 1 and "direct" or "zapret " .. (code - 1)
        end
        got = got .. ""
        if got ~= expect then got = got .. " by rule " .. tostring(rule) .. " from " .. tostring(tag) end
      end
      ways[(want.layer == "router" and "router " or "") .. expect:match("^%S+")] = true
      if got ~= expect then
        mismatch = mismatch or string.format("case %d, %s %s %s %s: got '%s', want '%s' (%s)", case, flow.proto, flow.source, address, tostring(flow.name), got, expect, tostring(want.policy))
        if os.getenv("TPM_SHOW") and mismatch and not SHOWN then SHOWN = true; print(jsonc.stringify(c)); print(nft); print(overlay) end
      end
    end
  end
end
t(compiled .. " configurations do what the model says", mismatch or "same", "same")
local function list_of(map) local out = {}; for k in pairs(map) do out[#out + 1] = k end; table.sort(out); return table.concat(out, ", ") end
t("the port for checks is local and leads to the proxy alone (" .. probes .. " times)", probes > 0 and probe_bad, 0)
print("  met: " .. list_of(ways)); print("  " .. refused .. " refused: " .. list_of(reasons))
t("every way was met", select(2, list_of(ways):gsub(",", "")) >= 8, true)

group("NAMES BEFORE TPROXY")
do
  local function early(entries, ban, more)
    local core = json.parse(USER)
    json.set(json.get(core, "routing"), "rules", json.node({ list = true, ban and { type = "field", inboundTag = { "redirect", "tproxy" }, domain = { ban }, outboundTag = "block" } or { type = "field", ip = { more and more.block_ip or "192.0.2.1" }, outboundTag = "block" },
      { type = "field", inboundTag = { "redirect", "tproxy" }, outboundTag = "proxy" } }))
    local list = { id = "l1", name = "L", entries = entries, dedicated = { "203.0.113.0/28", "2001:db8:5::/64" }, dns = true }
    for k, v in pairs(more or {}) do list[k] = v end
    local config = assert(M.normalize({ version = 1, enabled = true, lists = { list }, policies = { { id = "r1", name = "R", list = "l1", mode = "direct", early = true, unblocked = true } } }))
    local env = environment(config)
    env.core, env.answers, env.geo = core, more and more.answers, geo
    local plan, bad = C.plan(env)
    return plan and (C.names(plan, env.tproxy) or "engine") or bad[1][1], plan
  end
  local text, plan = early({ "x.example", "domain:y.example" })
  t("an exact name and a zone are told apart", text and text:match("list l1.*"), "list l1\npool 4 cb007100 cb00710f\npool 6 20010db8000500000000000000000000 20010db800050000ffffffffffffffff\nfull x.example\ndomain y.example\n")
  local nft = plan and C.fragment(plan, numbered(plan)) or ""
  t("used only together with the dedicated networks", nft:find("ip daddr @res_l1_pool4 ip daddr @res_l1_dns4", 1, true) ~= nil, true)
  t("no dedicated networks", early({ "x.example" }, nil, { dedicated = {} }), "dns_pool")
  t("the answers cannot be read", early({ "x.example" }, nil, { answers = false }), "dns_unsupported")
  t("no address is kept longer than its answer", nft:find("dynamic", 1, true) or nft:find("timeout 1h", 1, true) or false, false)
  t("exclusions of names", early({ "domain:x.example", "!a.x.example" }), "dns_excludes")
  t("nothing but a pattern", early({ "keyword:video" }), "dns_names")
  for ban, name in pairs({ ["full:x.example"] = "x.example", ["domain:example"] = "x.example", ["domain:a.x.example"] = "domain:x.example", ["full:a.b.x.example"] = "domain:x.example", ["x.exa"] = "x.example", ["geosite:video"] = "video.example" }) do
    t("blocked by " .. ban .. ": " .. name, early({ name }, ban), "early_banned")
  end
  local neighbour, engine = early({ "x.example" }, "domain:a.x.example")
  t("a neighbour is blocked: the engine decides", neighbour, "engine")
  t("no set of the DNS is made then", C.fragment(engine, numbered(engine)):find("_dns4", 1, true) or false, false)
  t("a ban by addresses elsewhere hinders nothing", early({ "x.example" }, nil, { block_ip = "198.18.0.0/15" }):sub(1, 6), "table ")
  t("a ban by an address among the dedicated ones: the engine decides", early({ "x.example" }, nil, { block_ip = "203.0.113.4" }), "engine")
  -- A rule by names that comes first.
  local function after(first, own)
    local two = { { id = "l1", name = "L", entries = { "x.example" }, dedicated = { "203.0.113.0/28" }, dns = true }, { id = "l2", name = "F", entries = first.entries or { "z.example" }, dedicated = first.pool, dns = first.pool ~= nil } }
    first.id, first.name, first.list, first.entries, first.pool = "r2", "F", "l2", nil, nil
    local p = { id = "r1", name = "R", list = "l1", mode = "direct", early = true, unblocked = true, device = own }
    local config, wrong = M.normalize({ version = 1, enabled = true, lists = two, policies = { first, p }, devices = { { id = "d1", name = "A", addresses = { "192.168.1.5" } }, { id = "d2", name = "B", addresses = { "192.168.1.6" } }, { id = "d3", name = "C", macs = { "02:00:00:00:00:01" } } } })
    if not config then return wrong[1][1] end
    local env = environment(config); env.core, env.geo = json.parse(USER), geo
    json.set(json.get(env.core, "routing"), "rules", json.node({ list = true, { type = "field", inboundTag = { "redirect", "tproxy" }, outboundTag = "proxy" } }))
    local made, bad = C.plan(env)
    local names = made and C.names(made, env.tproxy)
    return made and (names and (names:find("list l1", 1, true) and "router" or "engine for the second") or "engine") or bad[1][1]
  end
  t("after a protected name", after({ mode = "proxy" }), "engine")
  t("after an ordinary rule by names", after({ mode = "direct" }), "engine")
  t("a rule by addresses comes first", after({ mode = "direct", entries = { "203.0.113.200" } }), "router")
  t("one for UDP alone", after({ mode = "direct", proto = "udp" }), "engine")
  t("another device", after({ mode = "proxy", device = "d1" }, "d2"), "router")
  t("another early rule with addresses from the DNS", after({ mode = "direct", early = true, unblocked = true, pool = { "203.0.113.0/28" } }), "router")
  t("a device by MAC may be the one by address", after({ mode = "proxy", device = "d3" }, "d2"), "engine")
end

group("CATEGORIES IN A LIST")
local set = expand({ "geosite:video", "!full:full.example", "geoip:aa" }, nil, geo, { names = true, nets = true })
t("names are taken from the file", set.domain["video.example"], true)
t("networks are taken from the file", #set.nets[4], 1)
t("a pattern cannot be excluded", select(2, expand({ "full:a.example", "!geosite:words" }, nil, geo)), "exclude_pattern")
t("a missing category is an error", select(2, expand({ "geosite:nothing" }, nil, geo, { names = true })), "geo_category")

group("SETTINGS ON DISK")
do
  local build = require "tproxy_manager.resource_build"
  local parse = require("luci.jsonc").parse
  local config = M.normalize({ version = 1, enabled = true, lists = { { id = "l1", name = "A", entries = { "a.example", "192.0.2.1" } } },
    devices = { { id = "d1", name = "D", addresses = { "192.0.2.9" } } }, profiles = { { id = "p1", name = "P", tcp = true, args = "--lua-desync=multisplit:pos=1" } },
    policies = { { id = "r1", name = "R", list = "l1", device = "d1", mode = "zapret", profile = "p1" }, { id = "r2", name = "Q", list = "l1", mode = "proxy" } } })
  local text = build.text(config)
  local again = M.normalize(parse(text))
  t("the settings can be read back", again ~= nil, true)
  t("and are the same", again and build.text(again), text)
  t("a rule keeps its list", again and again.policies[1].list, "l1")
  t("empty settings can be read back", M.normalize(parse(build.text(M.empty()))) ~= nil, true)
end

group("VALUES THAT ARE NOT ALLOWED")
do
  local build, parse = require "tproxy_manager.resource_build", require("luci.jsonc").parse
  local function rule(more)
    local p = { id = "r1", name = "R", list = "l1", mode = "zapret_proxy", profile = "p1" }
    for k, v in pairs(more or {}) do p[k] = v end
    return p
  end
  local function whole(more, top)
    local c = { version = 1, lists = { { id = "l1", name = "A", entries = { "a.example" } } }, profiles = { { id = "p1", name = "P", tcp = true, udp = true, args = "--lua-desync=multisplit:pos=1" } }, policies = { rule(more) } }
    for k, v in pairs(top or {}) do c[k] = v end
    return c
  end
  local function said(c) local ok, bad = M.normalize(c); local out = {}; for i, b in ipairs(bad or {}) do out[i] = b[1] .. " " .. tostring(b[2]) .. " " .. tostring(b[3]) end return ok and "accepted" or table.concat(out, "; ") end
  t("the rule itself is good", said(whole()), "accepted")
  t('on="false"', said(whole({ on = "false" })), 'value r1 on: "false"')
  t('proto="TCP"', said(whole({ proto = "TCP" })), 'value r1 proto: "TCP"')
  t('family="6"', said(whole({ family = "6" })), 'value r1 family: "6"')
  t("all three", said(whole({ on = "false", proto = "TCP", family = "6" })), 'value r1 on: "false"; value r1 proto: "TCP"; value r1 family: "6"')
  for _, k in ipairs({ "test", "comeback", "early", "unblocked" }) do t(k .. "=1", said(whole({ [k] = 1 })), "value r1 " .. k .. ": 1") end
  t("family 5", said(whole({ family = 5 })), "value r1 family: 5")
  t("a check that is no table", said(whole({ check = "https://a.example/" })), 'value r1 check: "https://a.example/"')
  t("a status that is no number", said(whole({ check = { url = "https://a.example/", status = "200", marker = "x" } })), 'value r1 status: "200"')
  for _, k in ipairs(M.SWITCHES) do t(k .. '="1"', said(whole(nil, { [k] = "1" })), "value nil " .. k .. ': "1"') end
  t("a revision that is no number", said(whole(nil, { rev = "3" })), 'value nil rev: "3"')
  t("rules as an object", said(whole(nil, { policies = { r1 = rule() } })), "value nil policies: { }")
  t("rules as a word", said(whole(nil, { policies = "none" })), 'value nil policies: "none"')
  t("a number among the entries", said(whole(nil, { lists = { { id = "l1", name = "A", entries = { "a.example", 5 } } } })), "value l1 entries: 5; list_empty l1 nil")
  t("null", select(2, build.parse('{"version":1,"policies":[{"on":null}]}'))[1][3], "null")
  t("the word null in a name", build.parse('{"version":1,"name":"a \\"null\\" b"}') ~= nil, true)
  t("nothing given: the defaults", (function() local p = M.normalize(whole()).policies[1]; return tostring(p.on) .. p.proto .. p.family .. tostring(p.test) end)(), "trueanyanynil")
  t("switched off", M.normalize(whole({ on = false })).policies[1].on, false)
  t("what the page sends", said(parse('{"version":1,"rev":0,"next":5,"lists":[{"id":"l1","name":"A","rev":1,"entries":["a.example"],"dedicated":{},"dns":false}],"devices":{},"profiles":[],"policies":[{"id":"r1","name":"R","on":true,"list":"l1","device":"","mode":"proxy","profile":"","proto":"any","family":4,"early":false,"unblocked":false,"test":false,"comeback":false}]}')), "accepted")

  group("WHOSE RULE IT IS")
  -- No device is every device: nothing that is wrong may be read as that.
  local D = { devices = { { id = "d1", name = "D", addresses = { "192.168.1.5" } } } }
  for name, v in pairs({ ["false"] = { false, "value r1 device: false" }, ["true"] = { true, "value r1 device: true" }, ["0"] = { 0, "value r1 device: 0" }, ["an array"] = { { "d1" }, "value r1 device: { }" },
    ["an empty array"] = { {}, "value r1 device: { }" }, ["an object"] = { { id = "d1" }, "value r1 device: { }" }, ["one that is not there"] = { "d9", "no_device r1 nil" }, ["a space"] = { " ", "no_device r1 nil" } }) do
    t("device: " .. name, said(whole({ device = v[1] }, D)), v[2])
  end
  t("device: null", (select(2, build.parse('{"version":1,"policies":[{"device":null}]}')) or {{}})[1][3], "null")
  t("no device, or an empty text: everybody", tostring(M.normalize(whole(nil, D)).policies[1].device) .. tostring(M.normalize(whole({ device = "" }, D)).policies[1].device), "nilnil")
  t("a model with a rule for a device it does not know", (function() local c = M.normalize(whole({ device = "d1" }, D)); c.devices = {}; local m, bad = M.build(c); return m and "built" or bad[1][1] end)(), "no_device")
  local function rules(own)
    local c = assert(M.normalize({ version = 1, enabled = true, lists = { { id = "l1", name = "L", entries = { "203.0.113.4" }, dedicated = { "203.0.113.4" } } },
      devices = D.devices, policies = { { id = "r1", name = "R", list = "l1", mode = "direct", early = true, unblocked = true, device = own } } }))
    local env = environment(c); env.engine = "mihomo"
    local plan, bad = require("tproxy_manager.resource_compile").plan(env)
    assert(plan, bad and bad[1] and tostring(bad[1][1]))
    local nft, ways = require("tproxy_manager.resource_compile").fragment(plan, numbered(plan)), {}
    for i, from in ipairs({ "192.168.1.5", "192.168.1.6" }) do ways[i] = M.decide(M.build(c), { source = net.ip(from), address = net.ip("203.0.113.4"), family = 4, proto = "tcp" }).way end
    local jump = nft:match("([^\n]*)goto res_do_r1")
    return table.concat(ways, " ") .. (jump:find("ip saddr @", 1, true) and ", limited" or ", for all")
  end
  t("a rule of a device: the model and the rules let out that one only", rules("d1"), "direct as_before, limited")
  t("a rule of nobody: everybody", rules(nil), "direct direct, for all")
  t("the same with an empty text", rules(""), "direct direct, for all")

  group("WHAT A CHECK IS ABOUT")
  local both, tcp, udp = { tcp = true, udp = true }, { tcp = true }, { udp = true }
  for _, c in ipairs({ { "any", both, "part" }, { "any", tcp, "tcp" }, { "any", udp, "nil" }, { "tcp", both, "tcp" }, { "udp", both, "nil" }, { "udp", tcp, "nil" } }) do
    t(c[1] .. ", a profile for " .. (c[2].tcp and "TCP " or "") .. (c[2].udp and "UDP" or ""), tostring(M.checked({ proto = c[1] }, c[2])), c[3])
  end
  local C = require "tproxy_manager.resource_compile"
  local one = { p = { id = "r1", mode = "zapret_proxy", proto = "any", early = true }, profile = both, slot = 1 }
  t("UDP has a switch of its own then", C.balancer(one, "tcp") .. " " .. C.balancer(one, "udp"), "tpm-res-r1 tpm-res-r1-udp")
  local n = { bits = { 27, 28, 29, 30, 31 }, own = 0x100, gen = 0 }
  local ok, body = pcall(C.early_body, nil, n, one, "reserve-tcp")
  t("before TPROXY only TCP goes to the reserve", ok and body[1] .. " / " .. tostring(body[2]:find("^meta l4proto udp ct mark set") ~= nil) .. " " .. #body or body, "meta l4proto tcp goto res_engine / true 2")
end

group("NUMBERS NOBODY ELSE USES")
do
  local build = require "tproxy_manager.resource_build"
  local compile = require "tproxy_manager.resource_compile"
  local plan = { pool = { {}, {} }, classes = { { key = "r1" } } }
  local function state(more)
    local s = { marks = "0x1 0x2", port_tcp = 61219, port_udp = 61219, ruleset = "", rules = "", queues = "", conntrack = "", sockets = "" }
    for k, v in pairs(more or {}) do s[k] = v end
    return s
  end
  local first = build.numbers(plan, state())
  t("five bits, one more, two queues, a port", #first.bits == 5 and first.own ~= nil and #first.queues == 2 and first.ports.r1 ~= nil, true)
  t("the first generation", first.gen, 0)
  local second = build.numbers(plan, state(), first)
  t("the next one after a change", second.gen, 1)
  t("queues and ports stay", second.queues[1] == first.queues[1] and second.ports.r1 == first.ports.r1, true)
  local taken = build.numbers(plan, state({ ruleset = string.format("\tmeta mark & 0x%08x == 0x%08x accept\n", first.bits[1], first.bits[1]) }))
  local clash = false
  for _, bit in ipairs(taken.bits) do clash = clash or bit == first.bits[1] end
  t("a bit of another program is left alone", clash or taken.own == first.bits[1], false)
  t("a queue another program listens to is left alone", build.numbers(plan, state({ queues = "61100 1 0 2 0 0 0 0 1\n" })).queues[1] ~= 61100, true)
  t("a port in use is left alone", build.numbers(plan, state({ sockets = "\n   0: 00000000:EF38 00000000:0000 0A" })).ports.r1 ~= 0xEF38, true)
  t("a foreign queue for the same packets is refused", select(2, build.numbers(plan, state({ ruleset = "\tudp dport 443 queue flags bypass to 200\n" }))), "foreign_queue")
  t("somebody who writes whole connection marks is refused", select(2, build.numbers(plan, state({ ruleset = "\tct mark set 0x00000001\n" }))), "mark_conflict")
  local function entry(numbers, code, gen, status) return string.format("ipv4 2 tcp 6 100 %s src=192.0.2.1 dst=198.51.100.9 sport=1 dport=2 mark=%d use=2\n", status, compile.value(numbers, code, gen)) end
  t("a generation with a living connection is passed over", build.numbers(plan, state({ conntrack = entry(first, 1, 1, "ESTABLISHED") }), first).gen, 2)
  t("a closed connection holds nothing", build.numbers(plan, state({ conntrack = entry(first, 1, 1, "TIME_WAIT") }), first).gen, 1)
  t("a connection of the engine holds nothing", build.numbers(plan, state({ conntrack = entry(first, 0, 1, "ESTABLISHED") }), first).gen, 1)
  local all = ""
  for gen = 1, compile.GENERATIONS - 1 do all = all .. entry(first, 2, gen, "ESTABLISHED") end
  local again = build.numbers(plan, state({ conntrack = all }), first)
  t("all in use: the oldest is taken and marked so", again.gen == 1 and again.reused, true)
end

print(string.format("\npassed %d, failed %d", pass, fail))
os.execute("rm -f " .. BASE .. "/site.dat " .. BASE .. "/ip.dat " .. BASE .. "/cut.dat " .. BASE .. "/text.dat")
os.exit(fail == 0 and 0 or 1)
