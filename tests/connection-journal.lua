#!/usr/bin/env lua
--
-- Suite for the connection journal: filter validation, the nft ruleset built
-- from it, the parsers of `nft monitor trace` and of the three engines' logs,
-- and the join of both levels into groups.
--
-- Pure Lua, touches nothing. The log lines were captured on OpenWrt 24.10 with
-- nftables 1.1.1, Xray 25.1.30, sing-box 1.12.22 and Mihomo 1.19.35.

local J = require "tproxy_manager.journal"

local pass, fail = 0, 0
local function t(name, got, want)
  local ok = got == want
  if ok then pass = pass + 1 else fail = fail + 1 end
  print(string.format("  %-58s %s%s", name, ok and "PASS" or "FAIL",
    ok and "" or string.format("  <- got %s, want %s", tostring(got), tostring(want))))
end
local function group(name) print("\n== " .. name .. " ==") end
local function err_of(raw) local __, e = J.parse_filter(raw); return e end
local function ruleset(raw)
  local f = assert(J.parse_filter(raw))
  f.resolved = raw.resolved
  return J.build_ruleset(f)
end

group("filter")
t("empty filter is refused", err_of({}), "need_filter")
t("port alone is refused", err_of({ port = "443" }), "need_filter")
t("truncated address", err_of({ src = "1.2.3" }), "bad_src")
t("shell and nft syntax in dst", err_of({ dst = "a b;c" }), "bad_dst")
t("newline in dst", err_of({ dst = "example.com\nflush ruleset" }), "bad_dst")
t("quote in src", err_of({ src = "1.1.1.1' x" }), "bad_src")
t("port out of range", err_of({ src = "1.1.1.1", port = "70000" }), "bad_port")
t("duration over the ceiling", err_of({ src = "1.1.1.1", minutes = "241" }), "bad_minutes")
t("IPv4 src, IPv6 dst", err_of({ src = "10.0.0.1", dst = "2001:db8::1" }), "family")
t("a MAC is accepted", (J.parse_filter({ src = "1A:A7:C9:4F:62:2B" }) or {}).src_mac, "1a:a7:c9:4f:62:2b")
t("a domain is accepted", (J.parse_filter({ dst = "example.com" }) or {}).dst_domain, "example.com")

group("ruleset")
local rs = ruleset({ src = "192.168.77.50" })
t("own table only", rs:find("table inet " .. J.NFT_TABLE, 1, true) ~= nil, true)
t("no verdict but the marker", rs:match("meta mark") or rs:match("drop") or rs:match("reject") or rs:match("tproxy ip"), nil)
t("rate limited", rs:find("limit rate", 1, true) ~= nil, true)
t("new connections by default", rs:find("ct state new", 1, true) ~= nil, true)
t("every packet on request", ruleset({ src = "192.168.77.50", mode = "all" }):find("ct state new", 1, true), nil)
t("every resolved address is used",
  ruleset({ dst = "example.com", resolved = { "104.20.23.154", "172.66.147.243" } }):find("172.66.147.243", 1, true) ~= nil, true)

group("router trace")
local HEAD = 'iif "br-lan" ether saddr 1a:a7:c9:4f:62:2b ether daddr 76:c3:37:06:71:4e '
local V6 = HEAD .. "ip6 saddr fd77::50 ip6 daddr 2606:4700::6810:84e5 ip6 dscp cs0 ip6 ecn not-ect ip6 hoplimit 64 "
  .. "ip6 flowlabel 161364 ip6 nexthdr tcp ip6 length 40 tcp sport 60750 tcp dport 80 tcp flags == syn tcp window 64800 "
local V4 = HEAD .. "ip saddr 192.168.77.50 ip daddr 9.9.9.9 ip dscp cs0 ip ecn not-ect ip ttl 64 ip id 1 ip protocol tcp "
  .. "ip length 60 tcp sport 54772 tcp dport 80 tcp flags == syn tcp window 64240 "
local function trace(lines)
  local out = {}
  local p = J.router_parser({ table_name = "tp_mgr", mark_tcp = 1, mark_udp = 2 }, function(ev) out[#out + 1] = ev end)
  for __, l in ipairs(lines) do p.line("trace id 56a3b4a5 inet " .. l) end
  p.tick(true)
  return out[1] or {}, #out
end
local ev, n = trace({
  "tp_mgr prerouting packet: " .. V4,
  "tp_mgr prerouting rule meta l4proto tcp meta mark set 0x00000001 tproxy ip to 127.0.0.1:61219 accept (verdict accept)",
})
t("one event per packet", n, 1)
t("tproxy rule means proxy", ev.route, "proxy")
t("source address", ev.src, "192.168.77.50")
t("source port", ev.sport, "54772")
t("destination port", ev.dport, "80")
t("MAC", ev.mac, "1a:a7:c9:4f:62:2b")
ev = trace({ "tp_mgr prerouting packet: " .. V4,
  "tp_mgr prerouting rule ip daddr @bypass_hosts return (verdict return)" })
t("return means direct", ev.route, "direct")
t("and names the list", ev.reason, "dst_host")
t("not blocked", ev.blocked, "0")
ev = trace({ "tp_mgr prerouting packet: " .. V6, "tp_mgr prerouting policy accept meta mark 0x00000001 " })
t("IPv6 is parsed", ev.dst, "2606:4700::6810:84e5")
t("marked without a listener", ev.reason, "no_listener")
t("counts as blocked", ev.blocked, "1")
ev = trace({ "fw4 mangle_prerouting packet: " .. V4, "fw4 mangle_prerouting policy accept " })
t("no interception table", ev.reason, "inactive")

group("rule reasons")
for text, want in pairs({
  ['iifname != "br-lan" return'] = "iface",
  ["meta l4proto != { tcp, udp } return"] = "l4proto",
  ["fib daddr type { local, broadcast, multicast } return"] = "local",
  ["ip saddr != @lan_saddr4 return"] = "not_lan",
  ["ip daddr @direct_cidrs return"] = "onlink",
  ["ip daddr @bypass_cidrs return"] = "dst_net",
  ["ip6 daddr @bypass_hosts6 return"] = "dst_host",
}) do t(text, J.classify_rule(text), want) end

group("sing-box log")
local function feed(parser, lines)
  local out = {}
  for __, l in ipairs(lines) do out[#out + 1] = parser(l) end
  return out
end
local SB = "+0000 2026-12-24 07:45:50 "
local out = feed(J.singbox_parser(), {
  SB .. "INFO [982219697 0ms] inbound/tproxy[tproxy-in]: inbound connection from 192.168.77.50:35858",
  SB .. "INFO [982219697 0ms] inbound/tproxy[tproxy-in]: inbound connection to 104.20.23.154:80",
  SB .. "DEBUG [982219697 0ms] router: sniffed protocol: http, domain: example.com",
  SB .. "DEBUG [982219697 0ms] router: match[2] domain=example.com => route(direct)",
  SB .. "INFO [982219697 0ms] outbound/direct[direct]: outbound connection to example.com:80",
  SB .. "DEBUG [982219697 44ms] dns: exchanged example.com NOERROR 217",
})
t("one decision", #out, 1)
t("direct", out[1] and out[1].decision, "direct")
t("domain", out[1] and out[1].host, "example.com")
t("NOERROR is not an error", out[1] and out[1].error, "")

group("Mihomo log")
local types = { srv1 = "socks5" }
local mihomo = J.mihomo_parser(function(tag) return types[tag] end)
ev = mihomo('time="2026-12-24T07:46:08Z" level=info msg="[TCP] 192.168.77.50:37770 --> example.org:80 match DomainSuffix(example.org) using REJECT"') or {}
t("REJECT is a block", ev.decision, "block")
t("rule", ev.rule, "DomainSuffix(example.org)")
ev = mihomo('time="2026-12-24T07:46:11Z" level=info msg="[UDP] 192.168.77.50:53761 --> 8.8.8.8:53 match DstPort(53) using DIRECT"') or {}
t("DIRECT", ev.decision, "direct")
t("UDP", ev.proto, "udp")
ev = mihomo('time="2026-12-24T07:46:08Z" level=warning msg="[TCP] dial proxy (match Match/) 192.168.77.50:34098 --> neverssl.com:80 error: 127.0.0.1:19999 connect error: dial tcp 127.0.0.1:19999: connect: connection refused"') or {}
t("failed dial still names the outbound", ev.outbound, "proxy")
t("and carries the error", (ev.error or ""):find("connection refused", 1, true) ~= nil, true)
t("catch-all rule name", ev.rule, "Match")

group("Xray log")
types = { proxy = "vless", direct = "freedom", block = "blackhole" }
local function xray(tag)
  local r = feed(J.xray_parser(function(x) return types[x] end), {
    "2026/12/24 07:50:45.123456 from 192.168.77.50:42050 accepted tcp:104.20.23.154:80 [redirect -> " .. tag .. "]" })
  return r[1] or {}
end
t("freedom is direct", xray("direct").decision, "direct")
t("blackhole is a block", xray("block").decision, "block")
t("vless is proxy", xray("proxy").decision, "proxy")
t("tag", xray("proxy").outbound, "proxy")
local XR, XH, XD = "2026/12/24 10:03:42.776179 [Info] [35120] proxy/dokodemo: received request for 192.168.77.50:51590",
  "2026/12/24 10:03:42.776238 [Info] [35120] app/dispatcher: sniffed domain: x.example.com",
  "2026/12/24 10:03:42.776235 from 192.168.77.50:51590 accepted tcp:45.10.10.10:80 [tproxy -> block]"
for name, order in pairs({ ["domain before the decision"] = { XR, XH, XD }, ["domain after the decision"] = { XR, XD, XH },
  ["decision before the request"] = { XD, XR, XH } }) do
  local evs = feed(J.xray_parser(function(x) return types[x] end), order)
  for __, x in ipairs(evs) do x.time = 100 end
  local joined = J.merge({}, evs)
  t(name .. ": one row", #joined, 1)
  t(name .. ": the host is known", joined[1] and joined[1].host, "x.example.com")
end

local reused = feed(J.xray_parser(function(x) return types[x] end), { XR, XH, XD, XD })
t("a reused port does not inherit the domain", reused[2] and reused[2].host, "")

group("join and groups")
local function r(sport, route, blocked)
  return { time = 100, proto = "tcp", src = "10.0.0.2", sport = sport, dst = "1.2.3.4", dport = "443",
    iif = "br-lan", oif = "", mac = "", route = route, reason = "", rule = "", blocked = blocked or "0", block_rule = "" }
end
local function e(sport, decision)
  return { time = 101, proto = "tcp", src = "10.0.0.2", sport = sport, dst = "1.2.3.4", dport = "443",
    host = "example.com", decision = decision, outbound = "x", rule = "", error = "" }
end
local rows = J.merge(
  { r("1", "proxy"), r("2", "proxy"), r("3", "proxy"), r("4", "direct"), r("5", "direct", "1"), r("6", "proxy"), r("1", "proxy") },
  { e("1", "proxy"), e("2", "direct"), e("3", "block") })
local by = {}
for __, row in ipairs(rows) do by[row.sport] = row end
t("one row per connection", #rows, 6)
t("repeated packets are counted", by["1"].count, 2)
t("proxy", by["1"].group, "proxy")
t("direct by the engine", by["2"].group, "direct_engine")
t("blocked by the engine", by["3"].group, "blocked_engine")
t("direct by the router", by["4"].group, "direct_router")
t("blocked by the router", by["5"].group, "blocked_router")
t("no engine record", by["6"].group, "other")
t("domain comes from the engine", by["1"].host, "example.com")
t("row limit", #J.merge({ r("1", "proxy"), r("2", "proxy"), r("3", "proxy") }, {}, 2), 2)

group("resources")
t("registered domain", J.base_domain("rr3---sn-abc.googlevideo.com"), "googlevideo.com")
t("two-level zone", J.base_domain("www.bbc.co.uk"), "bbc.co.uk")
t("short second level is a name", J.base_domain("m.vk.ru"), "vk.ru")
t("bare zone", J.base_domain("co.uk"), "co.uk")
t("an address is not split", J.base_domain("1.2.3.4"), "1.2.3.4")
t("an IPv6 address is not split", J.base_domain("fd77::1"), "fd77::1")
local function h(sport, decision, host) local ev = e(sport, decision); ev.host = host; return ev end
local kept, sum = J.merge(
  { r("1", "proxy"), r("2", "proxy"), r("3", "proxy"), r("4", "direct"), r("5", "direct", "1"), r("6", "proxy") },
  { h("1", "proxy", "a.example.com"), h("2", "direct", "a.example.com."), h("3", "block", "B.example.com") }, 1)
t("the table is cut", #kept, 1)
t("the summary is not", sum.total, 6)
t("proxy total", sum.proxy, 1)
t("direct total, both levels", sum.direct, 2)
t("blocked total, both levels", sum.blocked, 2)
t("no decision total", sum.other, 1)
t("without a domain the address is the resource", sum.resources[1].name, "1.2.3.4")
t("trailing dot is dropped", sum.resources[2].name, "a.example.com")
t("connections of one host", sum.resources[2].total, 2)
t("host names are lowercased", sum.resources[3].name, "b.example.com")
t("ports", sum.resources[1].ports[1], "tcp/443")
local all = J.merge({ r("1", "proxy"), r("2", "direct") }, { h("1", "proxy", "x.org") })
local cut = J.summarize(all, 1)
t("over the limit goes to the rest", cut.rest.count, 1)
t("totals still add up", cut.rest.total + cut.resources[1].total, cut.total)
t("no rows", J.summarize({}).total, 0)

group("DHCP leases")
local leases = J.parse_leases("200 AA:BB:CC:00:00:01 192.168.1.20 phone *\n0 aa:bb:cc:00:00:02 192.168.1.3 * *\n"
  .. "50 aa:bb:cc:00:00:03 192.168.1.4 old *\nduid 0001\n200 1234 fd77::50 phone 0001\n", 100)
t("expired and IPv6 leases are left out", #leases, 2)
t("address order, infinite lease kept", leases[1].ip, "192.168.1.3")
t("unnamed client", leases[1].name, "")
t("name", leases[2].name, "phone")
t("MAC", leases[2].mac, "aa:bb:cc:00:00:01")

group("storage")
local line = J.encode(J.ENGINE_FIELDS, { time = 5, proto = "tcp", src = "a", sport = "1", dst = "b", dport = "2",
  host = "h", decision = "direct", outbound = "x", rule = "tab\there", error = "line\nbreak" })
t("one line per event", line:find("\n", 1, true), nil)
local back = J.decode(J.ENGINE_FIELDS, line)
t("time is a number again", back.time, 5)
t("a tab does not shift the fields", back.error ~= nil and back.error:match("^line") ~= nil, true)

print(string.format("\nTOTAL: PASS=%d FAIL=%d", pass, fail))
os.exit(fail == 0 and 0 or 1)
