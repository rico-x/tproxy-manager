-- Traffic of resources: counting, joining with the records of the engine, windows and
-- advice, with a clock and connections of its own.
local S = require "tproxy_manager.resource_stats"
local pass, fail = 0, 0
local function t(name, got, want)
  if got == want then pass = pass + 1; print(string.format("  %-66s PASS", name))
  else fail = fail + 1; print(string.format("  %-66s FAIL  <- got %s, want %s", name, tostring(got), tostring(want))) end
end
local function group(name) print("\n== " .. name .. " ==") end
local MiB = 1024 * 1024

local function line(o)
  return string.format("ipv4     2 %s      6 100 %ssrc=%s dst=%s sport=%d dport=443 packets=9 bytes=%.0f src=%s dst=%s sport=443 dport=%d packets=9 bytes=%.0f [ASSURED] mark=%d zone=0 use=2",
    o.proto or "tcp", o.proto == "udp" and "" or "ESTABLISHED ", o.src or "192.168.1.100", o.dst or "203.0.113.9", o.sport, o.up, o.dst or "203.0.113.9", o.src or "192.168.1.100", o.sport, o.down, o.mark or 0)
end
local WAY = { [0] = "engine", [1] = "direct", [2] = "zapret", [31] = "outside" }
local function new(now, rule)
  return S.new({ now = now or 0, client = function(a) return a:match("^192%.168%.1%.") ~= nil end, meaning = function(m) return WAY[m] end, rule = rule or function() return nil end })
end
local function find(rows, name, way) for _, r in ipairs(rows) do if r.name == name and (not way or r.way == way) then return r end end return { up = 0, down = 0, sessions = 0, rule = "none" } end
local function say(s, now, sport, name, way, proto) s.event({ src = "192.168.1.100", sport = tostring(sport), proto = proto or "tcp", name = name, way = way }, now) end

group("LINES OF THE KERNEL")
local c = S.connection(line({ sport = 5, up = 11, down = 22, mark = 7 }))
t("both directions", c.up .. " " .. c.down .. " " .. c.mark, "11 22 7")
t("a protocol without ports", S.connection("ipv4     2 icmp     1 29 src=1.1.1.1 dst=2.2.2.2 type=8 code=0 id=1 packets=1 bytes=84 src=2.2.2.2 dst=1.1.1.1 type=0"), nil)
t("an entry without an answer", S.connection("ipv4     2 udp      17 29 src=1.1.1.1 dst=2.2.2.2 sport=1 dport=2 packets=1 bytes=84 [UNREPLIED] src=2.2.2.2 dst=1.1.1.1 sport=2 dport=1 packets=0 bytes=0 mark=0 zone=0 use=2").down, 0)
t("counting is off in the kernel", S.connection("ipv4     2 tcp      6 9 CLOSE src=1.1.1.1 dst=2.2.2.2 sport=1 dport=2 src=2.2.2.2 dst=1.1.1.1 sport=2 dport=1 mark=0 zone=0 use=2").up, nil)

group("COUNTING")
local s = new(0)
s.connections(line({ sport = 1, up = 5000, down = 9000, mark = 1 }), 0)
s.connections(line({ sport = 1, up = 5100, down = 9900, mark = 1 }) .. "\n" .. line({ sport = 2, up = 100, down = 0, mark = 2 }) .. "\n" .. line({ src = "198.51.100.7", sport = 3, up = 7, down = 7, mark = 1 }), 5)
local r = s.report(5).hour
t("what was before the start is not counted", r.total.direct.up .. " " .. r.total.direct.down, "100 900")
t("nor is it a session of this window", r.total.direct.sessions, 0)
t("no answer: bytes but no session", r.total.zapret.up .. " " .. r.total.zapret.sessions, "100 0")
s.connections(line({ sport = 2, up = 300, down = 4000, mark = 2 }), 10)
s.connections("", 15)
r = s.report(15).hour
t("a long connection is one session", r.total.zapret.sessions, 1)
t("and its bytes are counted once", r.total.zapret.up .. " " .. r.total.zapret.down, "300 4000")
s.connections(line({ sport = 2, up = 60, down = 70, mark = 2 }), 20)
s.connections(line({ sport = 2, up = 20, down = 30, mark = 2 }), 25)
r = s.report(25).hour
t("the port again, counters start anew: nothing negative", r.total.zapret.up .. " " .. r.total.zapret.down .. " " .. r.total.zapret.sessions, "380 4100 3")
t("somebody else's connection is not here", #r.rows, 2)
t("the window is not whole yet", r.whole, false)

s = new(0); s.connections("", 0)
local two = line({ sport = 8, up = 10, down = 1000, mark = 1 }) .. "\n" .. line({ sport = 8, dst = "203.0.113.20", up = 20, down = 2000, mark = 2 })
for now = 5, 50, 5 do s.connections(two, now) end
r = s.report(50).hour
t("one port, two addresses: each once", r.total.direct.down .. " " .. r.total.zapret.down .. " " .. r.total.direct.sessions, "1000 2000 1")
s = new(0); s.connections("", 0)
s.connections(line({ sport = 8, up = 10, down = 1000, mark = 1 }), 5); s.connections("", 10); s.connections(line({ sport = 8, up = 11, down = 1500, mark = 1 }), 15)
r = s.report(15).hour
t("left out of one listing: not counted again", r.total.direct.down .. " " .. r.total.direct.sessions, "1500 1")
s.connections("", 20); s.connections("", 51)
s.connections(line({ sport = 8, up = 11, down = 1500, mark = 1 }), 55)
t("long gone: another connection", s.report(55).hour.total.direct.down, 3000)
s = new(0); s.connections(line({ sport = 8, up = 10, down = 1000 }), 0)
say(s, 4, 8, "new.example", "proxy")
s.connections(line({ sport = 8, up = 10, down = 1000 }) .. "\n" .. line({ sport = 8, dst = "203.0.113.20", up = 1, down = 50 }), 5)
t("the record goes to the new one", find(s.report(5).hour.rows, "new.example").down, 50)

group("THE ENGINE'S RECORDS")
s = new(0, function(flow, name) return name == "a.example" and "r1" or nil end)
s.connections("", 0)
s.connections(line({ sport = 1, up = 10, down = 20 }), 5)
t("not known yet: not shown", #s.report(5).hour.rows, 0)
say(s, 6, 1, "a.example", "proxy")
s.connections(line({ sport = 1, up = 15, down = 40 }), 10)
r = find(s.report(10).hour.rows, "a.example")
t("the record came later: nothing is lost", r.way .. " " .. r.up .. " " .. r.down .. " " .. r.sessions .. " " .. r.rule, "proxy 15 40 1 r1")
say(s, 11, 2, "b.example", "engine_direct")
s.connections(line({ sport = 1, up = 15, down = 40 }) .. "\n" .. line({ sport = 2, up = 1, down = 2 }), 15)
t("the record came first", find(s.report(15).hour.rows, "b.example").down, 2)
s.connections(line({ sport = 3, up = 100, down = 200 }), 20)
s.connections(line({ sport = 3, up = 100, down = 300 }), 36)
r = s.report(36).hour
t("no record: unknown, on its own", find(r.rows, "", "unknown").down, 300)
t("and not given to any resource", find(r.rows, "203.0.113.9").down, 0)
say(s, 37, 3, "late.example", "proxy")
s.connections(line({ sport = 3, up = 100, down = 350 }), 40)
r = s.report(40).hour
t("a very late record: only what comes after it", find(r.rows, "late.example").down .. " " .. find(r.rows, "", "unknown").down, "50 300")
say(s, 41, 4, "", "proxy")
s.connections(line({ sport = 4, up = 1, down = 5 }), 45)
t("no name in the record: the address", find(s.report(45).hour.rows, "203.0.113.9").way, "proxy")
say(s, 46, 4, "told.example", "proxy")
s.connections(line({ sport = 4, up = 1, down = 9 }), 50)
t("the name in a second record", find(s.report(50).hour.rows, "told.example").down, 4)
s.connections(line({ sport = 5, up = 1, down = 9 }), 51); s.connections("", 52)
t("a short connection without a record is not lost", find(s.report(52).hour.rows, "", "unknown").down, 309)
say(s, 60, 9, "u.example", "proxy", "udp")
s.connections(line({ proto = "udp", sport = 9, up = 3, down = 4 }) .. "\n" .. line({ sport = 9, up = 30, down = 40 }), 61)
t("UDP and TCP with one port are different", find(s.report(61).hour.rows, "u.example").down, 4)

group("THE TUNNEL")
s = S.new({ now = 0, client = function(a) return a:match("^192%.168%.1%.") ~= nil end, meaning = function() return "direct" end, rule = function() return nil end,
  tunnel = function(c) return c.src == "198.51.100.2" and c.dport == "443" end })
s.connections("", 0)
s.connections(line({ src = "198.51.100.2", sport = 1, up = 500, down = 9000 }) .. "\n" .. line({ sport = 2, up = 5, down = 90 }), 5)
r = s.report(5).hour
t("apart from what clients got", r.total.tunnel.down .. " " .. r.total.direct.down .. " " .. #r.rows, "9000 90 1")

group("WINDOWS")
s = new(0); s.connections("", 0)
s.connections(line({ sport = 1, up = 0, down = 1000, mark = 1 }), 10); s.connections("", 20)
s.connections("", 3000)
t("50 minutes later it is in the hour", s.report(3000).hour.total.direct.down, 1000)
s.connections("", 3900)
t("after an hour it is not", s.report(3900).hour.total.direct.down, 0)
t("but in the day", s.report(3900).day.total.direct.down, 1000)
t("the hour is whole, the day is not", tostring(s.report(3900).hour.whole) .. " " .. tostring(s.report(3900).day.whole), "true false")
s.connections("", 86400 + 100)
t("after a day it is gone", s.report(86400 + 100).day.total.direct.down, 0)
s.connections(line({ sport = 7, up = 5, down = 50, mark = 1 }), 90000); s.clear(90001)
s.connections(line({ sport = 7, up = 5, down = 80, mark = 1 }), 90005)
t("cleared: only what came after", s.report(90005).day.total.direct.down .. " " .. s.report(90005).seconds, "30 4")

group("LIMITS")
s = new(0); s.connections("", 0)
local many = {}
for i = 1, 1000 do say(s, 1, i, "n" .. i .. ".example", "proxy"); many[i] = line({ sport = i, up = 1, down = i }) end
s.connections(table.concat(many, "\n"), 2)
r = s.report(2).hour
t("the number of rows is bounded", #r.rows <= S.ROWS + #S.WAYS, true)
t("and nothing is lost in the sum", r.total.proxy.down .. " " .. r.total.proxy.sessions, "500500 1000")

group("ADVICE")
local function rows(bytes, sessions, more)
  local row = { way = "proxy", rule = "", name = "a.example", client = "c", up = 0, down = bytes, sessions = sessions }
  for k, v in pairs(more or {}) do row[k] = v end
  return row
end
local O = { rules = { r1 = { mode = "proxy" }, r2 = { mode = "zapret_proxy" } }, hidden = { ["h.example"] = true }, address = function(n) return n:match("^[%d.]+$") ~= nil end }
local function names(list) local out = {}; for i, a in ipairs(S.advice(list, O)) do out[i] = a.name end return table.concat(out, " ") end
t("50 MiB and three sessions", names({ rows(50 * MiB, 3) }), "a.example")
t("a byte less", names({ rows(50 * MiB - 1, 3) }), "")
t("two sessions", names({ rows(50 * MiB, 2) }), "")
t("of two clients together", names({ rows(25 * MiB, 1), rows(25 * MiB, 2, { client = "d" }) }), "a.example")
t("a rule only through the proxy", names({ rows(90 * MiB, 9, { rule = "r1" }) }), "")
t("the reserve of a rule with zapret2", names({ rows(90 * MiB, 9, { rule = "r2" }) }), "a.example")
t("hidden", names({ rows(90 * MiB, 9, { name = "h.example" }) }), "")
t("not through the proxy", names({ rows(90 * MiB, 9, { way = "zapret" }), rows(90 * MiB, 9, { way = "unknown" }) }), "")
t("an address, no name, the sum of others", names({ rows(90 * MiB, 9, { name = "203.0.113.9" }), rows(90 * MiB, 9, { name = "" }), rows(90 * MiB, 9, { name = "*" }) }), "")
t("the order: by volume, then by name", names({ rows(60 * MiB, 3, { name = "c.example" }), rows(60 * MiB, 3, { name = "b.example" }), rows(70 * MiB, 3, { name = "z.example" }) }), "z.example b.example c.example")

group("MANY CONNECTIONS")
local function many(from, to, bytes) local o = {} for i = from, to do o[#o + 1] = line({ sport = i, dst = "203.0.113." .. i % 250, up = bytes, down = bytes, mark = 1 }) end return table.concat(o, "\n") end
s = S.new({ now = 0, flows = 100, client = function() return true end, meaning = function(m) return WAY[m] end, rule = function() return nil end })
s.connections("", 0); s.connections(many(1, 150, 10), 10)
r = s.report(10)
t("over the limit: said so, the rest is counted", tostring(r.lost) .. " " .. r.open .. " " .. r.hour.total.direct.up, "true 100 1000")
s.connections(many(1, 150, 30), 20)
t("those that are followed go on", s.report(20).hour.total.direct.up, 3000)
s.connections("", 30); s.connections("", 61); s.connections(many(201, 260, 10), 70)
t("the ended ones give way to new ones", s.report(70).open .. " " .. s.report(70).hour.total.direct.sessions, "60 160")
s = new(0); s.connections("", 0)
collectgarbage(); collectgarbage(); local before = collectgarbage("count")
s.connections(many(1, 5000, 10), 10)
collectgarbage(); collectgarbage()
t("5000 connections take less than 5 MiB", collectgarbage("count") - before < 5120, true)
local lines = many(1, 3, 20):gmatch("[^\n]+")
s.connections(lines, 20)
t("line by line is the same", s.report(20).hour.total.direct.up, 50030)

group("WITHOUT THE TABLE OF CONNECTIONS")
local function size(map) local n = 0 for _ in pairs(map) do n = n + 1 end return n end
s = new(0); s.connections("", 0); s.connections(many(1, 40, 100), 5)
for i = 1, 10000 do s.blind(5 + i / 1000); say(s, 5 + i / 1000, 10000 + i, "n" .. i .. ".example", "proxy") end
t("10000 records: bounded", size(s.names) <= S.EVENTS and size(s.queue) <= S.EVENTS, true)
t("  too many is said", s.report(106).lost, true)
s.tidy(200); t("they go by the clock alone", size(s.names) .. " " .. size(s.queue), "0 0")
r = s.report(200); t("the connections are still there", r.open .. " " .. r.hour.total.direct.up, "40 4000")
t("and the loss is shown", math.floor(r.blind), 194)
s.connections(many(1, 40, 150), 210); r = s.report(210)
t("back again: counted once", r.hour.total.direct.up .. " " .. r.hour.total.direct.sessions .. " " .. tostring(r.blind), "6000 40 nil")
local part, given = many(1, 10, 170):gmatch("[^\n]+"), 0
s.connections(function() given = given + 1; if given <= 10 then return part() end end, 220, function() return true end)
s.connections(function() end, 260, function() return true end); r = s.report(260)
t("a table that breaks off ends no connection", r.open .. " " .. r.hour.total.direct.up .. " " .. r.blind, "40 6200 40")
s.connections(many(1, 40, 170), 270); t("  nor is anything counted twice", s.report(270).hour.total.direct.up, 6800)
s = new(0); s.connections("", 0); say(s, 1, 77, "a.example", "proxy"); s.tidy(50); s.connections(line({ sport = 77, up = 5, down = 6 }), 51)
t("a record in time is used", find(s.report(51).hour.rows, "a.example").down, 6)
s = new(0); s.blind(3); s.connections(many(1, 5, 1000), 10); s.connections(many(1, 5, 1100), 20)
t("nothing to read in the beginning: only what comes after", s.report(20).hour.total.direct.up, 500)

print(string.format("\n%d passed, %d failed", pass, fail))
os.exit(fail == 0 and 0 or 1)
