-- The reserve of a rule and the way back: thresholds, intervals and pauses.
local R = require "tproxy_manager.resource_recovery"
local pass, fail = 0, 0
local function t(name, got, want)
  if got == want then pass = pass + 1; print(string.format("  %-66s PASS", name))
  else fail = fail + 1; print(string.format("  %-66s FAIL  <- got %s, want %s", name, tostring(got), tostring(want))) end
end
local function group(name) print("\n== " .. name .. " ==") end
local function new(o) o = o or {}; o.now = o.now or 0; if o.probes == nil then o.probes = true end; if o.comeback == nil then o.comeback = true end; return R.new(o) end
-- Runs the checks when they are due. what(now) says how a check ends.
local function run(s, from, to, what)
  local log, now = {}, from
  while s.due and s.due <= to do
    now = math.max(now, s.due)
    local was = s.way
    s.result(what(now), now)
    log[#log + 1] = now
    if s.way ~= was then log.changed = log.changed or now end
  end
  return log
end

group("FAILURES")
local s = new()
t("one failure changes nothing", tostring(s.result("fail", 100)) .. " " .. s.way, "nil profile")
t("the second is asked for ten seconds later", s.due, 110)
t("a second one too early does not count", tostring(s.result("fail", 105)), "nil")
t("two in a row: the reserve", s.result("fail", 110), "reserve")
s = new(); s.result("fail", 100); s.result("ok", 110); s.result("fail", 420)
t("a success between them starts anew", s.way, "profile")
s = new(); s.result("fail", 100); s.result("unsure", 110); s.result("unsure", 170)
t("both ways fail: nothing is decided", s.way, "profile")
s = new()
t("no handler: at once", s.handler(false, 7), "reserve")
t("said once", s.handler(false, 9), nil)
s.handler(true, 20)
t("the handler is back, not yet stable", s.way, "reserve")
s.handler(false, 25); s.handler(true, 27); s.handler(true, 36)
t("it went away again meanwhile", s.way, "reserve")
t("stable: back to the profile", s.handler(true, 37), "profile")

group("WITHOUT PERMISSION")
s = new({ probes = false })
t("no checks of its own", s.due, nil)
s.handler(false, 5)
t("the reserve works all the same", s.way, "reserve")
s = new({ probes = false }); s.result("fail", 1); s.result("fail", 20)
t("nor on the reserve", s.way .. " " .. tostring(s.due), "reserve nil")
s = new({ comeback = false }); s.result("fail", 1); s.result("fail", 20)
run(s, 20, 5000, function() return "ok" end)
t("checks without a return: told, not done", s.way .. " " .. tostring(s.ready) .. " " .. tostring(s.due), "reserve true nil")

group("THE WAY BACK")
s = new(); s.result("fail", 0); s.result("fail", 10)
local log = run(s, 10, 20000, function() return "fail" end)
local gaps = {}
for i = 1, 7 do gaps[i] = (log[i] - (i == 1 and 10 or log[i - 1])) / 60 end
t("5, 10, 20, 40 and then every 60 minutes", table.concat(gaps, " "):gsub("%.0", "") .. "", "5 10 20 40 60 60 60")
s = new(); s.result("fail", 0); s.result("fail", 10)
log = run(s, 10, 2000, function() return "ok" end)
t("two successes a minute apart", log[1] .. " " .. log[2], "310 370")
t("and back", s.way .. " " .. log.changed, "profile 370")
s = new(); s.result("fail", 0); s.result("fail", 10); s.result("ok", 20); s.result("ok", 25)
t("two at once are one", s.way .. " " .. s.oks, "reserve 1")
s.result("ok", 85)
t("not before five minutes on the reserve", s.way .. " " .. s.due, "reserve 310")
s = new(); s.result("fail", 0); s.result("fail", 10); s.result("ok", 310); s.result("fail", 370)
t("a failure in between", s.oks .. " " .. s.way, "0 reserve")

group("AGAIN AND AGAIN")
s = new(); s.result("fail", 0); s.result("fail", 10); run(s, 10, 400, function() return "ok" end)
s.result("fail", 500); s.result("fail", 510)
t("a relapse: a pause of 30 minutes", s.pause, 510 + 1800)
run(s, 510, 2309, function() return "ok" end)
t("no return during it", s.way, "reserve")
run(s, 2310, 2400, function() return "ok" end)
t("after it", s.way, "profile")
s.result("fail", 2500); s.result("fail", 2510)
t("the second within an hour: only by hand", s.hold, true)
run(s, 2510, 90000, function() return "ok" end)
t("and it stays so", s.way .. " " .. tostring(s.ready), "reserve true")
t("the user returns it", s.manual("profile", 90001) .. " " .. tostring(s.hold), "profile nil")
s = new(); s.manual("reserve", 5)
t("the user's reserve is not checked", s.due, nil)
s.handler(true, 6); s.handler(true, 600); s.result("ok", 700); s.result("ok", 800)
t("and not left by itself", s.way, "reserve")
s = new(); s.result("fail", 0); s.result("fail", 10); run(s, 10, 400, function() return "ok" end)
s.result("fail", 380 + 700); s.result("fail", 380 + 710)
t("a failure after more than 10 minutes is no relapse", s.pause, nil)

group("THIRTY CHANGES")
s = new({ spread = function(n) return math.floor(n / 2) end })
local changes, checks, now = 0, 0, 0
for _ = 1, 30 do
  for step = 1, 120 do
    now = now + 5
    if s.due and now >= s.due then checks = checks + 1; if s.result(step <= 60 and "fail" or "ok", now) then changes = changes + 1 end end
  end
end
t("at most two changes an hour (" .. changes .. ")", changes <= now / 1800, true)
t("few checks (" .. checks .. " in " .. now / 60 .. " minutes)", checks <= now / 60, true)

group("AFTER A RESTART")
s = new(); s.result("fail", 0); s.result("fail", 10); s.result("ok", 310)
local again = new({ now = 5 }); R.restore(again, R.saved(s), 5)
t("the reserve stays, old successes do not", again.way .. " " .. again.oks .. " " .. again.due, "reserve 0 305")
again = new({ now = 5 }); R.restore(again, { way = "reserve", reason = "handler" }, 5)
t("a handler that was away is looked at anew", again.way, "profile")
again = new({ now = 5, probes = false }); R.restore(again, R.saved(s), 5)
t("no permission: no checks", again.due, nil)

print(string.format("\n%d passed, %d failed", pass, fail))
os.exit(fail == 0 and 0 or 1)
