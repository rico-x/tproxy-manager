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
s = new(); s.result("fail", 100); s.result("unsure", 110); s.result("fail", 170)
t("an answer that says nothing ends the row", s.way .. " " .. s.fails, "profile 1")
t("two in a row after it", s.result("fail", 180), "reserve")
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

group("THE HANDLER STOPS WHILE THE RESERVE IS USED")
local function ticks(s, from, to, there) local moved; for at = from, to do moved = s.handler(there, at) or moved end return moved end
local function failed(o) local s = new(o); s.handler(true, 1); s.result("fail", 330); s.result("fail", 340); return s end
s = failed(); ticks(s, 341, 344, false); ticks(s, 345, 355, true)
t("the reason is still the failure", s.way .. " " .. s.reason, "reserve failed")
log = run(s, 355, 5000, function() return "ok" end)
t("back after two fresh successes, five minutes at least", s.way .. " " .. tostring(log[1] >= 640 and log.changed == log[2] and log[2] - log[1] >= 60), "profile true")
s = failed({ comeback = false }); ticks(s, 341, 344, false); ticks(s, 345, 355, true); run(s, 355, 5000, function() return "ok" end)
t("without permission: only told", s.way .. " " .. tostring(s.ready), "reserve true")
s = failed({ probes = false }); ticks(s, 341, 344, false); ticks(s, 345, 5000, true)
t("without checks it stays", s.way .. " " .. tostring(s.due), "reserve nil")
s = failed(); s.result("ok", 650); s.handler(false, 660); ticks(s, 661, 700, true); s.result("ok", 705, 701)
t("a success from before the stop does not count", s.way .. " " .. s.oks, "reserve 1")
s = failed(); s.result("ok", 650); ticks(s, 660, 662, false); ticks(s, 663, 700, true); s.result("ok", 705, 655)
t("nor a check that began before it", s.way .. " " .. s.oks, "reserve 0")
s = failed(); s.handler(false, 400); s.result("ok", 401); s.result("ok", 470)
t("nor one without a handler", s.way .. " " .. s.oks, "reserve 0")
s = new(); s.manual("reserve", 5); ticks(s, 10, 20, false); ticks(s, 21, 900, true)
t("the user's choice stays", s.way .. " " .. s.reason, "reserve manual")
s = new(); s.manual("reserve", 5); s.handler(false, 6); s.handler(true, 7); s.manual("profile", 8); s.handler(true, 9); s.result("fail", 20, 19); s.result("fail", 40, 39)
t("after the user's return checks count again", s.way .. " " .. s.reason, "reserve failed")
local function held()
  local s = new(); s.result("fail", 0); s.result("fail", 10); run(s, 10, 400, function() return "ok" end)
  s.result("fail", 500); s.result("fail", 510); run(s, 510, 2400, function() return "ok" end); s.result("fail", 2500); s.result("fail", 2510); return s
end
s = held(); ticks(s, 2520, 2530, false); ticks(s, 2531, 9000, true)
t("only by hand: a stop of the handler changes nothing", s.way .. " " .. s.reason .. " " .. tostring(s.hold), "reserve failed true")
s = new(); s.handler(true, 1); t("an ordinary stop", ticks(s, 100, 103, false), "reserve")
t("ten seconds of work: back", ticks(s, 104, 113, true), nil)
t("  not sooner", ticks(s, 114, 114, true), "profile")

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
s = held(); again = new({ now = 2600 }); R.restore(again, R.saved(s), 2600)
t("only by hand stays", again.way .. " " .. again.reason .. " " .. tostring(again.hold), "reserve failed true")
run(again, 2600, 20000, function() return "ok" end); t("  also after successes", again.way, "reserve")
s = new(); s.result("fail", 0); s.result("fail", 10); run(s, 10, 400, function() return "ok" end); s.result("fail", 500); s.result("fail", 510)
again = new({ now = 600 }); R.restore(again, R.saved(s), 600); log = run(again, 600, 20000, function() return "ok" end)
t("a pause stays", again.way .. " " .. tostring(log.changed >= 510 + 1800), "profile true")
again = new({ now = 2320 }); R.restore(again, R.saved(s), 2320); t("  no longer than it lasted", again.pause, nil)
s = new(); s.result("fail", 0); s.result("fail", 10); run(s, 10, 400, function() return "ok" end)
again = new({ now = 420 }); R.restore(again, R.saved(s), 420); again.result("fail", 500); again.result("fail", 510)
t("a relapse is one although the process started anew", again.pause, 510 + 1800)
s = failed(); s.handler(false, 341); again = new({ now = 343 }); R.restore(again, R.saved(s), 343); ticks(again, 343, 344, false); ticks(again, 345, 600, true)
t("started anew without the handler: the failure is known", again.way .. " " .. again.reason, "reserve failed")
s = new(); s.manual("reserve", 5); again = new({ now = 9 }); R.restore(again, R.saved(s), 9); ticks(again, 9, 12, false); ticks(again, 13, 900, true)
t("the user's choice too", again.way .. " " .. again.reason, "reserve manual")
again = new({ now = 5 }); R.restore(again, require("luci.jsonc").parse(require("luci.jsonc").stringify(R.saved(held()))), 5)
t("through JSON; times to come are not taken", again.way .. " " .. #again.relapses, "reserve 0")

print(string.format("\n%d passed, %d failed", pass, fail))
os.exit(fail == 0 and 0 or 1)
