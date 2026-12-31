-- The "stable" mode of the Watchdog, its calculations only: the rating, the series of
-- checks, the decision and the plan of extra checks. The second half compares the decisions
-- with another implementation that knows nothing but the log of events.
local Q = require "tproxy_manager.watchdog_quality"
local pass, fail = 0, 0
local function t(name, got, want)
  if got == want then pass = pass + 1; print(string.format("  %-66s PASS", name))
  else fail = fail + 1; print(string.format("  %-66s FAIL  <- got %s, want %s", name, tostring(got), tostring(want))) end
end
local function group(name) print("\n== " .. name .. " ==") end

local DAY = 86400
local function cfg(extra)
  local raw = { interval = 60, background = 1800 }
  for k, v in pairs(extra or {}) do raw[k] = v end
  return (Q.settings(raw))
end
local function obs(at, ms, src, ok, total)
  total = total or 1
  ok = ms and (ok or total) or 0
  return { t = at, ms = ms, src = src or "c", ok = ok, total = total, out = ok == 0 and "failed" or ok == total and "full" or "partial" }
end
-- One observation a minute, the last one at `now`; false is a failure.
local function list(now, times, src, ok, total)
  local out = {}
  for i, ms in ipairs(times) do out[i] = obs(now - (#times - i) * 60, ms, src, ok, total) end
  return out
end
local function rep(value, count) local out = {}; for i = 1, count do out[i] = value end; return out end
local function join(...) local out = {}; for _, part in ipairs({ ... }) do for _, v in ipairs(part) do out[#out + 1] = v end end; return out end

group("Q01 WINDOW AND MEDIANS")
local now = 100000
for _, case in ipairs({ { 0, "none" }, { 1, "few" }, { 4, "few" }, { 5, "ok" }, { 30, "ok" }, { 31, "ok" }, { 50, "ok" } }) do
  local r = Q.rating(list(now, rep(100, case[1])), now, cfg())
  t(case[1] .. " observations: " .. case[2], r.state .. " " .. r.n, case[2] .. " " .. math.min(case[1], 30))
end
t("no observations: no score, not zero", Q.rating({}, now, cfg()).score, nil)
t("the window of 50", Q.rating(list(now, rep(100, 60)), now, cfg({ window = "50" })).n, 50)
t("the oldest leaves the window", Q.rating(list(now, join({ false }, rep(100, 30))), now, cfg()).score, 95)
t("  and is there one check earlier", Q.rating(list(now, join({ false }, rep(100, 29))), now, cfg()).s, 29)
t("an odd median", Q.median({ 9, 1, 5 }), 5)
t("an even median", Q.median({ 40, 10, 20, 31 }), 25.5)
t("no median of nothing", Q.median({}), nil)
local r = Q.rate(list(now, { 100, 110, 90, 200, 100 }))
t("L", r.L, 100); t("MAD", r.J, 10)
r = Q.rate(list(now, { 100, 200, 300, 400 }))
t("L of an even count", r.L, 250); t("MAD of an even count", r.J, 100)
t("exactly a day old counts", #Q.window({ obs(now - DAY, 100) }, now, 30), 1)
t("a second more does not", #Q.window({ obs(now - DAY - 1, 100) }, now, 30), 0)
t("what comes from the future does not count", #Q.window({ obs(now + 1, 100) }, now, 30), 0)

group("Q02 THE FORMULA")
t("5 full of 100 ms", Q.rate(list(now, rep(100, 5))).score, 95)
t("4 full of 100 ms, 1 failed", Q.rate(list(now, { 100, 100, 100, 100, false })).score, 76)
t("5 partial, 1 of 2, 100 ms", Q.rate(list(now, rep(100, 5), "c", 1, 2)).score, 88)
t("steady 900 ms", Q.rate(list(now, rep(900, 5))).score, 88)
t("steady 90 ms", Q.rate(list(now, rep(90, 5))).score, 95)
t("5 failures", Q.rate(list(now, rep(false, 5))).score, 0)
t("4 failures: no score yet", Q.rate(list(now, rep(false, 4))).score, nil)
t("times unknown: no score", Q.rate((function() local l = list(now, rep(100, 6)); for i = 1, 4 do l[i].ms = nil end; return l end)()).score, nil)
local function pair(ok_count, of, center, spread)
  local times = {}
  for i = 1, of do times[i] = i <= ok_count and center + (i % 2 == 0 and spread or -spread) or false end
  if ok_count % 2 == 1 then times[ok_count] = center end
  return Q.rate(list(now, times))
end
local quick, steady = pair(41, 50, 45, 38), pair(50, 50, 68, 4)
t("82%, 45 ms", string.format("%g %g %g", quick.R, quick.L, quick.J), "0.82 45 38")
t("100%, 68 ms", string.format("%g %g %g", steady.R, steady.L, steady.J), "1 68 4")
t("the steady one wins", quick.score .. " < " .. steady.score, "73 < 95")
local last = 101
for _, spread in ipairs({ 0, 5, 20, 60, 90 }) do
  local score = pair(50, 50, 100, spread).score
  t("a larger spread is no better: " .. spread, score <= last, true); last = score
end
last = 101
for failures = 0, 30, 6 do
  local score = Q.rate(list(now, join(rep(100, 30 - failures), rep(false, failures)))).score or 0
  t("more failures are worse: " .. failures, score < last, true); last = score
end
-- 100 * (0.85 + 0.15 * 200 / (200 + L)) is 94.5 at L = 2200 / 19.
t("a half is rounded up", Q.rate(list(now, rep(2200 / 19, 5))).score, 95)
t("  and a little less is not", Q.rate(list(now, rep(2200 / 19 + 0.01, 5))).score, 94)

group("RATING: AGE")
local c = cfg()
t("the limit: twice the full check", Q.fresh_for(c), 3600)
t("  three intervals when longer", Q.fresh_for(cfg({ interval = 1500 })), 4500)
t("  15 minutes stand for a full check that is off", Q.fresh_for(cfg({ background = 0 })), 1800)
t("  never above a day", Q.fresh_for(cfg({ background = 80000 })), DAY)
t("at the limit", Q.rating(list(now - 3600, rep(100, 5)), now, c).state, "ok")
t("a second later", Q.rating(list(now - 3601, rep(100, 5)), now, c).state, "stale")
t("all of it older than a day", Q.rating(list(now - DAY - 1, rep(100, 5)), now, c).state, "none")

group("SETTINGS")
local function setting(key, value) return tostring(Q.setting(key, value)) end
for _, case in ipairs({
  { "window", "", "30" }, { "window", "20", "20" }, { "window", "50", "50" }, { "window", "19", "nil" }, { "window", "51", "nil" },
  { "margin", "", "12" }, { "margin", "5", "5" }, { "margin", "40", "40" }, { "margin", "4", "nil" }, { "margin", "41", "nil" },
  { "hold", "", "600" }, { "hold", "60", "60" }, { "hold", "3600", "3600" }, { "hold", "59", "nil" }, { "hold", "3601", "nil" },
  { "hold", "6e2", "nil" }, { "hold", "0x100", "nil" }, { "hold", " 600", "nil" }, { "hold", "-600", "nil" }, { "hold", "600.5", "nil" },
  { "proactive", "", "0" }, { "proactive", "1", "1" }, { "proactive", "yes", "nil" }, { "adaptive", "2", "nil" },
  { "preferred", "", "" }, { "preferred", ("a1"):rep(16), ("a1"):rep(16) }, { "preferred", ("A1"):rep(16), "nil" },
  { "preferred", "a1", "nil" }, { "preferred", "../../etc/passwd", "nil" }, { "nothing", "1", "nil" },
}) do t(case[1] .. " = '" .. case[2] .. "'", setting(case[1], case[2]), case[3]) end
local all = { proactive = "1", adaptive = "1", failback = "1" }
local function damaged(key, value)
  local raw = { interval = 60 }
  for k, v in pairs(all) do raw[k] = v end
  raw[key] = value
  local set, bad = Q.settings(raw)
  return table.concat(bad, ",") .. " " .. tostring(set.proactive) .. " " .. tostring(set.adaptive) .. " " .. tostring(set.failback)
end
t("a damaged margin stops leaving a slow server only", damaged("margin", "x"), "margin false true true")
t("a damaged hold stops both voluntary changes", damaged("hold", "1"), "hold false true false")
t("a damaged preferred link stops the return only", damaged("preferred", "x"), "preferred true true false")
t("a damaged switch is off", damaged("proactive", "on"), "proactive false true true")

group("ORDER")
local function rated(...) return Q.rating(list(now, ...), now, c) end
local ratings = {
  a = rated(rep(100, 5)), b = rated({ 100, 100, 100, 100, false }), c = rated(rep(100, 2)), d = Q.rating({}, now, c),
  e = rated(rep(60, 5)), f = Q.rating(list(now - 4000, rep(10, 9)), now, c),
}
t("rated by score, the rest as they came", table.concat(Q.order({ "f", "d", "b", "c", "a", "e" }, ratings)), "eabfdc")
t("equal scores: the more available one", table.concat(Q.order({ "x", "y" }, {
  x = { state = "ok", score = 80, R = 0.9, J = 1, L = 50 }, y = { state = "ok", score = 80, R = 1, J = 9, L = 400 } })), "yx")
t("  then the smaller spread", table.concat(Q.order({ "x", "y" }, {
  x = { state = "ok", score = 80, R = 1, J = 9, L = 50 }, y = { state = "ok", score = 80, R = 1, J = 1, L = 400 } })), "yx")
t("  then the quicker one", table.concat(Q.order({ "x", "y" }, {
  x = { state = "ok", score = 80, R = 1, J = 1, L = 51 }, y = { state = "ok", score = 80, R = 1, J = 1, L = 50 } })), "yx")
t("  then as they came", table.concat(Q.order({ "z", "x", "y" }, {
  x = ratings.a, y = ratings.a, z = ratings.a })), "zxy")

--------------------------------------------------------------------------
-- A router in miniature: one scheduled check a minute, the reserves checked beside it
--------------------------------------------------------------------------

local function router(settings, names)
  local self = { cfg = cfg(settings), state = Q.new_state(), links = {}, order = names, now = 10000, log = {} }
  for _, name in ipairs(names) do self.links[name] = { obs = {}, usable = true, country_ok = true } end
  function self.add(name, ms, src, ok, total)
    local seen = self.links[name].obs
    seen[#seen + 1] = obs(self.now, ms, src, ok, total)
    if #seen > self.cfg.window then table.remove(seen, 1) end
    return seen[#seen]
  end
  function self.active(name) Q.set_active(self.state, name, self.now, true) end
  -- answers: ms by link, false for a failure; the reserves are checked 10 s earlier.
  function self.tick(answers, blocked, ok, total)
    self.now = self.now + 50
    for _, name in ipairs(names) do
      if name ~= self.state.active and answers[name] ~= nil then self.add(name, answers[name]) end
    end
    self.now = self.now + 10
    local mine = answers[self.state.active]
    local o = mine ~= nil and self.add(self.state.active, mine, "s", ok, total) or nil
    Q.tick(self.state, self.links[self.state.active].obs, o, self.now, self.cfg)
    local d = Q.decide({ state = self.state, cfg = self.cfg, order = names, links = self.links, blocked = blocked,
      answered = o ~= nil and o.out ~= "failed" }, self.now)
    self.log[#self.log + 1] = d.reason
    if d.action == "switch" then self.log[#self.log] = d.reason .. ">" .. d.target; self.active(d.target) end
    return d
  end
  function self.ticks(count, answers) local d; for _ = 1, count do d = self.tick(answers) end; return d end
  self.active(names[1])
  return self
end
local function switches(log) local n = 0; for _, r in ipairs(log) do if r:find(">") then n = n + 1 end end; return n end

group("R05 SHORT DELAYS")
local w = router({ proactive = "1" }, { "a", "b" })
w.ticks(20, { a = 80, b = 90 })
t("a warm router", w.log[4] .. " " .. w.log[5], "COLD_START STEADY")
w.tick({ a = 900, b = 90 }); t("one slow answer", w.log[#w.log] .. w.state.slow, "DEGRADED1")
w.tick({ a = 80, b = 90 }); t("and back", w.log[#w.log] .. w.state.slow, "STEADY0")
w.ticks(2, { a = 900, b = 90 }); w.ticks(5, { a = 80, b = 90 })
t("two slow answers and back: nothing changed", switches(w.log), 0)

group("R06 A SEVERE DELAY")
w = router({ proactive = "1" }, { "a", "c", "b" })
w.ticks(20, { a = 80, b = 90, c = 300 })
local d = w.ticks(2, { a = 900, b = 90, c = 300 }); t("after two checks", d.action .. " " .. d.reason, "keep DEGRADED")
t("the usual time does not move meanwhile", w.state.base, 80)
d = w.tick({ a = 900, b = 90, c = 300 })
t("after three", d.action .. " " .. d.reason .. " " .. tostring(d.target), "switch SEVERE_LATENCY b")
t("  although the difference is small", d.best_score - d.score, 7)
w.ticks(30, { a = 80, b = 90, c = 300 }); t("one change in all", switches(w.log), 1)
w = router({ proactive = "1" }, { "a", "b" })
w.ticks(20, { a = 80, b = 90 }); w.tick({ a = 900, b = false }); d = w.ticks(4, { a = 900, b = 90 })
t("a reserve that failed a moment ago is not one", d.action .. " " .. d.reason, "keep NO_BETTER_BACKUP")
d = w.tick({ a = 900, b = 90 }); t("  it is after five full answers", d.reason, "SEVERE_LATENCY")
w = router({ proactive = "1" }, { "a", "b" })
w.ticks(20, { a = 80, b = 90 }); d = w.ticks(8, { a = 900, b = 500 })
t("nor is one that is not twice as fast", d.action .. " " .. d.reason, "keep NO_BETTER_BACKUP")
w = router({ proactive = "1" }, { "a", "b" })
w.ticks(20, { a = 80, b = 90 }); d = w.ticks(8, { a = 900 })
t("nor one that was not checked meanwhile", d.action .. " " .. d.reason, "keep NO_BETTER_BACKUP")
w = router({ proactive = "0" }, { "a", "b" })
w.ticks(20, { a = 80, b = 90 }); d = w.ticks(20, { a = 900, b = 90 })
t("nothing happens without the permission", d.reason .. " " .. switches(w.log), "DEGRADED 0")
w = router({ proactive = "1" }, { "a", "b", "c", "d" })
w.ticks(20, { a = 80, b = 90, c = 90, d = 90 }); d = w.ticks(3, { a = 900, b = 90, c = 900, d = 900 })
t("most servers went slow together", d.reason, "COMMON_DEGRADATION")
w = router({ proactive = "1" }, { "a", "b" })
w.ticks(2, { a = 80, b = 90 }); d = w.ticks(10, { a = 900, b = 90 })
t("without a usual time there is nothing to compare with", w.state.slow .. " " .. switches(w.log), "0 0")

group("R06 THE HOLD")
w = router({ proactive = "1", hold = "3600" }, { "a", "b" })
w.ticks(20, { a = 80, b = 90 }); d = w.ticks(3, { a = 900, b = 90 })
t("a change has to wait", d.reason .. " " .. d.wanted .. " " .. d.target .. " " .. d.hold_left, "HOLD SEVERE_LATENCY b " .. (3600 - 23 * 60))
w.ticks(36, { a = 900, b = 90 }); t("  up to the last second of it", switches(w.log), 0)
w.tick({ a = 900, b = 90 }); t("  and then comes", switches(w.log), 1)
w = router({ proactive = "1" }, { "a", "b" })
w.ticks(20, { a = 80, b = 90 }); w.state.failed_at = w.now
d = w.ticks(9, { a = 900, b = 90 }); t("a change that failed is not repeated at once", d.reason .. " " .. switches(w.log), "HOLD 0")
w.tick({ a = 900, b = 90 }); t("  only after the hold", switches(w.log), 1)

group("R07 THE MARGIN")
-- The spread of the server at work decides here: its time stays below the severe one.
local function margin_of(margin)
  local r2 = router({ proactive = "1", margin = tostring(margin) }, { "a", "b" })
  r2.ticks(20, { a = 100, b = 100 })
  local d2
  for i = 1, 5 do d2 = r2.tick({ a = i % 2 == 0 and 420 or 580, b = 100 }); if d2.action == "switch" then break end end
  return d2, r2
end
d = margin_of(5)
local gap = d.best_score - d.score
t("above the margin", d.action .. " " .. d.reason, "switch FAILOVER")
d = margin_of(gap); t("equal to the margin of " .. gap, d.action, "switch")
local stays = router({ proactive = "1", margin = tostring(gap + 1) }, { "a", "b" })
stays.ticks(20, { a = 100, b = 100 }); d = stays.ticks(1, { a = 580, b = 100 }); d = stays.ticks(1, { a = 420, b = 100 }); d = stays.ticks(1, { a = 580, b = 100 })
t("a point below it", d.action .. " " .. d.reason .. " " .. (d.best_score - d.score), "keep NO_BETTER_BACKUP " .. gap)
w = router({ proactive = "1" }, { "a", "b" })
w.ticks(20, { a = 100, b = 100 })
for i = 1, 30 do w.tick(i % 2 == 0 and { a = 90, b = 140 } or { a = 140, b = 90 }) end
t("the leader changes 30 times: nobody moves", switches(w.log), 0)

group("R08 SOME CHECKS FAIL")
local function losses(bad)
  local r3 = router({ proactive = "1", hold = "60" }, { "a", "b" })
  for i = 1, 12 do r3.tick({ a = not bad[i] and 100 or false, b = 100 }) end
  return r3
end
w = losses({ [6] = true, [8] = true })
t("failures 6 and 8: signals at 10, 11, a change at 12", w.log[10] .. " " .. w.log[11] .. " " .. w.log[12], "DEGRADED DEGRADED FAILOVER>b")
t("  not at a check that failed itself", w.log[6] .. " " .. w.log[8], "FAILED_CHECK FAILED_CHECK")
w = losses({ [2] = true, [4] = true })
t("failures 2 and 4: gone at 12", w.log[10] .. " " .. w.log[11] .. " " .. w.log[12] .. " " .. switches(w.log), "DEGRADED DEGRADED STEADY 0")

group("R09 THE WAY BACK")
local function away(settings)
  local r4 = router(settings, { "a", "b" })
  Q.set_preferred(r4.state, "a", r4.now)
  r4.ticks(25, { a = 80, b = 90 }); r4.tick({ a = false, b = 90 }); r4.active("b")
  r4.ticks(3, { a = false, b = 90 })
  return r4
end
w = away({ failback = "1", hold = "60" })
w.ticks(2, { a = 80, b = 90 }); w.tick({ a = false, b = 90 }); t("two answers and a failure", switches(w.log), 0)
d = w.ticks(2, { a = 80, b = 90 }); t("the count starts anew", tostring(d.returned) .. " " .. switches(w.log), "2 0")
for i = 1, 60 do w.tick({ a = 80, b = 90 }); if switches(w.log) > 0 then w.at = w.at or i end end
t("one return after all conditions", switches(w.log) .. " " .. w.state.active, "1 a")
w = away({ failback = "0" }); w.ticks(80, { a = 80, b = 90 }); t("none without the permission", switches(w.log), 0)
w = away({ failback = "1", hold = "60" }); w.ticks(80, { a = 80, b = 90 }); t("proactive is not needed for it", w.state.active, "a")
w = away({ failback = "1", hold = "60" }); w.links.a.country_ok = false; w.ticks(80, { a = 80, b = 90 })
t("another country: stays", w.state.active, "b")
w = away({ failback = "1", hold = "60" }); w.links.a.usable = false; w.ticks(80, { a = 80, b = 90 })
t("not usable: stays", w.state.active, "b")
w = away({ failback = "1", hold = "60" }); w.ticks(80, { b = 90 }); t("not checked: stays", w.state.active, "b")
w = away({ failback = "1", hold = "60" }); Q.set_preferred(w.state, "b", w.now); w.ticks(80, { a = 80, b = 90 })
t("another preference: stays", w.state.active, "b")
w = router({}, { "a", "b" }); Q.set_preferred(w.state, "b", w.now)
for _, at in ipairs({ 10, 40, 80, 130, 150 }) do w.now = 10000 + at; w.add("b", 80) end
t("checks closer than the interval count once", Q.returned(w.links.b.obs, w.state, w.now, w.cfg), 3)
w.now = 10000 + 150 + 3601; w.add("b", 80); t("a long gap starts anew", Q.returned(w.links.b.obs, w.state, w.now, w.cfg), 1)
w.now = w.now + 60; w.add("b", 80, "c", 1, 2); t("so does a partial answer", Q.returned(w.links.b.obs, w.state, w.now, w.cfg), 0)

group("GUARDS")
for _, why in ipairs({ "TRIAL_ACTIVE", "WAN_DOWN", "SUBSCRIPTIONS_ONLY", "UNCERTAIN_ACTIVE" }) do
  w = router({ proactive = "1" }, { "a", "b" }); w.ticks(20, { a = 80, b = 90 })
  for _ = 1, 10 do d = w.tick({ a = 900, b = 90 }, why) end
  t(why, d.action .. " " .. d.reason, "keep " .. why)
end
w = router({ proactive = "1" }, { "a", "b" }); w.ticks(20, { a = 80, b = 90 }); w.ticks(2, { a = 900, b = 90 })
w.tick({ b = 90 }); t("a check that says nothing ends the series", w.state.slow, 0)
w = router({ proactive = "1" }, { "a", "b" }); w.ticks(20, { a = 80, b = 90 }); w.ticks(2, { a = 900, b = 90 })
Q.tick(w.state, w.links.a.obs, w.links.a.obs[#w.links.a.obs], w.now, w.cfg); t("the same check is counted once", w.state.slow, 2)
w.now = w.now + 200; w.tick({ a = 900, b = 90 }); t("after a long pause the count starts anew", w.state.slow, 1)
for _, flaw in ipairs({ "usable", "country_ok" }) do
  w = router({ proactive = "1" }, { "a", "b", "c" }); w.links.b[flaw] = false
  w.ticks(20, { a = 80, b = 90, c = 95 }); d = w.ticks(3, { a = 900, b = 90, c = 95 })
  t("R10 the best is not " .. flaw .. ": the next one", d.reason .. " " .. tostring(d.target), "SEVERE_LATENCY c")
end

group("EXTRA CHECKS")
local function plan_for(settings, names, minutes, answer, r5, ms)
  r5 = r5 or router(settings, names); local slots, asked, count, kinds, busiest = {}, {}, {}, {}, 0
  for i = 1, minutes do
    r5.tick(answer(i, r5.state.active))
    local hash, kind = Q.plan({ state = r5.state, cfg = r5.cfg, order = names, links = r5.links, answered = true }, slots, asked, r5.now)
    if hash then
      slots[#slots + 1] = { t = r5.now, kind = kind }; asked[hash] = r5.now
      count[hash] = (count[hash] or 0) + 1; kinds[#kinds + 1] = kind
      r5.now = r5.now + 2; r5.add(hash, ms and ms[hash] or 90); r5.now = r5.now - 2
    end
    local spent = 0
    for _, slot in ipairs(slots) do if r5.now - slot.t < 600 then spent = spent + 1 end end
    busiest = math.max(busiest, spent)
  end
  return { count = count, kinds = kinds, busiest = busiest, router = r5, slots = slots }
end
local calm = function(_, active) return { [active] = 80 } end
local names = {}; for i = 1, 12 do names[i] = "l" .. i end
t("none when they are off", #plan_for({}, names, 60, calm).slots, 0)
local p = plan_for({ adaptive = "1" }, names, 240, calm)
t("at most six in ten minutes", p.busiest <= 6, true)
local missed = 0; for i = 2, 12 do if not p.count[names[i]] then missed = missed + 1 end end
t("nobody is left out", missed, 0)
t("never the one at work", p.count.l1, nil)
p = plan_for({ adaptive = "1", proactive = "1" }, names, 240, calm)
local since, longest = 0, 0
for _, kind in ipairs(p.kinds) do since = kind == "other" and 0 or since + 1; longest = math.max(longest, since) end
t("every third goes to the others", longest <= 2, true)
p = plan_for({ adaptive = "1", proactive = "1" }, { "a", "b" }, 80, function(i) return { a = i > 60 and 900 or 80 } end)
t("a reserve is ready when the server goes slow", p.router.log[63], "SEVERE_LATENCY>b")
-- The preferred link had 27 good checks and the three failures that made the traffic leave.
local function gone(settings, names)
  local r5 = router(settings, names); Q.set_preferred(r5.state, "a", r5.now)
  for _ = 1, 27 do r5.tick({ a = 62, b = 101, c = 160, d = 170 }) end
  for _ = 1, 3 do r5.tick({ a = false }) end
  r5.active("b"); r5.log = {}; return r5
end
local function returned(p) for i, r in ipairs(p.router.log) do if r == "PREFERRED_RECOVERED>a" then return i end end end
local four, on = { "a", "b", "c", "d" }, { adaptive = "1", failback = "1", proactive = "1" }
p = plan_for(on, four, 240, function(_, active) return { [active] = 101 } end, gone(on, four), { a = 62, c = 160, d = 170 })
t("R11 three old failures: back when they weigh less, in about an hour", returned(p) and returned(p) > 10 and returned(p) <= 80 or returned(p), true)
t("  within the budget", p.busiest <= 6, true)
since, longest = 0, 0
for _, kind in ipairs(p.kinds) do since = kind == "other" and 0 or since + 1; longest = math.max(longest, since) end
t("  and every third went to the others", longest <= 2, true)
p = plan_for(on, four, 240, function(_, active) return { [active] = 101 } end, gone(on, four), { a = 900, c = 160, d = 170 })
t("a preferred link that is worse for good does not take the checks of the reserve", returned(p) == nil and p.count.a <= p.count.c + 3, true)
w = router({ adaptive = "1" }, { "a", "b" }); w.links.b.usable = false
t("a link on a pause is not asked", Q.plan({ state = w.state, cfg = w.cfg, order = w.order, links = w.links, answered = true }, {}, {}, w.now), nil)
w.links.b.usable = true
t("  but it is without one", Q.plan({ state = w.state, cfg = w.cfg, order = w.order, links = w.links, answered = true }, {}, {}, w.now), "b")
t("nor anybody while something forbids it", Q.plan({ state = w.state, cfg = w.cfg, order = w.order, links = w.links, answered = true, blocked = "TRIAL_ACTIVE" }, {}, {}, w.now), nil)

--------------------------------------------------------------------------
-- Q09: random sequences against a reference that has no state, only the log of events
--------------------------------------------------------------------------

local R = {}
local function ref_seen(log, hash, at, limit, only, after)
  local out = {}
  for _, e in ipairs(log) do
    if e.obs and e.hash == hash and e.t <= at and at - e.t <= 86400 and (not only or e.src == only) and (not after or e.t > after) then out[#out + 1] = e end
  end
  while #out > limit do table.remove(out, 1) end
  return out
end
-- The k-th smallest value by counting, no sorting.
local function kth(values, k)
  for _, v in ipairs(values) do
    local less, same = 0, 0
    for _, u in ipairs(values) do if u < v then less = less + 1 elseif u == v then same = same + 1 end end
    if less < k and k <= less + same then return v end
  end
end
local function middle(values) return (kth(values, math.floor((#values + 1) / 2)) + kth(values, math.floor(#values / 2) + 1)) / 2 end
local function ref_rate(seen)
  local good, share, times = 0, 0, {}
  for _, e in ipairs(seen) do
    if e.ok > 0 then good = good + 1; share = share + e.ok / e.total; times[#times + 1] = e.ms end
  end
  local out = { n = #seen, good = good, share = good > 0 and share / good or 0 }
  if #seen >= 5 and good == 0 then out.score, out.R, out.J, out.L = 0, 0, 0, 0 end
  if good >= 3 then
    local L = middle(times); local dev = {}
    for i, v in ipairs(times) do dev[i] = v > L and v - L or L - v end
    local J = middle(dev)
    local exact = 100 * good / #seen * (0.5 + 0.15 * share / good + 10 / (50 + J) + 30 / (200 + L))
    out.score, out.R, out.J, out.L = math.floor(exact + 0.500000001), good / #seen, J, L
  end
  return out
end
local function ref_full(log, hash, at, set)
  local seen = ref_seen(log, hash, at, set.window)
  local out = ref_rate(seen)
  local limit = math.min(86400, math.max(3 * set.interval, 2 * set.background))
  out.ready = #seen >= 5 and out.score ~= nil and at - seen[#seen].t <= limit
  out.old = #seen > 0 and at - seen[#seen].t > limit
  return out
end
local function ref_first(a, b) -- a strictly better than b
  for _, key in ipairs({ { "score", 1 }, { "R", 1 }, { "J", -1 }, { "L", -1 } }) do
    local x, y = a[key[1]] * key[2], b[key[1]] * key[2]
    if x ~= y then return x > y end
  end
  return false
end
-- The series as a function of the log: walks the scheduled checks since the last event that
-- breaks one.
local function ref_series(log, set, active, since)
  local checks = {}
  for _, e in ipairs(log) do if e.check and e.t > since then checks[#checks + 1] = e end end
  local out = { slow = 0, far = 0, loss = 0 }
  local before
  for _, e in ipairs(checks) do
    if before and e.t - before > 3 * set.interval then out = { slow = 0, far = 0, loss = 0 } end
    before = e.t
    if e.none then out = { slow = 0, far = 0, loss = 0 }
    else
      if out.slow == 0 then
        local usual = {}
        for _, p2 in ipairs(ref_seen(log, active, e.t, set.window)) do
          if p2.src == "s" and p2.t < e.t and p2.ok == p2.total then usual[#usual + 1] = p2.ms end
        end
        out.base, out.from = #usual >= 5 and middle(usual) or nil, e.t
      end
      if e.ok == e.total and out.base and e.ms > 350 and e.ms > 2 * out.base then
        out.slow = out.slow + 1
        out.far = (e.ms >= 600 and e.ms >= 3 * out.base) and out.far + 1 or 0
      else out.slow, out.far = 0, 0 end
      local ten, lost, first = ref_seen(log, active, e.t, 10, "s", since), 0, nil
      for _, p2 in ipairs(ten) do if p2.ok == 0 then lost = lost + 1; first = first or p2.t end end
      if #ten == 10 and lost >= 2 then out.loss = out.loss + 1; if out.loss == 1 then out.lost_from = first end
      else out.loss = 0 end
    end
  end
  return out
end
local function ref_worse(log, hash, from, at, limit)
  local usual, seen = {}, ref_seen(log, hash, at, limit)
  for _, e in ipairs(seen) do if e.t < from and e.ok == e.total then usual[#usual + 1] = e.ms end end
  local e = seen[#seen]
  if #usual < 3 or e.t < from then return nil end
  return e.ok == 0 or (e.ok == e.total and e.ms > 350 and e.ms > 2 * middle(usual))
end
local function three(seen) -- the median of the last three full times
  local times = {}
  for i = #seen, 1, -1 do if seen[i].ok == seen[i].total and #times < 3 then times[#times + 1] = seen[i].ms end end
  return #times == 3 and middle(times) or nil
end
function R.decide(log, w2, at)
  local set = w2.set
  local active, since, pref, gone, vfail
  for _, e in ipairs(log) do
    if e.active then
      if active and active == pref and e.active ~= active then gone = e.t end
      active, since = e.active, e.t
    elseif e.preferred then
      if e.preferred ~= pref then pref, gone = e.preferred, e.t end
    elseif e.vfail then vfail = e.t end
  end
  local check = log[#log]
  if w2.blocked then return "keep", w2.blocked end
  if check.none or check.ok == 0 then return "keep", "FAILED_CHECK" end
  local wait = math.max(since, vfail or 0) + set.hold - at
  local series = ref_series(log, set, active, since)
  local target, why
  if set.failback and pref and pref ~= active and w2.usable[pref] and w2.country[pref] then
    local seen, count, mark, prev = ref_seen(log, pref, at, set.window), 0, nil, at
    local limit = math.min(86400, math.max(3 * set.interval, 2 * set.background))
    for i = #seen, 1, -1 do
      local e = seen[i]
      if e.t <= gone or e.ok < e.total or prev - e.t > limit then break end
      prev = e.t
      if not mark or mark - e.t >= set.interval then count = count + 1; mark = e.t end
    end
    local theirs, mine = ref_full(log, pref, at, set), ref_full(log, active, at, set)
    if count >= 3 and theirs.ready and mine.ready and theirs.score >= 85 and theirs.score + 5 >= mine.score then
      target, why = pref, "PREFERRED_RECOVERED"
    end
  end
  if not target and set.proactive and (series.slow >= 3 or series.loss >= 3) then
    local from = at
    if series.slow >= 3 then from = math.min(from, series.from) end
    if series.loss >= 3 then from = math.min(from, series.lost_from) end
    local mine_seen = ref_seen(log, active, at, 5, "s", since)
    local mine = ref_rate(mine_seen)
    if #mine_seen < 5 or not mine.score then why = "COLD_START"
    else
      local my_time = three(ref_seen(log, active, at, 1000, "s", since))
      local worse, fine, best = 0, 0, nil
      for _, name in ipairs(w2.names) do
        if name ~= active then
          local g = ref_worse(log, name, from, at, set.window)
          if g == true then worse = worse + 1 elseif g == false then fine = fine + 1 end
        end
      end
      why = "NO_BETTER_BACKUP"
      if worse >= 2 and worse >= fine then why = "COMMON_DEGRADATION"
      else
        for _, name in ipairs(w2.names) do
          local seen = ref_seen(log, name, at, set.window)
          local five = ref_rate(ref_seen(log, name, at, 5))
          local n = #seen
          if name ~= active and w2.usable[name] and w2.country[name] and n >= 5 and ref_full(log, name, at, set).ready
            and five.score and five.share >= mine.share and seen[n].ok == seen[n].total and seen[n - 1].ok == seen[n - 1].total
            and at - seen[n].t <= math.max(120, 2 * set.interval) then
            local diff, time = five.score - mine.score, three(seen)
            local ok = series.loss >= 3 and diff >= set.margin
            local plain = false
            if series.slow >= 3 and time and my_time then
              ok = ok or (diff >= set.margin and time <= 0.8 * my_time and my_time - time >= 50)
              plain = not ok and series.far >= 3 and my_time >= 2 * time and five.good == 5 and five.share == 1
                and five.score >= 85 and five.score >= mine.score and ref_full(log, name, at, set).score >= mine.score
            end
            if (ok or plain) and (not best or ref_first(five, best)) then
              best = five; target = name; why = plain and "SEVERE_LATENCY" or "FAILOVER"
            end
          end
        end
      end
    end
  end
  if target then
    if wait > 0 then return "keep", "HOLD", target end
    return "switch", why, target
  end
  if why then return "keep", why end
  if series.slow > 0 or series.loss > 0 then return "keep", "DEGRADED" end
  local mine = ref_full(log, active, at, set)
  if mine.n == 0 or (not mine.ready and not mine.old) then return "keep", "COLD_START" end
  return "keep", mine.old and "STALE" or "STEADY"
end

group("Q09 RANDOM SEQUENCES")
local SEED, COUNT = tonumber(os.getenv("TPM_SEED") or "") or 20261229, tonumber(os.getenv("TPM_SEQUENCES") or "") or 5000
local seed
local function rnd(n) seed = (seed * 16807) % 2147483647; return seed % n + 1 end
local reasons, moved, wrong, broken, checks = {}, 0, nil, nil, 0
for number = 1, COUNT do
  seed = (SEED + number * 7919) % 2147483646 + 1
  local names2 = { "a", "b", "c", "d" }; for _ = rnd(3), 3 - 1 do table.remove(names2) end
  local raw = { interval = 60, background = ({ 0, 600, 1800 })[rnd(3)], window = tostring(({ 20, 30, 50 })[rnd(3)]),
    margin = tostring(({ 5, 12, 25 })[rnd(3)]), hold = tostring(({ 60, 300, 900 })[rnd(3)]),
    proactive = tostring(rnd(4) > 1 and 1 or 0), failback = tostring(rnd(3) > 1 and 1 or 0) }
  local set = Q.settings(raw)
  local state, links, log, at = Q.new_state(), {}, {}, 5000
  local w2 = { set = set, names = names2, usable = {}, country = {} }
  local mood, usual = {}, {}
  for _, name in ipairs(names2) do
    links[name] = { obs = {}, usable = true, country_ok = true }; w2.usable[name], w2.country[name] = true, true
    usual[name] = 40 + rnd(120); mood[name] = "good"
  end
  local function activate(name) Q.set_active(state, name, at, true); log[#log + 1] = { t = at, active = name } end
  local function look(name, src)
    local total = rnd(5) == 1 and 2 or 1
    local ms = usual[name] + rnd(30) + (mood[name] == "slow" and 400 + rnd(500) or 0)
    local ok = total
    if mood[name] == "dead" or (mood[name] == "lossy" and rnd(4) == 1) then ok = 0
    elseif total == 2 and rnd(3) == 1 then ok = 1 end
    local e = { t = at, obs = true, hash = name, src = src, ok = ok, total = total, ms = ok > 0 and ms or nil }
    local o = { t = at, src = src, ok = ok, total = total, ms = e.ms, out = ok == 0 and "failed" or ok == total and "full" or "partial" }
    local seen = links[name].obs; seen[#seen + 1] = o
    while #seen > set.window do table.remove(seen, 1) end
    return e, o
  end
  if rnd(2) == 1 then local pref = names2[rnd(#names2)]; Q.set_preferred(state, pref, at); log[#log + 1] = { t = at, preferred = pref } end
  at = at + 1; activate(names2[1])
  for step = 1, 32 do
    for _, name in ipairs(names2) do if rnd(14) == 1 then mood[name] = ({ "good", "good", "slow", "slow", "lossy", "dead" })[rnd(6)] end end
    if rnd(60) == 1 then local name = names2[rnd(#names2)]; links[name].usable = not links[name].usable; w2.usable[name] = links[name].usable end
    if rnd(60) == 1 then local name = names2[rnd(#names2)]; links[name].country_ok = not links[name].country_ok; w2.country[name] = links[name].country_ok end
    at = at + 20
    if rnd(3) > 1 then
      for _, name in ipairs(names2) do if name ~= state.active then log[#log + 1] = (look(name, "c")); end; at = at + 1 end
    end
    if rnd(80) == 1 then activate(names2[rnd(#names2)]) end
    if rnd(80) == 1 then local pref = names2[rnd(#names2)]; Q.set_preferred(state, pref, at); log[#log + 1] = { t = at, preferred = pref } end
    if rnd(100) == 1 then state.failed_at = at; log[#log + 1] = { t = at, vfail = true } end
    at = at + 40 + (rnd(50) == 1 and 400 or 0)
    w2.blocked = rnd(40) == 1 and "TRIAL_ACTIVE" or nil
    local o
    if rnd(30) == 1 then log[#log + 1] = { t = at, check = true, none = true }
    else local e; e, o = look(state.active, "s"); e.check = true; log[#log + 1] = e end
    Q.tick(state, links[state.active].obs, o, at, set)
    local got = Q.decide({ state = state, cfg = set, order = names2, links = links, blocked = w2.blocked, answered = o ~= nil and o.out ~= "failed" }, at)
    local action, why, target = R.decide(log, w2, at)
    checks = checks + 1
    reasons[got.reason] = (reasons[got.reason] or 0) + 1
    if not wrong and (got.action ~= action or got.reason ~= why or got.target ~= target) then
      wrong = string.format("sequence %d step %d: got %s %s %s, want %s %s %s", number, step, got.action, got.reason, tostring(got.target), action, why, tostring(target))
    end
    if got.action == "switch" then
      moved = moved + 1
      local allowed = got.hold_left == 0 and got.target ~= state.active and links[got.target].usable and links[got.target].country_ok
        and not w2.blocked and o and o.out ~= "failed" and (got.reason == "PREFERRED_RECOVERED" and set.failback or set.proactive)
      if not allowed then broken = broken or (number .. ":" .. step) end
      activate(got.target)
    end
    if wrong then break end
  end
  if wrong then break end
end
print("  seed " .. SEED .. ", " .. COUNT .. " sequences, " .. checks .. " checks, " .. moved .. " changes")
local seen = {}; for why, count in pairs(reasons) do seen[#seen + 1] = why .. "=" .. count end; table.sort(seen); print("  " .. table.concat(seen, " "))
t("every decision is that of the reference", wrong, nil)
t("no change that was not allowed", broken, nil)
for _, why in ipairs({ "SEVERE_LATENCY", "FAILOVER", "PREFERRED_RECOVERED", "HOLD", "NO_BETTER_BACKUP", "COMMON_DEGRADATION" }) do
  t("the sequences reach " .. why, (reasons[why] or 0) >= math.min(20, COUNT / 100), true)
end

print(string.format("\n%d passed, %d failed", pass, fail))
os.exit(fail == 0 and 0 or 1)
