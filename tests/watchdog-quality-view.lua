#!/usr/bin/env lua
-- What the Watchdog tab shows of the "stable" mode: words for every decision, the order by
-- rating over the whole list, the settings, and nothing of a name taken for markup. The
-- history here is written by the test itself.
local fs = require "nixio.fs"
local dir = "/tmp/tpm-quality-view." .. require("nixio").getpid()
os.execute("rm -rf " .. dir .. "; mkdir -p -m 700 " .. dir)
package.loaded["tproxy_manager.watchdog_quality_store"] = nil
local V = require "tproxy_manager.watchdog_quality_view"
local Q = require "tproxy_manager.watchdog_quality"
local xml = require "luci.xml"
local pcdata = xml.pcdata
local function _(text) return text end
local pass, fail = 0, 0
local function t(name, got, want)
  local ok = got == want
  if ok then pass = pass + 1 else fail = fail + 1 end
  print(string.format("  %-74s %s%s", name, ok and "PASS" or "FAIL", ok and "" or string.format("  <- got %s, want %s", tostring(got), tostring(want))))
end
local function has(html, text) return html:find(text, 1, true) ~= nil end

print("== WORDS ==")
local kept = "The current server is kept: "
t("the reserve is not better enough", V.reason_text({ reason = "NO_BETTER_BACKUP", score = 88, best_score = 95, need = 12 }, _), kept .. "the reserve is better by 7 points, 12 are needed")
t("it is not better at all", V.reason_text({ reason = "NO_BETTER_BACKUP", score = 95, best_score = 95, need = 12 }, _), kept .. "no reserve server is better")
t("better by the margin, but not faster", V.reason_text({ reason = "NO_BETTER_BACKUP", score = 80, best_score = 95, need = 12 }, _), kept .. "no reserve server is clearly faster")
t("nothing to compare with", V.reason_text({ reason = "NO_BETTER_BACKUP", score = 80 }, _), kept .. "no reserve server has enough fresh checks")
t("the pause tells how long", has(V.reason_text({ reason = "HOLD", hold_left = 125 }, _), "2 min left"), true)
local source, wordless = "", {}
for __, path in ipairs({ "/usr/lib/lua/tproxy_manager/watchdog_quality.lua", "/usr/lib/lua/tproxy_manager/watchdog_quality_store.lua",
  "/usr/libexec/tproxy-manager/watchdog/quality.sh", "/usr/libexec/tproxy-manager/watchdog/loop_status.sh", "/usr/libexec/tproxy-manager/watchdog/render_apply.sh" }) do
  source = source .. (fs.readfile(path) or "")
end
local seen = 0
for __, pattern in ipairs({ 'out%.reason = "([A-Z_]+)"', 'blocked or[^\n]- "([A-Z_]+)"', 'tick_blocked=([A-Z_]+)', 'HOT_RESULT=([A-Z_]+)', 'quality failed "$[%w_]+" ([A-Z_]+)',
  'quality_applied ([A-Z_]+)', 'ROTATE_RESULT="?([A-Z_]+)', 'return nil, "([A-Z_]+)"', '"(SEVERE_LATENCY)"', '"(FAILOVER)"', '"(PREFERRED_RECOVERED)"' }) do
  for code in source:gmatch(pattern) do
    seen = seen + 1
    if V.reason_text({ reason = code }, _) == code then wordless[code] = true end
  end
end
local list = {}
for code in pairs(wordless) do list[#list + 1] = code end
t("every reason of the code has words (" .. seen .. " places)", seen > 25 and table.concat(list, " "), "")
t("an unknown one is shown as it is", V.reason_text({ reason = "NEW_CODE" }, _), "NEW_CODE")
t("a rating", V.score_text({ state = "ok", score = 95, n = 5, s = 5 }, _), "95")
t("no checks are not a zero", V.score_text({ state = "none", n = 0, s = 0 }, _), "No data")
t("a few checks", V.score_text({ state = "few", n = 2, s = 1, score = 70 }, _), "Few checks")
t("an old rating is not a number", V.score_text({ state = "stale", n = 9, s = 9, score = 95 }, _), "Out of date")
t("no answer at all", V.score_text({ state = "ok", score = 0, n = 5, s = 0 }, _), "Not available")

print("== ORDER ==")
local r = { a = { state = "none" }, b = { state = "ok", score = 60, R = 1 }, c = { state = "ok", score = 95, R = 1 }, d = { state = "stale", score = 99 }, e = { state = "ok", score = 95, R = 1 } }
t("a better rating first", V.before(r.c, r.b), true)
t("any rating before an old one", V.before(r.b, r.d), true)
t("an old one before nothing", V.before(r.d, r.a), true)
t("equal ones keep their order", V.before(r.c, r.e), nil)

print("== NAMES ARE NOT MARKUP ==")
local evil = "<img src=x onerror=alert(1)>'\""
local o = { stable = true, bad = { "margin" }, active = ("a"):rep(32), reason = "STEADY", decision = { reason = "STEADY", age = 5 }, hold_left = 30,
  preferred = ("b"):rep(32), preferred_available = true, returned = 2, rating = { state = "ok", score = 91, n = 12, s = 12, age = 9 }, changed = { age = 70, reason = "ROTATED" },
  journal = { { age = 5, reason = "FAILOVER", active = ("a"):rep(32), target = ("b"):rep(32), score = 60, best_score = 95 } } }
local html = V.status(o, function() return evil end, _, pcdata)
t("the status", has(html, "<img") or has(html, "'\""), false)
t("it has the rating, the change and the decision", has(html, "91 of 100") and has(html, "Changed after the failure threshold.") and has(html, "it works as usual"), true)
t("both ratings of the decision", has(html, "60 → 95"), true)
t("the damaged setting by its name", has(html, "Needed advantage, points"), true)
t("the badge of a row", has(V.badge(o.rating, ("a"):rep(32), evil, true, _, pcdata), "<img"), false)
o.returned, o.returned_score, o.return_needs = 4, 86, 90
t("what the return waits for", has(V.status(o, function(h) return h end, _, pcdata), "rating 86, the return needs 90"), true)
o.returned_score = 91
t("  and nothing when only the pause is left", has(V.status(o, function(h) return h end, _, pcdata), "the return needs"), false)
o.preferred_available = false
t("a preferred link that has gone is named so", has(V.status(o, function(h) return h end, _, pcdata), "Not in the list now (bbbbbbbb)"), true)
o.active, o.rating = nil, { state = "none", n = 0, s = 0 }
t("an unknown link at work is no rating", has(V.status(o, function(h) return h end, _, pcdata), "The active link is not known"), true)
o.reason = nil
t("before the first scheduled check it is not called lost", has(V.status(o, function(h) return h end, _, pcdata), "Waits for the first scheduled check"), true)

print("== THE WINDOW OF A LINK ==")
local obs = { { age = 60, t = 1, ok = 2, total = 2, ms = 100, out = "full", src = "s" }, { age = 30, t = 2, ok = 1, total = 2, ms = 250, out = "partial", src = "c" }, { age = 5, t = 3, ok = 0, total = 2, out = "failed", src = "k" } }
html = V.history_html(obs, { state = "few", n = 3, s = 2, R = 2 / 3, C = 0.75, L = 175, J = 75 }, _, pcdata)
t("the newest check is the first", (html:find("no answer", 1, true) or 1e9) < (html:find("Partial", 1, true) or 0), true)
t("addresses, time and where it comes from", has(html, "1/2") and has(html, "250 ms") and has(html, "before applying"), true)
t("no checks is said so", has(V.history_html({}, { state = "none", n = 0, s = 0 }, _, pcdata), "no checks of this link"), true)
local store = { config = function() return { stable = true, preferred = ("a"):rep(32) } end, history = function() return {}, { state = "none", n = 0, s = 0 } end,
  index = function() return {}, { [("b"):rep(32)] = "vless" } end }
t("the preferred link can be let go", V.answer(("a"):rep(32), store, _, pcdata).prefer, "off")
t("one of the list can be preferred", V.answer(("b"):rep(32), store, _, pcdata).prefer, "on")
t("one that is not there cannot", V.answer(("c"):rep(32), store, _, pcdata).prefer, "")
t("a wrong id gets no answer", V.answer("../../etc/passwd", store, _, pcdata).html, "Wrong link id.")

print("== THE FORM ==")
local form = { watchdog_quality_form = "1", watchdog_quality_window = "30", watchdog_quality_margin = "12", watchdog_quality_hold = "600", watchdog_quality_adaptive = "1" }
local function read(change)
  local copy = {}
  for k, v in pairs(form) do copy[k] = v end
  for k, v in pairs(change or {}) do copy[k] = v or nil end
  return V.read_form(function(name) return copy[name] end, _)
end
local got = read()
t("the numbers and the marks", got.watchdog_quality_window .. got.watchdog_quality_adaptive .. got.watchdog_quality_proactive .. got.watchdog_quality_failback, "30100")
t("the preferred link is not a field of the form", got.watchdog_quality_preferred, nil)
t("an old page without the block changes nothing", next(read({ watchdog_quality_form = false })), nil)
for __, bad in ipairs({ "", "19", "51", "3e1", "30x", " 30", "-30", "030303030303" }) do t("a wrong window is refused: '" .. bad .. "'", (read({ watchdog_quality_window = bad })), nil) end
t("and named", select(2, read({ watchdog_quality_hold = "59" })), "Pause between changes, sec: a whole number from 60 to 3600 is needed.")
local shown = V.settings(function(key, default) return ({ watchdog_selection_mode = "fastest", watchdog_quality_margin = "'><b>" })[key] or default end, function() end, _, pcdata)
t("the block is hidden in the other modes", has(shown, "id='wd-stable-settings' hidden"), true)
t("a damaged value is not markup", has(shown, "'><b>"), false)

os.execute("rm -rf " .. dir)
print(string.format("\n%d passed, %d failed", pass, fail))
os.exit(fail == 0 and 0 or 1)
