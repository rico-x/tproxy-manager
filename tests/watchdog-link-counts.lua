-- Regression suite: how many links of a subscription work, fail or are neither.
local MODULES = os.getenv("TPM_STAGE_MODULES") or "/usr/lib/lua/luci/model/cbi/tproxy_manager/modules"
local pass, fail = 0, 0
local function t(name, got, want)
  if got == want then pass = pass + 1; print(string.format("  %-58s PASS", name))
  else fail = fail + 1; print(string.format("  %-58s FAIL  <- got %s, want %s", name, tostring(got), tostring(want))) end
end
-- The dispatcher needs a web request; nothing here uses it.
package.loaded["luci.dispatcher"] = package.loaded["luci.dispatcher"] or {}
local H = assert(loadfile(MODULES .. "/watchdog_helpers.lua"))()

print("== WATCHDOG LINK COUNTS ==")
local function link(hash, state) return { hash = hash, state = state } end
local links = {
  link("a", { LAST_STATUS = "alive" }),
  link("b", { LAST_STATUS = "alive", LAST_URLS = "2/2", LAST_URLS_FAILED = "" }),
  link("c", { LAST_STATUS = "alive", LAST_URLS = "1/2", LAST_URLS_FAILED = "http://x/" }),
  link("d", { LAST_STATUS = "dead" }),
  link("e", { LAST_STATUS = "unsupported" }),
  link("f", {}),
  link("g", { LAST_STATUS = "dead" }),
  link("local", { LAST_STATUS = "dead" }),
}
local db = { links = {}, excluded = { ["happ:1|g"] = 1 } }
for __, h in ipairs({ "a", "b", "c", "d", "e", "f", "g" }) do db.links[h] = { sources = { ["happ:1"] = {} } } end
db.links.a.sources["happ:2"] = {}
db.links.g.sources["happ:2"] = {}
local c = H.subscription_counts(links, db)
local one = c["happ:1"]
t("answered on every address", one.ok, 2)
t("answered on some addresses", one.partial, 1)
t("broken, without local and excluded links", one.bad, 1)
t("unsupported and unchecked are counted apart", one.unsupported .. one.unchecked, "11")
t("excluded in this subscription only", tostring(one.excluded) .. tostring(c["happ:2"].excluded), "1nil")
t("a link shared by two subscriptions counts in both", c["happ:2"].ok .. c["happ:2"].bad, "11")
local function esc(s) return s end
local __, spans = H.counts_html({ ok = 3 }, esc):gsub('class="n"', "")
t("only OK and Error are shown when there is nothing else", spans, 2)
__, spans = H.counts_html(one, esc):gsub('class="n"', "")
t("every other state is shown when present", spans, 6)
t("a subscription without links has zero counts", H.counts_html(nil, esc):match('class="n">(%d+)'), "0")
print(string.format("\n%d passed, %d failed", pass, fail))
os.exit(fail == 0 and 0 or 1)
