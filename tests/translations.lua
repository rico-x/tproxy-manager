#!/usr/bin/env lua
-- The package keeps its texts out of LuCI's catalog directory, which is sent to the
-- browser with every page, and must still find them there itself. Needs the compiled
-- catalog; without one the suite is skipped.
local fs = require "nixio.fs"
local parser = require "luci.template.parser"
local i18n = require "luci.i18n"
local jsonc = require "luci.jsonc"

local DIR = os.getenv("TPM_I18N_DIR") or "/usr/share/tproxy-manager/i18n"
local pass, fail = 0, 0
local function check(name, got, want)
  local ok = got == want
  if ok then pass = pass + 1 else fail = fail + 1 end
  print(string.format("  %s %s%s", ok and "PASS" or "FAIL", name,
    ok and "" or string.format(" <- got %s, want %s", tostring(got), tostring(want))))
end

if not fs.access(DIR .. "/ru/tproxy-manager.tpm.lmo") then
  print("  SKIP no compiled catalog in " .. DIR)
  print("\n0 passed, 0 failed")
  os.exit(0)
end

print("== TRANSLATIONS: a catalog of the package's own ==")
i18n.context.lang = "xx"
check("a language without a catalog stays in English",
  require("luci.model.cbi.tproxy_manager.i18n")("Connection journal"), "Connection journal")
package.loaded["luci.model.cbi.tproxy_manager.i18n"] = nil
i18n.context.lang = "ru"
local translate = require "luci.model.cbi.tproxy_manager.i18n"
check("a text of the package is translated", translate("Connection journal"), "Журнал подключений")
check("an unknown text is returned as is", translate("no such text 42"), "no such text 42")
check("LuCI's own catalog does not get the package's texts",
  parser.load_catalog("ru", "/usr/lib/lua/luci/i18n") and parser.change_catalog("ru")
    and parser.translate("Connection journal") or "", "")

print("== JOURNAL: the first answer is a part of the page ==")
local journal = require "tproxy_manager.journal"
local files = {
  ["session"] = "ACTIVE=1\nUNTIL=2000\n",
  ["router.tsv"] = journal.encode(journal.ROUTER_FIELDS, { time = 1000, proto = "tcp", src = "192.168.1.5",
    sport = "5000", dst = "192.0.2.1", dport = "443", route = "proxy" }) .. "\n",
}
local shot = journal.snapshot(function(path) return files[path:match("[^/]+$")] end)
check("the session is reported", tostring(shot.active) .. shot["until"], "true2000")
check("the recorded connection is there", #shot.rows .. shot.rows[1].dst, "1192.0.2.1")
check("an empty journal is not an error", #journal.snapshot(function() return nil end).rows, 0)
check("it survives the trip through JSON", jsonc.parse(jsonc.stringify(shot)).rows[1].src, "192.168.1.5")

print(string.format("\n%d passed, %d failed", pass, fail))
os.exit(fail == 0 and 0 or 1)
