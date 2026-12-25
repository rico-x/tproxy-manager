-- Regression suite: a page button must not wait for a rotation that tries every
-- server. uhttpd kills the request after 60 s and the user got a 502.
local BASE = (os.getenv("TPM_TEST_BASE") or "/tmp/tpm-long-test") .. "-long"
local MODULES = os.getenv("TPM_STAGE_MODULES") or "/usr/lib/lua/luci/model/cbi/tproxy_manager/modules"
local pass, fail = 0, 0
local function t(name, got, want)
  if got == want then pass = pass + 1; print(string.format("  %-58s PASS", name))
  else fail = fail + 1; print(string.format("  %-58s FAIL  <- got %s, want %s", name, tostring(got), tostring(want))) end
end
-- The dispatcher needs a web request; nothing here uses it.
package.loaded["luci.dispatcher"] = package.loaded["luci.dispatcher"] or {}
os.execute("rm -rf " .. BASE .. "; mkdir -p " .. BASE)
local f = assert(io.open(BASE .. "/script", "w"))
f:write([[#!/bin/sh
case "$1" in
  quick) echo "mode=$WATCHDOG_SELECTION_MODE"; exit 0 ;;
  bad) echo "it's broken"; exit 3 ;;
  slow) sleep 4; echo done > ]] .. BASE .. [[/finished ;;
esac
]])
f:close()
os.execute("chmod +x " .. BASE .. "/script")
f = assert(io.open(MODULES .. "/watchdog_helpers.lua")); local src = f:read("*a"); f:close()
local n
src, n = src:gsub('local WATCHDOG_SCRIPT = "[^"]+"', 'local WATCHDOG_SCRIPT = "' .. BASE .. '/script"')
assert(n == 1)
local H = assert(loadstring(src, "watchdog_helpers"))()

print("== WATCHDOG LONG COMMANDS ==")
local rc, out = H.run_watchdog_command_waiting({ "quick" }, { WATCHDOG_SELECTION_MODE = "fastest" })
t("a quick command returns its code", rc, 0)
t("its output and environment", out, "mode=fastest")
rc, out = H.run_watchdog_command_waiting({ "bad" })
t("a failure keeps its code", rc, 3)
t("and its message", out, "it's broken")
local before = os.time()
rc = H.run_watchdog_command_waiting({ "slow" }, nil, 1)
t("a slow command is not waited for", rc, nil)
t("the page is released in time", os.time() - before <= 3, true)
os.execute("sleep 5")
f = io.open(BASE .. "/finished")
t("and it still finishes in the background", f ~= nil, true)
if f then f:close() end
print("== VERSION CHANGES ==")
local U = require "luci.model.cbi.tproxy_manager.utils"
local running
rc, out, running = U.run_version_change(BASE .. "/script bad")
t("a failure is reported with its reason", rc .. " " .. out .. " " .. tostring(running), "3 it's broken nil")
U.REQUEST_STARTED = os.time() - 41
before = os.time()
rc, out, running = U.run_version_change("sleep 8")
t("a page that already spent 41 s does not wait 45 more", os.time() - before <= 7, true)
t("and says that the change goes on", rc .. " " .. tostring(running) .. " " .. tostring(out ~= ""), "0 true true")
os.execute("rm -rf " .. BASE)
print(string.format("\n%d passed, %d failed", pass, fail))
os.exit(fail == 0 and 0 or 1)
