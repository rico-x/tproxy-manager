#!/usr/bin/env lua
--
-- Regression suite for engine autostart during a switch.
--
-- Runs ON THE ROUTER: it needs the luci Lua tree. Use scripts/test-on-device.sh
-- to stage the working tree and execute this against it without touching the
-- installed package.
--
-- The invariant: exactly one engine may be armed for boot, and it must be the
-- one that is actually running. Two engines with an rc.d link raced for the
-- TPROXY port after a reboot, and whichever won decided how traffic was routed.
--
-- The subtle half is ORDERING. Autostart used to be aligned to the target
-- before the target was known to start, so a switch that failed rolled back UCI
-- and the running process but left boot pointing at the engine that had just
-- refused to start: `proxy_engine=xray` with `xray` disabled and the dead engine
-- enabled. The next reboot came up on the broken engine with nobody expecting
-- it. Cases below pin down both the end state and that ordering.
--
-- Safe on a live router. Every init script here is a stub in the suite's own
-- temp directory that records enable/start in marker files -- no rc.d link is
-- created, no engine is touched. DEFS, STACK_SERVICES and the profile paths are
-- all redirected, and UCI writes go to a throwaway package that is deleted at
-- the end.

local engines = require "tproxy_manager.engines"
local uci_mod = require "luci.model.uci"
local sys     = require "luci.sys"
local fs      = require "nixio.fs"

local BASE = os.getenv("TPM_TEST_BASE") or "/tmp/tpm-engine-autostart-test"
local PKG  = "tpm_autostart_test"
local CFG  = "/etc/config/" .. PKG

local pass, fail, failures = 0, 0, {}

local function check(name, got, want)
  local ok = (got == want)
  if ok then
    pass = pass + 1
  else
    fail = fail + 1
    failures[#failures + 1] = string.format("%s (got %s, want %s)", name, tostring(got), tostring(want))
  end
  print(string.format("  %-56s %s%s", name, ok and "PASS" or "FAIL",
    ok and "" or string.format("  <- got %s, want %s", tostring(got), tostring(want))))
end

local function group(name) print("\n== " .. name .. " ==") end

-- A stub init script speaking the subset of the rc.common interface engines.lua
-- uses. State lives beside the script, so "enabled" never means an rc.d link and
-- "running" never means a process. Refusals are injected by touching a marker,
-- which is how "the init script would not disable" is reproduced without a
-- broken system.
local STUB = [[#!/bin/sh
S="$0"
case "$1" in
  start)   [ -f "$S.refuse_start" ]   || : > "$S.running" ;;
  stop)    [ -f "$S.refuse_stop" ]    || rm -f "$S.running" ;;
  restart) "$S" stop; "$S" start ;;
  enable)  [ -f "$S.refuse_enable" ]  || : > "$S.enabled" ;;
  disable) [ -f "$S.refuse_disable" ] || rm -f "$S.enabled" ;;
  enabled) [ -f "$S.enabled" ] ;;
  status)  if [ -f "$S.running" ]; then echo "running"; else echo "inactive"; fi ;;
  *)       exit 1 ;;
esac
]]

local function stub(name)
  local path = BASE .. "/" .. name
  fs.writefile(path, STUB)
  fs.chmod(path, 755)
  return path
end

local SVC, NATIVE, BIN = {}, {}, {}

local function refuse(path, what, on)
  if on then fs.writefile(path .. ".refuse_" .. what, "") else fs.remove(path .. ".refuse_" .. what) end
end

local function enabled(path) return fs.access(path .. ".enabled") and true or false end
local function running(path) return fs.access(path .. ".running") and true or false end

local function set_enabled(path, on)
  if on then fs.writefile(path .. ".enabled", "") else fs.remove(path .. ".enabled") end
end
local function set_running(path, on)
  if on then fs.writefile(path .. ".running", "") else fs.remove(path .. ".running") end
end

-- Rebuild the whole world: stubs, DEFS redirected at them, a throwaway UCI
-- package describing `active` as the current engine.
local function reset(active)
  sys.call("rm -rf " .. BASE)
  sys.call("mkdir -p " .. BASE)
  fs.writefile(CFG, "config tproxy_manager 'main'\n")

  for _, id in ipairs(engines.ORDER) do
    SVC[id]    = stub(id .. "-init")
    NATIVE[id] = stub(id .. "-native-init")
    BIN[id]    = stub(id .. "-bin")
    local def = engines.DEFS[id]
    def.service_path        = SVC[id]
    def.native_service_path = NATIVE[id]
    def.binary_paths        = { BIN[id] }
  end
  -- Nothing may reach the real TPROXY or watchdog services.
  engines.STACK_SERVICES = {
    { path = stub("stack-tproxy"),  label = "tproxy-manager" },
    { path = stub("stack-watchdog"), label = "tproxy-manager-watchdog" },
  }

  local uci = uci_mod.cursor()
  uci:set(PKG, "main", "proxy_engine", active)
  uci:set(PKG, "main", "watchdog_service_path", SVC[active])
  uci:set(PKG, "main", "watchdog_test_command", active .. " -c {config}")
  uci:set(PKG, "main", "watchdog_outbound_file", BASE .. "/" .. active .. ".out")
  uci:set(PKG, "main", "watchdog_proxy_url", "socks5h://127.0.0.1:10808")
  uci:set(PKG, "main", "tproxy_port", "61219")
  for _, id in ipairs(engines.ORDER) do
    uci:set(PKG, "main", id .. "_profile_service_path", SVC[id])
    uci:set(PKG, "main", id .. "_profile_test_command", id .. " -c {config}")
    uci:set(PKG, "main", id .. "_profile_outbound_file", BASE .. "/" .. id .. ".out")
    uci:set(PKG, "main", id .. "_profile_tproxy_port", "61219")
  end
  uci:commit(PKG)
  -- The starting point of every case: the active engine armed and up, the others
  -- down and disarmed.
  for _, id in ipairs(engines.ORDER) do
    set_enabled(SVC[id], id == active)
    set_running(SVC[id], id == active)
    set_enabled(NATIVE[id], false)
    set_running(NATIVE[id], false)
  end
  return uci_mod.cursor()
end

local function armed()
  local on = {}
  for _, id in ipairs(engines.ORDER) do
    if enabled(SVC[id]) then on[#on + 1] = id end
    if enabled(NATIVE[id]) then on[#on + 1] = id .. "/native" end
  end
  return table.concat(on, ",")
end

local function live()
  local up = {}
  for _, id in ipairs(engines.ORDER) do
    if running(SVC[id]) then up[#up + 1] = id end
  end
  return table.concat(up, ",")
end

local function problem_codes(params)
  local codes = {}
  for _, p in ipairs((params or {}).problems or {}) do codes[#codes + 1] = p.code end
  table.sort(codes)
  return table.concat(codes, ",")
end

--------------------------------------------------------------------------------

group("ALIGN: exactly one engine armed, whichever is named active")
do
  local uci = reset("xray")
  check("baseline", armed(), "xray")
  check("align to xray reports no failure", engines.align_autostart(uci, PKG, "xray"), "")
  check("still only xray", armed(), "xray")
  check("align to mihomo reports no failure", engines.align_autostart(uci, PKG, "mihomo"), "")
  check("only mihomo armed", armed(), "mihomo")
  check("align to singbox", engines.align_autostart(uci, PKG, "singbox"), "")
  check("only singbox armed", armed(), "singbox")
end

group("ALIGN: a pre-existing conflict is collapsed to one engine")
do
  local uci = reset("xray")
  set_enabled(SVC.mihomo, true)
  set_enabled(SVC.singbox, true)
  check("three armed before", armed(), "xray,mihomo,singbox")
  check("align reports no failure", engines.align_autostart(uci, PKG, "xray"), "")
  check("one armed after", armed(), "xray")
end

group("ALIGN: a native init script carrying the link is disarmed too")
do
  local uci = reset("xray")
  -- An engine can have both a package init script and the distro's own; either
  -- could hold the boot link, so both are cleared for an inactive engine.
  set_enabled(NATIVE.mihomo, true)
  check("native link present", armed(), "xray,mihomo/native")
  check("align reports no failure", engines.align_autostart(uci, PKG, "xray"), "")
  check("native link cleared", armed(), "xray")
end

group("ALIGN: the active engine's native script is NOT armed as well")
do
  local uci = reset("xray")
  -- Arming both would start two instances of the same engine at boot, which is
  -- the very race this is meant to prevent.
  engines.align_autostart(uci, PKG, "mihomo")
  check("only the profile path armed", armed(), "mihomo")
  check("native stayed off", enabled(NATIVE.mihomo), false)
end

group("ALIGN: an init script that refuses is named, not swallowed")
do
  local uci = reset("xray")
  refuse(SVC.mihomo, "enable", true)
  check("enable refusal reported", engines.align_autostart(uci, PKG, "mihomo"), "Mihomo")
  check("nothing armed", armed(), "")

  uci = reset("xray")
  set_enabled(SVC.singbox, true)
  refuse(SVC.singbox, "disable", true)
  check("disable refusal names the path",
    engines.align_autostart(uci, PKG, "xray"), "sing-box (" .. SVC.singbox .. ")")
  check("the stuck link is still there", armed(), "xray,singbox")
end

group("CONFLICTS: report every engine armed for boot")
do
  local uci = reset("xray")
  local function ids()
    local out = {}
    for _, c in ipairs(engines.autostart_conflicts(uci, PKG)) do out[#out + 1] = c.id end
    return table.concat(out, ",")
  end
  check("clean state lists only the active engine", ids(), "xray")
  set_enabled(SVC.mihomo, true)
  check("conflict is visible", ids(), "xray,mihomo")
  set_enabled(NATIVE.singbox, true)
  check("a native link counts as armed", ids(), "xray,mihomo,singbox")
end

group("ACTIVATE: a successful switch moves both the process and the boot link")
do
  local uci = reset("xray")
  -- On success the second value is the engine label and the third is the warning
  -- set; a clean switch has none.
  local ok, label, warns = engines.activate(uci, PKG, "mihomo")
  check("activate succeeded", ok, true)
  check("label", label, "Mihomo")
  check("no warnings", warns, nil)
  check("only mihomo armed", armed(), "mihomo")
  check("only mihomo running", live(), "mihomo")
  check("proxy_engine", uci_mod.cursor():get(PKG, "main", "proxy_engine"), "mihomo")
end

group("ACTIVATE: a target that will not start leaves the boot link alone")
do
  -- The reported release blocker. Pre-fix this ended with proxy_engine=xray,
  -- xray disarmed and mihomo armed.
  local uci = reset("xray")
  refuse(SVC.mihomo, "start", true)
  local ok, code, params = engines.activate(uci, PKG, "mihomo")
  check("activate refused", ok, false)
  check("code", code, "did_not_start_reverted")
  check("no problems reported", problem_codes(params), "")
  check("boot link still xray", armed(), "xray")
  check("xray running again", live(), "xray")
  check("proxy_engine reverted", uci_mod.cursor():get(PKG, "main", "proxy_engine"), "xray")
end

group("ACTIVATE: a failed switch that had already armed the target is undone")
do
  -- Belt and braces: whatever armed the target -- this ordering or a future one
  -- -- the rollback re-arms the engine that is actually running.
  local uci = reset("xray")
  refuse(SVC.mihomo, "start", true)
  set_enabled(SVC.mihomo, true)
  set_enabled(SVC.xray, false)
  local ok, code = engines.activate(uci, PKG, "mihomo")
  check("activate refused", ok, false)
  check("code", code, "did_not_start_reverted")
  check("boot link back on xray", armed(), "xray")
end

group("ACTIVATE: autostart that cannot be restored is reported, not hidden")
do
  local uci = reset("xray")
  refuse(SVC.mihomo, "start", true)
  refuse(SVC.xray, "enable", true)
  set_enabled(SVC.xray, false)
  local ok, code, params = engines.activate(uci, PKG, "mihomo")
  check("activate refused", ok, false)
  check("rollback is not called clean", code, "rollback_incomplete")
  check("the autostart failure is in the problem list",
    problem_codes(params):find("autostart_not_restored", 1, true) ~= nil, true)
end

group("ACTIVATE: the files of resource routing follow the engine, or nothing changes")
do
  local RECORD = "/etc/tproxy-manager/resources/applied.json"
  local had = fs.readfile(RECORD)
  sys.call("mkdir -p /etc/tproxy-manager/resources"); fs.writefile(RECORD, "{}")
  local calls, refused, left = {}, nil, nil
  local real = package.loaded["tproxy_manager.resource_build"]
  package.loaded["tproxy_manager.resource_build"] = {
    fits_engine = function() return true end, refused = function(e) return e[1][1] end,
    refresh = function(get)
      calls[#calls + 1] = "refresh " .. get("proxy_engine") .. " " .. live()
      if refused then return nil, { { refused } } end
      return true, true, function() calls[#calls + 1] = "undo " .. live(); if left then return nil, { { left } } end return true end
    end,
    note_core = function() calls[#calls + 1] = "note " .. live() end,
  }
  local uci = reset("xray")
  check("switched", engines.activate(uci, PKG, "mihomo"), true)
  check("  the files were written before the engine started", table.concat(calls, ", "), "refresh mihomo xray")
  uci = reset("mihomo"); calls = {}
  check("to Xray", engines.activate(uci, PKG, "xray"), true)
  check("  it is noted what it started with", table.concat(calls, ", "), "refresh xray mihomo, note xray")
  uci = reset("xray"); calls, refused = {}, "not_written"
  local ok, code, params = engines.activate(uci, PKG, "mihomo")
  check("they cannot be written: refused with the reason", tostring(ok) .. " " .. code .. " " .. params.why, "false resources not_written")
  check("  the engine, the settings and the boot are as before", live() .. " " .. uci_mod.cursor():get(PKG, "main", "proxy_engine") .. " " .. armed(), "xray xray xray")
  refused = nil; check("  another try works", engines.activate(uci_mod.cursor(), PKG, "mihomo"), true)
  uci = reset("xray"); calls = {}; refuse(SVC.mihomo, "start", true)
  ok, code = engines.activate(uci, PKG, "mihomo")
  check("the target does not start: the files are put back first", code .. " " .. table.concat(calls, ", ") .. " " .. live(), "did_not_start_reverted refresh mihomo xray, undo  xray")
  uci = reset("xray"); left = "not_restored"; refuse(SVC.mihomo, "start", true)
  ok, code, params = engines.activate(uci, PKG, "mihomo")
  check("they cannot be put back: said", code .. " " .. problem_codes(params), "rollback_incomplete resources_not_restored")
  package.loaded["tproxy_manager.resource_build"] = real
  if had then fs.writefile(RECORD, had) else fs.remove(RECORD) end
end

group("PROCESSES: a check of a link is not the engine")
do
  local uci = reset("xray")
  local ubus, instances = package.loaded.ubus, nil
  package.loaded.ubus = { connect = function() return { close = function() end, call = function() return { ["xray-init"] = instances and { instances = instances } } end } end }
  sys.call("cp $(readlink -f /bin/busybox) " .. BASE .. "/sleep; " .. BASE .. "/sleep 30 >/dev/null 2>&1 & echo $! > " .. BASE .. "/pid")
  local pid = (fs.readfile(BASE .. "/pid") or ""):match("%d+")
  engines.DEFS.xray.binary_paths = { BASE .. "/sleep" }
  local function seen() return table.concat(engines.pids(uci, PKG, "xray"), " ") end
  check("a script without procd: found by the program", seen(), pid)
  fs.writefile(SVC.xray, "#!/bin/sh /etc/rc.common\nUSE_PROCD=1\n")
  check("a stopped service of procd: the program runs for something else", seen(), "")
  instances = { a = { running = true, pid = tonumber(pid) } }
  check("a running one: what procd says", seen(), pid)
  package.loaded.ubus = { connect = function() return nil end }
  check("procd cannot be asked: by the program", seen(), pid)
  sys.call("kill " .. pid); package.loaded.ubus = ubus
end

group("ACTIVATE: a target that is not installed changes nothing")
do
  local uci = reset("xray")
  fs.remove(BIN.mihomo)
  engines.DEFS.mihomo.binary_paths = { BASE .. "/absent-bin" }
  engines.DEFS.mihomo.binary = "tpm-absent-binary-" .. tostring(os.time())
  local ok, code = engines.activate(uci, PKG, "mihomo")
  check("activate refused", ok, false)
  check("code", code, "not_installed")
  check("boot link untouched", armed(), "xray")
  check("xray still running", live(), "xray")
end

-- Saving the watchdog form must not destroy the active engine's stored command.
-- Reported scenario: Mihomo active, mihomo_profile_test_command correct, the live
-- watchdog_test_command wrongly holding Xray's -- and an ordinary save copied the
-- live key over the profile, losing the only correct copy.
do
  print("\n-- a stale live check command does not overwrite the profile --")
  local uci = reset("mihomo")
  local RIGHT = "/usr/bin/mihomo -f {config}"
  local STALE = "/usr/bin/xray -c {config}"
  uci:set(PKG, "main", "mihomo_profile_test_command", RIGHT)
  uci:set(PKG, "main", "watchdog_test_command", STALE)
  uci:set(PKG, "main", "watchdog_outbound_file", BASE .. "/synced.out")
  uci:commit(PKG)

  -- An ordinary save: the command field was not touched.
  check("the save succeeds", engines.save_legacy_to_profile(uci, PKG, "mihomo",
    { edited = { watchdog_test_command = false } }), true)
  uci:commit(PKG)
  local fresh = uci_mod.cursor()
  check("  the Mihomo profile keeps its own command",
    fresh:get(PKG, "main", "mihomo_profile_test_command"), RIGHT)
  check("  and every other field still syncs",
    fresh:get(PKG, "main", "mihomo_profile_outbound_file"), BASE .. "/synced.out")

  -- No intent at all is how the engine switch and the TPROXY form call this. A
  -- value that describes another engine must be refused there too.
  uci:set(PKG, "main", "watchdog_outbound_file", BASE .. "/switch.out")
  uci:commit(PKG)
  check("a caller with no stated intent is just as safe",
    engines.save_legacy_to_profile(uci, PKG, "mihomo"), true)
  uci:commit(PKG)
  fresh = uci_mod.cursor()
  check("  profile command still untouched",
    fresh:get(PKG, "main", "mihomo_profile_test_command"), RIGHT)
  check("  and the rest still syncs",
    fresh:get(PKG, "main", "mihomo_profile_outbound_file"), BASE .. "/switch.out")

  -- An edited command belongs in both places.
  local EDITED = "/usr/bin/mihomo -f {config} -d /etc/mihomo"
  uci:set(PKG, "main", "watchdog_test_command", EDITED)
  uci:commit(PKG)
  check("an edited command reaches the profile", engines.save_legacy_to_profile(uci, PKG, "mihomo",
    { edited = { watchdog_test_command = true } }), true)
  uci:commit(PKG)
  fresh = uci_mod.cursor()
  check("  the profile has the edit", fresh:get(PKG, "main", "mihomo_profile_test_command"), EDITED)
  check("  and the live key has it too", fresh:get(PKG, "main", "watchdog_test_command"), EDITED)

  -- An edit is the user's decision even when it names another engine: it is stored,
  -- and the watchdog reports the disagreement when it loads rather than silently
  -- overriding what was asked for.
  uci:set(PKG, "main", "watchdog_test_command", STALE)
  uci:commit(PKG)
  check("an explicit edit to another engine's command is honoured",
    engines.save_legacy_to_profile(uci, PKG, "mihomo", { edited = { watchdog_test_command = true } }), true)
  uci:commit(PKG)
  check("  stored as asked", uci_mod.cursor():get(PKG, "main", "mihomo_profile_test_command"), STALE)

  -- The same guard for a THIRD engine's command, recognised by the program it runs
  -- rather than by an exact built-in string. Through the heuristic path, since that
  -- is what the recognition is for.
  local uci2 = reset("mihomo")
  uci2:set(PKG, "main", "mihomo_profile_test_command", RIGHT)
  uci2:set(PKG, "main", "watchdog_test_command", "/usr/bin/sing-box run -c /tmp/x.json --disable-color")
  uci2:commit(PKG)
  engines.save_legacy_to_profile(uci2, PKG, "mihomo")
  uci2:commit(PKG)
  check("another engine's command is recognised by its binary",
    uci_mod.cursor():get(PKG, "main", "mihomo_profile_test_command"), RIGHT)

  -- The next three pin how PRECISE the heuristic is, so they go through the path
  -- that still uses it: a caller with no stated intent. With an explicit
  -- edited = false nothing is copied at all, which would prove nothing about the
  -- heuristic either way.
  --
  -- The engine's OWN command must always get through, however it is written.
  local uci3 = reset("xray")
  uci3:set(PKG, "main", "watchdog_test_command", "/usr/bin/xray -c {config} -format json")
  uci3:commit(PKG)
  engines.save_legacy_to_profile(uci3, PKG, "xray")
  uci3:commit(PKG)
  check("the active engine's own command is never mistaken for a foreign one",
    uci_mod.cursor():get(PKG, "main", "xray_profile_test_command"),
    "/usr/bin/xray -c {config} -format json")

  -- Another engine's name inside a PATH is not the program being run. Matching it
  -- anywhere in the string would drop a command that is perfectly correct.
  local uci4 = reset("mihomo")
  local WITH_PATH = "/usr/bin/mihomo -f /etc/xray/shared.yaml"
  uci4:set(PKG, "main", "watchdog_test_command", WITH_PATH)
  uci4:commit(PKG)
  engines.save_legacy_to_profile(uci4, PKG, "mihomo")
  uci4:commit(PKG)
  check("another engine's name in a config path is not the program",
    uci_mod.cursor():get(PKG, "main", "mihomo_profile_test_command"), WITH_PATH)

  -- A foreign command written without a full path is recognised the same way.
  local uci5 = reset("mihomo")
  uci5:set(PKG, "main", "mihomo_profile_test_command", RIGHT)
  uci5:set(PKG, "main", "watchdog_test_command", "xray -c /tmp/probe.json")
  uci5:commit(PKG)
  engines.save_legacy_to_profile(uci5, PKG, "mihomo")
  uci5:commit(PKG)
  check("a bare binary name is recognised too",
    uci_mod.cursor():get(PKG, "main", "mihomo_profile_test_command"), RIGHT)
end

-- A wrapper script is the case no text heuristic can catch: "/opt/bin/xray-wrapper"
-- names no known engine, so it read as "not another engine's" and was copied over
-- the correct Mihomo command. When the caller states the field was not edited, the
-- live value must not be copied AT ALL -- its text proves nothing either way.
do
  print("\n-- an untouched command is never copied, whatever it looks like --")
  local RIGHT = "/usr/bin/mihomo -f {config}"
  local WRAPPER = "/opt/bin/xray-wrapper -c {config}"

  -- edited = false: skipped outright, and the rest of the profile still syncs.
  local uci = reset("mihomo")
  uci:set(PKG, "main", "mihomo_profile_test_command", RIGHT)
  uci:set(PKG, "main", "watchdog_test_command", WRAPPER)
  uci:set(PKG, "main", "watchdog_outbound_file", BASE .. "/wrapper-sync.out")
  uci:set(PKG, "main", "watchdog_proxy_url", "socks5h://127.0.0.1:10999")
  uci:commit(PKG)
  check("the save succeeds", engines.save_legacy_to_profile(uci, PKG, "mihomo",
    { edited = { watchdog_test_command = false } }), true)
  uci:commit(PKG)
  local fresh = uci_mod.cursor()
  check("  a wrapper for another engine does not reach the profile",
    fresh:get(PKG, "main", "mihomo_profile_test_command"), RIGHT)
  check("  the outbound file still syncs",
    fresh:get(PKG, "main", "mihomo_profile_outbound_file"), BASE .. "/wrapper-sync.out")
  check("  and so does the proxy url",
    fresh:get(PKG, "main", "mihomo_profile_proxy_url"), "socks5h://127.0.0.1:10999")

  -- An untouched command is skipped even when it IS the active engine's own: there
  -- is nothing to save, since the profile is where it came from.
  uci:set(PKG, "main", "watchdog_test_command", RIGHT .. " -d /etc/mihomo")
  uci:commit(PKG)
  engines.save_legacy_to_profile(uci, PKG, "mihomo", { edited = { watchdog_test_command = false } })
  uci:commit(PKG)
  check("an untouched command is skipped even when it is this engine's",
    uci_mod.cursor():get(PKG, "main", "mihomo_profile_test_command"), RIGHT)

  -- edited = true: a wrapper the user typed on purpose is stored.
  local uci2 = reset("mihomo")
  uci2:set(PKG, "main", "mihomo_profile_test_command", RIGHT)
  uci2:set(PKG, "main", "watchdog_test_command", "/opt/bin/mihomo-wrapper -f {config}")
  uci2:commit(PKG)
  engines.save_legacy_to_profile(uci2, PKG, "mihomo", { edited = { watchdog_test_command = true } })
  uci2:commit(PKG)
  check("a wrapper entered on purpose is stored",
    uci_mod.cursor():get(PKG, "main", "mihomo_profile_test_command"),
    "/opt/bin/mihomo-wrapper -f {config}")

  -- Even one naming another engine: an explicit edit is the user's call, and the
  -- watchdog reports the disagreement when it loads rather than overriding it.
  local uci3 = reset("mihomo")
  uci3:set(PKG, "main", "watchdog_test_command", WRAPPER)
  uci3:commit(PKG)
  engines.save_legacy_to_profile(uci3, PKG, "mihomo", { edited = { watchdog_test_command = true } })
  uci3:commit(PKG)
  check("  including a wrapper named after another engine",
    uci_mod.cursor():get(PKG, "main", "mihomo_profile_test_command"), WRAPPER)

  -- No opts at all -- the engine switch and the TPROXY form -- keeps the heuristic:
  -- a recognisable foreign command is refused, and anything else is copied, wrapper
  -- included. Unchanged behaviour, pinned so it cannot drift.
  local uci4 = reset("mihomo")
  uci4:set(PKG, "main", "mihomo_profile_test_command", RIGHT)
  uci4:set(PKG, "main", "watchdog_test_command", "/usr/bin/xray -c {config}")
  uci4:commit(PKG)
  engines.save_legacy_to_profile(uci4, PKG, "mihomo")
  uci4:commit(PKG)
  check("with no opts a recognisable foreign command is still refused",
    uci_mod.cursor():get(PKG, "main", "mihomo_profile_test_command"), RIGHT)

  local uci5 = reset("mihomo")
  uci5:set(PKG, "main", "mihomo_profile_test_command", RIGHT)
  uci5:set(PKG, "main", "watchdog_test_command", "/opt/bin/mihomo-wrapper -f {config}")
  uci5:commit(PKG)
  engines.save_legacy_to_profile(uci5, PKG, "mihomo")
  uci5:commit(PKG)
  check("  and this engine's own wrapper still gets through",
    uci_mod.cursor():get(PKG, "main", "mihomo_profile_test_command"),
    "/opt/bin/mihomo-wrapper -f {config}")
end

-- procd answers "active with no instances" when an init script ran and started
-- nothing, which is what a service disabled in its OWN config does. Flattened into
-- "not running" it reached the user as "the engine did not start" and sent them
-- looking at the binary; observed for real with a sing-box profile pointing at the
-- native /etc/init.d/sing-box, shipped disabled.
do
  print("\n-- the init script's own verdict is distinguished --")
  local function stub(name, body)
    local path = BASE .. "/" .. name
    fs.writefile(path, "#!/bin/sh\n" .. body .. "\n")
    sys.call("chmod +x " .. path)
    return path
  end
  local running = stub("svc-running", 'echo "running"')
  local stopped = stub("svc-stopped", 'echo "inactive"')
  -- Exits non-zero as procd does here: the existence test must not be folded into
  -- the status call, or a present script reads as missing.
  local noinst  = stub("svc-noinstances", 'echo "active with no instances"; exit 1')
  local notrun  = stub("svc-notrunning", 'echo "not running"')

  check("running", engines.service_state(running), "running")
  check("stopped", engines.service_state(stopped), "stopped")
  check("not running", engines.service_state(notrun), "stopped")
  check("active with no instances", engines.service_state(noinst), "no_instances")
  check("  and it is not treated as running", engines.service_running(noinst), false)
  check("absent path", engines.service_state(BASE .. "/svc-does-not-exist"), "missing")
  check("empty path", engines.service_state(""), "missing")
  -- A non-zero status must not be mistaken for a missing script.
  check("a present script with failing status is not missing",
    engines.service_state(noinst) ~= "missing", true)
end

-- rc.common scripts are not started for their status: procd is asked. The answers
-- must read exactly as the script would have printed them.
do
  print("\n-- the status of a procd service comes from procd --")
  local real, asked, answer = package.loaded["ubus"], 0, nil
  package.loaded["ubus"] = { connect = function()
    return { close = function() end, call = function(_, object, method, args)
      asked = asked + 1
      if object ~= "service" or method ~= "list" then return nil end
      return answer and answer(args.name)
    end }
  end }
  local svc = "/etc/init.d/tproxy-manager-mihomo"
  local function says(instances)
    answer = function(name) return { [name] = { instances = instances } } end
    return engines.status_text(svc)
  end
  check("running", says({ a = { running = true } }), "running")
  check("not running", says({ a = { running = false } }), "not running")
  check("partly running", says({ a = { running = true }, b = { running = false } }), "running (1/2)")
  check("no instances", says(nil), "active with no instances")
  check("  and its state", engines.service_state(svc), "no_instances")
  answer = function() return {} end
  check("unknown to procd", engines.status_text(svc), "inactive")
  asked = 0
  engines.status_text("/etc/init.d/tproxy-manager")
  check("a script with its own status is started", asked, 0)
  local own = stub("svc-elsewhere"); fs.writefile(own .. ".running", "")
  check("so is one outside /etc/init.d", engines.status_text(own) .. asked, "running0")
  package.loaded["ubus"] = real
end

-- A switch must drop "unsupported" results and nothing else. That status describes
-- the engine that was active when the link was last checked, so carried across a
-- switch it keeps claiming a link is unusable when the engine now running handles
-- it perfectly well. alive and dead were measured against a real server and stay.
do
  print("\n-- unsupported results do not survive a switch --")
  local dir = BASE .. "/link-states"
  fs.mkdirr(dir)
  local function state(name, status, extra)
    fs.writefile(dir .. "/" .. name .. ".state",
      "LINK_HASH=" .. name .. "\nLAST_STATUS=" .. status .. "\n" .. (extra or ""))
  end
  state("aaa", "alive")
  state("bbb", "dead")
  state("ccc", "unsupported", "LAST_REQUEST_TIME_TEXT=unsupported sing-box VLESS transport: xhttp\n")
  state("ddd", "unsupported")
  -- A reason mentioning the word must not be mistaken for the status itself.
  state("eee", "alive", "LAST_REQUEST_TIME_TEXT=was unsupported earlier\n")

  local cleared = engines.clear_unsupported_link_states(dir)
  check("two unsupported results cleared", cleared, 2)
  check("  alive kept", fs.access(dir .. "/aaa.state") and true or false, true)
  check("  dead kept", fs.access(dir .. "/bbb.state") and true or false, true)
  check("  unsupported with a reason removed", fs.access(dir .. "/ccc.state") and true or false, false)
  check("  bare unsupported removed", fs.access(dir .. "/ddd.state") and true or false, false)
  check("  the word inside a reason is not the status", fs.access(dir .. "/eee.state") and true or false, true)

  -- A missing directory is the normal case before the first scan.
  check("a missing state directory is not an error",
    engines.clear_unsupported_link_states(BASE .. "/nope"), 0)
end

--------------------------------------------------------------------------------

sys.call("rm -rf " .. BASE)
fs.remove(CFG)
sys.call("rm -rf /tmp/.uci/" .. PKG .. " >/dev/null 2>&1")

print(string.format("\n%d passed, %d failed", pass, fail))
if fail > 0 then
  print("\nfailures:")
  for _, f in ipairs(failures) do print("  - " .. f) end
  os.exit(1)
end
