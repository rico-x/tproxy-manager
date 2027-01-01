-- The stand of the suites about the trial apply (tproxy_manager/safe_apply.lua). Files, rules
-- and the record live under TPM_TEST_BASE; the network script is replaced by one that only
-- remembers what it was told. The files of resource routing are made by the real code, its
-- processes are not there: what of them "works" is the nft table and the file "gone".
local B = (os.getenv("TPM_TEST_BASE") or "/tmp/tpm-safe-apply-test") .. "-safe"
local BIN = os.getenv("TPM_STAGE_BIN") or "/usr/bin"
local EXEC = (os.getenv("TPM_STAGE_LIBEXEC") or "/usr/libexec/tproxy-manager") .. "/safe-apply"
local nixio, fs = require "nixio", require "nixio.fs"
local pass, fail = 0, 0
local function check(name, ok, got)
  if ok then pass = pass + 1; print("  PASS " .. name)
  else fail = fail + 1; print("  FAIL " .. name .. "  <- " .. tostring(got)) end
end
local function group(t) print("\n== " .. t .. " ==") end
local function sh(c) return os.execute(c) == 0 end
local function read(p) local f = io.open(p, "rb"); if not f then return nil end local d = f:read("*a"); f:close(); return d end
local function write(p, d) local f = assert(io.open(p, "wb")); f:write(d); f:close() end
local function sleep(s) nixio.nanosleep(math.floor(s), math.floor((s % 1) * 1e9)) end

sh("rm -rf " .. B .. "; mkdir -p " .. B .. "/config " .. B .. "/lists")

-- Settings of every process of the test: this one, the executor and its steps.
write(B .. "/settings.lua", ([[
require("nixio").setenv("TPM_RESOURCES_JSON", "@/resources.json"); require("nixio").setenv("TPM_RESOURCES_DIR", "@/resources")
local R = require "tproxy_manager.resource_build"
local real = R.missing
R.missing = function(want)
  local gone = real(want)
  if gone ~= "" then return gone end
  return ((require("nixio.fs").readfile("@/gone") or ""):gsub("%s+$", ""))
end
local activate, need = R.activate, R.needs_watch
R.RAM, R.SERVICE, R.PROGRAM, R.AUTOSTART, R.CORE, R.STOP_WAIT, R.WATCH_STALE, R.WATCH_AGAIN = "@/run", "@/service", "@/resources-program", "@/rc.d", "@/core", 3, 6, 2
R.WATCH_WAIT = tonumber(require("nixio.fs").readfile("@/watchwait") or "") or R.WATCH_WAIT
require("nixio").setenv("PATH", "@/bin:" .. require("nixio").getenv("PATH"))
R.needs_watch = function(c) return require("nixio.fs").stat("@/reserve") ~= nil or need ~= nil and need(c) end
-- With "real" the real function, with a stand-in for procd: @/service.
R.activate = function(get, had, back)
  if require("nixio.fs").stat("@/real") then return activate(get, had, back) end
  if R.applied() then return os.execute("nft -f @/resources/table.nft") == 0, "nft" end
  os.execute("nft delete table inet tproxy_mgr_res 2>/dev/null")
  return true
end
local M = require "tproxy_manager.safe_apply"
M.ROOT, M.RAM, M.CONFIG = "@/root", "@/ram", "@/config/tproxy-manager"
M.SCRIPT, M.RUNNER, M.STATE = "@/net.sh", "@/runner", "@/net.state"
M.WINDOW, M.APPLY_LIMIT, M.ROLLBACK_LIMIT, M.ACCEPT_WAIT = 4, 3, 3, 3
local fs = require "nixio.fs"
-- The engine: @/engine says that it runs, @/missing what it does not take.
M.LOST_LIMIT, M.WATCH_LIMIT, M.real_missing = 1, 2, M.missing
M.WINDOW = tonumber(fs.readfile("@/window") or "") or M.WINDOW
if fs.stat("@/window") then M.APPLY_LIMIT, M.CORE_LIMIT, M.ROLLBACK_LIMIT = 40, 40, 40 end
M.engine_running = function() return fs.stat("@/engine") ~= nil end
M.missing = function() return (fs.readfile("@/missing") or ""), {} end
M.launch = function() return not fs.stat("@/fault-launch") and os.execute("setsid @/runner run >>@/runner.log 2>&1 </dev/null &") == 0 end
M.registered = function() return false end
M.autostart = function() return fs.stat("@/autostart") ~= nil end
-- As procd does it: the process of the service gets a signal.
M.retire = function() os.execute("kill $(pgrep -f '@/[s]ettings.lua.*/safe-apply run *$') 2>/dev/null") end
return M
]]):gsub("@", B))
write(B .. "/runner", ('#!/bin/sh\nexec lua -e \'dofile("@/settings.lua")\' %s "$*"\n'):gsub("@", B):format(EXEC))
write(B .. "/net.sh", ([[#!/bin/sh
echo "$1 ${TPM_MODEL##*/} on disk $(sed -n "s/.*option tproxy_port '\(.*\)'/\1/p" @/config/tproxy-manager)" >> @/calls
case "$1" in
  model|check-list) exec %s $* ;;
  check) [ ! -f @/fault-check ] || { echo "error: bad candidate"; exit 1; }; sed 's/^/needs /' @/needs 2>/dev/null || : ;;
  check-objects) [ ! -f @/fault-objects ] || { echo "error: somebody has it"; exit 1; } ;;
  start)
    [ ! -f @/fault-slow ] || [ "${TPM_MODEL##*/}" != candidate ] || sleep 1
    [ ! -f @/fault-hang ] || [ "${TPM_MODEL##*/}" != candidate ] || { sleep 60; exit 1; }
    [ ! -f @/fault-start ] || [ "${TPM_MODEL##*/}" != candidate ] || { echo "error: nft refused"; exit 1; }
    [ ! -f @/fault-base ] || [ "${TPM_MODEL##*/}" != base ] || { echo "error: cannot restore"; exit 1; }
    # From the settings on disk, as the start of the system does it.
    [ -n "$TPM_MODEL" ] || {
      [ ! -f @/fault-boot ] || { echo "error: nft refused"; exit 1; }
      [ ! -f @/fault-iface ] || { [ -n "$TPM_TXN" ] && [ -z "$TPM_WAIT" ] || echo bypass > @/net.state.pending; echo "error: interface wg0 not found"; exit 1; }
      rm -rf @/u @/model; mkdir -p @/u; cp @/config/tproxy-manager @/u/; TPM_UCI_DIR=@/u %s -q model @/model; TPM_MODEL=@/model; }
    rm -rf @/net.applied; cp -r "$TPM_MODEL" @/net.applied; cp @/needs @/net.applied/ 2>/dev/null; echo x > @/net.state
    [ ! -f @/fault-late ] || [ "${TPM_MODEL##*/}" != candidate ] || { echo "error: nft refused late"; exit 1; } ;;
  stop) rm -rf @/net.applied @/net.state ;;
  verify)
    [ -n "$TPM_MODEL" ] || { [ ! -d @/net.applied ]; exit; }
    cmp -s "$TPM_MODEL/params" @/net.applied/params || { echo "error: other rules"; exit 1; } ;;
esac
]]):gsub("@", B):format(BIN .. "/tproxy-manager.sh", BIN .. "/tproxy-manager.sh"))
-- The service of resource routing as procd runs it: its process is started again a second after
-- it has ended, unless "nowatch" is there. Faults: stop, disable, table, handler, enable, start,
-- and dies: the handler ends at once.
write(B .. "/service", ([[#!/bin/sh
case "$1" in
  enable) [ ! -f @/fault-enable ] || { echo "no luck with the link" >&2; exit 1; }; mkdir -p @/rc.d; ln -sf x @/rc.d/S19service ;;
  disable) [ ! -f @/fault-disable ] || { echo "no luck with the link" >&2; exit 1; }; rm -f @/rc.d/S19service ;;
  start)
    [ ! -f @/fault-start ] || { echo "no luck with the start" >&2; exit 1; }
    nft -f @/resources/table.nft || exit 1
    [ -s @/keeper ] && kill -0 "$(cat @/keeper)" 2>/dev/null && exit 0
    # Apart from the group of the caller, which ends with its step.
    lua @/apart.lua @/keeper sh -c 'while :; do [ -f @/nowatch ] || @/resources-program watch; sleep 1; done'
    [ -s @/handler ] && kill -0 "$(cat @/handler)" 2>/dev/null ||
      lua @/apart.lua @/handler lua -e 'require("nixio").nanosleep(300)' -- --comment=tpm-resources-1 --qnum=61100 ;;
  stop)
    [ ! -f @/fault-stop ] || { echo "no luck with the stop" >&2; exit 1; }
    nft delete table inet tproxy_mgr_res 2>/dev/null
    [ ! -s @/keeper ] || kill "$(cat @/keeper)"; rm -f @/keeper; kill $(pgrep -f '@/[r]esources-program watch') 2>/dev/null
    [ -f @/fault-handler ] || { [ ! -s @/handler ] || kill "$(cat @/handler)" 2>/dev/null; rm -f @/handler; } ;;
esac
exit 0
]]):gsub("@", B))
write(B .. "/apart.lua", [[
local nixio = require "nixio"
local pid = nixio.fork()
if pid ~= 0 then local f = io.open(arg[1], "w"); f:write(pid); f:close(); os.exit(0) end
nixio.setsid()
local null = nixio.open("/dev/null", "r+")
for __, to in ipairs({ nixio.stdin, nixio.stdout, nixio.stderr }) do nixio.dup(null, to) end
nixio.execp(unpack(arg, 2))
]])
write(B .. "/resources-program", ("#!/usr/bin/lua\ndofile(\"@/settings.lua\")\nos.exit(require(\"tproxy_manager.resource_watch\").run())\n"):gsub("@", B))
sh("mkdir -p " .. B .. "/bin " .. B .. "/rc.d")
write(B .. "/bin/nft", ('#!/bin/sh\n[ ! -f @/fault-table ] || [ "$1" != delete ] || { echo "no luck with the table" >&2; exit 1; }\nexec '):gsub("@", B) .. require("luci.sys").exec("command -v nft"):gsub("%s+$", "") .. ' "$@"\n')
sh("chmod +x " .. B .. "/runner " .. B .. "/net.sh " .. B .. "/service " .. B .. "/resources-program " .. B .. "/bin/nft")

local M = dofile(B .. "/settings.lua")
local CONFIG, LIST = M.CONFIG, B .. "/lists/v4"
local ORIGINAL = "config main 'main'\n\toption ifaces 'br-lan'\n\toption tproxy_port '61219'\n\toption proxy_engine 'xray'\n\toption bypass_v4_file '" ..
  LIST .. "'\n\toption foreign 'keep me'\n"
local function fault(name, on) if on == false then os.remove(B .. "/fault-" .. name) else write(B .. "/fault-" .. name, "") end end
local function reset(network)
  sh(("[ ! -s @/keeper ] || kill $(cat @/keeper) 2>/dev/null; kill -9 $(cat @/handler 2>/dev/null) $(pgrep -f '@/[r]esources-program watch') 2>/dev/null; rm -rf @/keeper @/handler @/real @/reserve @/nowatch @/watchwait @/window @/run @/core @/rc.d/*"):gsub("@", B))
  sh("kill $(pgrep -f " .. B .. "/[s]ettings.lua) 2>/dev/null; rm -rf " .. B .. "/root " .. B .. "/ram " .. B .. "/net.* " .. B .. "/fault-* " .. B .. "/calls " .. B .. "/engine " .. B .. "/missing " .. B .. "/needs " .. B .. "/resources " .. B .. "/resources.json " .. B .. "/gone " .. B .. "/autostart 2>/dev/null; nft delete table inet tproxy_mgr_res 2>/dev/null; rm -rf /var/lock/tproxy-manager/safe-apply.lock")
  write(B .. "/net.sh", NET_SH)
  sh("chmod +x " .. B .. "/net.sh; rm -rf " .. B .. "/lists/*")
  write(CONFIG, ORIGINAL); fs.chmod(CONFIG, "640")
  write(LIST, "10.0.0.0/8\r\n# no newline at the end"); fs.chmod(LIST, "644")
  if network ~= "off" then
    sh(BIN .. "/tproxy-manager.sh -q model " .. B .. "/net.applied >/dev/null 2>&1") -- replaced below by the model of ORIGINAL
    sh(("mkdir -p @/u; cp @/config/tproxy-manager @/u/; TPM_UCI_DIR=@/u %s -q model @/net.applied; echo x > @/net.state"):gsub("@", B):format(BIN .. "/tproxy-manager.sh"))
  end
end
NET_SH = read(B .. "/net.sh")
local SPEC = { set = { tproxy_port = "61300", ipv6_enabled = "0" }, engine = "xray", list = { key = "bypass_v4_file", path = LIST, text = "192.168.0.0/16\n" } }
local function untouched() return read(CONFIG) == ORIGINAL and read(LIST) == "10.0.0.0/8\r\n# no newline at the end" and fs.stat(CONFIG, "modedec") == 640 and fs.stat(LIST, "modedec") == 644 end
local function wait_stage(want, seconds)
  local till = M.uptime() + (seconds or 10)
  repeat if M.status().stage == want then return true end sleep(0.1) until M.uptime() > till
  return false
end
local function port() return read(CONFIG):match("option tproxy_port '(%d+)'") end
local function applied_port() return (read(B .. "/net.applied/params") or ""):match("TPORT_TCP=(%d+)") end
local function trial(spec)
  local t, code, why = M.prepare(spec or SPEC)
  if not t then return nil, code, why end
  local ok, c, w = M.start(t.id)
  return ok and t, c, w
end
local function engine(on, missing) if on then write(B .. "/engine", "") else os.remove(B .. "/engine") end write(B .. "/missing", missing or "") end
local function kill_runner() local pid = (read(M.RAM .. "/runner") or ""):match("^%d+"); if pid then nixio.kill(tonumber(pid), 9) end; sleep(0.2) end
local function reboot()
  kill_runner()
  local step = (read(M.RAM .. "/step") or ""):match("^%d+"); if step then nixio.kill(-tonumber(step), 9) end
  sh("rm -rf " .. B .. "/ram " .. B .. "/net.applied " .. B .. "/net.state; nft delete table inet tproxy_mgr_res 2>/dev/null"); write(M.ROOT .. "/txn/boot", "another boot\n")
end
local function done()
  reset(); sh("rm -rf " .. B .. "/root " .. B .. "/ram")
  print(string.format("\n%d passed, %d failed", pass, fail))
  sh("kill $(pgrep -f " .. B .. "/[s]ettings.lua) 2>/dev/null; rm -rf " .. B)
  os.exit(fail == 0 and 0 or 1)
end

return { B = B, BIN = BIN, nixio = nixio, fs = fs, M = M, CONFIG = CONFIG, LIST = LIST, ORIGINAL = ORIGINAL, SPEC = SPEC, NEEDS = "tcp 4 61300\nudp 4 61300\n",
  check = check, group = group, sh = sh, read = read, write = write, sleep = sleep, fault = fault, reset = reset, untouched = untouched, wait_stage = wait_stage,
  port = port, applied_port = applied_port, trial = trial, engine = engine, kill_runner = kill_runner, reboot = reboot, done = done }
