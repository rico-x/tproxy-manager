-- State machine of the trial apply (tproxy_manager/safe_apply.lua) and its faults.
-- Files, rules and the record live under TPM_TEST_BASE; the network script is replaced by
-- one that only remembers what it was told. The rules themselves: safe-apply-network.sh.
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
local M = require "tproxy_manager.safe_apply"
M.ROOT, M.RAM, M.CONFIG = "@/root", "@/ram", "@/config/tproxy-manager"
M.SCRIPT, M.RUNNER, M.STATE = "@/net.sh", "@/runner", "@/net.state"
M.WINDOW, M.APPLY_LIMIT, M.ROLLBACK_LIMIT, M.ACCEPT_WAIT = 4, 3, 3, 3
local fs = require "nixio.fs"
-- The engine: @/engine says that it runs, @/missing what it does not take.
M.LOST_LIMIT, M.real_missing = 1, M.missing
M.engine_running = function() return fs.stat("@/engine") ~= nil end
M.missing = function() return (fs.readfile("@/missing") or ""), {} end
M.launch = function() return not fs.stat("@/fault-launch") and os.execute("setsid @/runner run >>@/runner.log 2>&1 </dev/null &") == 0 end
M.registered = function() return false end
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
    rm -rf @/net.applied; cp -r "$TPM_MODEL" @/net.applied; cp @/needs @/net.applied/ 2>/dev/null; echo x > @/net.state
    [ ! -f @/fault-late ] || [ "${TPM_MODEL##*/}" != candidate ] || { echo "error: nft refused late"; exit 1; } ;;
  stop) rm -rf @/net.applied @/net.state ;;
  verify)
    [ -n "$TPM_MODEL" ] || { [ ! -d @/net.applied ]; exit; }
    cmp -s "$TPM_MODEL/params" @/net.applied/params || { echo "error: other rules"; exit 1; } ;;
esac
]]):gsub("@", B):format(BIN .. "/tproxy-manager.sh"))
sh("chmod +x " .. B .. "/runner " .. B .. "/net.sh")

local M = dofile(B .. "/settings.lua")
local CONFIG, LIST = M.CONFIG, B .. "/lists/v4"
local ORIGINAL = "config main 'main'\n\toption ifaces 'br-lan'\n\toption tproxy_port '61219'\n\toption proxy_engine 'xray'\n\toption bypass_v4_file '" ..
  LIST .. "'\n\toption foreign 'keep me'\n"
local function fault(name, on) if on == false then os.remove(B .. "/fault-" .. name) else write(B .. "/fault-" .. name, "") end end
local function reset(network)
  sh("kill $(pgrep -f " .. B .. "/[s]ettings.lua) 2>/dev/null; rm -rf " .. B .. "/root " .. B .. "/ram " .. B .. "/net.* " .. B .. "/fault-* " .. B .. "/calls " .. B .. "/engine " .. B .. "/missing " .. B .. "/needs 2>/dev/null; rm -rf /var/lock/tproxy-manager/safe-apply.lock")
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

--------------------------------------------------------------------------
group("save without applying: all or nothing")
--------------------------------------------------------------------------
reset()
local r, code, why = M.save(SPEC)
check("settings and the list are written", r and port() == "61300" and read(LIST) == "192.168.0.0/16\n", code or why)
check("other options stay", read(CONFIG):find("keep me", 1, true))
check("the modes stay", fs.stat(CONFIG, "modedec") == 640 and fs.stat(LIST, "modedec") == 644)
check("the profile of the engine follows", read(CONFIG):find("xray_profile_tproxy_port '61300'", 1, true))
check("the running rules are not touched", not (read(B .. "/calls") or ""):find("start"))
local un = table.concat(M.unapplied(function(k) return ({ ifaces = "br-lan", tproxy_port = "61300", ipv6_enabled = "0", bypass_v4_file = LIST })[k] end) or {}, " ")
check("and are known to differ from the disk", un == "bypass_v4_file ipv6_enabled tproxy_port", un)
check("nothing is left behind", not fs.stat(M.ROOT .. "/txn") and not fs.stat(M.ROOT .. "/new"))

for __, victim in ipairs({ { "list", "/lists/v4$" }, { "settings", "/config/tproxy%-manager$" } }) do
  reset()
  local rename, done = fs.rename, false
  fs.rename = function(a, b) if b:match(victim[2]) and not done and a:match("after") then done = true; return nil end return rename(a, b) end
  local create = fs.chmod
  local utils = require "luci.model.cbi.tproxy_manager.utils"
  local excl = utils.create_exclusive
  utils.create_exclusive = function(p) if p:match(victim[2]:gsub("%$$", "%%.tpm%%-new$")) and done then return nil end return excl(p) end
  r, code = M.save(SPEC)
  fs.rename, utils.create_exclusive = rename, excl
  check("a failed write of the " .. victim[1] .. " leaves both files as they were", not r and untouched(), code)
end
reset()
r, code, why = M.save({ set = { tproxy_port = "61300" }, list = { key = "bypass_v4_file", path = LIST, text = "300.1.1.1\n" } })
check("a wrong list is refused with its name and line", not r and code == "invalid" and why:find(LIST .. ":1", 1, true) and untouched(), why)
reset()
local seen = M.rev(function(k) return ({ ifaces = "br-lan", tproxy_port = "61219", bypass_v4_file = LIST })[k] end, LIST)
write(LIST, "10.1.0.0/16\n")
r, code = M.save({ set = SPEC.set, list = SPEC.list, rev = seen, rev_list = LIST })
check("a page older than the files is refused", not r and code == "changed" and port() == "61219", code)
reset()
os.remove(LIST)
check("a list that was not there is created", M.save(SPEC) and read(LIST) == "192.168.0.0/16\n" and fs.stat(LIST, "modedec") == 600)

--------------------------------------------------------------------------
group("trial: confirm")
--------------------------------------------------------------------------
reset()
local t
t, code, why = M.prepare(SPEC)
check("prepare changes nothing", t and untouched() and applied_port() == "61219", tostring(code) .. " " .. tostring(why))
check("the changes are listed", t and #t.options == 3 and t.lists[1] == LIST, t and #t.options)
check("the record is private", fs.stat(M.ROOT, "modedec") == 700 and fs.stat(M.ROOT .. "/txn/1.before", "modedec") == 600 and fs.stat(M.RAM, "modedec") == 700)
check("start", M.start(t.id)); M.start(t.id) -- a double click
check("it works on trial", wait_stage("pending"), M.status().stage)
check("new settings are on disk and in the rules", port() == "61300" and applied_port() == "61300" and read(LIST) == "192.168.0.0/16\n")
check("a second trial is refused", select(2, M.prepare(SPEC)) == "active")
check("so is a save", select(2, M.save(SPEC)) == "active")
check("another id does not confirm", select(2, M.confirm("0000")) == "gone")
check("confirm", M.confirm(t.id)); check("a repeated confirm says the same", M.confirm(t.id))
sleep(5)
check("still there after the deadline", port() == "61300" and applied_port() == "61300")
check("the record is gone, the outcome is known", not fs.stat(M.ROOT .. "/txn") and M.status().last.outcome == "confirmed")
check("the rules were never taken down", not read(B .. "/calls"):find("stop"))
reset(); t = trial(); wait_stage("pending"); M.confirm(t.id)
t, code, why = M.prepare({ set = { tproxy_port = "61400" } })
local began, code2 = M.start(t.id)
check("the next trial right after a confirmation", began and wait_stage("pending") and applied_port() == "61400", tostring(code2) .. " " .. M.status().stage)
M.rollback(t.id); wait_stage("idle")
t, code = M.prepare({ set = { tproxy_port = "61400" } })
check("and right after a rollback", t and M.start(t.id) and wait_stage("pending") and applied_port() == "61400", tostring(code) .. " " .. M.status().stage)
M.rollback(t.id); wait_stage("idle")
local pend = read(B .. "/runner.log"); check("the executor was silent", pend == "", pend)

--------------------------------------------------------------------------
group("trial: rollback")
--------------------------------------------------------------------------
reset(); t = trial(); wait_stage("pending")
local began = M.uptime()
check("no answer: undone", wait_stage("idle", 12) and untouched() and applied_port() == "61219", M.status().stage)
check("not before the deadline", M.uptime() - began >= 3.8, M.uptime() - began)
check("the reason is kept", M.status().last.reason == "timeout")
check("a late confirm is refused", select(2, M.confirm(t.id)) == "gone")
reset(); t = trial(); wait_stage("pending")
write(M.RAM .. "/deadline", "1\n")
check("confirm after the deadline loses even before the executor wakes", select(2, M.confirm(t.id)) ~= nil and wait_stage("idle") and untouched())
reset(); t = trial(); wait_stage("pending")
check("the user undoes it", M.rollback(t.id) and wait_stage("idle") and untouched() and M.status().last.reason == "user")
reset(); os.remove(LIST); t = trial(); wait_stage("pending"); M.rollback(t.id); wait_stage("idle")
check("a list that was not there is removed again", not fs.stat(LIST))
reset("off"); t = trial(); wait_stage("pending")
check("trial from the switched off state", applied_port() == "61300")
M.rollback(t.id); wait_stage("idle")
check("goes back to off", not fs.stat(B .. "/net.applied") and untouched() and read(B .. "/calls"):find("\nstop "))

group("rules differ from the disk")
reset(); M.save({ set = { tproxy_port = "61250" } })
t = trial(); wait_stage("pending"); M.rollback(t.id); wait_stage("idle")
check("each is restored to its own state", port() == "61250" and applied_port() == "61219", tostring(port()) .. " " .. tostring(applied_port()))
reset(); sh("rm -rf " .. B .. "/net.applied")
check("no trial when the running rules are unknown", select(2, M.prepare(SPEC)) == "no_base" and untouched())
reset(); fault("check"); r, code, why = M.prepare(SPEC)
check("a candidate the script refuses changes nothing", code == "invalid" and why == "bad candidate" and untouched(), why)
reset(); fault("objects"); r, code, why = M.save(SPEC)
check("what belongs to somebody else is not even saved", code == "invalid" and why == "somebody has it" and untouched(), why)
reset(); fault("launch"); r, code = trial()
check("no executor: nothing is changed", code == "executor" and untouched() and M.status().stage == "prepared", code)

--------------------------------------------------------------------------
group("faults while applying")
--------------------------------------------------------------------------
for __, f in ipairs({ { "start", "start" }, { "late", "start" }, { "hang", "timeout_apply" } }) do
  reset(); fault(f[1]); t = trial()
  check(f[1] .. ": undone", wait_stage("idle", 15) and untouched() and applied_port() == "61219", M.status().stage .. " " .. (M.status().errors or ""))
  check(f[1] .. ": the reason is kept", M.status().last and M.status().last.reason == f[2], M.status().last and M.status().last.reason)
end
check("nothing of the killed step is left", not sh("pgrep -f " .. B .. "/[n]et.sh >/dev/null"))
local function kill_runner() local pid = read(M.RAM .. "/runner"):match("^%d+"); nixio.kill(tonumber(pid), 9); sleep(0.2) end
reset(); fault("hang"); t = trial(); wait_stage("applying"); kill_runner(); fault("hang", false); M.launch()
check("the executor killed while applying: undone by the next one", wait_stage("idle", 15) and untouched() and applied_port() == "61219", M.status().stage)
check("and its step is stopped, not left to write later", not sh("pgrep -f " .. B .. "/[n]et.sh >/dev/null"))
reset(); fault("start"); fault("base"); t = trial()
check("rules that were never replaced are not rebuilt: what refused the new ones would refuse these too",
  wait_stage("idle") and untouched() and M.status().last.outcome == "rolled_back" and not read(B .. "/calls"):find("start base"), M.status().stage)
reset(); t = trial(); wait_stage("pending"); local before = read(M.RAM .. "/deadline"); kill_runner(); M.launch(); sleep(0.5)
check("killed while waiting: the deadline stays", read(M.RAM .. "/deadline") == before and M.status().stage == "pending")
check("and is kept", wait_stage("idle", 12) and untouched())

group("rollback that does not work out")
reset(); fault("base"); t = trial(); wait_stage("pending"); M.rollback(t.id)
check("is reported", wait_stage("rollback_incomplete", 20) and M.status().errors:find("cannot restore", 1, true), M.status().stage .. " " .. tostring(M.status().errors))
check("the files are restored anyway, the copies stay", untouched() and fs.stat(M.ROOT .. "/txn/1.before"))
check("new changes are refused", select(2, M.prepare(SPEC)) == "active" and select(2, M.save(SPEC)) == "active")
fault("base", false)
check("a retry finishes it", M.rollback(t.id) and wait_stage("idle") and untouched() and applied_port() == "61219")

group("others change the same files during the trial")
reset(); t = trial(); wait_stage("pending")
write(CONFIG, read(CONFIG):gsub("keep me", "changed by hand")); write(LIST, "172.16.0.0/12\n")
check("such a list is not confirmed", select(2, M.confirm(t.id)) == "changed")
M.rollback(t.id); wait_stage("idle")
check("only our options go back", port() == "61219" and read(CONFIG):find("changed by hand", 1, true) and not read(CONFIG):find("ipv6_enabled"), read(CONFIG))
check("the foreign text of the list is kept beside", read(LIST):find("10.0.0.0/8", 1, true) and read(LIST .. ".changed-during-trial") == "172.16.0.0/12\n")

--------------------------------------------------------------------------
group("the record cannot be written")
--------------------------------------------------------------------------
-- What nobody can replace or remove stands where the new record is written first.
local function block(where, on)
  local dir = where .. ".tpm-new"
  if on == false then sh("rm -rf " .. dir) else sh("mkdir -p " .. dir .. "/x") end
end
local STAGE, DECIDED = M.ROOT .. "/txn/stage", M.RAM .. "/decided"
-- When the old rules are back: seconds after the trial began to wait.
local function rules_back(began, limit)
  repeat if applied_port() == "61219" then return M.uptime() - began end sleep(0.05) until M.uptime() - began > limit
  return 99
end
reset(); t = trial(); wait_stage("pending"); began = (tonumber(read(M.RAM .. "/deadline")) or 0) - M.WINDOW
block(STAGE); local took = rules_back(began, 8)
check("no answer: the rules are back right after the deadline, before the fault is over", took >= 3.9 and took < 5.5 and fs.stat(STAGE .. ".tpm-new"), took)
check("a confirmation is refused after that", not M.confirm(t.id))
check("the files too, and nothing is left", wait_stage("idle") and untouched() and M.status().last.outcome == "rolled_back" and M.status().last.reason == "timeout", M.status().stage)
sleep(0.5); check("not even the record", not fs.stat(M.ROOT .. "/txn"))
local order = read(B .. "/calls"):match("start base on disk (%d+)")
check("the rules go first, then the files", order == "61300", order)

reset(); t = trial(); wait_stage("pending"); block(STAGE); began = M.uptime()
check("the user undoes it before the deadline", M.rollback(t.id) and rules_back(began, 3) < 2 and wait_stage("idle") and untouched() and M.status().last.reason == "user", M.status().stage)

reset(); t = trial(); wait_stage("pending"); block(STAGE); r, code = M.confirm(t.id)
check("not recorded is not confirmed", not r and code == "not_recorded" and M.status().stage == "pending", code)
block(STAGE, false); check("it is when the writing works again", M.confirm(t.id)); sleep(4.5)
check("and stays", port() == "61300" and applied_port() == "61300" and M.status().last.outcome == "confirmed")

reset(); t = M.prepare(SPEC); block(STAGE); M.start(t.id)
check("a trial that cannot be recorded does not begin", wait_stage("idle") and untouched() and not read(B .. "/calls"):find("start candidate"), M.status().stage)
sleep(0.5); check("and says why", (M.last() or {}).reason == "record", (M.last() or {}).reason)
reset(); fault("slow"); t = trial(); wait_stage("applying"); block(STAGE)
check("recorded as begun but not as working: undone at once", wait_stage("idle") and untouched() and applied_port() == "61219" and M.last().reason == "record", M.status().stage)

reset(); t = trial(); wait_stage("pending"); block(DECIDED); block(STAGE)
check("neither the memory nor the flash takes it: the executor still knows", rules_back(M.uptime(), 7) < 6 and wait_stage("idle") and untouched(), M.status().stage)
reset(); t = trial(); wait_stage("pending"); block(DECIDED)
check("no room in memory: the flash has the decision", M.rollback(t.id) and wait_stage("idle") and untouched())

reset(); t = trial(); wait_stage("pending"); block(STAGE); M.rollback(t.id); kill_runner()
check("killed after the decision: not confirmed by a later request", not M.confirm(t.id)); M.launch()
check("and undone by the next executor", wait_stage("idle") and untouched() and applied_port() == "61219", M.status().stage)
reset(); t = trial(); wait_stage("pending"); kill_runner()
check("the executor is dead: the user's rollback starts another one", M.rollback(t.id) and wait_stage("idle") and untouched() and applied_port() == "61219", M.status().stage)
reset(); t = trial(); wait_stage("pending"); block(STAGE); M.rollback(t.id); kill_runner()
sh("rm -rf " .. B .. "/ram " .. B .. "/net.applied " .. B .. "/net.state"); write(M.ROOT .. "/txn/boot", "another boot\n")
sh("lua -e 'dofile(\"" .. B .. "/settings.lua\").recover_locked()' >/dev/null 2>&1")
check("a power cut after the decision: undone on disk before the start", untouched() and not fs.stat(M.ROOT .. "/txn"), read(CONFIG))

-- The deadline passes while a confirmation is on its way.
reset(); t = trial(); wait_stage("pending"); write(B .. "/engine", ""); write(B .. "/needs", "tcp 4 61300\n"); sh("cp " .. B .. "/needs " .. B .. "/net.applied/")
local missing = M.missing
local over = tonumber(read(M.RAM .. "/deadline")) + 0.2
M.missing = function() while M.uptime() < over do sleep(0.05) end return "", {} end
r, code = M.confirm(t.id); M.missing = missing
check("a confirmation that is late is refused", not r and code == "expired", tostring(r) .. " " .. tostring(code))
check("there is one outcome", wait_stage("idle") and untouched() and M.last().outcome == "rolled_back")

group("the files cannot be written back")
reset(); t = trial(); wait_stage("pending"); sh("rm " .. LIST .. "; mkdir -p " .. LIST .. "/x"); M.rollback(t.id)
check("the rules are back anyway", wait_stage("rollback_incomplete", 20) and applied_port() == "61219", M.status().stage .. " " .. tostring(applied_port()))
check("it is said, the copies stay", M.status().errors:find("not a regular file", 1, true) and fs.stat(M.ROOT .. "/txn/2.before") and not M.status().last, M.status().errors)
local calls = #read(B .. "/calls"); sleep(3)
check("nothing keeps trying", #read(B .. "/calls") == calls)
sh("rm -rf " .. LIST); check("a retry finishes it", M.rollback(t.id) and wait_stage("idle") and untouched() and applied_port() == "61219", M.status().stage)

--------------------------------------------------------------------------
group("what the engine takes")
--------------------------------------------------------------------------
local NEEDS = "tcp 4 61300\nudp 4 61300\n"
local function engine(on, missing) if on then write(B .. "/engine", "") else os.remove(B .. "/engine") end write(B .. "/missing", missing or "") end
reset(); write(B .. "/needs", NEEDS); engine(true, "udp 4 61300 none"); r, code, why = M.prepare(SPEC)
check("a running engine without UDP: refused, nothing is changed", code == "no_listener" and why == "udp 4 61300 none" and untouched() and not read(B .. "/calls"):find("start"), code)
check("in words", M.readable(why, nil) == "UDP port 61300 over IPv4: the engine does not listen on it", M.readable(why, nil))
check("other lines are left as they are", M.readable("nft refused\nudp 6 1 other\nend", nil):match("^nft refused\nUDP port 1 over IPv6: another program[^\n]*\nend$"))
reset(); write(B .. "/needs", NEEDS); engine(false, "udp 4 61300 none"); t = trial()
check("a stopped engine is the user's choice", wait_stage("pending") and M.status().checks == "engine off", M.status().checks)
check("and may be confirmed", M.confirm(t.id))
reset(); write(B .. "/needs", NEEDS); engine(true); t = trial(); wait_stage("pending")
check("everything is taken", M.status().checks == "engine ok", M.status().checks)
engine(true, "udp 4 61300 none"); r, code, why = M.confirm(t.id)
check("lost since: not confirmed", not r and code == "no_listener" and why == "udp 4 61300 none", code)
check("and undone without waiting for the deadline", rules_back(began, 1e6) and wait_stage("idle") and untouched() and M.last().reason == "no_listener" and M.last().notes:find("udp 4 61300", 1, true), M.last() and M.last().reason)
reset(); write(B .. "/needs", NEEDS); engine(true); t = trial(); wait_stage("pending"); engine(false); r, code = M.confirm(t.id)
check("so is an engine that has stopped", not r and code == "engine_lost" and wait_stage("idle") and untouched() and M.last().reason == "engine_lost", tostring(code) .. " " .. tostring(M.last() and M.last().reason))
reset(); write(B .. "/needs", NEEDS); engine(true); t = trial(); wait_stage("pending"); engine(false); sleep(0.4); engine(true)
sleep(1.5); check("a short restart of the engine does not end the trial", M.status().stage == "pending" and M.confirm(t.id), M.status().stage)
reset(); engine(true, "udp 4 61300 none")
check("rules that send nothing need nobody", trial() and wait_stage("pending"))

-- The sockets themselves, from a /proc of the test.
local P = B .. "/proc"
M.PROC = P; sh("mkdir -p " .. P .. "/net " .. P .. "/77/fd")
require("tproxy_manager.engines").pids = function() return { "77" } end
local function socks(list)
  local text = { tcp = "  sl\n", tcp6 = "  sl\n", udp = "  sl\n", udp6 = "  sl\n" }
  sh("rm -f " .. P .. "/77/fd/*")
  for i, s in ipairs(list) do
    local file, addr, port, state, own = s:match("^(%S+) (%x+):(%d+) (%x+) ?(%S*)$")
    text[file] = text[file] .. string.format("%4d: %s:%04X %s:0000 %s 00000000:00000000 00:00000000 00000000     0        0 %d 1 0000\n",
      i, addr, tonumber(port), ("0"):rep(#addr), state, 1000 + i)
    if own ~= "foreign" then sh(("ln -s 'socket:[%d]' %s/77/fd/%d"):format(1000 + i, P, i)) end
  end
  for name, body in pairs(text) do write(P .. "/net/" .. name, body) end
end
local ANY6, MAPPED = ("0"):rep(32), "0000000000000000FFFF00000100007F"
local function takes(want, needs, list, dual)
  socks(list); local seen = M.dual_stack; M.dual_stack = function() return dual ~= false end
  local wants = {}
  for proto, fam, port in needs:gmatch("(%l+)(%d) (%d+)") do wants[#wants + 1] = { proto = proto, fam = tonumber(fam), port = tonumber(port) } end
  local lines, held = M.real_missing(wants); M.dual_stack = seen
  check(want[1], lines == want[2] and #held == #wants - select(2, lines:gsub("%w+ %d %d+ %l+", "")), lines)
end
takes({ "0.0.0.0 takes TCP and UDP", "" }, "tcp4 100 udp4 100", { "tcp 00000000:100 0A", "udp 00000000:100 07" })
takes({ "127.0.0.1 too", "" }, "tcp4 100", { "tcp 0100007F:100 0A" })
takes({ "only UDP is missing", "udp 4 100 none" }, "tcp4 100 udp4 100", { "tcp 00000000:100 0A" })
takes({ "only TCP is missing", "tcp 4 100 none" }, "tcp4 100 udp4 100", { "udp 00000000:100 07" })
takes({ "different ports", "udp 4 200 none" }, "tcp4 100 udp4 200", { "tcp 00000000:100 0A", "udp 00000000:100 07" })
takes({ "a connection is no listener", "tcp 4 100 none" }, "tcp4 100", { "tcp 00000000:100 01" })
takes({ "the socket of another program is no engine", "udp 4 100 other" }, "tcp4 100 udp4 100", { "tcp 00000000:100 0A", "udp 00000000:100 07 foreign" })
takes({ "the address of the LAN does not get intercepted IPv4", "tcp 4 100 address" }, "tcp4 100", { "tcp 0101A8C0:100 0A" })
takes({ ":: takes both families", "" }, "tcp4 100 tcp6 100 udp4 100 udp6 100", { "tcp6 " .. ANY6 .. ":100 0A", "udp6 " .. ANY6 .. ":100 07" })
takes({ ":: for IPv6 only leaves IPv4", "tcp 4 100 address" }, "tcp4 100 tcp6 100", { "tcp6 " .. ANY6 .. ":100 0A" }, false)
takes({ "0.0.0.0 leaves IPv6", "udp 6 100 address" }, "udp4 100 udp6 100", { "udp 00000000:100 07" })
takes({ "::1 does not get intercepted IPv6", "tcp 6 100 address" }, "tcp6 100", { "tcp6 00000000000000000000000001000000:100 0A" })
takes({ "::ffff:127.0.0.1 takes IPv4", "" }, "tcp4 100", { "tcp6 " .. MAPPED .. ":100 0A" })
M.PROC = "/proc"
local s6 = nixio.socket("inet6", "dgram")
for __, only in ipairs({ 0, 1 }) do
  s6 = nixio.socket("inet6", "dgram"); s6:setsockopt("ipv6", "v6only", only); s6:bind("::", 0)
  local __, p6 = s6:getsockname()
  check("the kernel tells whether :: takes IPv4: " .. (only == 0 and "yes" or "no"), M.dual_stack("udp", p6) == (only == 0), p6)
  s6:close()
end

--------------------------------------------------------------------------
group("after a reboot")
--------------------------------------------------------------------------
local function reboot() kill_runner(); sh("rm -rf " .. B .. "/ram " .. B .. "/net.applied " .. B .. "/net.state"); write(M.ROOT .. "/txn/boot", "another boot\n") end
reset(); t = trial(); wait_stage("pending"); reboot()
check("an unconfirmed trial is undone on disk", M.recover_locked() and untouched() and not M.active())
check("no rules are started", not fs.stat(B .. "/net.applied") and M.last().reason == "boot")
reset(); t = trial(); wait_stage("pending"); kill_runner(); M.confirm(t.id); write(M.ROOT .. "/txn/boot", "another boot\n")
check("a confirmed one is kept", M.recover_locked() and port() == "61300" and not fs.stat(M.ROOT .. "/txn"))
reset(); t = trial(); wait_stage("pending"); reboot(); write(M.ROOT .. "/txn/manifest", "id x\nfile 1 600 - - /etc/passwd\nsum 00\n")
local now = read(CONFIG)
check("a damaged record touches nothing and is reported", not M.recover_locked() and read(CONFIG) == now and M.active() == "rollback_incomplete", M.active())
check("the user can give it up", M.discard() and not M.active())
reset(); t = trial(); wait_stage("pending"); reboot(); write(M.ROOT .. "/txn/1.before", "cut")
check("a damaged copy is not written over the settings", not M.recover_locked() and read(CONFIG) ~= "cut" and M.status().errors:find("damaged", 1, true))

reset(); sh("rm -rf " .. B .. "/root " .. B .. "/ram")
print(string.format("\n%d passed, %d failed", pass, fail))
sh("kill $(pgrep -f " .. B .. "/[s]ettings.lua) 2>/dev/null; rm -rf " .. B)
os.exit(fail == 0 and 0 or 1)
