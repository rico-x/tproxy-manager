-- The files of resource routing on this system: reading the settings, switching off, taking
-- everything away with the package, following another engine, and the requests of the page.
-- Everything lives under TPM_TEST_BASE; Xray and procd are stand-ins.
local B = (os.getenv("TPM_TEST_BASE") or "/tmp/tpm-test-run") .. "-files"
local nixio, fs = require "nixio", require "nixio.fs"
nixio.setenv("TPM_RESOURCES_JSON", B .. "/resources.json"); nixio.setenv("TPM_RESOURCES_DIR", B .. "/resources")
local R = require "tproxy_manager.resource_build"
local model = require "tproxy_manager.resource_model"
local utils = require "luci.model.cbi.tproxy_manager.utils"
local engines = require "tproxy_manager.engines"
local jsonc = require "luci.jsonc"
local CLI = (os.getenv("TPM_STAGE_LIBEXEC") or "/usr/libexec/tproxy-manager") .. "/resources"
local pass, fail = 0, 0
local function t(name, got, want)
  if got == want then pass = pass + 1; print("  PASS " .. name)
  else fail = fail + 1; print(string.format("  FAIL %s  <- got %s, want %s", name, tostring(got), tostring(want))) end
end
local function group(name) print("\n== " .. name .. " ==") end
local function sh(c) return os.execute(c) == 0 end
local function read(p) return fs.readfile(p) end
local function write(p, d) assert(fs.writefile(p, d)) end
local function run(...) -- a command: its code and what it says
  local f = io.popen(table.concat({ ... }, " ") .. " 2>&1; echo \"rc=$?\""); local out = f:read("*a"); f:close()
  return out:match("rc=(%d+)%s*$"), out:gsub("rc=%d+%s*$", "")
end
local function codes(bad) local o = {}; for i, b in ipairs(bad or {}) do o[i] = b[1] end return table.concat(o, " ") end
sh("rm -rf " .. B .. "; mkdir -p " .. B .. "/resources " .. B .. "/xray " .. B .. "/ram/ask")
R.RAM = B .. "/ram"

local function rule(more)
  local p = { id = "r1", name = "R", list = "l1", mode = "direct", early = true, unblocked = true }
  for k, v in pairs(more or {}) do p[k] = v end
  return p
end
local function settings(more, top)
  local c = { version = 1, rev = 3, next = 5, enabled = true, lists = { { id = "l1", name = "L", entries = { "203.0.113.10" }, dedicated = { "203.0.113.10" } } }, policies = { rule(more) } }
  for k, v in pairs(top or {}) do c[k] = v end
  return c
end

group("READING THE SETTINGS")
local config, bad = R.load()
t("nothing was set up yet: empty and no error", #config.policies .. codes(bad), "0")
config, bad = R.load(B .. "/absent.json"); t("a file that was named and is not there", codes(bad), "no_file")
config, bad = R.load(""); t("an empty name", codes(bad), "no_file")
config, bad = R.load(B .. "/resources"); t("a directory", codes(bad), "not_read")
sh("ln -s " .. B .. "/nowhere " .. R.CONFIG); config, bad = R.load(); t("a link that leads nowhere is not a first start", codes(bad), "no_file"); fs.remove(R.CONFIG)
write(R.CONFIG, '{"version":1,"rev":3,'); config, bad = R.load(); t("damaged", codes(bad), "version")
write(R.CONFIG, ""); config, bad = R.load(); t("empty", codes(bad), "version")
write(R.CONFIG, string.rep(" ", model.LIMITS.file + 1)); config, bad = R.load(); t("too large", codes(bad), "file_large")
local good = R.text(assert(model.normalize(settings())))
write(R.CONFIG, good); config, bad = R.load(); t("good, and written again the same", tostring(bad) .. tostring(R.text(config) == good), "niltrue")

group("THE CONSOLE REFUSES BEFORE A TRIAL")
local TXN = "/etc/tproxy-manager/.safe-apply/txn"
local before = sh("[ -e " .. TXN .. " ]")
local function refused(name, words, ...)
  local rc, said = run(CLI, ...)
  t(name .. ": an error", rc, "1"); t("  with the reason", said:find(words, 1, true) ~= nil or said, true)
  t("  nothing was prepared or changed", tostring(read(R.CONFIG) == good) .. tostring(sh("[ -e " .. TXN .. " ]") == before), "truetrue")
end
for __, command in ipairs({ "check", "apply" }) do
  refused(command .. " of a file that is not there", "does not exist", command, B .. "/absent.json")
  refused(command .. " of a directory", "cannot be read", command, B .. "/resources")
end
for name, more in pairs({ ['on="false"'] = { on = "false" }, ['proto="TCP"'] = { proto = "TCP" }, ['family="6"'] = { family = "6" }, ["all three"] = { on = "false", proto = "TCP", family = "6" } }) do
  write(B .. "/in.json", jsonc.stringify(settings(more)))
  for __, command in ipairs({ "check", "apply" }) do refused(command .. " with " .. name, "not allowed", command, B .. "/in.json") end
end
local devices = { devices = { { id = "d1", name = "D", addresses = { "192.168.1.5" } } } }
for name, v in pairs({ ["false"] = "false", ["true"] = "true", ["0"] = "0", ["an array"] = '["d1"]', ["an object"] = '{"id":"d1"}', ["null"] = "null", ["one that is not there"] = '"d9"' }) do
  write(B .. "/in.json", (jsonc.stringify(settings({ device = "@@" }, devices)):gsub('"@@"', (v:gsub("%%", "%%%%")))))
  for __, command in ipairs({ "check", "apply" }) do refused(command .. " with a device that is " .. name, v == '"d9"' and "does not exist" or "not allowed", command, B .. "/in.json") end
end
write(B .. "/in.json", "{ damaged"); refused("apply of a damaged file", "damaged", "apply", B .. "/in.json")
write(B .. "/in.json", jsonc.stringify(settings(nil, { enabled = false })))
local rc, said = run(CLI, "check", B .. "/in.json"); t("check of a good file", rc, "0")
good = '{"version":1,'; write(R.CONFIG, good)
refused("apply over settings that cannot be read", "nothing was changed", "apply", B .. "/in.json")
refused("why with them", "damaged", "why 192.168.1.5 203.0.113.10")

group("THE PAGE")
local view = require "tproxy_manager.resource_view"
local same = function(s) return s end
local answer = view.act("prepare", settings(nil, { rev = 0 }), {}, same)
t("saved settings that cannot be read are not replaced", tostring(answer.errors and answer.errors[2]:find("nothing was changed", 1, true) ~= nil) .. tostring(read(R.CONFIG) == good), "truetrue")
answer = view.act("check", settings({ family = "6" }), {}, same); t("a wrong value is refused with its rule", answer.errors[1], '«R»: a value that is not allowed: family: "6"')

for name, v in pairs({ ["false"] = false, ["a number"] = 0, ["an array"] = { "d1" }, ["one that is not there"] = "d9" }) do
  for __, action in ipairs({ "check", "prepare" }) do
    answer = view.act(action, settings({ device = v }, devices), {}, same)
    t(action .. " with a device that is " .. name .. ": refused, nothing is prepared", tostring(answer.errors ~= nil and answer.errors[1]:find("^«R»: ") ~= nil and not answer.ready) .. tostring(read(R.CONFIG) == good) .. tostring(sh("[ -e " .. TXN .. " ]") == before), "truetruetrue")
  end
end

group("SWITCHING OFF")
local reader = function(k) return ({ proxy_engine = "xray", xray_profile_config_dir = B .. "/xray" })[k] end
R.overlay_path = function() return B .. "/xray/zy-tproxy-manager-resources_tail.json" end
local OVERLAY = R.overlay_path()
local function applied(c) write(R.DIR .. "/applied.json", jsonc.stringify({ config = c or settings(), numbers = { gen = 0, queues = {}, ports = {} }, pool = {}, engine = "xray", core = "x" })) end
config, bad = R.off_settings(reader); t("nothing is applied: nothing to do", tostring(config) .. tostring(bad), "nilnil")
applied(); config, bad = R.off_settings(reader); t("settings that cannot be read stay", tostring(config) .. codes(bad), "nilversion")
local base
fs.remove(R.CONFIG); config, bad, base = R.off_settings(reader); t("no saved ones: the lists that work now are kept, as the first revision", tostring(config.enabled) .. " " .. #config.lists .. " " .. config.rev, "false 1 1")
t("  it is told what they were made from", tostring(base and base.saved) .. tostring(base and base.applied == read(R.DIR .. "/applied.json")), "niltrue")
write(R.DIR .. "/applied.json", "{ damaged"); config, bad = R.off_settings(reader); t("  a damaged record and no file: not replaced by nothing", tostring(config) .. codes(bad), "nilrecord"); applied()
write(R.CONFIG, R.text(assert(model.normalize(settings(nil, { rev = 9 }))))); config = R.off_settings(reader); t("the saved ones, switched off", tostring(config.enabled) .. " " .. config.rev .. " " .. config.lists[1].name, "false 10 L")
write(R.DIR .. "/applied.json", "{ damaged"); config = R.off_settings(reader); t("a damaged record does not hinder it", config and config.rev, 10)
fs.remove(R.DIR .. "/applied.json"); write(OVERLAY, "{}"); config = R.off_settings(reader); t("nor does an addition to Xray that is left alone", config and config.rev, 10)

group("XRAY AFTER A REBOOT")
local service = require "tproxy_manager.engine_service"
local calls, result, why, running = 0, true, nil, nil
service.apply_config = function() calls = calls + 1; return result, why end
engines.current = function() return "xray" end
engines.pids = function() return running and { running } or {} end
local MARK = "/var/run/tproxy-manager-resources.core"
local own = tostring(nixio.getpid())
local function core(name, had, want) calls = 0; local ok, said = R.restart_core(reader, had); t(name, tostring(ok) .. " " .. calls .. (said and " " .. said or ""), want) end
running = own; fs.remove(MARK); fs.remove(OVERLAY)
core("the addition is gone, no mark, it was there: read anew", true, "true 1")
fs.remove(MARK); core("it was not there: left alone", false, "true 0")
running = nil; fs.remove(MARK); core("Xray does not run: not started", true, "true 0")
running, result, why = own, false, "config_rejected: x"; fs.remove(MARK); core("Xray refuses: no success", true, "nil 1 Xray: config_rejected: x")
core("  nor the next time without asking it", false, "nil 1 Xray: config_rejected: x")
result, why = true, nil; core("  until it has read it", false, "true 1"); core("  then it is left alone", false, "true 0")
write(OVERLAY, "{}"); core("the addition is new: read", false, "true 1"); core("the same: left alone", true, "true 0")

group("REMOVING THE PACKAGE")
local function everything() applied(); write(R.DIR .. "/table.nft", "x"); write(OVERLAY, "{}"); sh("mkdir -p " .. B .. "/ram; nft add table inet tproxy_mgr_res"); fs.remove(MARK); calls = 0 end
write(B .. "/service", "#!/bin/sh\necho $1 >> " .. B .. "/service.log\n"); fs.chmod(B .. "/service", "755"); R.SERVICE = B .. "/service"
local saved = read(R.CONFIG)
everything(); local ok, left = R.purge(reader)
t("everything is taken away", tostring(ok) .. tostring(fs.lstat(R.DIR)) .. tostring(fs.lstat(OVERLAY)) .. tostring(fs.lstat(B .. "/ram")) .. tostring(sh("nft list table inet tproxy_mgr_res >/dev/null 2>&1")), "truenilnilnilfalse")
t("the handlers are stopped, Xray reads its config, the settings stay", read(B .. "/service.log"):gsub("\n", " ") .. calls .. tostring(read(R.CONFIG) == saved), "stop disable 1true")
t("a second time: nothing to do", tostring((R.purge(reader))), "true")
sh("mkdir -p " .. R.DIR); everything(); result, why = false, "not_running"; ok, left = R.purge(reader)
t("Xray cannot: said, the rest is done", tostring(ok) .. tostring(left:find("Xray: not_running", 1, true) ~= nil) .. tostring(fs.lstat(R.DIR)), "niltruenil"); result = true
if sh("mkdir -p " .. B .. "/ro " .. R.DIR .. " && mount -t tmpfs tmpfs " .. B .. "/ro 2>/dev/null") then
  local real = R.DIR; everything(); R.DIR = B .. "/ro/r"; sh("mkdir -p " .. R.DIR); write(R.DIR .. "/x", "x"); sh("mount -o remount,ro " .. B .. "/ro")
  ok, left = R.purge(reader); t("what cannot be removed is named", tostring(ok) .. tostring(left:find("could not remove " .. R.DIR, 1, true) ~= nil), "niltrue")
  t("  the rest is done", tostring(fs.lstat(OVERLAY)), "nil"); sh("umount " .. B .. "/ro"); R.DIR = real
else
  -- The same through rm itself where nothing can be mounted.
  local real = R.DIR; everything(); sh("mkdir -p " .. B .. "/bin; printf '#!/bin/sh\\ncase \"$*\" in *resources*) exit 1;; esac\\nexec /bin/busybox rm \"$@\"\\n' > " .. B .. "/bin/rm; chmod +x " .. B .. "/bin/rm")
  local path = os.getenv("PATH"); nixio.setenv("PATH", B .. "/bin:" .. path); ok, left = R.purge(reader); nixio.setenv("PATH", path)
  t("what cannot be removed is named", tostring(ok) .. tostring(left:find("could not remove " .. R.DIR, 1, true) ~= nil), "niltrue")
  t("  the rest is done", tostring(fs.lstat(B .. "/ram")), "nil")
end

group("WHAT IS STILL THERE")
-- The real functions; procd, its links and the processes are stand-ins.
if not R.left then t("what is left is looked at", "no", "yes") else
  sh("rm -rf " .. R.DIR .. " " .. B .. "/rc.d; mkdir -p " .. R.DIR .. " " .. B .. "/rc.d " .. B .. "/bin2; nft delete table inet tproxy_mgr_res 2>/dev/null; nft delete table inet tp_mgr 2>/dev/null")
  fs.remove(OVERLAY); fs.remove(MARK); R.AUTOSTART, R.PROGRAM, R.STOP_WAIT = B .. "/rc.d", B .. "/bin2/resources", 3
  running = nil; result, why = true, nil
  local real = { path = os.getenv("PATH") }
  -- A process with the command line of one of ours.
  local function process(...) sh("lua -e 'require(\"nixio\").nanosleep(60)' -- " .. table.concat({ ... }, " ") .. " & echo $! > " .. B .. "/pid"); nixio.nanosleep(0, 200000000); return utils.trim(read(B .. "/pid")) end
  local function clean(...) local ok_, said_ = R.activate(reader, false); return tostring(ok_) .. (said_ and " " .. said_:gsub("\n.*", "") or "") end
  t("nothing is there: nothing is left, and it can be said twice", R.left(reader) .. clean() .. clean(), "truetrue")
  sh("nft add table inet tproxy_mgr_res; nft add table inet tp_mgr; nft add chain inet tp_mgr resources; ln -s x " .. B .. "/rc.d/S19service; ln -s x " .. B .. "/rc.d/S20other")
  local handler, names_, watch = process("--comment=tpm-resources-1", "--qnum=61100"), process(B .. "/bin2/resource-names", "x"), process(B .. "/bin2/resources", "watch")
  local foreign = process("--comment=tpm-other-1", "--qnum=61101")
  write(OVERLAY, "{}")
  local left_, ending = R.left(reader); local seen = {}
  for one_ in (left_ .. ", "):gmatch("(.-), ") do seen[#seen + 1] = one_ end; table.sort(seen)
  t("each of ours is named, the others are not", table.concat(seen, ",") .. tostring(ending), "left_autostart,left_core,left_handler 61100,left_names,left_rules,left_table,left_watchtrue")
  t("  in words", require("tproxy_manager.resource_text").parts("resource routing: not switched off: left_table, left_handler 61100"), "Resource routing could not be switched off: the firewall table is still there; the handler of queue 61100 still runs")
  sh("nft delete table inet tp_mgr; kill " .. foreign .. " " .. names_ .. " " .. watch); fs.remove(OVERLAY); fs.remove(B .. "/rc.d/S20other"); nixio.nanosleep(0, 200000000)
  local stops = "nft delete table inet tproxy_mgr_res 2>/dev/null; "
  local function service_(stop, disable) write(R.SERVICE, "#!/bin/sh\ncase $1 in\nstop) " .. stop .. ";;\ndisable) " .. disable .. ";;\nesac\n") end
  local off = "rm -f " .. B .. "/rc.d/S19service"
  local function again(more) sh("nft add table inet tproxy_mgr_res; ln -sf x " .. B .. "/rc.d/S19service; mkdir -p " .. B .. "/ram"); if more then handler = process("--comment=tpm-resources-1", "--qnum=61100") end end
  service_(stops .. "(sleep 1; kill " .. handler .. ") >/dev/null 2>&1 &", off); again(); t("a handler that ends a second later: waited for", clean() .. R.left(reader) .. tostring(fs.lstat(B .. "/ram")), "truenil")
  service_(stops .. "echo no luck >&2; exit 1", off); again(); t("the stop fails: no success, with its reason", tostring((R.activate(reader, false))) .. tostring(select(2, R.activate(reader, false)):find("no luck", 1, true) ~= nil), "niltrue")
  service_(stops .. "true", "exit 1"); again(); t("the autostart stays: no success", clean(), "nil resource routing: not switched off: left_autostart")
  service_(stops .. "true", off); again(true); local from = os.time(); t("a handler that does not end: no success, and not waited for without end", clean() .. tostring(os.time() - from <= 5), "nil resource routing: not switched off: left_handler 61100true"); sh("kill " .. handler)
  write(B .. "/bin2/nft", '#!/bin/sh\n[ "$1" != delete ] || { echo "no luck" >&2; exit 1; }\nexec ' .. utils.trim(require("luci.sys").exec("command -v nft")) .. ' "$@"\n'); fs.chmod(B .. "/bin2/nft", "755")
  service_("true", off); again(); nixio.setenv("PATH", B .. "/bin2:" .. real.path); local said2 = select(2, R.activate(reader, false)) or "success"; nixio.setenv("PATH", real.path)
  t("the table cannot be deleted: no success", tostring(said2:find("left_table", 1, true) ~= nil) .. tostring(said2:find("no luck", 1, true) ~= nil), "truetrue")
  t("  the next time it can: done", clean() .. R.left(reader), "true")
  write(B .. "/bin2/nft", "#!/bin/sh\necho failed; exit 1\n"); nixio.setenv("PATH", B .. "/bin2:" .. real.path); t("the state cannot be read: that is not absence", R.left(reader), "left_unread"); nixio.setenv("PATH", real.path); fs.remove(B .. "/bin2/nft")
  running = own; result, why = false, "config_rejected: x"; t("Xray does not take its config without the addition: no success", tostring((R.activate(reader, true))) .. " " .. R.left(reader), "nil left_core")
  result, why = true, nil; t("  then it does", clean() .. R.left(reader), "true"); running = nil

  -- The rules of TPROXY are back by then and lead to the ports of the addition.
  applied(); write(OVERLAY, "{}"); fs.remove(MARK); running = own; calls = 0
  write(R.SERVICE, "#!/bin/sh\n[ $1 != start ] || { echo no luck; exit 1; }\n"); sh("ln -sf x " .. B .. "/rc.d/S19service")
  local ok1, said1 = R.activate(reader, false); t("on the way there a service that does not start leaves Xray alone", tostring(ok1) .. calls .. tostring(said1:find("no luck", 1, true) ~= nil), "nil0true")
  ok1, said1 = R.activate(reader, false, true); t("on the way back Xray reads the addition all the same, no success", tostring(ok1) .. calls .. tostring(said1:find("no luck", 1, true) ~= nil), "nil1true")
  result, why = false, "config_rejected: x"; fs.remove(MARK); ok1, said1 = R.activate(reader, false, true); t("  neither: both reasons are said", tostring(ok1) .. tostring(said1:find("no luck", 1, true) ~= nil) .. tostring(said1:find("config_rejected", 1, true) ~= nil), "niltruetrue")
  result, why = true, nil; running = nil; fs.remove(MARK); fs.remove(OVERLAY); fs.remove(R.DIR .. "/applied.json"); fs.remove(B .. "/rc.d/S19service")

  group("THE PROCESS THAT USES THE RESERVE")
  local function reserve(mode, more, top) return R.needs_watch(assert(model.normalize(settings(nil, { enabled = true, profiles = { { id = "p1", name = "P", tcp = true, args = "--lua-desync=multisplit:pos=1" } },
    policies = { (function() local p = { id = "r1", name = "R", list = "l1", mode = mode, profile = "p1" }; for k, v in pairs(more or {}) do p[k] = v end return p end)() }, enabled = top == nil }))))  end
  t("needed for a rule with a reserve only, also without checks, not for one switched off", tostring(reserve("zapret_proxy")) .. tostring(reserve("zapret")) .. tostring(reserve("direct")) .. tostring(reserve("zapret_proxy", { on = false })) .. tostring(reserve("zapret_proxy", nil, "off")), "truefalsefalsefalsefalse")
  applied(); sh("mkdir -p " .. B .. "/ram"); local need = R.needs_watch; R.needs_watch = function() return true end
  sh("nft add table inet tproxy_mgr_res"); local ALIVE = B .. "/ram/alive"
  local function now_() return tonumber(read("/proc/uptime"):match("^%S+")) end
  local function alive(pid, started, mark, at) write(ALIVE, string.format("%s %s %s %.2f\n", pid, started, mark, at)) end
  watch = process(B .. "/bin2/resources", "watch"); foreign = process("something", "else")
  local begun, sum = utils.proc_starttime(watch), R.md5(R.DIR .. "/applied.json")
  t("no report", R.missing(true), "watch")
  alive(watch, begun, sum, now_()); t("a fresh one of a process that lives", R.missing(true), "")
  alive(watch, begun, sum, now_() - 12); t("  between two rounds it is not lost", R.missing(true), "")
  alive(watch, begun, sum, now_() - R.WATCH_STALE - 2); t("it does not go on", R.missing(true), "watch_stuck")
  alive(watch, begun, ("0"):rep(32), now_()); t("it works by an earlier record", R.missing(true), "watch_old")
  alive(foreign, utils.proc_starttime(foreign), sum, now_()); t("its number belongs to another program", R.missing(true), "watch")
  alive(watch, "1", sum, now_()); t("its number belongs to another start of the same", R.missing(true), "watch")
  alive(watch, begun, sum, now_()); sh("kill " .. watch); nixio.nanosleep(0, 200000000); t("it has ended, its report stays", R.missing(true), "watch")
  t("  a rule without a reserve does not need it", (function() R.needs_watch = need; return R.missing(true) end)(), "")
  -- The process itself: it reports, takes a new record and is told from one that hangs.
  R.needs_watch = function() return true end
  write(B .. "/bin2/resources", '#!/usr/bin/lua\nlocal n = require "nixio"; n.setenv("TPM_RESOURCES_DIR", "' .. R.DIR .. '")\nrequire("tproxy_manager.resource_build").RAM = "' .. B .. '/ram"\nos.exit(require("tproxy_manager.resource_watch").run())\n'); fs.chmod(B .. "/bin2/resources", "755")
  local function wait(want_, seconds) for __ = 1, seconds * 10 do if R.missing(true) == want_ then return want_ end nixio.nanosleep(0, 100000000) end return R.missing(true) end
  sh(B .. "/bin2/resources watch >" .. B .. "/watch.log 2>&1 & echo $! > " .. B .. "/pid"); watch = utils.trim(read(B .. "/pid"))
  t("the real one: ready", wait("", 5) .. (read(B .. "/watch.log") or ""), "")
  nixio.nanosleep(6); t("  it goes on reporting", R.missing(true) .. tostring(now_() - tonumber(read(ALIVE):match("([%d.]+)\n")) < 4), "true")
  applied(settings(nil, { rev = 4 })); t("  a new record is not accepted at once", R.missing(true), "watch_old"); t("  and is a moment later", wait("", 6), "")
  local stale = R.WATCH_STALE; R.WATCH_STALE = 3; sh("kill -STOP " .. watch); t("  it hangs", wait("watch_stuck", 8), "watch_stuck"); sh("kill -CONT " .. watch); t("  it goes on", wait("", 6), "")
  -- A start with one that hangs: procd is told by its end.
  service_("true", "true"); sh("ln -sf x " .. B .. "/rc.d/S19service; kill -STOP " .. watch .. "; (while kill -0 " .. watch .. "; do sleep 1; done; exec " .. B .. "/bin2/resources watch) >/dev/null 2>&1 & echo $! > " .. B .. "/pid"); R.WATCH_AGAIN = 2
  applied(settings(nil, { rev = 5 })); local ok_, said_ = R.activate(reader, false); t("  a start ends one that hangs, and waits for the next", tostring(ok_) .. tostring(said_) .. R.missing(true), "truenil"); R.WATCH_STALE = stale
  sh("kill " .. utils.trim(read(B .. "/pid")) .. " " .. foreign .. "; nft delete table inet tproxy_mgr_res"); R.needs_watch = need

  group("XRAY IS STARTED ANEW BY SOMEBODY ELSE")
  -- The Watchdog, the user or procd: nothing of resource routing takes part. The handler is not
  -- there, so the rule uses its reserve. Xray is a process and what it was told.
  sh("mkdir -p " .. B .. "/bin3; rm -rf " .. B .. "/ram/*; mkdir -p " .. B .. "/ram/ask"); fs.remove(MARK)
  local TOLD, NOW, READY = B .. "/told", B .. "/xray.pid", B .. "/ready"
  write(B .. "/bin3/xray", "#!/bin/sh\necho \"$(cat " .. NOW .. ") $*\" >> " .. TOLD .. "\n[ -e " .. READY .. " ]\n"); fs.chmod(B .. "/bin3/xray", "755")
  write(B .. "/bin2/resources", '#!/usr/bin/lua\nlocal n = require "nixio"; n.setenv("TPM_RESOURCES_DIR", "' .. R.DIR .. '"); n.setenv("PATH", "' .. B .. '/bin3:" .. n.getenv("PATH"))\nlocal e = require "tproxy_manager.engines"; e.current = function() return "xray" end\n' ..
    'e.pids = function() n.signal(15, "ign"); local p = (require("nixio.fs").readfile("' .. NOW .. '") or ""):match("%d+"); return p and { p } or {} end\nlocal b = require "tproxy_manager.resource_build"; b.RAM, b.overlay_path = "' .. B .. '/ram", function() return "' .. OVERLAY .. '" end\nos.exit(require("tproxy_manager.resource_watch").run())\n')
  local function xray() local p = process("xray", "run"); write(NOW, p .. "\n"); return p end
  local function told(pid, seconds) -- the reserve was asked for from this very process
    for __ = 1, seconds * 10 do for one_ in (read(TOLD) or ""):gmatch("[^\n]+") do if one_:find("^" .. pid .. " .*tpm%-res%-r1.* proxy$") then return true end end nixio.nanosleep(0, 100000000) end
    return false
  end
  local function shown() local s_ = jsonc.parse(read(B .. "/ram/state.json") or "") or {}; local r_ = (s_.rules or {}).r1 or {}; return tostring(r_.way) .. " " .. tostring(r_.set) end
  local function shows(want_, seconds) for __ = 1, seconds * 10 do if shown() == want_ then return want_ end nixio.nanosleep(0, 100000000) end return shown() end
  local c_ = settings({ mode = "zapret_proxy", profile = "p1", early = false }, { rev = 7, profiles = { { id = "p1", name = "P", tcp = true, args = "--lua-desync=multisplit:pos=1" } } })
  write(R.DIR .. "/applied.json", jsonc.stringify({ config = c_, numbers = { gen = 0, queues = { 61100 }, ports = {} }, pool = { "p1" }, engine = "xray", core = "x" }))
  write(OVERLAY, '{"api":{"tag":"api","listen":"@tpm-test"},"routing":{"rules":[{"balancerTag":"tpm-res-r1"}]}}'); write(READY, "")
  local first_ = xray(); fs.writefile(MARK, first_ .. " " .. utils.proc_starttime(first_) .. " x\n")
  sh(B .. "/bin2/resources watch >" .. B .. "/watch.log 2>&1 & echo $! > " .. B .. "/pid"); watch = utils.trim(read(B .. "/pid"))
  t("the reserve is asked for", tostring(told(first_, 20)) .. " " .. shows("reserve true", 14) .. (read(B .. "/watch.log") or ""), "true reserve true")
  local second_ = xray(); sh("kill -9 " .. first_)
  t("another Xray works: it is asked too", told(second_, 8), true)
  fs.remove(READY); local third_ = xray(); sh("kill -9 " .. second_)
  t("one that does not listen yet: asked, and not called done", tostring(told(third_, 8)) .. " " .. shows("reserve false", 14), "true reserve false")
  write(READY, ""); t("  asked again until it answers", shows("reserve true", 14), "reserve true")
  local quiet = #read(TOLD); nixio.nanosleep(6); t("  and not once more after that", #read(TOLD) - quiet, 0)
  fs.remove(NOW); sh("kill -9 " .. third_); nixio.nanosleep(6); t("none works: nobody is asked", #read(TOLD) - quiet, 0)
  local fourth_ = xray(); t("  and the next one is", told(fourth_, 8), true)
  -- The library of ubus takes the signal that ends a process, and Xray is looked for with it.
  sh("kill " .. watch .. " " .. fourth_); for __ = 1, 30 do if not utils.proc_starttime(watch) then break end nixio.nanosleep(0, 100000000) end
  t("the process itself can still be ended", utils.proc_starttime(watch), nil); sh("kill -9 " .. watch .. " 2>/dev/null"); fs.remove(OVERLAY); fs.remove(MARK); fs.remove(R.DIR .. "/applied.json")
end

group("FOLLOWING ANOTHER ENGINE")
sh("rm -rf " .. R.DIR .. "; mkdir -p " .. R.DIR .. " " .. B .. "/ram/ask")
local RECORD = R.DIR .. "/applied.json"
local OLD, NEW = '{"old":1}\n', '{"new":2}\n'
local function start(overlay) applied(); if overlay then write(OVERLAY, OLD) else fs.remove(OVERLAY) end return read(RECORD) end
local want
R.generate = function(c) return { files = { { path = R.CONFIG }, { path = RECORD, text = NEW }, { path = R.DIR .. "/prerouting.nft", text = false }, { path = R.DIR .. "/table.nft", text = false },
  { path = R.DIR .. "/handlers", text = false }, { path = OVERLAY, text = want }, { path = R.DIR .. "/names", text = false } } } end
local other = function(k) if k == "proxy_engine" then return "mihomo" end return reader(k) end
local secure, broken = utils.secure_write, {}
utils.secure_write = function(path, data, ...)
  if broken[path] == "always" or broken[path] == data then return false, "write" end
  if broken[path] == "part" then fs.writefile(path, data:sub(1, 3)); return true end
  return secure(path, data, ...)
end
for __, had in ipairs({ true, false }) do for __, gets in ipairs({ NEW, false }) do
  local name = (had and "an addition was there" or "none was there") .. (gets and ", a new one" or ", none now")
  want = gets
  local record = start(had); broken = {}
  local ok_, changed, undo = R.refresh(other)
  t(name .. ": both are written", tostring(ok_) .. tostring(changed) .. tostring(read(OVERLAY) == (gets or nil)) .. tostring(read(RECORD) == NEW), "truetruetruetrue")
  t("  and put back together", tostring(undo()) .. tostring(read(OVERLAY) == (had and OLD or nil)) .. tostring(read(RECORD) == record), "truetruetrue")
  if gets then
    record = start(had); broken = { [OVERLAY] = NEW }; ok_, changed = R.refresh(other)
    t("  the first write fails: the reason, nothing changed", tostring(ok_) .. " " .. codes(changed) .. tostring(read(OVERLAY) == (had and OLD or nil)) .. tostring(read(RECORD) == record), "nil not_writtentruetrue")
  end
  record = start(had); broken = { [RECORD] = NEW }; ok_, changed = R.refresh(other)
  t("  the second fails: the first is undone", tostring(ok_) .. " " .. codes(changed) .. tostring(read(OVERLAY) == (had and OLD or nil)) .. tostring(read(RECORD) == record), "nil not_writtentruetrue")
  broken = {}; t("  another try works", tostring((R.refresh(other))) .. tostring(read(RECORD) == NEW), "truetrue")
end end
want = NEW; start(true); broken = { [RECORD] = "part" }; ok, bad = R.refresh(other)
t("half a record is no success, and what cannot be put back is said", tostring(ok) .. " " .. codes(bad), "nil not_written not_restored")
broken = {}; utils.secure_write = secure

group("REQUESTS OF THE PAGE")
applied(); local ask = B .. "/ram/ask"
local Q = { status = "200", marker = "ok", agreed = "1" }
local function test(url) return view.act("test", nil, { url = url, status = Q.status, marker = Q.marker, agreed = Q.agreed }, same) end
local one, two = test("https://a.example/"), test("https://b.example/")
t("two in one second: two ids", tostring(one.id ~= nil and two.id ~= nil and one.id ~= two.id), "true")
local by, count = {}, 0
for name in fs.dir(ask) do count = count + 1; local q = jsonc.parse(read(ask .. "/" .. name)); by[q.id] = q.check.url end
t("  each with its own address", count .. " " .. tostring(by[one.id]) .. " " .. tostring(by[two.id]), "2 https://a.example/ https://b.example/")
sh("rm -f " .. ask .. "/*")
sh("for i in 1 2 3 4 5 6 7 8; do lua -e 'local n = require(\"nixio\"); n.setenv(\"TPM_RESOURCES_DIR\", \"" .. R.DIR .. "\"); require(\"tproxy_manager.resource_build\").RAM = \"" .. B .. "/ram\"; io.write(require(\"tproxy_manager.resource_view\").act(\"test\", nil, { url = \"https://p\" .. n.getpid() .. \".example/\", status = \"200\", marker = \"x\", agreed = \"1\" }, tostring).id, \"\\n\")' & done > " .. B .. "/ids; wait")
sh("sort -u " .. B .. "/ids | wc -l > " .. B .. "/n; ls " .. ask .. " | wc -l >> " .. B .. "/n"); t("eight processes at once: eight ids, eight requests", read(B .. "/n"):gsub("%s+", " "), "8 8 ")
sh("rm -f " .. ask .. "/*")
local writefile = fs.writefile
fs.writefile = function(path, data) if path:find("/ask/", 1, true) then writefile(path, data:sub(1, 5)); return true end return writefile(path, data) end
one = test("https://a.example/"); t("not written in full: no id, a reason, nothing left", tostring(one.id) .. " " .. tostring(one.errors and one.errors[1]:find("could not be handed over", 1, true) ~= nil) .. " " .. tostring(fs.dir(ask)()), "nil true nil")
fs.writefile = writefile
local rename = fs.rename; fs.rename = function() return nil, 28 end
one = test("https://a.example/"); t("not put in place: the same", tostring(one.id) .. " " .. tostring(fs.dir(ask)()), "nil nil"); fs.rename = rename

local W = require "tproxy_manager.resource_watch"
local w = { rules = {}, quota = {}, config = { rev = 1, profiles = {} }, mark = "m", handlers = {} }
one, two = test("https://a.example/"), test("https://b.example/")
local started = {}; local exec = require("luci.sys").exec
require("luci.sys").exec = function(c) if c:find("resources job", 1, true) then started[#started + 1] = jsonc.parse(read(B .. "/ram/job.json")).id; return "999999\n" end return exec(c) end
W._asked(w, 10)
local first, second = started[1], started[1] == one.id and two.id or one.id
local function last(id) local x = read(B .. "/ram/last/" .. id); return x and jsonc.parse(x) end
t("both are read: one runs, the other is told so", #started .. " " .. tostring(w.job and w.job.id == first) .. " " .. tostring(last(second) and last(second).why) .. " " .. tostring(last(first)), "1 true running nil")
write(B .. "/ram/job.out", jsonc.stringify({ id = second, outcome = "direct", log = {}, requests = 1 })); w.job.pid = own
W._end_job(w, 11); t("an answer to something else is not taken", tostring(w.job ~= nil) .. tostring(last(first)), "truenil")
write(B .. "/ram/job.out", jsonc.stringify({ id = first, outcome = "none", log = {}, requests = 1 }))
W._end_job(w, 12); t("the own one is", tostring(w.job) .. " " .. last(first).outcome, "nil none")
view.live({}, nil, nil); local s = {}; write(B .. "/ram/last/t123", "{}"); view.live(s, nil, { config = { policies = {}, profiles = {} } })
t("the page finds the answers by their ids", (s.last[first] or {}).outcome .. " " .. (s.last[second] or {}).why, "none running")
write(B .. "/ram/ask/x", jsonc.stringify({ act = "test", id = "../../x", check = {} })); W._asked(w, 13); t("an id that is no id is not used", tostring(fs.lstat(B .. "/ram/x")) .. tostring(w.job), "nilnil")
for i = 1, 8 do write(B .. "/ram/last/t170000000" .. i .. "-1-1", "{}") end
test("https://a.example/"); local n = 0; for name in fs.dir(B .. "/ram/last") do if name:match("^t") then n = n + 1 end end
t("only the last answers are kept", n, 4)
require("luci.sys").exec = exec

group("THE WAY AFTER A CHECK OVER TCP")
local both = { state = { way = "reserve", reason = "failed" }, part = true }
t("a failed check: TCP only", W._wanted(both), "reserve-tcp")
both.state.gone = true; t("without the handler: UDP too", W._wanted(both), "reserve"); both.state.gone = nil
both.state.reason = "manual"; t("by hand: all of it", W._wanted(both), "reserve")
both.part, both.state.reason = nil, "failed"; t("a rule for TCP alone", W._wanted(both), "reserve")
local sys, said_ = require "luci.sys", {}
local call = sys.call; sys.call = function(c) said_[#said_ + 1] = c:match("%-b '?(%S-)'? ") .. (c:find(" proxy ", 1, true) and " proxy" or " back"); return 0 end
local balanced = { api = "x", rules = { r1 = { balancer = true, balancer_udp = "tpm-res-r1-udp", p = {} } } }
for way, want_ in pairs({ ["reserve-tcp"] = "tpm-res-r1 proxy,tpm-res-r1-udp back", reserve = "tpm-res-r1 proxy,tpm-res-r1-udp proxy", profile = "tpm-res-r1 back,tpm-res-r1-udp back" }) do
  said_ = {}; W._switch(balanced, "r1", way); table.sort(said_); t("Xray is told: " .. way, table.concat(said_, ","), want_)
end
do -- a rule answered before TPROXY: nft gets a file
  local early, ran = { table = "tproxy_mgr_res", numbers = { slot = {} }, rules = { r1 = { state = {}, p = { id = "r1", early = true, mode = "profile" }, slot = 1, nets = { [4] = {}, [6] = {} } } } }, 0
  local compile = require "tproxy_manager.resource_compile"
  local body, full, writefile = compile.early_body, false, fs.writefile
  compile.early_body = function(_, _, _, way) return { way and "counter accept" or "counter drop" } end
  sys.call = function(c) if c:match("^nft ") then ran = ran + 1; said_ = read(c:match("nft %-f '?([^' ]+)")) end return 0 end
  fs.writefile = function(path, data) if full and path:match("way%.nft") then return nil, 28, "No space left on device" end return writefile(path, data) end
  t("the way is changed with the rules for it", tostring(W._switch(early, "r1", "profile")) .. ran .. tostring(said_:find("counter drop", 1, true) ~= nil), "true1true")
  full = true; local did = W._switch(early, "r1", "reserve")
  t("the rules could not be written: the earlier file is not applied", tostring(did) .. ran, "false1")
  fs.writefile = function(path, data) if path:match("way%.nft") then writefile(path, data:sub(1, 12)); return 12 end return writefile(path, data) end
  did = W._switch(early, "r1", "reserve"); t("nor a part of the new one", tostring(did) .. ran, "false1")
  fs.writefile = writefile; did = W._switch(early, "r1", "reserve")
  t("with space again it is changed", tostring(did) .. ran .. tostring(said_:find("counter accept", 1, true) ~= nil), "true2true")
  compile.early_body = body
end
sys.call = call

sh("rm -rf " .. B .. "; nft delete table inet tproxy_mgr_res 2>/dev/null; rm -f " .. MARK)
print(string.format("\n%d passed, %d failed", pass, fail))
os.exit(fail == 0 and 0 or 1)
