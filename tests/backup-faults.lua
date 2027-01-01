#!/usr/bin/env lua
-- Backups made and restored when something is wrong or unusual: settings that cannot be read,
-- a file of subscriptions of the user's own, two options with one file, names of days in the
-- schedule, and the script of the GEO update that has to follow its list. Replaces files of
-- the package, so it needs a disposable system.
local fs, sys = require "nixio.fs", require "luci.sys"
local jsonc = require "luci.jsonc"
local ucim = require "luci.model.uci"
local backup = require "tproxy_manager.backup"

if os.getenv("TPM_DISPOSABLE") ~= "1" then
  print("  SKIP needs a disposable system\n\n0 passed, 0 failed, 1 skipped"); os.exit(0)
end
local pass, fail = 0, 0
local function t(name, got, want)
  local ok = got == want
  if ok then pass = pass + 1 else fail = fail + 1 end
  print(string.format("  %-72s %s", name, ok and "PASS" or string.format("FAIL  <- got %s, want %s", tostring(got), tostring(want))))
end
local function group(name) print("\n== " .. name .. " ==") end
local function said(text, part) return tostring(tostring(text):match(part)) end
local function sh(c) return sys.call(c) end
local function read(p) return fs.readfile(p) or "" end
local BASE = "/etc/tproxy-manager"
local CONFIG, CRON, LIST, SCRIPT = "/etc/config/tproxy-manager", "/etc/crontabs/root", BASE .. "/geo-sources.conf", "/usr/bin/tproxy-manager-geo-update.sh"
local KEEP = "/tmp/tpm-backup-faults"
sh("rm -rf " .. KEEP .. "; mkdir -p " .. KEEP .. " /etc/crontabs; touch " .. CRON .. "; cp -a " .. BASE .. " " .. KEEP .. "/base; cp -p " .. CONFIG .. " " .. CRON .. " " .. KEEP)
local function set(values)
  local u = ucim.cursor()
  for k, v in pairs(values) do if v == "" then u:delete("tproxy-manager", "main", k) else u:set("tproxy-manager", "main", k, v) end end
  u:commit("tproxy-manager")
end
-- An archive of what is there now, kept as a file so that it can be restored several times.
local function save(name)
  local a, why = backup.export()
  if not a then return nil, why end
  sh("cp " .. a .. " " .. KEEP .. "/" .. name); backup.discard_export(a)
  return KEEP .. "/" .. name
end
local function open(a) return backup.extract_pending(a) end
local function restore(a)
  local token, why = open(a)
  if not token then return false, why end
  local ok, res, warn = backup.apply(token)
  if not ok then backup.cancel(token) end
  return ok, res, warn
end

group("SETTINGS THAT CANNOT BE READ")
local good = assert(save("good.tar.gz"))
local token = assert(open(good))
local was = read(CONFIG)
-- The file itself is damaged: the real answer of UCI.
fs.writefile(CONFIG, "config main 'main'\n\toption 'broken\n")
t("UCI has no answer", ucim.cursor():get_all("tproxy-manager", "main") or false, false)
local a, why = backup.export()
t("no archive is made", tostring(a) .. " " .. said(why, "could not be read"), "nil could not be read")
if a then backup.discard_export(a) end
local d, dwhy = backup.diff(token)
t("no preview is shown", tostring(d) .. " " .. said(dwhy, "could not be read"), "nil could not be read")
local ok, awhy = backup.apply(token)
t("nothing is restored", tostring(ok) .. " " .. said(awhy, "could not be read"), "false could not be read")
t("the file is as it was", read(CONFIG), "config main 'main'\n\toption 'broken\n")
fs.writefile(CONFIG, was)
-- Only the second reading fails, when the restore has already begun.
local cursor, n = ucim.cursor, 0
ucim.cursor = function()
  local real = cursor()
  return setmetatable({ get_all = function(_, ...) n = n + 1; if n == 2 then return nil end return real:get_all(...) end },
    { __index = function(_, k) return function(_, ...) return real[k](real, ...) end end })
end
ok, awhy = backup.apply(token); ucim.cursor = cursor
t("nor when it fails in the middle", tostring(ok) .. " " .. said(awhy, "could not be read") .. tostring(read(CONFIG) == was), "false could not be readtrue")
t("  and no store is left", #(require("luci.model.cbi.tproxy_manager.utils").rollback_orphans()), 0)
backup.cancel(token)
-- What the earlier version made of such a failure.
sh("cd " .. KEEP .. " && rm -rf empty && mkdir empty && tar xzf good.tar.gz -C empty && echo '[ ]' > empty/uci.json && tar czf empty.tar.gz -C empty manifest.json uci.json files")
token, why = open(KEEP .. "/empty.tar.gz")
t("an archive without settings is refused at once", tostring(token) .. " " .. said(why, "no settings"), "nil no settings")
if token then backup.cancel(token) end
ok = restore(good); t("the good one is restored", tostring(ok) .. tostring(read(CONFIG) == was), "truetrue")

group("SUBSCRIPTIONS IN A FILE OF THE USER'S OWN")
local OWN = "/etc/tpm-own/subs.json"
sh("rm -rf /etc/tpm-own; mkdir -p /etc/tpm-own")
local DB = jsonc.stringify({ version = 1, next_id = 2, subscriptions = { { id = 1, name = "Mine", url = "https://mine.example/s" } } })
fs.writefile(OWN, DB); set({ watchdog_subscriptions_file = OWN })
local own = assert(save("own.tar.gz"))
t("it is in the archive", tonumber(sys.exec("tar tzf " .. own .. " | grep -c 'files/etc/tpm-own/subs.json$'")), 1)
fs.writefile(OWN, "{}"); ok, why = restore(own)
t("and comes back", tostring(ok) .. tostring(read(OWN) == DB), "truetrue")
set({ watchdog_subscriptions_file = BASE .. "/watchdog-subscriptions.json" })
token = open(own); d, why = backup.diff(token); backup.cancel(token)
t("a path this router does not have is still refused", tostring(d) .. tostring(tostring(why):find("etc/tpm-own/subs.json", 1, true) ~= nil), "niltrue")
sh("rm -rf /etc/tpm-own")

group("TWO OPTIONS WITH ONE FILE")
local V4 = BASE .. "/tproxy-manager.v4"
fs.writefile(V4, "192.0.2.0/24\n")
for _, second in ipairs({ V4, "/etc//tproxy-manager/./tproxy-manager.v4" }) do
  set({ bypass_v4_file = V4, src_bypass_v4_file = second })
  local both = assert(save("both.tar.gz"))
  fs.writefile(V4, "198.51.100.0/24\n"); ok, why = restore(both)
  t("the archive can be restored: " .. second, tostring(ok) .. (ok and "" or tostring(why)) .. read(V4), "true192.0.2.0/24\n")
end
sh("cd " .. KEEP .. " && rm -rf twice && mkdir twice && tar xzf both.tar.gz -C twice")
local m = jsonc.parse(read(KEEP .. "/twice/manifest.json")); m.files[#m.files + 1] = { module = m.files[1].module, path = m.files[1].path }
fs.writefile(KEEP .. "/twice/manifest.json", jsonc.stringify(m)); sh("cd " .. KEEP .. " && tar czf twice.tar.gz -C twice manifest.json uci.json files")
token, why = open(KEEP .. "/twice.tar.gz")
t("an archive that names a file twice is refused as before", tostring(token) .. " " .. said(why, "duplicate path"), "nil duplicate path")
if token then backup.cancel(token) end
set({ bypass_v4_file = "", src_bypass_v4_file = "" })

group("THE SCHEDULE OF THE GEO UPDATE")
local TAIL = " " .. SCRIPT .. " # tproxy-manager-geo-update\n"
local OTHER = "7 7 * * * /root/mine\n"
for _, case in ipairs({ { "0 3 * * mon" }, { "0 3 * * Mon-Fri" }, { "15 4 1 jan,JUL *" }, { "*/5 1-3 * * 7" }, { "0 3 1-31/2 * *" },
  { "0 3 * * foo", true }, { "mon 3 * * *", true }, { "0 3 * *", true }, { "0 3 * * $(reboot)", true }, { "0 3 * * mon;reboot", true } }) do
  fs.writefile(CRON, OTHER .. case[1] .. TAIL)
  local arch = assert(save("cron.tar.gz"))
  fs.writefile(CRON, OTHER)
  ok = restore(arch)
  if case[2] then t("refused: " .. case[1], tostring(ok) .. tostring(read(CRON) == OTHER), "falsetrue")
  else t("restored: " .. case[1], tostring(ok) .. tostring(read(CRON) == OTHER .. case[1] .. TAIL), "truetrue") end
end
fs.writefile(CRON, OTHER .. "0 3 * * mon" .. TAIL)

group("THE SCRIPT OF THE GEO UPDATE FOLLOWS ITS LIST")
local function list(host) return jsonc.stringify({ { name = "A", url = "https://" .. host .. "/geoip.dat", dest = "/usr/share/tproxy-manager/geoip.dat" } }) end
local function has(host) return tostring(read(SCRIPT):find("https://" .. host .. "/geoip.dat", 1, true) ~= nil) end
local OLD = "#!/bin/sh\n# https://now.example/geoip.dat\n"
local function now() fs.writefile(LIST, list("now.example")); fs.writefile(SCRIPT, OLD); fs.chmod(SCRIPT, "0755") end
fs.writefile(LIST, list("saved.example")); local geo = assert(save("geo.tar.gz"))
now(); ok, why = restore(geo)
t("the addresses are those of the restored list", tostring(ok) .. has("saved.example") .. has("now.example"), "truetruefalse")
t("cron can run it", tostring(fs.access(SCRIPT, "x")) .. sh("sh -n " .. SCRIPT), "true0")
-- What cron would do, with its own line: the programs it calls are the real ones but the download.
sh("rm -f " .. KEEP .. "/asked; cp /usr/libexec/tproxy-manager/geo-fetch " .. KEEP .. "/fetch")
fs.writefile("/usr/libexec/tproxy-manager/geo-fetch", "#!/bin/sh\necho \"$1\" >> " .. KEEP .. "/asked\n"); fs.chmod("/usr/libexec/tproxy-manager/geo-fetch", "0755")
sh(read(CRON):match("0 3 %* %* mon ([^#\n]+)")); sh("cat " .. KEEP .. "/fetch > /usr/libexec/tproxy-manager/geo-fetch")
t("the line of cron asks the restored address", read(KEEP .. "/asked"), "https://saved.example/geoip.dat\n")
fs.remove(SCRIPT); ok = restore(geo); t("a script that was not there is made", tostring(ok) .. has("saved.example"), "truetrue")
fs.writefile(SCRIPT, OLD); ok = restore(geo); t("also when the list itself is the same", tostring(ok) .. has("saved.example"), "truetrue")
-- The script cannot be written: a directory of that name cannot even be copied, so the write itself fails.
now(); local utils = require "luci.model.cbi.tproxy_manager.utils"
local write = utils.secure_write
utils.secure_write = function(path, ...) if path == SCRIPT and read(LIST):find("saved.example", 1, true) then return false, "write" end return write(path, ...) end
ok, why = restore(geo); utils.secure_write = write
t("it cannot be written: nothing is restored", tostring(ok) .. said(why, "GEO update script") .. tostring(read(LIST) == list("now.example")) .. tostring(read(SCRIPT) == OLD), "falseGEO update scripttruetrue")
fs.writefile(LIST, "[ broken"); local bad = assert(save("bad.tar.gz")); now()
local warn; ok, why, warn = restore(bad)
t("a list that is not valid: the rest is restored, and it is said", tostring(ok) .. tostring(tostring(warn):find("script was not rebuilt", 1, true) ~= nil) .. tostring(read(SCRIPT) == OLD), "truetruetrue")

sh("rm -rf " .. BASE .. "; cp -a " .. KEEP .. "/base " .. BASE .. "; cp -p " .. KEEP .. "/tproxy-manager " .. CONFIG .. "; cp -p " .. KEEP .. "/root " .. CRON .. "; rm -rf " .. KEEP .. " " .. SCRIPT)
print(string.format("\n%d passed, %d failed", pass, fail))
os.exit(fail == 0 and 0 or 1)
