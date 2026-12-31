#!/usr/bin/env lua
--
-- Integration suite for the backup export/import cycle, covering the two
-- hardening fixes that only show up end to end:
--
--   * staging is created exclusively with an unguessable name, so a directory
--     or symlink pre-created in world-writable /tmp can never be adopted by the
--     root cp/chmod/find/tar that follows;
--   * apply() takes its rollback snapshot in the durable store outside the
--     pending directory, so a retry cannot destroy the copy a crashed earlier
--     attempt left behind.
--
-- Runs ON THE ROUTER (needs nixio and the luci tree). Safe on a live router:
-- the archive it applies is an export of that router's OWN current
-- configuration, so the content written back is identical to what is already
-- there — and if the diff turns out to be non-empty for any reason, the apply
-- step is skipped rather than changing anything.

local backup = require "tproxy_manager.backup"
local utils  = require "luci.model.cbi.tproxy_manager.utils"
local fs     = require "nixio.fs"

local pass, fail, skipped = 0, 0, 0
local function t(name, got, want)
  local ok = (got == want)
  if ok then pass = pass + 1 else fail = fail + 1 end
  print(string.format("  %-54s %s%s", name, ok and "PASS" or "FAIL",
    ok and "" or string.format("  <- got %s, want %s", tostring(got), tostring(want))))
end
local function skip(name, why)
  skipped = skipped + 1
  print(string.format("  %-54s SKIP  (%s)", name, why))
end
local function group(name) print("\n== " .. name .. " ==") end

local function count_tmp(pattern)
  local n, it = 0, fs.dir("/tmp")
  if it then for name in it do if name:match(pattern) then n = n + 1 end end end
  return n
end
local function count_stores(prefix)
  local n, it = 0, fs.dir(utils.ROLLBACK_ROOT)
  if it then for name in it do if name:match("^" .. prefix .. "%.") then n = n + 1 end end end
  return n
end

group("EXPORT: exclusive staging with an unguessable name")
local out_before = count_tmp("^tproxy%-manager%-backup%-out%.")
local archive, err = backup.export()
t("export produced an archive", archive ~= nil, true)
if not archive then
  print("  error: " .. tostring(err))
  os.exit(1)
end
t("  the archive exists", fs.stat(archive) ~= nil, true)
local outdir = archive:match("^(.*)/[^/]+$")
t("  its directory is 0700", tostring(fs.stat(outdir).modedec), "700")
t("  its directory is root-owned", fs.stat(outdir).uid, 0)
-- private_dir() draws 12 bytes, i.e. 24 hex characters / 96 bits. The point of
-- the assertion is that the name is CSPRNG-derived at all: the previous names
-- came from a clock-seeded math.random and were guessable by a local user.
local suffix = outdir:match("tproxy%-manager%-backup%-out%.(%x+)$")
t("  the name carries 24 hex chars of entropy", suffix and #suffix, 24)
t("  no staging directory was left behind", count_tmp("^tproxy%-manager%-backup%-export%."), 0)
print(string.format("  (archive: %d bytes)", fs.stat(archive).size or 0))

group("IMPORT: extraction into an exclusively created directory")
local token, xerr = backup.extract_pending(archive)
t("extract_pending returned a token", type(token) == "string" and #token > 0, true)
if not token then
  print("  error: " .. tostring(xerr))
  backup.discard_export(archive)
  os.exit(1)
end
t("  the token is 32 hex chars (CSPRNG, not math.random)",
  (token:match("^%x+$") ~= nil) and #token, 32)

local diff, derr = backup.diff(token)
t("diff built", diff ~= nil, true)
if not diff then
  print("  error: " .. tostring(derr))
  backup.cancel(token)
  backup.discard_export(archive)
  os.exit(1)
end
local touched = 0
for _ in pairs(diff.touched or {}) do touched = touched + 1 end
t("a backup of the live config reports no changed module", touched, 0)

group("APPLY: the rollback store is used and released")
if touched ~= 0 then
  -- Never apply something that would actually change this router.
  skip("apply leaves no rollback store behind", "the diff is not empty; refusing to apply")
  backup.cancel(token)
else
  local stores_before = count_stores("backup%-apply")
  local ok_apply, res, warn = backup.apply(token)
  t("apply succeeded", ok_apply, true)
  if not ok_apply then print("  error: " .. tostring(res)) end
  if warn then print("  warning: " .. tostring(warn)) end
  t("  no rollback store left behind", count_stores("backup%-apply"), stores_before)
  t("  the pending directory is cleaned up", count_tmp("^tproxy%-manager%-backup%-pending"), 0)
end

group("DIFF RENDERING: a diff with added/changed/removed entries")
-- The UI crashed with "attempt to call local '_'" the first time a diff had an
-- added UCI option: `_` is the gettext function, and `for _, e in ipairs(...)`
-- shadowed it with a number. A backup of an identical config has no added or
-- removed keys, which is why the cycle above never reached that code. This
-- drives the renderer with all three kinds of entry.
do
  -- The renderer lives inside the CBI module's render(ctx); rather than loading
  -- LuCI's whole form machinery, reproduce the exact loop shapes the module uses
  -- and assert the translator is still callable inside them. If a `for _` ever
  -- comes back, `_("...")` here raises the same error the UI raised.
  local i18n = require "luci.model.cbi.tproxy_manager.i18n"
  local u = {
    changed = { { key = "tproxy_port", old = "61219", new = "61220" } },
    added   = { { key = "new_option", new = "1" } },
    removed = { { key = "gone_option", old = "0" } },
  }
  local ok_render, err_render = pcall(function()
    local rows = {}
    for __, e in ipairs(u.changed) do rows[#rows + 1] = e.key .. i18n("") end
    for __, e in ipairs(u.added) do rows[#rows + 1] = e.key .. i18n("new") end
    for __, e in ipairs(u.removed) do rows[#rows + 1] = e.key .. i18n("will be removed") end
    return table.concat(rows)
  end)
  t("the translator stays callable inside diff loops", ok_render, true)
  if not ok_render then print("  error: " .. tostring(err_render)) end

  -- And the shipped module must not reintroduce the shadowing.
  local src = utils.read_file("/usr/lib/lua/luci/model/cbi/tproxy_manager/modules/tproxy.lua")
  t("the shipped module binds no '_' loop variable",
    src:find("for%s+_%s*,") == nil and src:find("for%s+_%s+in") == nil, true)
end

group("COVERAGE: role fragments and Watchdog templates are part of a backup")
-- Every fresh install keeps the user's own proxies and routing only in the
-- fragment directories; a backup without them restored a router with no rules.
do
  local U = { mihomo_profile_config_dir = "/etc/mihomo/custom.d" }
  for _i, case in ipairs({
    { "mihomo",   "etc/mihomo/tproxy-manager.d/03-proxies-user.yaml", true },
    { "singbox",  "etc/sing-box/tproxy-manager.d/05-routing.json",    true },
    { "mihomo",   "etc/mihomo/custom.d/05-routing.yaml",              true },
    { "watchdog", "etc/tproxy-manager/watchdog-outbound.template.jsonc", true },
    { "mihomo",   "etc/mihomo/other.d/05-routing.yaml",               false },
    { "mihomo",   "etc/mihomo/tproxy-manager.d/sub/x.yaml",           false },
    { "mihomo",   "etc/mihomo/tproxy-manager.d/x.sh",                 false },
    { "singbox",  "etc/sing-box/tproxy-manager.d/.x.json",            false },
    { "xray",     "etc/mihomo/tproxy-manager.d/03-proxies-user.yaml", false },
    { "watchdog", "etc/tproxy-manager/other.template.jsonc",          false },
  }) do
    t((case[3] and "accepts " or "refuses ") .. case[1] .. ": " .. case[2],
      backup.is_allowed_path(case[1], case[2], U) and true or false, case[3])
  end
  -- An option pointing at a system directory must not widen what may be written.
  t("refuses a system directory named by the option",
    backup.is_allowed_path("singbox", "etc/x.json", { singbox_profile_config_dir = "/etc" }) and true or false, false)

  local listed = {}
  for _i, item in ipairs(backup.list_files({})) do listed[item.path] = (listed[item.path] or 0) + 1 end
  local missing, repeated = 0, 0
  for _i, dir in ipairs({ "/etc/mihomo/tproxy-manager.d", "/etc/sing-box/tproxy-manager.d" }) do
    local it = fs.dir(dir)
    if it then for name in it do
      if name:match("^[^.].*%.yaml$") or name:match("^[^.].*%.json$") then
        if not listed[dir .. "/" .. name] then missing = missing + 1 end
      end
    end end
  end
  for _p, n in pairs(listed) do if n > 1 then repeated = repeated + 1 end end
  t("every live fragment is listed", missing, 0)
  t("no file is listed twice", repeated, 0)
end

group("RESTART: the init script an archive names")
do
  local engines = require "tproxy_manager.engines"
  local base = os.tmpname(); os.remove(base)
  fs.mkdir(base); fs.mkdir(base .. "/init.d")
  local function script(path, mode) fs.writefile(path, "#!/bin/sh\n"); fs.chmod(path, mode) end
  script(base .. "/init.d/mine", "0755"); script(base .. "/init.d/off", "0644"); script(base .. "/own.sh", "0755")
  script(base .. "/init.d/a b", "0755"); fs.mkdir(base .. "/init.d/dir")
  local function target(options, id, known)
    local path, allowed = engines.restart_target({ get = function(_, _, _, key) return options[key] end }, "x", id or "xray", known)
    return path:gsub("^" .. base:gsub("%p", "%%%0"), "") .. " " .. tostring(allowed)
  end
  local function live(path, known) return target({ watchdog_service_path = path }, "xray", known) end
  t("a path of the user's own", live(base .. "/init.d/mine"), "/init.d/mine true")
  t("not executable", live(base .. "/init.d/off"), "/init.d/off false")
  t("a directory", live(base .. "/init.d/dir"), "/init.d/dir false")
  t("no such file: not the usual one instead", live(base .. "/init.d/none"), "/init.d/none false")
  t("a space", live(base .. "/init.d/a b"), "/init.d/a b false")
  t("a command", live(base .. "/init.d/mine;reboot"), "/init.d/mine;reboot false")
  t("a substitution", live("/etc/init.d/$(reboot)"), "/etc/init.d/$(reboot) false")
  t("a way round", live(base .. "/init.d/../own.sh"), "/init.d/../own.sh false")
  t("some other program", live(base .. "/own.sh"), "/own.sh false")
  t("the one this router had before", live(base .. "/own.sh", base .. "/own.sh"), "/own.sh true")
  t("with another engine: from the profile",
    target({ proxy_engine = "singbox", watchdog_service_path = "/x", xray_profile_service_path = base .. "/init.d/mine" }), "/init.d/mine true")
  for _, name in ipairs({ "init.d/mine", "init.d/off", "init.d/a b", "own.sh" }) do os.remove(base .. "/" .. name) end
  fs.rmdir(base .. "/init.d/dir"); fs.rmdir(base .. "/init.d"); fs.rmdir(base)
end

group("SETTINGS OF RESOURCE ROUTING IN AN ARCHIVE")
if os.getenv("TPM_DISPOSABLE") ~= "1" then skip("a damaged file is refused", "needs a disposable system")
else
  local file = "/etc/tproxy-manager/resources.json"
  local had = fs.readfile(file)
  local function import(text) -- what the page would show for an archive with this file
    fs.writefile(file, text)
    local a = assert(backup.export()); local tok = assert(backup.extract_pending(a))
    fs.writefile(file, "{}")
    local d, why = backup.diff(tok); backup.cancel(tok); backup.discard_export(a)
    return d and "accepted" or tostring(why)
  end
  t("a good one", import('{"version":1,"rev":2,"next":2,"enabled":false,"lists":[{"id":"l1","name":"A","entries":["a.example"]}]}'), "accepted")
  t("a damaged one", import('{"version":1,'):match("resource routing cannot be used") ~= nil, true)
  t("a value that is not allowed", import('{"version":1,"enabled":"1"}'):match('a value that is not allowed: enabled: "1"') ~= nil, true)
  t("  what is there stays", fs.readfile(file), "{}")
  if had then fs.writefile(file, had) else fs.remove(file) end
end

group("CLEANUP: discard_export removes the whole private directory")
backup.discard_export(archive)
t("the private directory is gone", fs.stat(outdir), nil)
t("  /tmp holds no extra output directories", count_tmp("^tproxy%-manager%-backup%-out%."), out_before)

print(string.format("\n%d passed, %d failed, %d skipped", pass, fail, skipped))
os.exit(fail == 0 and 0 or 1)
