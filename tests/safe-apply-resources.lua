-- Resource routing inside a trial: what works (A) and what is only saved (B) are not the same,
-- and its parts are watched whatever is known of the engine. See lib/safe-apply.lua.
for k, v in pairs(dofile((arg[0]:match("^(.*)/") or ".") .. "/lib/safe-apply.lua")) do _G[k] = v end
local R = require "tproxy_manager.resource_build"
local view = require "tproxy_manager.safe_apply_view"
local jsonc = require "luci.jsonc"
local same = function(s) return s end

local function settings(rev, address, change)
  local c = { version = 1, rev = rev, next = 9, enabled = true, lists = { { id = "l1", name = "L" .. rev, rev = 1, entries = { address }, dedicated = { address } } },
    policies = { { id = "r1", name = "R" .. rev, rev = 1, list = "l1", mode = "direct", early = true, unblocked = true } } }
  for k, v in pairs(change or {}) do c[k] = v end
  return assert(require("tproxy_manager.resource_model").normalize(c))
end
local A, SAVED = "203.0.113.10", "203.0.113.20"
-- A works, B is saved as a restored archive leaves it: another content, revision and mode.
local B_TEXT
local function begin(both)
  reset(); write(CONFIG, (ORIGINAL:gsub("'xray'", "'mihomo'"))); fs.chmod(CONFIG, "640")
  local t, code, why = M.prepare({ resources = settings(1, A) })
  assert(t, tostring(code) .. " " .. (type(why) == "table" and R.refused(why) or tostring(why)))
  assert(M.start(t.id)); assert(wait_stage("pending"), M.status().stage); assert(M.confirm(t.id)); assert(wait_stage("idle"))
  if both ~= false then B_TEXT = R.text(settings(9, SAVED)); write(R.CONFIG, B_TEXT); fs.chmod(R.CONFIG, "644") end
end
local function saved_kept() return read(R.CONFIG) == B_TEXT and fs.stat(R.CONFIG, "modedec") == 644 end
local function works(address)
  local a = R.applied()
  return a and a.config.lists[1].entries[1] == address and (read(R.DIR .. "/prerouting.nft") or ""):find(address, 1, true) ~= nil and R.missing(true) == ""
end
local TEXT = "192.168.0.0/16\n"
local LISTS = { set = { ipv6_enabled = "0" }, engine = "mihomo", list = { key = "bypass_v4_file", path = LIST, text = TEXT } }

group("a trial of TPROXY with other settings saved")
begin()
check("A works, B is saved", works(A) and saved_kept() and R.load().rev == 9)
local t, code, why = M.prepare(LISTS)
check("the preview has the list", t and #t.lists == 1 and t.lists[1] == LIST, code)
check("and does not have the settings of resource routing", t and not t.copy)
local record = read(M.ROOT .. "/txn/manifest")
check("nor has the record", not record:find("resources.json", 1, true) and record:find("/resources/applied.json", 1, true), record)
local again = M.prepared()
check("read anew it is the same", again and #again.lists == 1 and again.lists[1] == LIST and not again.copy and again.resources == "on")
local html = view.inner({ stage = "prepared", id = t.id }, same, same)
check("the page shows the list, after a reload as well", html:find(LIST, 1, true) and html:find("made anew", 1, true), html)
check("and no rule of B", not html:find("R9", 1, true))
assert(M.start(t.id)); check("on trial: A with the new list", wait_stage("pending") and works(A) and read(LIST) == TEXT and saved_kept(), M.status().errors)
check("confirmed: B is as it was", M.confirm(t.id) and wait_stage("idle") and works(A) and saved_kept() and read(LIST) == TEXT)
t, code, why = M.prepare({ resources = settings(10, SAVED) })
check("B applied by its owner: its rules are in the preview", t and t.copy and #t.lists == 0, code)
assert(M.start(t.id)); check("and it works", wait_stage("pending") and M.confirm(t.id) and wait_stage("idle") and works(SAVED) and R.load().rev == 10)

for __, how in ipairs({ "by hand", "by the clock", "by a reboot" }) do
  begin(); local applied = read(R.DIR .. "/applied.json")
  t = trial(LISTS); check("undone " .. how .. ": it was on trial", t and wait_stage("pending"), M.status().stage)
  if how == "by hand" then M.rollback(t.id) elseif how == "by a reboot" then reboot(); check("  undone on disk", M.recover_locked()) end
  check("  the files are back", wait_stage("idle", 12) and read(LIST) == "10.0.0.0/8\r\n# no newline at the end" and read(R.DIR .. "/applied.json") == applied, M.status().stage)
  check("  B was not touched", saved_kept())
  if how ~= "by a reboot" then check("  A works", works(A)) end
end

begin(); write(R.DIR .. "/applied.json", "{ cut")
t, code, why = M.prepare(LISTS)
check("the record of A is damaged: refused, B does not take its place", not t and code == "resources" and why[1][1] == "record", code)
check("nothing is written", saved_kept() and read(LIST) == "10.0.0.0/8\r\n# no newline at the end" and read(R.DIR .. "/applied.json") == "{ cut" and not M.active())
reset(); B_TEXT = R.text(settings(9, SAVED)); write(R.CONFIG, B_TEXT); fs.chmod(R.CONFIG, "644")
t, code = M.prepare(LISTS)
check("nothing works, B is saved: the trial is about TPROXY only", t and not t.resources and t.lists[1] == LIST and not read(M.ROOT .. "/txn/manifest"):find("resources", 1, true), code)
-- What an earlier version has left.
M.cancel(t.id); t = M.prepare(LISTS)
local body = read(M.ROOT .. "/txn/manifest"):gsub("sum %x+\n$", ""):gsub("list 2\n", "")
write(B .. "/body", body); write(M.ROOT .. "/txn/manifest", body .. "sum " .. require("luci.sys").exec("md5sum < " .. B .. "/body"):match("^%x+") .. "\n")
check("a record without the number of the list", (M.prepared() or { lists = {} }).lists[1] == LIST)

--------------------------------------------------------------------------
group("its parts during a trial")
--------------------------------------------------------------------------
-- Ports or none, an engine that works or is off.
local PARTS = {
  handler = { function() write(B .. "/gone", "handler 61100") end, function() os.remove(B .. "/gone") end },
  names = { function() write(B .. "/gone", "names") end, function() os.remove(B .. "/gone") end },
  table = { function() sh("nft delete table inet tproxy_mgr_res") end, function() sh("nft -f " .. R.DIR .. "/table.nft") end },
  record = { function() fs.rename(R.DIR .. "/applied.json", B .. "/kept") end, function() fs.rename(B .. "/kept", R.DIR .. "/applied.json") end },
}
local KINDS = { { "ports, engine on", NEEDS, true }, { "ports, engine off", NEEDS, false }, { "no ports, engine on", "", true }, { "no ports, engine off", "", false } }
-- A change that leaves the files of resource routing alone has to keep it working too.
local SPECS = { { "with new rules", LISTS }, { "of something else", { set = { log_enabled = "0" }, engine = "mihomo" } } }
for __, spec in ipairs(SPECS) do
  for __, kind in ipairs(KINDS) do
    for part, does in pairs(PARTS) do
      begin(); write(B .. "/needs", kind[2]); engine(kind[3])
      t, code = trial(spec[2])
      local name = spec[1] .. ", " .. kind[1] .. ", without " .. part
      if not (t and wait_stage("pending")) then check(name .. ": on trial", false, tostring(code) .. " " .. tostring(M.status().errors))
      else
        does[1]()
        local ok, said = M.confirm(t.id)
        check(name .. ": not confirmed", not ok and (said == "resources_lost" or part == "record" and said == "changed"), tostring(ok) .. " " .. tostring(said))
        does[2]()
        if part == "handler" or part == "record" then
          check("  back in time: confirmed", M.status().stage == "pending" and M.confirm(t.id) and wait_stage("idle") and M.last().outcome == "confirmed", M.status().stage)
        else
          does[1](); local began = M.uptime()
          check("  gone for good: undone before the time is over", wait_stage("idle", 12) and M.last().reason == "resources" and M.uptime() - began < 3.5, tostring(M.last() and M.last().reason) .. " " .. (M.uptime() - began))
          check("  the settings are back", read(LIST) == "10.0.0.0/8\r\n# no newline at the end" and saved_kept())
        end
        if not kind[3] then check("  the engine was not started", not fs.stat(B .. "/engine")) end
      end
    end
  end
end
begin(); write(B .. "/needs", NEEDS); engine(true); t = trial(LISTS); wait_stage("pending")
write(B .. "/gone", "handler 61100"); sleep(0.5); os.remove(B .. "/gone"); sleep(1.5)
check("a short absence nobody asked about does not end the trial", M.status().stage == "pending" and M.confirm(t.id), M.status().stage)
begin(); write(B .. "/gone", "handler 61100")
t, code = trial({ set = { log_enabled = "0" }, engine = "mihomo" })
check("what did not work before does not hinder a change of something else", t and wait_stage("pending") and M.confirm(t.id), tostring(code) .. " " .. M.status().stage)

group("switching it off with TPROXY stopped")
begin(); sh("rm -rf " .. B .. "/net.applied " .. B .. "/net.state; : > " .. B .. "/calls")
t, code = M.prepare({ resources = settings(10, SAVED, { enabled = false }) })
check("a trial of that", t and t.resources == "off" and M.start(t.id) and wait_stage("pending"), code)
check("TPROXY is not started", not fs.stat(B .. "/net.applied") and not read(B .. "/calls"):find("start", 1, true), read(B .. "/calls"))
check("confirmed: nothing is left of it", M.confirm(t.id) and wait_stage("idle") and not R.applied() and not sh("nft list table inet tproxy_mgr_res >/dev/null 2>&1"))
check("the lists stay", R.load().lists[1].entries[1] == SAVED and not R.load().enabled)

done()
