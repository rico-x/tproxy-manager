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

--------------------------------------------------------------------------
group("the process that uses the reserve, during a trial")
--------------------------------------------------------------------------
-- The real start and the real process, started again by a stand-in for procd.
local function pid() local f = io.popen("pgrep -f '" .. B .. "/[r]esources-program watch$'"); local n = f:read("*l"); f:close(); return n or "0" end
local function guarded(kind, window) begin(); write(B .. "/window", tostring(window or 12)); write(B .. "/real", ""); write(B .. "/reserve", ""); write(B .. "/needs", kind[2]); engine(kind[3]) end
M.APPLY_LIMIT, M.CORE_LIMIT = 40, 40
for __, kind in ipairs(KINDS) do
  local name = kind[1]
  guarded(kind); t, code = trial(LISTS)
  check(name .. ": on trial with the process", t and wait_stage("pending", 20) and pid() ~= "0" and R.missing(true) == "", tostring(code) .. " " .. tostring(M.status().errors))
  write(B .. "/nowatch", ""); sh("kill " .. pid()); sleep(0.3)
  local ok, said, what = M.confirm(t.id)
  check("  it is gone, the rest is there: not confirmed", not ok and said == "resources_lost" and what == "watch" and sh("nft list table inet tproxy_mgr_res >/dev/null"), tostring(ok) .. " " .. tostring(said) .. " " .. tostring(what))
  os.remove(B .. "/nowatch"); sleep(1.6)
  check("  started again: confirmed", M.status().stage == "pending" and M.confirm(t.id) and wait_stage("idle") and M.last().outcome == "confirmed", M.status().stage .. " " .. tostring(M.status().errors))
  if not kind[3] then check("  the engine was not started", not fs.stat(B .. "/engine")) end
end
for how, does in pairs({ ["it does not come back"] = function() write(B .. "/nowatch", ""); sh("kill " .. pid()) end, ["it hangs"] = function() sh("kill -STOP " .. pid()) end }) do
  guarded(KINDS[1], 30); t = trial(LISTS)
  check(how .. ": was on trial", t and wait_stage("pending", 20), M.status().errors); local from = M.uptime(); does()
  -- What hinders it does not hinder the way back.
  wait_stage("rolling_back", 20); os.remove(B .. "/nowatch")
  local gone = wait_stage("idle", 20); local took = M.uptime() - from
  check("  undone after " .. math.floor(took) .. " s, long before the time is over", gone and M.last().outcome == "rolled_back" and M.last().reason == "resources" and took < 25, M.status().stage .. " " .. tostring(M.last() and M.last().reason))
end
begin(); write(B .. "/window", "12"); write(B .. "/real", ""); write(B .. "/nowatch", "")
t, code = trial(LISTS); check("without a rule with a reserve it is not asked for", t and wait_stage("pending", 20) and M.confirm(t.id), tostring(code) .. " " .. tostring(M.status().errors))

--------------------------------------------------------------------------
group("switching it off: nothing may stay")
--------------------------------------------------------------------------
local OFF = function() return { resources = settings(10, SAVED, { enabled = false }) } end
-- The real start, so that there is something to stop.
local function working() begin(false); write(B .. "/window", "8"); write(B .. "/real", ""); assert(R.activate(function() end)); B_TEXT = R.text(settings(9, SAVED)); write(R.CONFIG, B_TEXT); fs.chmod(R.CONFIG, "644") end
local function nothing() return not sh("nft list table inet tproxy_mgr_res >/dev/null 2>&1") and not sh("pgrep -f 'tpm-[r]esources-1' >/dev/null") and not sh("pgrep -f '[r]esources-program watch' >/dev/null") and not fs.lstat(B .. "/rc.d/S19service") end
for __, how in ipairs({ "stop", "disable", "table", "handler" }) do
  working(); fault(how); t, code = trial(OFF())
  local ended = t and wait_stage("idle", 5) or M.status().stage
  -- What makes the switching off fail does not hinder the way back.
  local last = M.last() or {}
  if ended ~= true then wait_stage("idle", 25); last = M.last() or {} end
  check(how .. " fails: no success", t and last.outcome == "rolled_back" and last.reason == "resources", tostring(code) .. " " .. M.status().stage .. " " .. tostring(last.outcome) .. " " .. tostring(last.reason))
  check("  the reason is said", (last.notes or ""):find(({ stop = "no luck with the stop", disable = "left_autostart", table = "left_table", handler = "left_handler 61100" })[how], 1, true), last.notes)
  fault(how, false); check("  everything works as before", works(A) and saved_kept() and fs.lstat(B .. "/rc.d/S19service") and not M.active(), R.missing(true))
end
working(); t = trial(OFF()); check("all of it can: on trial, nothing is there", t and wait_stage("pending", 10) and nothing(), M.status().errors)
sh("nft add table inet tproxy_mgr_res"); local ok, said, what = M.confirm(t.id)
check("the table is there again: not confirmed", not ok and said == "resources_left" and what == "left_table", tostring(ok) .. " " .. tostring(said))
sh("nft delete table inet tproxy_mgr_res"); check("  gone again: confirmed", M.confirm(t.id) and wait_stage("idle") and nothing() and not R.applied(), M.status().stage)
t, code = M.prepare({ resources = settings(11, SAVED, { enabled = false }) }); check("switched off once more: fine", t and M.start(t.id) and wait_stage("pending", 10) and M.confirm(t.id) and wait_stage("idle"), code)
working(); t = trial(OFF()); wait_stage("pending", 10); sh("nft add table inet tproxy_mgr_res")
check("the table is there again and stays: undone", wait_stage("idle", 8) and M.last().reason == "resources" and works(A) and saved_kept(), M.status().stage)
working(); t = trial(OFF()); wait_stage("pending", 10); check("not confirmed: everything works again", M.rollback(t.id) and wait_stage("idle", 15) and works(A) and saved_kept() and fs.lstat(B .. "/rc.d/S19service"), M.status().stage)
working(); t = trial(OFF()); wait_stage("pending", 10); reboot()
check("the power goes: the service starts with the router again", M.recover_locked() and works(A) and saved_kept() and fs.lstat(B .. "/rc.d/S19service"), R.missing(true))

--------------------------------------------------------------------------
group("the way back is not called complete without the service")
--------------------------------------------------------------------------
local LINK, NEED = B .. "/rc.d/S19service", { enable = "autostart", start = "service" }
for __, how in ipairs({ "enable", "start" }) do
  working(); t = trial(OFF()); wait_stage("pending", 10); fault(how); M.rollback(t.id)
  check(how .. " fails: the rollback is incomplete, the copies stay", wait_stage("rollback_incomplete", 30) and fs.stat(M.ROOT .. "/txn/manifest") and not (M.last() and M.last().id == t.id), M.status().stage)
  check("  the reason is said", (M.status().errors or ""):find("no luck with the " .. (how == "enable" and "link" or "start"), 1, true) and (M.status().errors or ""):find(NEED[how], 1, true), M.status().errors)
  if how == "enable" then check("  the rules themselves work meanwhile", works(A), R.missing(true)) end
  check("  no other trial begins", not M.prepare(LISTS) and M.active() == "rollback_incomplete")
  M.rollback(t.id); sleep(0.5); check("  once more with the same fault: incomplete again", wait_stage("rollback_incomplete", 30) and M.active(), M.status().stage)
  fault(how, false); check("  once more without it: complete", M.rollback(t.id) and wait_stage("idle", 30) and works(A) and saved_kept() and fs.lstat(LINK) and M.last().outcome == "rolled_back", M.status().stage .. " " .. tostring(M.status().errors))

  working(); t = trial(OFF()); wait_stage("pending", 10); reboot(); fault(how)
  check("after a reboot " .. how .. " fails: not undone, the copies stay", not M.recover_locked() and M.active() == "rollback_incomplete" and fs.stat(M.ROOT .. "/txn/manifest") and not M.last(), M.active())
  check("  the reason is said, the files are back", (M.status().errors or ""):find(NEED[how], 1, true) and R.applied() and saved_kept(), M.status().errors)
  check("  asked again, as TPROXY does when it starts: still not", not M.recover_locked() and M.active() == "rollback_incomplete", M.active())
  M.rollback(t.id); sleep(0.5); check("  retried by the user with the same fault: incomplete again", wait_stage("rollback_incomplete", 30), M.status().stage)
  fault(how, false); check("  retried without it: complete", M.rollback(t.id) and wait_stage("idle", 30) and works(A) and saved_kept() and fs.lstat(LINK) and M.last().outcome == "rolled_back", M.status().stage .. " " .. tostring(M.status().errors))

  working(); t = trial(OFF()); wait_stage("pending", 10); reboot(); fault(how); M.recover_locked(); fault(how, false); reboot()
  check("  or by the next start of the router", M.recover_locked() and not M.active() and works(A) and fs.lstat(LINK), M.active())
end
working(); t = trial(OFF()); wait_stage("pending", 10); reboot(); fault("enable"); sh("ln -sf x " .. LINK)
check("the link is there and enable fails all the same: not undone", not M.recover_locked() and M.active() == "rollback_incomplete", M.active())
fault("enable", false); M.rollback(t.id); wait_stage("idle", 30)
working(); t = trial(OFF()); wait_stage("pending", 10); reboot(); write(B .. "/resources/table.nft", "x"); fault("start"); write(M.ROOT .. "/txn/1.before", "cut")
check("a copy that is damaged as well: that is the reason", not M.recover_locked() and (M.status().errors or ""):find("damaged", 1, true), M.status().errors)

--------------------------------------------------------------------------
group("after a reboot the process that uses the reserve is waited for")
--------------------------------------------------------------------------
-- The router comes up in the middle of a trial; the service starts, that process does not.
local function cut(wait)
  working(); write(B .. "/reserve", ""); write(B .. "/watchwait", tostring(wait)); assert(R.activate(function() end)); assert(R.missing(true) == "")
  t = trial(OFF()); assert(wait_stage("pending", 10), M.status().stage); write(B .. "/nowatch", ""); reboot()
end
local function open_() return M.active() and fs.stat(M.ROOT .. "/txn/manifest") and not M.last() end
local function said_() return (M.status().errors or ""):find("not started: watch", 1, true) end
local function whole() return works(A) and saved_kept() and fs.lstat(LINK) and M.last() and M.last().id == t.id and M.last().outcome == "rolled_back" and M.last().reason == "boot" end
local function told() return M.status().stage .. " " .. tostring(M.status().errors) .. " missing=" .. R.missing(true) end

cut(25); local from = M.uptime(); local done_ = M.recover_locked()
check("it is not there yet: the start of the router goes on", M.uptime() - from < 6, M.uptime() - from)
check("  but this is not the end: the copies stay", not done_ and open_(), told())
check("  the files are back, the rest works", R.applied() and saved_kept() and R.missing(true) == "watch", R.missing(true))
check("  TPROXY may start with them", read(M.RAM .. "/decided") and read(M.RAM .. "/decided"):find(" rolling_back service\n", 1, true), read(M.RAM .. "/decided"))
check("  asked again, as TPROXY does when it starts: goes on", not M.recover_locked() and M.active() == "rolling_back" and open_(), told())
sleep(3); check("  still not there: still open", open_() and R.missing(true) == "watch", told())
os.remove(B .. "/nowatch"); check("  it starts late: complete", wait_stage("idle", 15) and whole(), told())
cut(3); M.recover_locked(); sleep(5); os.remove(B .. "/nowatch")
check("later than one attempt waits: complete as well", wait_stage("idle", 20) and whole(), told())

cut(3); M.recover_locked()
check("it does not start at all: incomplete, the copies stay", wait_stage("rollback_incomplete", 25) and open_(), told())
check("  the reason is said, on the page and in the console", said_() and M.readable(M.status().errors):find("the process that switches rules to their reserve does not run", 1, true) and view.inner(M.status(), same, same):find("value='rollback:" .. t.id, 1, true), M.status().errors)
check("  TPROXY may start with them", (read(M.RAM .. "/decided") or ""):find(" rollback_incomplete service\n", 1, true), read(M.RAM .. "/decided"))
check("  no other trial begins", not M.prepare(LISTS) and M.active(), M.active())
wait_stage("rollback_incomplete", 25); M.rollback(t.id); sleep(0.5)
check("  tried again with the same fault: incomplete again", wait_stage("rollback_incomplete", 25) and open_() and said_(), told())
os.remove(B .. "/nowatch"); check("  tried again without it: complete", M.rollback(t.id) and wait_stage("idle", 20) and whole(), told())

cut(25); M.recover_locked(); sleep(1); reboot()
check("the power goes while it is waited for: open at the next start", not M.recover_locked() and open_(), told())
os.remove(B .. "/nowatch"); check("  and completed there", wait_stage("idle", 15) and whole(), told())
cut(3); fault("launch"); M.recover_locked(); fault("launch", false)
check("nobody can wait for it: incomplete, with the reason", M.active() == "rollback_incomplete" and open_() and said_(), told())
os.remove(B .. "/nowatch"); check("  tried again: complete", M.rollback(t.id) and wait_stage("idle", 20) and whole(), told())
cut(25); os.remove(B .. "/reserve"); check("a rule without a reserve does not wait for it", M.recover_locked() and not M.active() and works(A), told())

--------------------------------------------------------------------------
group("switching it off from the console")
--------------------------------------------------------------------------
local CLI = (os.getenv("TPM_STAGE_LIBEXEC") or "/usr/libexec/tproxy-manager") .. "/resources"
local function console() local f = io.popen("lua -e 'dofile(\"" .. B .. "/settings.lua\")' " .. CLI .. " remove 2>&1; echo rc=$?"); local out = f:read("*a"); f:close(); return out:match("id=(%x+)"), out:match("rc=(%d+)"), out end
local id, rc, out
for __, how in ipairs({ "confirmed", "undone" }) do
  begin(false); fs.remove(R.CONFIG); write(B .. "/real", ""); write(B .. "/window", "8"); assert(R.activate(function() end))
  id, rc, out = console()
  check("A works, no saved settings, " .. how .. ": a trial", id and rc == "0" and wait_stage("pending", 10), out)
  if how == "confirmed" then
    check("  confirmed: the lists of A are kept, switched off, the first revision", id and M.confirm(id) and wait_stage("idle") and nothing() and R.load().lists[1].entries[1] == A and R.load().rev == 1 and not R.load().enabled, M.status().stage)
    local kept = read(R.CONFIG); id, rc, out = console(); check("  once more: nothing to do", rc == "0" and out:find("^off") and read(R.CONFIG) == kept, out)
  else check("  undone: there is no file again, and A works", id and M.rollback(id) and wait_stage("idle", 15) and not fs.lstat(R.CONFIG) and works(A), M.status().stage) end
end
begin(); id, rc, out = console(); check("B is saved: it is switched off, not A", id and wait_stage("pending", 10) and M.confirm(id) and wait_stage("idle") and R.load().rev == 10 and R.load().lists[1].entries[1] == SAVED, out)
local get = function() end
begin(false); fs.remove(R.CONFIG); local config, __, base = R.off_settings(get); local other = R.text(settings(0, SAVED)); write(R.CONFIG, other)
t, code = M.prepare({ resources = config, base = base }); check("another save comes in between: refused, it stays", not t and code == "changed" and read(R.CONFIG) == other and not M.active(), code)
begin(false); fs.remove(R.CONFIG); config, __, base = R.off_settings(get); local record_ = read(R.DIR .. "/applied.json"); write(R.DIR .. "/applied.json", (record_:gsub(A:gsub("%p", "%%%0"), SAVED)))
t, code = M.prepare({ resources = config, base = base }); check("what works is another one by then: refused", not t and code == "changed" and not fs.lstat(R.CONFIG), code)
begin(false); write(R.CONFIG, "{ cut"); id, rc, out = console(); check("saved settings that cannot be read: refused, not replaced", not id and rc == "1" and read(R.CONFIG) == "{ cut", out)

group("switching it off with TPROXY stopped")
begin(); sh("rm -rf " .. B .. "/net.applied " .. B .. "/net.state; : > " .. B .. "/calls")
t, code = M.prepare({ resources = settings(10, SAVED, { enabled = false }) })
check("a trial of that", t and t.resources == "off" and M.start(t.id) and wait_stage("pending"), code)
check("TPROXY is not started", not fs.stat(B .. "/net.applied") and not read(B .. "/calls"):find("start", 1, true), read(B .. "/calls"))
check("confirmed: nothing is left of it", M.confirm(t.id) and wait_stage("idle") and not R.applied() and not sh("nft list table inet tproxy_mgr_res >/dev/null 2>&1"))
check("the lists stay", R.load().lists[1].entries[1] == SAVED and not R.load().enabled)

done()
