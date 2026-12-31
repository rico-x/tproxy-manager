-- Everybody who reads the record of a trial at the same time sees the same record, and what
-- could not be read is not taken for a damaged one. See lib/safe-apply.lua.
for k, v in pairs(dofile((arg[0]:match("^(.*)/") or ".") .. "/lib/safe-apply.lua")) do _G[k] = v end
local CYCLES = tonumber(os.getenv("TPM_RACE_CYCLES") or 50)

--------------------------------------------------------------------------
group("two readers of one record")
--------------------------------------------------------------------------
-- Two processes. Each says when it is about to count the sum and waits for the other one; the
-- second goes on only when the first has finished. So the first always clears away what the
-- second has just prepared, if they share it.
local sys = require "luci.sys"
write(B .. "/reader.lua", ([[
local me, other, last = arg[1], arg[2], arg[3] == "last"
local M = dofile("@/settings.lua")
local fs, nixio, sys = require "nixio.fs", require "nixio", require "luci.sys"
local function there(name) return fs.stat("@/meet/" .. name) end
local met
local function meet()
  if met then return end
  met = true; fs.writefile("@/meet/" .. me .. ".in", "")
  local till = M.uptime() + 5
  while M.uptime() < till and not (there(other .. ".out") or not last and there(other .. ".in")) do nixio.nanosleep(0, 2000000) end
end
local exec, fork = sys.exec, nixio.fork
sys.exec = function(...) meet(); return exec(...) end
nixio.fork = function() meet(); return fork() end
local t, code = M.prepared()
fs.writefile("@/meet/" .. me .. ".out", (t and t.id or tostring(code)) .. (met and " met" or ""))
]]):gsub("@", B))
reset()
local t = M.prepare(SPEC)
local wrong = {}
for n = 1, 20 do
  sh("rm -rf " .. B .. "/meet; mkdir " .. B .. "/meet")
  sh(("lua @/reader.lua a b & lua @/reader.lua b a last; wait"):gsub("@", B))
  for __, r in ipairs({ "a", "b" }) do
    local said = read(B .. "/meet/" .. r .. ".out") or "nothing"
    if said ~= t.id .. " met" then wrong[#wrong + 1] = r .. n .. ":" .. said end
  end
end
check("both read it, 20 times", #wrong == 0, table.concat(wrong, " "))
local fork = nixio.fork
check("no file is left in memory", #sys.exec("ls " .. M.RAM .. " | grep sum") == 0)

--------------------------------------------------------------------------
group("not read is not damaged")
--------------------------------------------------------------------------
-- A sum cannot be counted: no process can be started.
local function broken(fn) nixio.fork = function() return nil end; local r = { fn() }; nixio.fork = fork; return r[1], r[2], r[3] end
local ok, code = broken(M.prepared)
check("the page is told so", not ok and code == "unreadable", code)
ok, code = broken(function() return M.start(t.id) end)
check("the start is refused, the trial stays prepared", not ok and code == "unreadable" and M.status().stage == "prepared", code)
check("and works at the next attempt", M.start(t.id) and wait_stage("pending"))
ok, code = broken(function() return M.confirm(t.id) end)
check("a confirmation says that it was not read", not ok and code == "unreadable" and M.status().stage == "pending", code)
check("and is taken at the next attempt", M.confirm(t.id) and port() == "61300" and applied_port() == "61300")
reset(); ok, code = broken(function() return M.save(SPEC) end)
check("a save without sums writes nothing", not ok and code == "unreadable" and untouched() and not M.active(), code)
local view = require "tproxy_manager.safe_apply_view"
check("in words", view.error_text("unreadable", nil, tostring):find("try again", 1, true), view.error_text("unreadable", nil, tostring))

reset(); t = trial(); wait_stage("pending")
write(M.ROOT .. "/txn/manifest", (read(M.ROOT .. "/txn/manifest"):gsub("network on", "network of", 1)))
ok, code = M.confirm(t.id)
check("a record that is really damaged is called so", not ok and code == "damaged", code)
check("and is undone in time by the copy in memory", wait_stage("rollback_incomplete", 20) and untouched() and applied_port() == "61219", M.status().stage)
check("which is said", (M.status().errors or ""):find("damaged", 1, true), M.status().errors)
M.discard(t.id)
reset(); t = trial(); wait_stage("pending"); write(M.ROOT .. "/txn/2.before", "cut"); M.rollback(t.id)
check("a damaged copy of a list: the rules are back, the copy is not written", wait_stage("rollback_incomplete", 20) and applied_port() == "61219" and read(LIST) ~= "cut", M.status().stage)
M.discard(t.id)
-- Both records are gone: the trial does not go on as if there was nothing to watch.
reset(); t = trial(); wait_stage("pending"); sleep(0.2); kill_runner()
os.remove(M.ROOT .. "/txn/manifest"); os.remove(M.RAM .. "/manifest"); local began = M.uptime(); M.launch()
check("no record at all: the way back begins before the deadline", wait_stage("rollback_incomplete", 15) or M.status().stage == "rolling_back", M.status().stage)
check("the user can still give it up", M.discard(t.id) and M.status().stage == "idle")

-- A full memory: the sums need no room there.
if sh("mkdir -p " .. B .. "/full && mount -t tmpfs -o size=256k tmpfs " .. B .. "/full 2>/dev/null") then
  reset(); local ram = M.RAM; M.RAM = B .. "/full/ram"
  t = M.prepare(SPEC); sh("dd if=/dev/zero of=" .. B .. "/full/fill bs=1k 2>/dev/null")
  check("a full memory does not make the record damaged", M.prepared() ~= nil, select(2, M.prepared()))
  M.RAM = ram; sh("umount " .. B .. "/full")
else
  -- Without the right to mount: the directory takes no new file.
  reset(); t = M.prepare(SPEC); local create = require("luci.model.cbi.tproxy_manager.utils").create_exclusive
  require("luci.model.cbi.tproxy_manager.utils").create_exclusive = function() return nil end
  check("a full memory does not make the record damaged", M.prepared() ~= nil, select(2, M.prepared()))
  require("luci.model.cbi.tproxy_manager.utils").create_exclusive = create
end

--------------------------------------------------------------------------
group("the engine stops and the user confirms at once, " .. CYCLES .. " times")
--------------------------------------------------------------------------
-- The executor reads the record right after "pending", so do the page and the confirmation.
local codes, back, polls = {}, 0, 0
write(B .. "/poll.lua", ('local M = dofile("%s/settings.lua")\nwhile require("nixio.fs").stat("%s/polling") do M.status(); M.prepared(); io.write("."); io.flush() end\n'):format(B, B))
for n = 1, CYCLES do
  reset(); write(B .. "/polling", ""); write(B .. "/needs", NEEDS); engine(true)
  os.execute("lua " .. B .. "/poll.lua > " .. B .. "/polls 2>&1 &")
  t, code = trial()
  local till = M.uptime() + 10
  while t and not (read(M.ROOT .. "/txn/stage") or ""):match("^pending") and M.uptime() < till do sleep(0.001) end
  sleep((n % 15) * 0.002); engine(false)
  if t then ok, code = M.confirm(t.id) else code = "not begun: " .. tostring(code) end
  codes[tostring(code)] = (codes[tostring(code)] or 0) + 1
  if wait_stage("idle", 15) and untouched() and applied_port() == "61219" and (M.last() or {}).reason == "engine_lost" then back = back + 1
  else print("    cycle " .. n .. ": " .. M.status().stage .. " " .. tostring((M.last() or {}).reason) .. " " .. tostring(applied_port())) end
  os.remove(B .. "/polling"); polls = polls + #(read(B .. "/polls") or "")
  if (read(B .. "/polls") or ""):find("[^.]") then codes.poll_error = 1; print(read(B .. "/polls")) end
end
local said = {}
for k, v in pairs(codes) do said[#said + 1] = k .. " " .. v end
check("each is refused for the right reason", codes.engine_lost == CYCLES and #said == 1, table.concat(said, ", "))
check("each is undone: files, modes and rules", back == CYCLES, back)
check("the page was asking all the time", polls > CYCLES, polls)

group("without the standard descriptors, as a page of LuCI runs")
for _, closed in ipairs({ "<&-", "<&- >&-", "<&- >&- 2>&-" }) do
  reset(); os.remove(B .. "/said")
  sh("lua -e 'local M = dofile(\"" .. B .. "/settings.lua\"); local t, code = M.prepare({ set = { tproxy_port = \"61300\" }, engine = \"xray\" }); local p = M.prepared(); " ..
    "local f = io.open(\"" .. B .. "/said\", \"w\"); f:write(tostring(t and t.id), \" \", tostring(code), \" \", tostring(p and p.id)); f:close()' " .. closed)
  local id, code, again = (read(B .. "/said") or ""):match("^(%S+) (%S+) (%S+)$")
  check(closed .. ": prepared and read again", id and id ~= "nil" and id == again, tostring(id) .. " " .. tostring(code) .. " " .. tostring(again))
end

done()
