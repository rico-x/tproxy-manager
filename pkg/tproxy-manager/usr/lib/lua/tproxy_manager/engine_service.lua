-- Changing the binary of an engine: the service has to run again afterwards, and
-- nobody else may touch the engine meanwhile.
--
-- An engine is { service = "/etc/init.d/...", label = "Xray", id = "xray" }.

local jsonc = require "luci.jsonc"

local M = {}

-- The variables are for the tests.
local START_TIMEOUT = tonumber(os.getenv("TPM_START_TIMEOUT")) or 60
local WATCHDOG_WAIT = tonumber(os.getenv("TPM_WATCHDOG_WAIT")) or 60
local STOP_TIMEOUT = 20
-- What stays free next to a new binary.
local RESERVE_KB = 1024

local function shellescape(value) return "'" .. tostring(value):gsub("'", "'\\''") .. "'" end

local function exec_ok(cmd)
  local rc = os.execute(cmd)
  return rc == true or rc == 0
end

local function output(cmd)
  local p = io.popen(cmd .. " 2>/dev/null")
  local text = p and p:read("*a") or ""
  if p then p:close() end
  return text
end

local function read_file(path)
  local fh = io.open(path, "rb")
  local text = fh and fh:read("*a") or ""
  if fh then fh:close() end
  return text
end

local function file_exists(path)
  local fh = io.open(path, "rb")
  if fh then fh:close() end
  return fh ~= nil
end

--------------------------------------------------------------------------
-- The running service
--------------------------------------------------------------------------

local function service_pid(engine)
  local name = engine.service:match("([^/]+)$")
  local ok, list = pcall(jsonc.parse, output("ubus call service list " .. shellescape('{"name":"' .. name .. '"}')))
  local service = ok and type(list) == "table" and list[name] or {}
  for _, instance in pairs(service.instances or {}) do
    if instance.running and instance.pid then return tostring(instance.pid) end
  end
end

-- Whether a process accepts TCP connections. Which ports is not compared: they may
-- have been edited since the previous start, and an engine that cannot open one of
-- them exits.
local function listens(pid)
  local inodes = {}
  for inode in output("ls -l /proc/" .. pid .. "/fd"):gmatch("socket:%[(%d+)%]") do inodes[inode] = true end
  for _, name in ipairs({ "tcp", "tcp6" }) do
    for line in read_file("/proc/net/" .. name):gmatch("[^\n]+") do
      local inode = line:match("^%s*%d+: %x+:%x+ %S+ 0A %S+ %S+ %S+%s+%d+%s+%d+%s+(%d+)")
      if inode and inodes[inode] then return true end
    end
  end
  return false
end

-- What has to work again after the change. nil when the engine is not running; one
-- that keeps crashing does not count.
function M.state(engine)
  local pid = service_pid(engine)
  if not pid then return nil end
  if listens(pid) then return { pid = pid, listens = true } end
  exec_ok("sleep 1")
  if service_pid(engine) ~= pid then return nil end
  return { pid = pid, listens = listens(pid) }
end

local function wait_running(engine, before, limit)
  local started, absent, steady = nil, 0, 0
  for _ = 1, limit do
    local pid = service_pid(engine)
    if pid and pid ~= before.pid then
      if started and pid ~= started then return false, engine.label .. " stops right after it starts" end
      started = pid
      steady = (not before.listens or listens(pid)) and steady + 1 or 0
      -- Without a port to look at only time tells.
      if steady >= (before.listens and 3 or 6) then return true end
    else
      if started then return false, engine.label .. " stops right after it starts" end
      absent = absent + 1
      if absent >= 10 then
        return false, pid and "the service did not restart " .. engine.label or engine.label .. " did not start"
      end
    end
    exec_ok("sleep 1")
  end
  return false, engine.label .. " did not open its ports in " .. limit .. " seconds"
end

-- Restarts the service and waits until the engine runs again, if it did: procd
-- reports success before the engine has even read its config. Returns ok and the
-- error, or ok and a remark about an engine that was not running before either.
function M.restart(engine, before)
  if not file_exists(engine.service) then return true end
  -- An idle engine next to the active one stays idle: they share the ports.
  if not before then
    local active = output("uci -q get tproxy-manager.main.proxy_engine"):match("%S+") or "xray"
    if active ~= engine.id then return true end
  end
  local out = output("{ " .. engine.service .. " restart; } 2>&1; printf '\n%d' $?")
  local text, rc = out:match("^%s*(.-)%s*\n(%d+)$")
  if rc ~= "0" then
    return false, "the service failed to restart: " .. (text and text ~= "" and text or "code " .. tostring(rc))
  end
  if before then return wait_running(engine, before, START_TIMEOUT) end
  local ok, why = wait_running(engine, { listens = true }, 15)
  return true, not ok and why or nil
end

--------------------------------------------------------------------------
-- The binary
--------------------------------------------------------------------------

function M.size_kb(path)
  return tonumber(output("du -k " .. shellescape(path)):match("^%d+")) or 0
end

function M.free_kb(path)
  return tonumber(output("df -k " .. shellescape(path:match("^(.*)/[^/]+$") or path) .. " | awk 'NR==2 {print $4}'"):match("%d+")) or 0
end

-- Space for a new binary once the present one is removed. One that is part of the
-- firmware image frees nothing. Returns ok, or false and the reason.
function M.fits(new, bin)
  local needed, free = M.size_kb(new) + RESERVE_KB, M.free_kb(bin)
  if file_exists(bin) and not (file_exists("/rom" .. bin) and not file_exists("/overlay/upper" .. bin)) then
    free = free + M.size_kb(bin)
  end
  if needed <= free then return true end
  return false, string.format("not enough overlay space: need %d KB, available after removing old binary %d KB", needed, free)
end

-- The processes that run this file, removed or not: its space is taken until they end.
local function users_of(bin)
  local path, pids = output("readlink -f " .. shellescape(bin)):match("[^\n]+") or bin, {}
  for pid, exe in output("ls -l /proc/[0-9]*/exe"):gmatch("/proc/(%d+)/exe %-> ([^\n]+)") do
    if exe == path or exe == path .. " (deleted)" then pids[#pids + 1] = pid end
  end
  return pids
end

-- Stops the engine so that the space of its binary is given back. Returns ok, or false
-- and the reason, and whether the service was stopped.
local function release(engine, bin)
  local pid, stopped = service_pid(engine), false
  for _, user in ipairs(users_of(bin)) do
    -- In a jail the service is the parent of the engine.
    if not pid or user ~= pid and read_file("/proc/" .. user .. "/status"):match("PPid:%s*(%d+)") ~= pid then
      return false, "there is no space for a second binary, and process " .. user .. " still runs " .. bin, false
    end
    stopped = true
  end
  if not stopped then return true, nil, false end
  exec_ok(engine.service .. " stop >/dev/null 2>&1")
  for _ = 1, STOP_TIMEOUT do
    if #users_of(bin) == 0 then return true, nil, true end
    exec_ok("sleep 1")
  end
  return false, "there is no space for a second binary, and " .. engine.label .. " does not stop", true
end

-- Puts a binary back and checks that it is really there.
local function put_back(engine, copy, bin)
  local from, to = shellescape(copy), shellescape(bin)
  for attempt = 1, 2 do
    os.remove(bin)
    if exec_ok("cp " .. from .. " " .. to .. " 2>/dev/null && chmod 0755 " .. to .. " && cmp -s " .. from .. " " .. to) then
      return true
    end
    -- A half of a binary is of no use, and the engine that runs may hold the space.
    os.remove(bin)
    if attempt == 1 and not release(engine, bin) then break end
  end
  return false
end

-- Why a running engine is not touched when its present version could not start again.
function M.no_way_back(engine, why)
  return "the installed " .. engine.label .. " runs, but could not start again with the configuration on disk," ..
    " so a failed change would leave it stopped. Fix the configuration, or stop " .. engine.label ..
    " to change the version anyway: " .. tostring(why)
end

-- The new binary is no good: the previous one (copy) returns, and the engine runs on
-- it again. Completes the reason for the user; what: "version was" by default.
function M.undo(engine, bin, copy, before, why, what)
  if not copy then
    os.remove(bin)
    return why
  end
  if not put_back(engine, copy, bin) then
    return why .. "; the previous binary could not be restored, its copy is " .. copy
  end
  why = why .. "; the previous " .. (what or "version was") .. " restored"
  -- Nothing was restarted yet if the process is still the one from before.
  local pid = service_pid(engine)
  if before and pid == before.pid then return why end
  local ok, back_why = M.restart(engine, before and { pid = pid, listens = before.listens })
  if not ok then why = why .. ", but " .. back_why end
  return why
end

-- Puts another file (new) in the place of the binary; copy: where the present one was
-- saved, nil when there is none. Two of them may not fit, so the present one is removed
-- first, and when it runs and there is no space next to it, the engine is stopped
-- before that. Returns ok, or false and the reason, with everything as it was.
function M.replace(engine, new, bin, copy, before)
  local stopped = false
  if copy and M.free_kb(bin) < M.size_kb(new) + RESERVE_KB then
    local ok, why
    ok, why, stopped = release(engine, bin)
    if not ok then
      local back, back_why = true, nil
      if stopped then back, back_why = M.restart(engine, before) end
      return false, why .. "; nothing was changed" .. (back and "" or ", but " .. back_why)
    end
  end
  os.remove(bin)
  local out = output("{ cp " .. shellescape(new) .. " " .. shellescape(bin) .. " && chmod 0755 " .. shellescape(bin) .. "; } 2>&1; printf '\n%d' $?")
  local text, rc = out:match("^%s*(.-)%s*\n(%d+)$")
  if rc == "0" then return true end
  local why = "unable to write " .. bin .. ": " .. (text or "")
  -- An engine that was off stays off.
  if copy and not before and not stopped then
    return false, why .. (put_back(engine, copy, bin) and "; the previous version was restored"
      or "; the previous binary could not be restored, its copy is " .. copy)
  end
  return false, M.undo(engine, bin, copy, before, why)
end

--------------------------------------------------------------------------
-- One at a time
--------------------------------------------------------------------------

-- The locks of watchdog/common.sh: a full check, and everything else. Without them the
-- Watchdog would test links with a binary that is not there and call them dead, or
-- apply one to a config that is about to be replaced.
local WATCHDOG_LOCKS = { "/tmp/tproxy-manager-watchdog-scan.lock", "/tmp/tproxy-manager-watchdog.lock" }

local function lock_dir(dir, pid)
  local ownerless = 0
  for _ = 0, WATCHDOG_WAIT do
    if exec_ok("mkdir " .. dir .. " 2>/dev/null") then
      local fh = io.open(dir .. "/pid", "w")
      if fh then fh:write(pid .. "\n"); fh:close() end
      return true
    end
    local owner = read_file(dir .. "/pid"):match("^%d+")
    ownerless = not owner and ownerless + 1 or 0
    if owner and not exec_ok("kill -0 " .. owner .. " 2>/dev/null") or ownerless > 2 then
      exec_ok("rm -f " .. dir .. "/pid; rmdir " .. dir .. " 2>/dev/null")
    else
      exec_ok("sleep 1")
    end
  end
  return false
end

-- A DPI test runs a second copy of the engine. It sees the lock of M.change within a
-- second and stops by itself; this waits until it has cleaned up.
local function wait_dpi_test()
  for _ = 1, 15 do
    if not exec_ok("[ -d /tmp/tproxy-manager-dpi/lock ] && pgrep -f 'dpi_run.s[h] ' >/dev/null 2>&1") then return end
    exec_ok("sleep 1")
  end
end

-- Runs fn with the Watchdog held off. anyway: also when it stays busy.
function M.without_watchdog(fn, anyway)
  local pid = require("luci.model.cbi.tproxy_manager.utils").self_pid()
  local held, busy = {}, false
  for _, dir in ipairs(WATCHDOG_LOCKS) do
    if not busy and lock_dir(dir, pid) then held[#held + 1] = dir else busy = true end
  end
  local result = { true, false, "Watchdog is busy checking links or switching servers, nothing was changed; try again in a minute" }
  if not busy or anyway then wait_dpi_test() end
  if not busy or anyway then result = { pcall(fn) } end
  for _, dir in ipairs(held) do exec_ok("rm -f " .. dir .. "/pid; rmdir " .. dir .. " 2>/dev/null") end
  if not result[1] then error(result[2], 0) end
  return result[2], result[3]
end

-- A whole version change, download included. A second one would replace the copy the
-- first one needs to go back. The result also goes to the system log: the page may
-- have stopped waiting for it.
function M.change(engine, fn)
  local lock = require("luci.model.cbi.tproxy_manager.utils").lock_acquire("engine-change.lock")
  if not lock then return false, "another version change is still running" end
  if require("tproxy_manager.safe_apply").active() then
    lock.release()
    return false, "a trial of TPROXY settings is not finished; confirm it or roll it back first"
  end
  local result = { pcall(fn) }
  lock.release()
  if not result[1] then error(result[2], 0) end
  exec_ok("logger -t tproxy-manager " .. shellescape(engine.label .. ": " .. tostring(result[3])) .. " >/dev/null 2>&1")
  return result[2], result[3]
end

return M
