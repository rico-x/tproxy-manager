-- Changing the binary of an engine, or making it use an edited config: the service has to
-- run afterwards, and nobody else may touch the engine meanwhile.
--
-- An engine is { service = "/etc/init.d/...", label = "Xray", id = "xray" }.

local jsonc = require "luci.jsonc"
local fs = require "nixio.fs"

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

-- The process, or nil; and whether procd keeps the service at all, running or not.
local function service_pid(engine)
  local name = engine.service:match("([^/]+)$")
  local ok, list = pcall(jsonc.parse, output("ubus call service list " .. shellescape('{"name":"' .. name .. '"}')))
  local service = ok and type(list) == "table" and list[name] or {}
  for _, instance in pairs(service.instances or {}) do
    if instance.running and instance.pid then return tostring(instance.pid), true end
  end
  return nil, next(service.instances or {}) ~= nil
end

-- The TCP sockets a process accepts connections on, or the UDP sockets it gets datagrams
-- from anyone on: inode to port.
local SOCKETS = { tcp = "0A", udp = "07" }
local function listeners(pid, proto)
  proto = proto or "tcp"
  local inodes, found = {}, {}
  for inode in output("ls -l /proc/" .. pid .. "/fd"):gmatch("socket:%[(%d+)%]") do inodes[inode] = true end
  for _, name in ipairs({ proto, proto .. "6" }) do
    for line in read_file("/proc/net/" .. name):gmatch("[^\n]+") do
      local port, inode = line:match("^%s*%d+: %x+:(%x+) %S+ " .. SOCKETS[proto] .. " %S+ %S+ %S+%s+%d+%s+%d+%s+(%d+)")
      if inode and inodes[inode] then found[inode] = tonumber(port, 16) end
    end
  end
  return found
end

-- Whether a process accepts TCP connections. Which ports is not compared: they may
-- have been edited since the previous start, and an engine that cannot open one of
-- them exits.
local function listens(pid) return next(listeners(pid)) ~= nil end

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

--------------------------------------------------------------------------
-- The copy to roll back to
--------------------------------------------------------------------------

local function same(a, b) return exec_ok("cmp -s " .. shellescape(a) .. " " .. shellescape(b)) end

-- Copies the binary to where a rollback takes it from, with its version next to it (meta).
-- What is there goes only when the new copy is whole and takes its place in one step: it is
-- never removed for space, or a failure after that would leave nothing to go back to.
-- Returns true, or false and why; the earlier copy and its version are then still there.
function M.keep_copy(bin, file, meta, version)
  local tmp, note = file .. ".new", meta .. ".new"
  local function refuse(why)
    os.remove(tmp); os.remove(note)
    return false, (tostring(why):gsub("%s+$", ""))
  end
  os.remove(tmp); os.remove(note)
  -- An earlier attempt may have made this very copy: then nothing has to fit.
  local whole = file_exists(file) and same(bin, file) and fs.stat(file, "modedec") == 755
  if not whole then
    local need, free = M.size_kb(bin), M.free_kb(file)
    if free < need then
      return refuse(string.format("not enough space in %s: need %d KB, available %d KB", file:match("^(.*)/"), need, free) ..
        (file_exists(file) and ". The earlier copy " .. file .. " was kept; remove it only if a rollback to it is not needed" or ""))
    end
    local out = output("{ cp " .. shellescape(bin) .. " " .. shellescape(tmp) .. " && chmod 0755 " .. shellescape(tmp) .. "; } 2>&1; printf '\n%d' $?")
    local text, rc = out:match("^%s*(.-)%s*\n(%d+)$")
    if rc ~= "0" then return refuse(text and text ~= "" and text or "code " .. tostring(rc)) end
    if not same(bin, tmp) then return refuse("the copy is not complete") end
    if fs.stat(tmp, "modedec") ~= 755 then return refuse("the mode of the copy could not be set") end
  end
  local fh = io.open(note, "wb")
  local written = fh and fh:write(version or "")
  if fh then written = fh:close() and written end
  if not written or read_file(note) ~= (version or "") or not fs.chmod(note, "0600") then return refuse("could not write " .. note) end
  if not whole then
    local inode = fs.stat(tmp, "ino")
    local ok, why = os.rename(tmp, file)
    if not ok or fs.stat(file, "ino") ~= inode then return refuse("could not replace " .. file .. ": " .. tostring(why)) end
  end
  -- The number of another version would be worse than none.
  if not os.rename(note, meta) then os.remove(note); os.remove(meta) end
  return true
end

-- After a rollback: the version that was replaced becomes the copy. The rollback itself has
-- succeeded by now, so what fails here is a remark. note(version): writes the version next
-- to the copy. Returns "" or the remark.
function M.turn_copy(swap, file, meta, version, note)
  local ok, why = os.rename(swap, file)
  if not ok or file_exists(swap) then
    return "; the next rollback is not ready, " .. file .. " could not be replaced (" .. tostring(why) .. "). The replaced version is kept in " ..
      swap .. ". Roll back again to use it, or put it in place by hand: mv " .. swap .. " " .. file
  end
  if note(version) then return "" end
  -- The number of another version would be worse than none.
  os.remove(meta)
  return "; the version of the kept copy " .. file .. " could not be written down to " .. meta .. ", a rollback to it works"
end

-- An earlier turn_copy() that failed: the copy is the version that runs, and the one to go
-- back to is still under its temporary name. trusted(path): whether root alone could have
-- written it.
function M.finish_turn(bin, file, trusted)
  if not same(bin, file) then return end
  local newest
  for path in output("ls -t " .. shellescape(file:match("^(.*)/")) .. "/*.current.*"):gmatch("[^\n]+") do newest = newest or trusted(path) and not same(path, bin) and path end
  if newest then os.rename(newest, file) end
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

--------------------------------------------------------------------------
-- An edited config
--------------------------------------------------------------------------

-- Does the installed version accept the config on disk? The same choice as in the init
-- scripts: the directory of fragments, else one file.
M.CHECKS = {
  xray = "exec /usr/libexec/tproxy-manager/assemble-config xray --check",
  mihomo = [[
    . /usr/share/tproxy-manager/engines.conf
    dir="$(uci -q get tproxy-manager.main.mihomo_profile_config_dir)"; dir="${dir:-$ENGINE_mihomo_config_dir}"
    [ ! -d "$dir" ] || exec /usr/libexec/tproxy-manager/assemble-config mihomo --check
    file="$(uci -q get tproxy-manager.main.mihomo_profile_assembled_file)"; file="${file:-$ENGINE_mihomo_assembled_file}"
    SAFE_PATHS="${file%/*}" exec /usr/bin/mihomo -d "${file%/*}" -t -f "$file"
  ]],
  singbox = [[
    . /usr/share/tproxy-manager/engines.conf
    dir="$(uci -q get tproxy-manager.main.singbox_profile_config_dir)"; dir="${dir:-$ENGINE_singbox_config_dir}"
    [ ! -d "$dir" ] || exec /usr/libexec/tproxy-manager/assemble-config singbox --check
    file="$(uci -q get tproxy-manager.main.singbox_profile_config_file)"; file="${file:-$ENGINE_singbox_config_file}"
    exec /usr/bin/sing-box check -c "$file"
  ]],
}

-- The reason in what an engine printed about its config. Mihomo ends with "... test failed",
-- the reason is above it; sing-box writes in colour.
function M.reason(out)
  local reason
  for line in (out or ""):gsub("\27%[[%d;]*m", ""):gmatch("[^\n]+") do
    if not reason or not line:match("test failed$") then reason = line end
  end
  return reason
end

-- Returns nil when the engine can start with the config on disk, else the reason.
local function rejected(engine, pid)
  local command = pid and read_file("/proc/" .. pid .. "/cmdline") or ""
  -- Xray whose service was told to read something else: only the start itself will tell.
  if engine.id == "xray" and pid and not command:find("-confdir", 1, true) then return nil end
  local out = output("sh -c " .. shellescape(M.CHECKS[engine.id]) .. " 2>&1; printf '\n%d' $?")
  local text, rc = out:match("^(.-)\n(%d+)$")
  if rc == "0" then return nil end
  -- sing-box runs on its single file while the set of fragments is not complete.
  if engine.id == "singbox" and pid and not command:find("%z%-C%z") then
    local file = command:match("%z%-c%z([^%z]+)")
    if file and exec_ok("/usr/bin/sing-box check -c " .. shellescape(file) .. " >/dev/null 2>&1") then return nil end
  end
  return M.reason(text) or "code " .. tostring(rc)
end

-- hot-switch compares the files with the start of the process; after a reload the process
-- is older than what it runs on. Read there.
local RELOADED = os.getenv("TPM_RELOADED") or "/var/run/tproxy-manager-reloaded"
local MIHOMO_SOCKET = os.getenv("TPM_MIHOMO_SOCKET") or "/var/run/tproxy-manager-mihomo/api.sock"
local RELOAD_TIMEOUT = tonumber(os.getenv("TPM_RELOAD_TIMEOUT")) or 20

local function setting(name) return output("uci -q get tproxy-manager.main." .. name):match("[^\n]+") or "" end

local function has(list, port)
  for _, open in pairs(list) do if open == port then return true end end
  return false
end

-- Of the ports TPROXY and the Watchdog send traffic to, those the process accepts it on.
-- The Watchdog uses TCP only.
local function used_ports(pid)
  local common, udp = setting("tproxy_port"), setting("tproxy_port_udp")
  local wanted = {
    tcp = { common, setting("tproxy_port_tcp"), setting("watchdog_proxy_url"):match(":(%d+)/?$") or "" },
    udp = { udp ~= "" and udp or common },
  }
  local used = {}
  for proto, values in pairs(wanted) do
    local open = listeners(pid, proto)
    used[proto] = {}
    for _, value in ipairs(values) do
      local port = tonumber(value)
      if port and has(open, port) and not has(used[proto], port) then table.insert(used[proto], port) end
    end
  end
  return used
end

-- What the engine itself said since the mark was put into the log.
local function last_error(mark)
  local text, found = output("logread"), nil
  local from = 1
  while true do
    local at = text:find(mark, from, true)
    if not at then break end
    from = at + 1
  end
  if from == 1 then return nil end
  for line in text:sub(from):gmatch("[^\n]+") do
    local said = line:match("daemon%.%a+ (.*)$")
    -- "Server closed" is Mihomo making its API anew.
    if said and not said:find("^tproxy%-manager") and not said:find("Server closed", 1, true) and (said:find("level=error") or said:find("level=fatal") or said:find("FATAL") or said:find("[Ff]ailed to")) then
      found = said:gsub("\27%[[%d;]*m", ""):gsub("^%S+%[%d+%]:%s*", "")
    end
  end
  return found and found:sub(1, 400)
end

-- Something that is another one once the engine has read its config again: Mihomo makes its
-- API socket anew, keeping the listeners that did not change, sing-box all its listeners.
-- Empty when there is nothing to tell by, as Mihomo with the hot switch turned off.
local function generation(engine, pid)
  if engine.id == "mihomo" then
    local config = read_file("/proc/" .. pid .. "/cmdline"):match("%z%-f%z([^%z]+)")
    if not config or not read_file(config):find("external-controller-unix: " .. MIHOMO_SOCKET, 1, true) then return "" end
    return output("ls -i " .. shellescape(MIHOMO_SOCKET)):match("%d+") or ""
  end
  local list = {}
  for inode in pairs(listeners(pid)) do list[#list + 1] = inode end
  table.sort(list)
  return table.concat(list, " ")
end

-- Returns "same" when the process runs on the new config, "another" when it has ended or was
-- replaced, by procd because its command is another one now, "stuck" when it did not take
-- the config. checked: how long the engine took to check the config, which
-- is reading it as well.
local function reload(engine, before, checked)
  local old = generation(engine, before.pid)
  if not exec_ok(engine.service .. " reload >/dev/null 2>&1") then return "stuck" end
  if old == "" or engine.id == "mihomo" and generation(engine, before.pid) == "" then
    exec_ok("sleep " .. 3 + 2 * checked)
    return service_pid(engine) == before.pid and "same" or "another"
  end
  for _ = 1, RELOAD_TIMEOUT do
    exec_ok("sleep 1")
    if service_pid(engine) ~= before.pid then return "another" end
    local new = generation(engine, before.pid)
    if new ~= "" and new ~= old then
      -- The API of Mihomo is up a moment before its listeners, and sing-box that cannot
      -- open a port ends a moment after it opened the others.
      exec_ok("sleep 2")
      return service_pid(engine) == before.pid and "same" or "another"
    end
  end
  return "stuck"
end

-- Makes a running engine use the config on disk: without a restart when it can, else by a
-- restart. Returns ok and "code: detail"; the page translates the codes.
function M.apply_config(engine)
  local before = M.state(engine)
  if not before then
    -- One that keeps falling over is started again, on what was corrected in its config.
    if not select(2, service_pid(engine)) then return false, "not_running" end
    before = { listens = true }
  end
  -- What resource routing adds to Xray repeats the user's rules.
  if engine.id == "xray" and file_exists("/etc/tproxy-manager/resources/applied.json") then
    local all = require("uci").cursor():get_all("tproxy-manager", "main") or {}
    local build = require "tproxy_manager.resource_build"
    local fits, why = build.refresh(function(k) return all[k] end)
    if not fits then return false, "config_rejected: " .. build.refused(why) end
  end
  local checked = os.time()
  local wrong = rejected(engine, before.pid)
  checked = os.time() - checked
  if wrong then return false, "config_rejected: " .. wrong end

  local ports = before.pid and used_ports(before.pid) or {}
  local mark = "applying the config of " .. engine.label .. " " .. os.time()
  exec_ok("logger -t tproxy-manager " .. shellescape(mark))
  local at, code, ok, why = os.time(), "restarted", true, nil
  local took = engine.reload and before.pid and reload(engine, before, checked)
  if took == "same" then
    code = "reloaded"
    local fh = io.open(RELOADED .. "-" .. engine.service:match("([^/]+)$"), "w")
    if fh then fh:write(before.pid .. " " .. at .. "\n"); fh:close() end
  else
    if took then code = "restarted_instead" end
    -- procd starts the next process by itself; one more restart would only end that.
    if took == "another" then ok, why = wait_running(engine, before, START_TIMEOUT)
    else ok, why = M.restart(engine, before) end
  end
  local pid = service_pid(engine)
  if ok and pid and engine.id == "xray" and file_exists("/etc/tproxy-manager/resources/applied.json") then
    local all = require("uci").cursor():get_all("tproxy-manager", "main") or {}
    require("tproxy_manager.resource_build").note_core(function(k) return all[k] end)
  end
  if not ok or not pid then return false, "not_started: " .. (last_error(mark) or why or "") end

  -- The list of servers of sing-box: the choice follows the file, as after an apply.
  if engine.id == "singbox" then
    local file = setting("singbox_profile_managed_file")
    if file ~= "" and read_file(file):find('"selector"', 1, true) then
      exec_ok("/usr/libexec/tproxy-manager/hot-switch singbox-ensure " .. shellescape(file) .. " >/dev/null 2>&1")
    end
  end
  local lost = {}
  for _, proto in ipairs({ "tcp", "udp" }) do
    local open = listeners(pid, proto)
    for _, port in ipairs(ports[proto] or {}) do
      if not has(open, port) then lost[#lost + 1] = port .. " (" .. proto:upper() .. ")" end
    end
  end
  if #lost > 0 then
    local said = last_error(mark)
    return false, "port_lost: " .. table.concat(lost, ", ") .. (said and " (" .. said .. ")" or "")
  end
  -- Mihomo goes on without a port it could not open.
  local said = last_error(mark)
  if said and (said:find("bind: ", 1, true) or said:find("already in use", 1, true)) then return false, "port_busy: " .. said end
  return true, code
end

return M
