-- Trial apply of the TPROXY settings: new settings work for 90 seconds and are undone
-- unless the user confirms them.
--
-- Two sources of the way back, which may differ:
--   disk     the files as they were right before the trial (ROOT/txn, survives a reboot);
--   network  the model the running rules were built from (RAM/base, a copy of what
--            tproxy-manager.sh keeps after every start). After a reboot there are no
--            rules to restore, only the files.
--
-- The page only prepares a trial and asks for it. One process outside HTTP, `safe-apply
-- run` under procd, does every change and the way back, so closing the browser or a dead
-- web server changes nothing. Its record is ROOT/txn/stage:
--
--   prepared        nothing is changed yet
--   applying        files and rules are being changed; found after a crash: roll back
--   pending         works, waits for the user until RAM/deadline (router uptime)
--   confirmed       kept; only cleaning is left
--   rolling_back    being undone; repeated after a crash
--   rollback_incomplete   could not be undone, the copies are kept; with the reason "service"
--                         the settings are back after a reboot, and only the service of
--                         resource routing is not: TPROXY may start (tproxy-manager.sh),
--                         and so it may while that is being repeated (rolling_back service)
--   saving          files only, no rules: "Save without applying"
--
-- To undo a trial needs no writing to the flash. The decision is made in RAM/decided, which
-- goes before the stage on disk until a reboot; on disk any stage but `confirmed` already
-- means "undo". To confirm one does need it: what is not recorded as confirmed is not.
local nixio = require "nixio"
local fs = require "nixio.fs"
local sys = require "luci.sys"
local utils = require "luci.model.cbi.tproxy_manager.utils"
local engines = require "tproxy_manager.engines"
local trim, quote = utils.trim, utils.shellescape

local M = {}
local PKG = "tproxy-manager"
M.ROOT = "/etc/tproxy-manager/.safe-apply"
M.RAM = "/var/run/tproxy-manager.safe-apply"
M.CONFIG = "/etc/config/" .. PKG
M.SCRIPT = "/usr/bin/tproxy-manager.sh"
M.RUNNER = "/usr/libexec/tproxy-manager/safe-apply"
M.STATE = "/var/run/tproxy-manager.state"
M.SERVICE = "tproxy-manager-safe-apply"
M.WINDOW = 90        -- seconds to confirm
M.APPLY_LIMIT = 60   -- for changing files and rules
M.ROLLBACK_LIMIT = 60
M.ROLLBACK_TRIES = 3
M.OTHERS_WAIT = 30   -- for a check or a switch of the Watchdog to end
M.ACCEPT_WAIT = 8    -- for the executor to report
M.CORE_LIMIT = 150   -- the same for a change that restarts the engine as well
M.LOST_LIMIT = 3     -- how long the engine may be without a listener, as in its restart
M.WATCH_LIMIT = 10   -- the same for the process that uses the reserve of the rules
M.PROC = "/proc"

-- The settings the interception rules are built from: option -> default.
M.DEFAULTS = {
  ifaces = "br-lan", ipv6_enabled = "1", tproxy_port = "61219", tproxy_port_tcp = "", tproxy_port_udp = "",
  port_mode = "bypass", src_mode = "off", nft_table = "tp_mgr",
  fwmark_tcp = "0x1", fwmark_udp = "0x2", rttab_tcp = "100", rttab_udp = "101", log_enabled = "1",
  ports_file = "/etc/tproxy-manager/tproxy-manager.ports",
  bypass_v4_file = "/etc/tproxy-manager/tproxy-manager.v4", bypass_v6_file = "/etc/tproxy-manager/tproxy-manager.v6",
  src_only_v4_file = "/etc/tproxy-manager/tproxy-manager.src4.only", src_only_v6_file = "/etc/tproxy-manager/tproxy-manager.src6.only",
  src_bypass_v4_file = "/etc/tproxy-manager/tproxy-manager.src4.bypass", src_bypass_v6_file = "/etc/tproxy-manager/tproxy-manager.src6.bypass",
}
-- option -> kind of its list for `tproxy-manager.sh check-list`, and its name in a model.
M.LISTS = {
  ports_file = { "port", "BYPASS_PORTS_FILE" }, bypass_v4_file = { "v4", "BYPASS_V4_FILE" }, bypass_v6_file = { "v6", "BYPASS_V6_FILE" },
  src_only_v4_file = { "v4", "SRC_ONLY_V4_FILE" }, src_only_v6_file = { "v6", "SRC_ONLY_V6_FILE" },
  src_bypass_v4_file = { "v4", "SRC_BYPASS_V4_FILE" }, src_bypass_v6_file = { "v6", "SRC_BYPASS_V6_FILE" },
}
-- option -> its name in a model, for "saved but not applied".
local MODEL_NAMES = {
  ifaces = "LAN_IFACES", ipv6_enabled = "IPV6_ENABLED", port_mode = "PORT_MODE_DEFAULT", src_mode = "SRC_MODE", nft_table = "NFT_TABLE",
  fwmark_tcp = "FWMARK_TCP", fwmark_udp = "FWMARK_UDP", rttab_tcp = "RTTAB_TCP", rttab_udp = "RTTAB_UDP",
}

local function cursor_live() return require("uci").cursor((M.CONFIG:match("^(.*)/"))) end
local function txn(name) return M.ROOT .. "/txn" .. (name and "/" .. name or "") end
local function ram(name) return M.RAM .. "/" .. name end
local function log(text)
  -- Early in the boot nothing reads the system log yet; the kernel's log is kept for it.
  sys.call("if [ -S /dev/log ]; then logger -t tproxy-manager " .. quote("safe apply: " .. text) ..
    "; else echo " .. quote("tproxy-manager: safe apply: " .. text) .. " > /dev/kmsg; fi >/dev/null 2>&1")
end
local function rmrf(path) sys.call("rm -rf " .. quote(path) .. " >/dev/null 2>&1") end

-- Seconds since boot: not moved by NTP or by a change of the clock.
function M.uptime() return tonumber(utils.read_file("/proc/uptime"):match("^[%d.]+")) or 0 end
function M.boot_id() return trim(utils.read_file("/proc/sys/kernel/random/boot_id")) end

--------------------------------------------------------------------------
-- Files
--------------------------------------------------------------------------
local function sync_path(path)
  local fd = nixio.open(path, "r")
  if not fd then return end
  fd:sync(); fd:close()
end
local function dirname(path) return path:match("^(.*)/[^/]+$") end

-- The whole file or nothing, on disk when this returns. Bytes are kept as they are. `still`
-- is asked right before the file takes its place: the writing itself may take seconds.
local function write_durable(path, data, mode, still)
  local tmp = path .. ".tpm-new"
  fs.remove(tmp)
  local fd = utils.create_exclusive(tmp)
  if not fd then return nil, "cannot create a file in " .. (dirname(path) or "/") end
  local n, at = #data, 0
  while at < n do
    local wrote = fd:write(data:sub(at + 1, at + 65536))
    if not wrote or wrote == 0 then fd:close(); fs.remove(tmp); return nil, "cannot write " .. path .. ": no space?" end
    at = at + wrote
  end
  local synced = fd:sync()
  if not fd:close() or synced == false or synced == nil then fs.remove(tmp); return nil, "cannot write " .. path end
  if still and not still() then fs.remove(tmp); return nil, "too late" end
  if not fs.chmod(tmp, mode or "600") or not fs.rename(tmp, path) then fs.remove(tmp); return nil, "cannot replace " .. path end
  sync_path(dirname(path))
  return true
end

-- Content and mode; { exists = false } when there is none. Only a regular file is taken.
local function look(path)
  local st = fs.lstat(path)
  if not st then return { exists = false } end
  if st.type ~= "reg" then return nil, path .. " is not a regular file" end
  local data, why = utils.read_file_checked(path)
  if not data then return nil, why end
  return { exists = true, data = data, mode = tostring(st.modedec) }
end

local function same(a, b) return a.exists == b.exists and a.data == b.data end

-- A prepared copy takes the place of the file: a rename needs no free space. Another
-- filesystem gets a normal write.
local function put(copy, path, want, mode)
  if fs.stat(copy) and fs.rename(copy, path) then
    fs.chmod(path, mode)
    sync_path(dirname(path)); sync_path(dirname(copy))
  else
    local ok, why = write_durable(path, want, mode)
    if not ok then return nil, why end
  end
  local now, why = look(path)
  if not now then return nil, why end
  if now.data ~= want then return nil, path .. " was not written" end
  if now.mode ~= mode then return nil, "the mode of " .. path .. " could not be set" end
  return true
end

--------------------------------------------------------------------------
-- The record
--------------------------------------------------------------------------
local function private(dir)
  if fs.stat(dir) == nil then sys.call("mkdir -m 0700 " .. quote(dir) .. " >/dev/null 2>&1") end
  return utils.secure_lock_root(dir)
end

-- What was decided in this boot, also when the flash cannot be written. If RAM is full too,
-- the executor keeps it in its own memory.
local decided
local function decision()
  local d = decided
  if not d then
    local id, stage, reason = utils.read_file(ram("decided")):match("^(%x+) (%S+) ?(%S*)")
    if not id then return nil end
    d = { id = id, stage = stage, reason = reason }
  end
  return d.id == trim(utils.read_file(txn("id"))) and d or nil
end
local function read_stage()
  local d = decision()
  if d then return d.stage, d.reason end
  local stage, reason = utils.read_file(txn("stage")):match("^(%S+)%s*(%S*)")
  return stage, reason or ""
end
local function stage_text(stage, reason) return stage .. (reason and reason ~= "" and " (" .. reason .. ")" or "") end
local function set_stage(stage, reason, still)
  local ok, why = write_durable(txn("stage"), stage .. " " .. (reason or "") .. "\n", nil, still)
  if ok then log("stage " .. stage_text(stage, reason)) end
  return ok, why
end
-- For everything on the way back. The disk is written only if RAM cannot be: a flash that
-- hangs must not hold up the network.
local function decide(stage, reason)
  local id = trim(utils.read_file(txn("id")))
  log("decided: " .. stage_text(stage, reason))
  if write_durable(ram("decided"), id .. " " .. stage .. " " .. (reason or "") .. "\n") then decided = nil; return true end
  decided = { id = id, stage = stage, reason = reason or "" }
  return set_stage(stage, reason)
end
local function keep_errors(text)
  write_durable(ram("errors"), text .. "\n")
  write_durable(txn("errors"), text .. "\n")
end
local function kept_errors()
  local text = trim(utils.read_file(ram("errors")))
  return text ~= "" and text or trim(utils.read_file(txn("errors")))
end

-- The sum of a text, through pipes: the page, a confirmation and the executor read the same
-- record at the same time, and a file they shared made one of them see a damaged record. nil
-- when it could not be counted, which says nothing about the text.
local function md5(text)
  -- LuCI closes its input: a pipe must not take the number of a standard descriptor.
  local held = {}
  repeat
    local null = nixio.open("/dev/null", "r+")
    if null then held[#held + 1] = null end
  until not null or null:fileno() > 2
  local from, to = nixio.pipe()
  local back, out
  if from then back, out = nixio.pipe() end
  for _, null in ipairs(held) do null:close() end
  if not from then return nil end
  if not back then from:close(); to:close(); return nil end
  local pid = nixio.fork()
  if pid == 0 then
    nixio.dup(from, nixio.stdin); nixio.dup(out, nixio.stdout)
    from:close(); to:close(); back:close(); out:close()
    nixio.exec("/bin/sh", "-c", "exec md5sum")
    os.exit(127)
  end
  from:close(); out:close()
  local at, ok = 0, pid ~= nil
  while ok and at < #text do
    local wrote = to:write(text:sub(at + 1, at + 65536))
    if not wrote or wrote == 0 then ok = false else at = at + wrote end
  end
  to:close()
  local said = {}
  while ok do
    local part = back:read(256)
    if not part or part == "" then break end
    said[#said + 1] = part
  end
  back:close()
  if pid then nixio.waitpid(pid) end
  local sum = table.concat(said):match("^(%x+)%s")
  return ok and sum and #sum == 32 and sum or nil
end

local function encode(s) return (s:gsub("[^%w%._/:, -]", function(c) return string.format("%%%02x", c:byte()) end)) end
local function decode(s) return (s:gsub("%%(%x%x)", function(h) return string.char(tonumber(h, 16)) end)) end

-- Files and options of the trial. The copies are named by their number:
-- <n>.before, <n>.restore (the same, waits to be renamed into place), <n>.after.
-- "list" is the number of the list the user has changed, the other files follow from the
-- settings. "resources": "on" and "off" when their files change, "keep" when they do not and
-- have to go on working; "active" is the generation that works then.
local function write_manifest(dir, t)
  local out = { "id " .. t.id, "network " .. t.network, "created " .. os.time() }
  for __, k in ipairs({ "resources", "active", "list" }) do if t[k] then out[#out + 1] = k .. " " .. t[k] end end
  for i, f in ipairs(t.files) do
    out[#out + 1] = string.format("file %d %s %s %s %s", i, f.before.exists and f.before.mode or "absent",
      f.before.exists and f.before_sum or "-", f.after_sum or "-", encode(f.path):gsub(" ", "%%20"))
  end
  for __, o in ipairs(t.options) do
    out[#out + 1] = string.format("option %s %s %s", o.name, o.before and "=" .. encode(o.before):gsub(" ", "%%20") or "-",
      o.after and "=" .. encode(o.after):gsub(" ", "%%20") or "-")
  end
  local text = table.concat(out, "\n") .. "\n"
  local sum = md5(text)
  if not sum then return nil, "cannot write to " .. M.RAM end
  return write_durable(dir .. "/manifest", text .. "sum " .. sum .. "\n")
end

-- Returns the record, or nil, words and a code: "damaged" is about its content, "unreadable"
-- about this attempt only.
local function read_manifest(path)
  path = path or txn("manifest")
  local text = utils.read_file_checked(path)
  if not text and fs.lstat(path) then return nil, "the record of the trial could not be read", "unreadable" end
  local body, sum = (text or ""):match("^(.*\n)sum (%x+)\n$")
  if not body then return nil, "the record of the trial is damaged", "damaged" end
  local now = md5(body)
  if not now then return nil, "the record of the trial could not be checked", "unreadable" end
  if now ~= sum then return nil, "the record of the trial is damaged", "damaged" end
  local t = { files = {}, options = {} }
  for line in body:gmatch("([^\n]+)") do
    local kind, rest = line:match("^(%S+) (.*)$")
    if kind == "id" or kind == "network" or kind == "created" or kind == "resources" or kind == "active" then t[kind] = rest end
    if kind == "list" then t.list = tonumber(rest) end
    if kind == "file" then
      local n, mode, before, after, path = rest:match("^(%d+) (%S+) (%S+) (%S+) (%S+)$")
      if not n then return nil, "the record of the trial is damaged", "damaged" end
      t.files[tonumber(n)] = { path = decode(path), mode = mode, exists = mode ~= "absent", before_sum = before, after_sum = after }
    elseif kind == "option" then
      local name, before, after = rest:match("^(%S+) (%S+) (%S+)$")
      if not name then return nil, "the record of the trial is damaged", "damaged" end
      local function value(v) if v == "-" then return nil end return decode(v:sub(2)) end
      t.options[#t.options + 1] = { name = name, before = value(before), after = value(after) }
    end
  end
  if not t.id or not t.files[1] or t.files[1].path ~= M.CONFIG then return nil, "the record of the trial is damaged", "damaged" end
  -- A record of an earlier version does not name the list.
  if not t.list and t.files[2] and not require("tproxy_manager.resource_build").owns(t.files[2].path) then t.list = 2 end
  return t
end
-- For the executor: the copy in RAM says the same when the flash cannot be read now.
local function record()
  local t, why, code = read_manifest()
  return t or read_manifest(ram("manifest")), why, code
end
-- Whether the trial changes the files of resource routing.
local function remakes(t) return t.resources == "on" or t.resources == "off" end

-- What is not finished: nil, or the stage. Everything that changes the same settings asks
-- this first. Small files are read, no process is started.
function M.active()
  local stage = read_stage()
  if not stage then
    -- A record without a stage is damaged, not absent.
    if fs.stat(txn()) then return "rollback_incomplete" end
    return nil
  end
  if stage == "prepared" or stage == "confirmed" or stage == "rolled_back" then return nil end
  return stage
end

-- The outcome stays readable after the trial: the answer to the browser may be lost.
local function write_last(id, outcome, reason, notes)
  write_durable(ram("last"), string.format("id %s\noutcome %s\nreason %s\nat %d\nboot %s\nnotes %s\n",
    id, outcome, reason or "", math.floor(M.uptime()), M.boot_id(), encode(table.concat(notes or {}, "\n"))))
end
function M.last()
  local text, r = utils.read_file(ram("last")), {}
  for k, v in text:gmatch("(%S+) ([^\n]*)\n") do r[k] = v end
  if not r.id then return nil end
  r.notes, r.age = decode(r.notes or ""), math.max(0, M.uptime() - (tonumber(r.at) or 0))
  return r
end

-- True when nothing of the trial is left on disk.
local function clear_txn()
  -- Renamed first: a half-deleted record must not look like a trial.
  local old = M.ROOT .. "/old"
  rmrf(old)
  fs.rename(txn(), old)
  sync_path(M.ROOT)
  rmrf(old); rmrf(M.ROOT .. "/new")
  return not fs.lstat(txn())
end
local function clear_ram()
  for __, name in ipairs({ "base", "candidate", "deadline", "runner", "result", "waiting", "go", "step", "checks", "owner", "output", "errors",
    "manifest", "needs", "engine" }) do rmrf(ram(name)) end
  -- While the record cannot be removed, only this says that it is over.
  if not fs.lstat(txn()) then rmrf(ram("decided")); decided = nil end
end

--------------------------------------------------------------------------
-- Locks
--------------------------------------------------------------------------
-- Order everywhere: this one, then the lifecycle lock inside tproxy-manager.sh. Held for
-- moments, never while waiting for the user.
local LOCK = "safe-apply.lock"
local function with_lock(fn, seconds)
  local lock
  for __ = 1, (seconds or 10) * 10 do
    lock = utils.lock_acquire(LOCK, 5)
    if lock then break end
    nixio.nanosleep(0, 100000000)
  end
  if not lock then return nil, "busy" end
  local r = { pcall(fn) }
  lock.release()
  if not r[1] then error(r[2], 0) end
  return r[2], r[3], r[4]
end

-- Operations that change the same settings or restart the engine under the trial.
local function others_busy()
  for __, name in ipairs({ "engine-change.lock", "backup-apply.lock" }) do
    local pid = trim(utils.read_file("/var/lock/tproxy-manager/" .. name .. "/pid"))
    if pid:match("^%d+$") and fs.stat("/proc/" .. pid) then return true end
  end
  return false
end
-- The Watchdog holds its lock during every check, so it is waited for, not refused. It
-- asks about the trial after taking the lock, so nothing new starts meanwhile.
local function wait_others(seconds)
  local till = M.uptime() + seconds
  while true do
    local pid = trim(utils.read_file("/tmp/tproxy-manager-watchdog.lock/pid"))
    if not others_busy() and not (pid:match("^%d+$") and fs.stat("/proc/" .. pid)) then return true end
    if M.uptime() >= till then return false end
    nixio.nanosleep(0, 200000000)
  end
end

--------------------------------------------------------------------------
-- The network script
--------------------------------------------------------------------------
-- Everything goes through tproxy-manager.sh: one generator of rules, one set of checks.
local function script(command, env)
  local parts = {}
  for k, v in pairs(env or {}) do parts[#parts + 1] = k .. "=" .. quote(v) end
  parts[#parts + 1] = quote(M.SCRIPT) .. " " .. command .. " 2>&1; printf '\\n__rc__%d' $?"
  local out = sys.exec(table.concat(parts, " "))
  local rc = tonumber(out:match("\n__rc__(%d+)$")) or 1
  return rc, trim((out:gsub("\n__rc__%d+$", "")))
end
local function errors_of(out)
  local r = {}
  for line in (out .. "\n"):gmatch("([^\n]*)\n") do
    if line:match("^error: ") or line:match("^ERROR: ") or line:match("Error: ") then r[#r + 1] = (line:gsub("^[eE][rR][rR][oO][rR]: ", "")) end
  end
  if #r == 0 and out ~= "" then r[1] = out:match("([^\n]*)$") end
  return r
end

local function applied_dir() return (M.STATE:gsub("%.state$", "") .. ".applied") end
local function model_ok(dir) return utils.read_file(dir .. "/params"):find("COMPLETE=1", 1, true) ~= nil end
-- Interception is on. The state may be missing: writing it is the last step of a start.
local function network_on()
  return fs.stat(M.STATE) ~= nil or fs.stat(M.STATE .. ".recovery") ~= nil or model_ok(applied_dir())
end
local function same_model(a, b)
  if not model_ok(a) or not model_ok(b) then return false end
  if utils.read_file(a .. "/params") ~= utils.read_file(b .. "/params") then return false end
  for __, l in pairs(M.LISTS) do
    if utils.read_file(a .. "/" .. l[2]) ~= utils.read_file(b .. "/" .. l[2]) then return false end
  end
  if utils.read_file(a .. "/RESOURCES") ~= utils.read_file(b .. "/RESOURCES") then return false end
  return true
end
local function model_params(dir)
  local r = {}
  for k, v in utils.read_file(dir .. "/params"):gmatch("([%u%d_]+)=([^\n]*)\n") do r[k] = v end
  return r
end

function M.engine_running()
  local uci = cursor_live()
  return engines.status(uci, PKG, engines.current(uci, PKG)).running
end

-- What the rules send the traffic to, as tproxy-manager.sh sees it in the rules themselves:
-- lines "protocol family port", from `check` or from the model of the running rules.
local function needs_of(text)
  local r = {}
  for proto, fam, port in text:gmatch("(%l+) ([46]) (%d+)") do r[#r + 1] = { proto = proto, fam = tonumber(fam), port = tonumber(port) } end
  return r
end
local function needs()
  local own = applied_dir() .. "/needs"
  return needs_of(utils.read_file(fs.stat(own) and own or ram("needs")))
end

-- Sockets that take connections (TCP, state 0A) or packets from anybody (UDP, 07).
local function sockets(proto, fam)
  local r, want = {}, proto == "tcp" and "0A" or "07"
  for addr, port, state, inode in utils.read_file(M.PROC .. "/net/" .. proto .. (fam == 6 and "6" or ""))
    :gmatch("\n%s*%d+: (%x+):(%x+) %S+ (%x%x) %S+ %S+ %S+%s+%d+%s+%d+ (%d+)") do
    if state == want then r[#r + 1] = { addr = addr, port = tonumber(port, 16), inode = inode, fam = fam } end
  end
  return r
end
-- Does a socket on :: take IPv4 as well? The kernel does not show it, but if it does, the
-- same port cannot be bound for IPv4.
function M.dual_stack(proto, port)
  local s = nixio.socket("inet", proto == "tcp" and "stream" or "dgram")
  if not s then return true end
  local free = s:bind("0.0.0.0", port)
  s:close()
  return not free
end
-- The rules send IPv4 to 127.0.0.1 and IPv6 to the address of the LAN interface. Addresses
-- are in the byte order of the machine.
local ANY6 = ("0"):rep(32)
local LOCAL4 = { ["00000000"] = true, ["0100007F"] = true, ["7F000001"] = true }
local function takes(s, need)
  if need.fam == 6 then return s.fam == 6 and s.addr == ANY6 end
  if s.fam == 4 then return LOCAL4[s.addr] == true end
  if s.addr == ANY6 then return M.dual_stack(need.proto, need.port) end
  return s.addr:match("^0000000000000000FFFF0000") ~= nil and LOCAL4[s.addr:sub(25)] == true
end

-- Sockets of the engine itself: a program that happens to have the same port is no engine.
function M.engine_inodes()
  local uci, r = cursor_live(), {}
  for __, pid in ipairs(engines.pids(uci, PKG, engines.current(uci, PKG))) do
    local dir = M.PROC .. "/" .. pid .. "/fd"
    for fd in fs.dir(dir) or function() end do
      local inode = (fs.readlink(dir .. "/" .. fd) or ""):match("^socket:%[(%d+)%]$")
      if inode then r[inode] = true end
    end
  end
  return r
end

-- What the engine does not take, as lines "protocol family port why": none, other (another
-- program has the port) or address. "" and the sockets when everything is there.
function M.missing(list)
  local own, seen, out, held = M.engine_inodes(), {}, {}, {}
  for __, need in ipairs(list) do
    local why, found = "none", nil
    for __, fam in ipairs({ 4, 6 }) do
      local key = need.proto .. fam
      seen[key] = seen[key] or sockets(need.proto, fam)
      for __, s in ipairs(seen[key]) do
        if s.port == need.port and not found then
          if not own[s.inode] then if why == "none" then why = "other" end
          elseif takes(s, need) then found = { need.proto .. (fam == 6 and "6" or ""), s.inode }
          else why = "address" end
        end
      end
    end
    if found then held[#held + 1] = found else out[#out + 1] = string.format("%s %d %d %s", need.proto, need.fam, need.port, why) end
  end
  return table.concat(out, "\n"), held
end
-- The same sockets are still there: no process is started, so it can be asked every second.
local function still_held(held)
  if not held or #held == 0 then return false end
  local files = {}
  for __, h in ipairs(held) do
    files[h[1]] = files[h[1]] or utils.read_file(M.PROC .. "/net/" .. h[1])
    if not files[h[1]]:find(" " .. h[2] .. " ", 1, true) then return false end
  end
  return true
end

-- A running engine must take what the rules send to it; a restarting one gets some time.
-- Returns "off", "ok" and its sockets, or nil, a code and the lines of M.missing. A stopped
-- engine is the user's choice: it is not started, and nothing of it is known.
local function engine_check(list, was_running, seconds)
  -- Rules that intercept nothing need nobody.
  if #list == 0 then return "ok", {} end
  local till = M.uptime() + (seconds or 0)
  while true do
    local running, lines, held = M.engine_running(), "", nil
    if running then
      lines, held = M.missing(list)
      if lines == "" then return "ok", held end
    elseif not was_running then return "off" end
    if M.uptime() >= till then return nil, running and "no_listener" or "engine_lost", lines end
    nixio.nanosleep(0, 200000000)
  end
end

-- Lines of M.missing in words, the other lines as they are.
function M.readable(text, _)
  _ = _ or function(s) return s end
  local texts = {
    none = _("%s port %s over IPv%s: the engine does not listen on it"),
    other = _("%s port %s over IPv%s: another program has taken it, not the engine"),
    address = _("%s port %s over IPv%s: the engine listens on it, but not on an address that receives intercepted traffic"),
  }
  return ((text .. "\n"):gsub("(%l+) ([46]) (%d+) (%l+)\n", function(proto, fam, port, why)
    return texts[why] and string.format(texts[why], proto:upper(), port, fam) .. "\n" or nil
  end):gsub("[^\n]+", function(line)
    local a, b = line:match("^routing table (%d+) is used by someone else and is left as it is, the restored rules use table (%d+) until the next start$")
    if a then return string.format(_("Routing table %s is used by someone else and is left as it is. The restored rules use table %s until the next start."), a, b) end
    a, b = line:match("^nft table inet (%S+) is taken, restoring the rules as (%S+)$")
    if a then return string.format(_("The nft table %s is used by someone else and is left as it is. The restored rules are in the table %s."), a, b) end
    a = line:match("^could not write (%S+), the record of what TPROXY creates$")
    if a then return string.format(_("Could not write %s, the record of the rules and routes that TPROXY creates."), a) end
    a = line:match("^TPROXY waits for the LAN interfaces: (.+)$")
    if a then return string.format(_("TPROXY starts as soon as its LAN interfaces are there: %s."), a) end
    a = line:match("^TPROXY did not start: (.*)$")
    if a then return string.format(_("TPROXY did not start: %s"), a) end
    return require("tproxy_manager.resource_text").parts(line, _)
  end):gsub("\n$", ""))
end

--------------------------------------------------------------------------
-- Candidate
--------------------------------------------------------------------------
-- spec: set = { option = value or false }, engine = id, list = { path, text }, rev,
-- resources = the settings of resource routing, base = the texts they were made from, when
-- somebody may have changed those since. What was made of the settings that work
-- follows the other ones, so a change of either makes it anew. Saved ones that do not work
-- yet are neither used nor touched by a trial of something else.
-- Builds the new files next to the old ones without touching either.
local function build(dir, spec)
  local config, why = look(M.CONFIG)
  if not config then return nil, "read", why end
  if not config.exists then return nil, "read", M.CONFIG .. " does not exist" end
  -- Changes staged by `uci set` would be read as a part of the settings and vanish on commit.
  if (fs.stat("/tmp/.uci/" .. PKG, "size") or 0) > 0 then return nil, "staged" end

  local conf = dir .. "/uci"
  if sys.call("mkdir -p -m 0700 " .. quote(conf .. "/.staged")) ~= 0 then return nil, "space" end
  local ok
  ok, why = write_durable(conf .. "/" .. PKG, config.data, config.mode)
  if not ok then return nil, "space", why end
  local cursor = require("uci").cursor(conf, conf .. "/.staged")
  local before = cursor:get_all(PKG, "main") or {}
  if not next(before) then cursor:set(PKG, "main", "main") end
  for k, v in pairs(spec.set or {}) do
    if v and v ~= "" then
      if not cursor:set(PKG, "main", k, v) then return nil, "stage", k end
    elseif before[k] ~= nil then cursor:delete(PKG, "main", k) end
  end
  if spec.set and spec.engine and not engines.save_legacy_to_profile(cursor, PKG, spec.engine) then return nil, "stage", "profile" end
  local after = cursor:get_all(PKG, "main") or {}
  local t = { files = {}, options = {}, config = conf }
  local function plain(v) if type(v) == "table" then return table.concat(v, " ") end return v end
  local names = {}
  for k in pairs(before) do names[k] = true end
  for k in pairs(after) do names[k] = true end
  for k in pairs(names) do
    if not k:match("^%.") and plain(before[k]) ~= plain(after[k]) then
      t.options[#t.options + 1] = { name = k, before = plain(before[k]), after = plain(after[k]) }
    end
  end
  table.sort(t.options, function(a, b) return a.name < b.name end)
  if #t.options > 0 and not cursor:commit(PKG) then return nil, "space" end
  local new = #t.options > 0 and look(conf .. "/" .. PKG) or config
  if not new or not new.exists then return nil, "space" end
  t.files[1] = { path = M.CONFIG, before = config, after = new.data }

  if spec.list then
    local old
    old, why = look(spec.list.path)
    if not old then return nil, "read", why end
    if not old.exists or old.data ~= spec.list.text then
      if not utils.ensure_dir(dirname(spec.list.path)) then return nil, "space", spec.list.path end
      t.files[2] = { path = spec.list.path, before = old, after = spec.list.text }
      t.list = 2
    end
  end

  local resources = require("tproxy_manager.resource_build")
  local saved_text
  if spec.resources then
    local saved, bad, text = resources.load()
    if bad then return nil, "resources", bad end
    if spec.resources.rev ~= saved.rev + 1 then return nil, "changed" end
    if spec.base and (spec.base.saved ~= text or spec.base.applied ~= fs.readfile(resources.DIR .. "/applied.json")) then return nil, "changed" end
    saved_text = text
  end
  local active, damaged = resources.applied()
  if spec.trial and not spec.resources and damaged then return nil, "resources", { { damaged } } end
  if spec.resources or spec.trial and active then
    local made, wrong = resources.generate(spec.resources or active.config, function(k) return after[k] end, spec.list)
    if not made then return nil, "resources", wrong end
    t.warnings = made.warnings
    if made.plan then t.active = tostring(made.numbers.gen) end
    for __, f in ipairs(made.files) do
      local old
      old, why = look(f.path)
      if not old then return nil, "read", why end
      if f.path == resources.CONFIG and spec.resources and old.data ~= saved_text then return nil, "changed" end
      if f.path == resources.CONFIG and not spec.resources then -- only its owner changes it
      elseif f.text and (not old.exists or old.data ~= f.text) or not f.text and old.exists then
        if not utils.ensure_dir(dirname(f.path)) then return nil, "space", f.path end
        t.files[#t.files + 1] = { path = f.path, before = old, after = f.text }
        t.resources = made.plan and "on" or "off"
        if f.path == resources.DIR .. "/prerouting.nft" then t.fragment = #t.files end
      end
    end
    -- Nothing of them changes: they are still a part of what must work, if they do now.
    if made.plan and not t.resources and resources.missing(t.active) == "" then t.resources = "keep" end
  end

  -- Room for the copies, twice, and for what is written around them.
  local need = 65536
  for __, f in ipairs(t.files) do need = need + 3 * (#(f.before.data or "") + #(f.after or "")) end
  for __, path in ipairs({ M.ROOT, dirname(t.files[#t.files].path) }) do
    local st = fs.statvfs(path)
    if st and st.bavail * (st.frsize or st.bsize) < need then return nil, "space", path end
  end
  for i, f in ipairs(t.files) do
    f.after_sum = f.after and md5(f.after)
    f.before_sum = f.before.exists and md5(f.before.data)
    if f.after and not f.after_sum or f.before.exists and not f.before_sum then return nil, "unreadable" end
    local copies = { after = f.after or nil, before = f.before.data, restore = f.before.data }
    for name, data in pairs(copies) do
      local path = dir .. "/" .. i .. "." .. name
      ok, why = write_durable(path, data)
      if not ok then return nil, "space", why end
      if utils.read_file_checked(path) ~= data then return nil, "space", path end
    end
  end
  return t
end

-- The settings as the form saw them. Options as text, the list by its file.
function M.rev(get, list_path)
  local h, names = 5381, {}
  for k in pairs(M.DEFAULTS) do names[#names + 1] = k end
  table.sort(names)
  for __, k in ipairs(names) do
    local text = k .. "=" .. tostring(get(k) or "") .. "\n"
    for i = 1, #text do h = (h * 33 + text:byte(i)) % 2147483648 end
  end
  local st = list_path and list_path ~= "" and fs.stat(list_path)
  return string.format("%08x.%s", h, st and table.concat({ st.ino, st.size, st.mtime, st.ctime }, ".") or "-")
end
local function disk_reader()
  local all = cursor_live():get_all(PKG, "main") or {}
  return function(k) return all[k] end
end

-- With the lock held: is the way free for a new change?
local function free()
  -- An incomplete way back is finished by rollback(), which also starts what waits for it.
  if read_stage() ~= "rollback_incomplete" then M.recover() end
  if M.active() then return nil, "active" end
  if others_busy() then return nil, "others" end
  if not private(M.ROOT) or not private(M.RAM) then return nil, "space", M.ROOT end
  if not clear_txn() then return nil, "space", M.ROOT end
  clear_ram()
  return true
end
local function publish(dir, t, stage)
  local ok, why = write_manifest(dir, t)
  ok = ok and write_durable(dir .. "/id", t.id .. "\n") and write_durable(dir .. "/boot", M.boot_id() .. "\n")
    and write_durable(dir .. "/stage", stage .. "\n")
  if not ok then return nil, "space", why end
  rmrf(dir .. "/uci")
  if not fs.rename(dir, txn()) then return nil, "space" end
  sync_path(M.ROOT)
  return true
end
local function begin(spec, stage, extra)
  local ok, code, why = free()
  if not ok then return nil, code, why end
  if spec.rev and spec.rev ~= M.rev(disk_reader(), spec.rev_list) then return nil, "changed" end
  if spec.list then
    local copy = ram("list")
    if not write_durable(copy, spec.list.text) then return nil, "space", M.RAM end
    local rc, out = script("check-list " .. M.LISTS[spec.list.key][1], { TPM_LIST_COPY = copy, TPM_LIST_PATH = spec.list.path })
    fs.remove(copy)
    if rc ~= 0 then return nil, "invalid", table.concat(errors_of(out), "\n") end
  end
  local dir = M.ROOT .. "/new"
  if sys.call("mkdir -m 0700 " .. quote(dir) .. " >/dev/null 2>&1") ~= 0 then return nil, "space", M.ROOT end
  local t
  t, code, why = build(dir, spec)
  if t then
    t.id, t.network = utils.random_hex(16), "none"
    if not t.id then t, code = nil, "space" end
  end
  if t and extra then
    ok, code, why = extra(t, dir)
    if not ok then t = nil end
  end
  if t then
    ok, code, why = publish(dir, t, stage)
    if not ok then t = nil end
  end
  if not t then rmrf(dir); clear_ram(); return nil, code, why end
  return t
end

--------------------------------------------------------------------------
-- Changing and restoring files
--------------------------------------------------------------------------
local function write_files(t)
  for i = #t.files, 1, -1 do
    local f = t.files[i]
    local now, why = look(f.path)
    if not now then return nil, why end
    local before = f.exists and utils.read_file_checked(txn(i .. ".before")) or nil
    if not same(now, { exists = f.exists, data = before }) then return nil, f.path .. " has changed meanwhile" end
    local after = f.after_sum ~= "-" and utils.read_file_checked(txn(i .. ".after"))
    if f.after_sum == "-" then
      if f.exists and (not fs.remove(f.path) or fs.lstat(f.path)) then return nil, f.path .. " could not be removed" end
      sync_path(dirname(f.path))
    elseif not after then return nil, "the prepared copy of " .. f.path .. " is missing"
    elseif f.after_sum ~= f.before_sum then
      -- Private from the start: a new list, or the mode the file had.
      local ok
      ok, why = put(txn(i .. ".after"), f.path, after, f.exists and f.mode or "600")
      if not ok then return nil, why end
    end
  end
  return true
end

-- Only the options of the trial, when something else has changed the file meanwhile.
local function restore_options(t)
  local cursor = cursor_live()
  for __, o in ipairs(t.options) do
    if o.before then cursor:set(PKG, "main", o.name, o.before) else cursor:delete(PKG, "main", o.name) end
  end
  local ok = cursor:commit(PKG)
  local all = cursor_live():get_all(PKG, "main") or {}
  for __, o in ipairs(t.options) do
    local v = all[o.name]
    if type(v) == "table" then v = table.concat(v, " ") end
    if v ~= o.before then ok = false end
  end
  return ok
end

-- Safe to repeat. Returns a list of errors and of notes for the user.
local function restore_files(t)
  local errors, notes = {}, {}
  for i, f in ipairs(t.files) do
    local now, why = look(f.path)
    local before = f.exists and utils.read_file_checked(txn(i .. ".before")) or nil
    local sum, now_sum = before and md5(before), now and now.exists and md5(now.data)
    if before and not sum or now and now.exists and not now_sum then
      errors[#errors + 1] = "the saved copy of " .. f.path .. " could not be checked"
    elseif f.exists and sum ~= f.before_sum then
      errors[#errors + 1] = "the saved copy of " .. f.path .. " is damaged"
    elseif not now then
      errors[#errors + 1] = why
    elseif now.exists == f.exists and now.data == before then
      if f.exists and now.mode ~= f.mode and not fs.chmod(f.path, f.mode) then errors[#errors + 1] = "the mode of " .. f.path .. " could not be restored" end
    else
      local foreign = now.exists and now_sum ~= f.after_sum
      if foreign and i == 1 then
        if not restore_options(t) then errors[#errors + 1] = "the previous settings could not be written to " .. f.path end
      else
        if foreign then
          -- Someone edited the list by hand during the trial: their text is kept beside it.
          if write_durable(f.path .. ".changed-during-trial", now.data) then
            notes[#notes + 1] = f.path .. ".changed-during-trial"
          end
        end
        local ok
        if f.exists then ok, why = put(txn(i .. ".restore"), f.path, before, f.mode)
        else ok, why = fs.remove(f.path) ~= nil and not fs.lstat(f.path), f.path .. " could not be removed"; sync_path(dirname(f.path)) end
        if not ok then errors[#errors + 1] = why end
      end
    end
  end
  return errors, notes
end

--------------------------------------------------------------------------
-- Save without applying
--------------------------------------------------------------------------
-- All of it or nothing: a failure in the middle puts the previous files back, and so does
-- recover() when this process does not live to do it.
local function candidate_env(t, dir)
  local env = { TPM_UCI_DIR = t.config }
  if t.list then env.TPM_LIST_PATH, env.TPM_LIST_COPY = t.files[t.list].path, dir .. "/" .. t.list .. ".after" end
  if t.fragment then env.TPM_RESOURCES = t.files[t.fragment].after and dir .. "/" .. t.fragment .. ".after" or "/dev/null" end
  return env
end
function M.save(spec)
  return with_lock(function()
    local t, code, why = begin(spec, "saving", function(t, dir)
      local rc, out = script("model " .. ram("candidate"), candidate_env(t, dir))
      if rc ~= 0 or not model_ok(ram("candidate")) then return nil, "space", M.RAM end
      -- Only what belongs to somebody else: an interface may appear later.
      rc, out = script("check-objects", { TPM_MODEL = ram("candidate") })
      if rc ~= 0 then return nil, "invalid", table.concat(errors_of(out), "\n") end
      return write_durable(ram("owner"), string.format("%s %s\n", utils.self_pid(), utils.proc_starttime(utils.self_pid()) or "")), "space", M.RAM
    end)
    if not t then return nil, code, why end
    local record, ok
    record, why, code = read_manifest()
    if not record and code == "unreadable" then clear_txn(); clear_ram(); return nil, code end -- nothing is written yet
    if record then ok, why = write_files(record) end
    -- With the record still there the files would be put back later.
    if ok and not clear_txn() then ok, why = nil, "cannot write to " .. M.ROOT end
    if ok then
      clear_ram()
      return { options = t.options, list = t.list and t.files[t.list].path }
    end
    local errors = record and restore_files(record) or {}
    if #errors > 0 or not record then
      keep_errors(table.concat(errors, "\n"))
      decide("rollback_incomplete", "save")
      return nil, "incomplete", why .. "\n" .. table.concat(errors, "\n")
    end
    clear_txn(); clear_ram()
    return nil, "write", why
  end)
end

--------------------------------------------------------------------------
-- Trial
--------------------------------------------------------------------------
-- What would change, for the page. Values of these options are not secret.
local function summary(t)
  local copy
  for i, f in ipairs(t.files) do
    if f.path == require("tproxy_manager.resource_build").CONFIG then copy = txn(i .. ".after") end
  end
  -- Saved before and still waiting: it goes into the rules together with the new.
  return { id = t.id, options = t.options, lists = { t.list and t.files[t.list].path }, network = t.network, resources = remakes(t) and t.resources or nil, copy = copy, warnings = t.warnings, pending = M.unapplied(disk_reader()) }
end

-- Saved on disk but not used by the running rules: names of options and lists. nil when
-- interception is off or its settings are not known.
function M.unapplied(get)
  local dir = applied_dir()
  if not model_ok(dir) then return nil end
  local p, r = model_params(dir), {}
  local function value(k) local v = get(k); if v == nil or v == false or v == "" then return M.DEFAULTS[k] end return tostring(v) end
  for k, name in pairs(MODEL_NAMES) do
    if value(k):gsub("%s+", " ") ~= (p[name] or ""):gsub("%s+", " ") then r[#r + 1] = k end
  end
  local common = value("tproxy_port")
  local tcp, udp = value("tproxy_port_tcp"), value("tproxy_port_udp")
  if (tcp ~= "" and tcp or common) ~= p.TPORT_TCP or (udp ~= "" and udp or common) ~= p.TPORT_UDP then r[#r + 1] = "tproxy_port" end
  for k, l in pairs(M.LISTS) do
    if utils.read_file(value(k)) ~= utils.read_file(dir .. "/" .. l[2]) then r[#r + 1] = k end
  end
  table.sort(r)
  return r
end

-- Ports that Xray opens for resource routing.
function M.own_port(port)
  local r = require("tproxy_manager.resource_build")
  return port >= r.PORT_FIRST and port <= r.PORT_LAST
end

-- Checks everything and stores the candidate. Neither the settings nor the rules change.
function M.prepare(spec)
  spec.trial = true
  return with_lock(function()
    local code
    local t, failed, why = begin(spec, "prepared", function(t, dir)
      local candidate, base = ram("candidate"), ram("base")
      local rc, out = script("model " .. candidate, candidate_env(t, dir))
      if rc ~= 0 or not model_ok(candidate) then return nil, "space", M.RAM end

      -- What works now, and whether it can be brought back.
      if network_on() then
        if not model_ok(applied_dir()) then return nil, "no_base" end
        if sys.call("cp -r " .. quote(applied_dir()) .. " " .. quote(base) .. " 2>/dev/null") ~= 0 or not model_ok(base) then return nil, "space", M.RAM end
        rc, out = script("verify", { TPM_MODEL = base })
        if rc ~= 0 then return nil, "base_broken", table.concat(errors_of(out), "\n") end
        t.network = "on"
        if #t.options == 0 and #t.files < 2 and #(M.unapplied(disk_reader()) or {}) == 0 then return nil, "nothing" end
      else
        t.network = "off"
        if fs.stat(M.STATE .. ".pending") then
          if not write_durable(ram("waiting"), utils.read_file(M.STATE .. ".pending")) then return nil, "space", M.RAM end
        end
      end

      rc, out = script("check", { TPM_MODEL = candidate })
      if rc ~= 0 then return nil, "invalid", table.concat(errors_of(out), "\n") end
      if t.resources == "on" and t.network == "off" then return nil, "resources", { { "tproxy_off" } } end
      local list = {}
      for line in (out .. "\n"):gmatch("needs ([^\n]+)\n") do list[#list + 1] = line end
      local state, missing
      -- The ports of an addition to the engine open when it is applied.
      local now = {}
      for __, n in ipairs(needs_of(table.concat(list, "\n"))) do
        if not remakes(t) or not M.own_port(n.port) then now[#now + 1] = n end
      end
      state, code, missing = engine_check(now, false, 2)
      if not state then return nil, code, missing end
      if not write_durable(ram("needs"), table.concat(list, "\n") .. "\n") or not write_durable(ram("engine"), state .. "\n") then return nil, "space", M.RAM end
      return true
    end)
    if not t then return nil, failed, why end
    return summary(t)
  end)
end

-- What waits for "Start the trial", or nil and why it cannot be shown.
function M.prepared()
  if read_stage() ~= "prepared" or trim(utils.read_file(txn("boot"))) ~= M.boot_id() then return nil, "gone" end
  local t, __, code = read_manifest()
  if not t then return nil, code end
  return summary(t)
end
function M.cancel(id)
  return with_lock(function()
    if read_stage() ~= "prepared" or trim(utils.read_file(txn("id"))) ~= id then return nil, "gone" end
    clear_txn(); clear_ram()
    return true
  end)
end

local function runner_alive()
  local pid, started = utils.read_file(ram("runner")):match("^(%d+) (%d+)")
  return pid and utils.proc_starttime(pid) == started and pid or nil
end

-- A temporary service: procd restarts the executor if it dies, and forgets it at the end.
function M.launch()
  local call = string.format([[{"name":"%s","instances":{"run":{"command":["%s","run"],"respawn":["3600","1","0"]}}}]], M.SERVICE, M.RUNNER)
  return sys.call("ubus call service set " .. quote(call) .. " >/dev/null 2>&1") == 0
end
function M.retire()
  sys.call("ubus call service delete " .. quote(string.format([[{"name":"%s"}]], M.SERVICE)) .. " >/dev/null 2>&1")
end

function M.registered()
  return sys.exec("ubus call service list " .. quote(string.format([[{"name":"%s"}]], M.SERVICE)) .. " 2>/dev/null"):find(M.SERVICE, 1, true) ~= nil
end

-- Called with the lock held. The executor of the previous trial may still be on its way
-- out: the new one is started only after that one and its service are gone, or its last
-- step, the removal of the service, would take the new one along.
local function launch_and_wait()
  local till = M.uptime() + M.ACCEPT_WAIT
  M.retire()
  local lock, free = nixio.open(ram("run.lock"), nixio.open_flags("rdwr", "creat"), "600"), nil
  if not lock then return nil end
  repeat
    free = lock:lock("tlock") and not M.registered()
    if not free then nixio.nanosleep(0, 100000000) end
  until free or M.uptime() > till
  lock:close()
  if not free then return nil end
  fs.remove(ram("runner"))
  if not M.launch() then return nil end
  repeat
    if runner_alive() then return true end
    nixio.nanosleep(0, 100000000)
  until M.uptime() > till
  return nil
end

-- Hands the trial over to the executor. Nothing is changed before it has answered.
function M.start(id)
  return with_lock(function()
    if read_stage() ~= "prepared" or trim(utils.read_file(txn("id"))) ~= id or trim(utils.read_file(txn("boot"))) ~= M.boot_id() then
      return nil, M.active() and "active" or "gone"
    end
    -- A double click: the first one has already handed it over.
    if trim(utils.read_file(ram("go"))) == id and runner_alive() then return true end
    if others_busy() then return nil, "others" end
    local t, why, code = read_manifest()
    if not t and code == "unreadable" then return nil, code end
    if not t then clear_txn(); return nil, "gone", why end
    for i, f in ipairs(t.files) do
      local now = look(f.path)
      if not now or not same(now, { exists = f.exists, data = f.exists and utils.read_file_checked(txn(i .. ".before")) or nil }) then
        clear_txn(); clear_ram()
        return nil, "changed"
      end
    end
    -- The rules may have been changed since: by a restart, or by a stop.
    if (t.network == "on") ~= network_on() or
      (t.network == "on" and utils.read_file(applied_dir() .. "/params") ~= utils.read_file(ram("base/params"))) then
      clear_txn(); clear_ram()
      return nil, "changed"
    end
    -- For the way back if the copy on the flash cannot be read then.
    local ok
    ok, why = write_durable(ram("manifest"), utils.read_file(txn("manifest")))
    if not ok then return nil, "space", why end
    if not launch_and_wait() then
      M.retire()
      return nil, "executor"
    end
    ok, why = write_durable(ram("go"), id .. "\n")
    if not ok then M.retire(); return nil, "space", why end
    return true
  end)
end

-- What of resource routing should work in this trial and does not, or should be gone and is
-- not: "" when everything is as it has to be. A trial that has nothing to do with it is not
-- asked.
local function resources_gone(t)
  if t.resources == "off" then return (require("tproxy_manager.resource_build").left(disk_reader())) end
  if t.resources ~= "on" and t.resources ~= "keep" then return "" end
  return require("tproxy_manager.resource_build").missing(t.active or true)
end

-- One outcome: confirm and the way back both decide under the lock, by the same clock. The
-- way back does not wait for a lock that hangs, so its decision is looked for again right
-- before the record is written, and after it.
function M.confirm(id)
  return with_lock(function()
    local stage = read_stage()
    if stage ~= "pending" or trim(utils.read_file(txn("id"))) ~= id then
      local last = M.last()
      if last and last.id == id and last.outcome == "confirmed" then return true end
      return nil, "gone"
    end
    local deadline = tonumber(utils.read_file(ram("deadline"))) or 0
    if trim(utils.read_file(txn("boot"))) ~= M.boot_id() or M.uptime() >= deadline then
      return nil, "expired"
    end
    local t, why, code = read_manifest()
    if not t then return nil, code, why end
    -- What is confirmed is what is on disk.
    local all = cursor_live():get_all(PKG, "main") or {}
    for __, o in ipairs(t.options) do
      local v = all[o.name]
      if type(v) == "table" then v = table.concat(v, " ") end
      if v ~= o.after then return nil, "changed", o.name end
    end
    for i = 2, #t.files do
      local now = look(t.files[i].path)
      local sum = now and now.exists and md5(now.data)
      if now and now.exists and not sum then return nil, "unreadable" end
      if not now or (sum or "-") ~= t.files[i].after_sum then return nil, "changed", t.files[i].path end
    end
    -- And what is known not to work is not confirmed. The executor will undo it.
    local state, missing
    state, code, missing = engine_check(needs(), trim(utils.read_file(ram("checks"))) == "engine ok", 1)
    if not state then return nil, code, missing end
    -- Whatever the engine does, resource routing has parts of its own. The trial goes on: they
    -- may come back in time.
    local gone = resources_gone(t)
    if gone ~= "" then return nil, t.resources == "off" and "resources_left" or "resources_lost", gone end
    local ok
    ok, why = set_stage("confirmed", nil, function() return not decision() and M.uptime() < deadline end)
    if decision() or M.uptime() >= deadline and not ok then return nil, "expired" end
    if not ok then return nil, "not_recorded", why end
    write_last(id, "confirmed")
    return true
  end)
end

-- By the user: now, or once more after an incomplete one. Needs no free flash.
function M.rollback(id)
  return with_lock(function()
    local stage, reason = read_stage()
    if id and trim(utils.read_file(txn("id"))) ~= id or stage == "rolled_back" then
      local last = M.last()
      if last and last.id == (id or last.id) and last.outcome == "rolled_back" then return true end
      return nil, "gone"
    end
    if stage ~= "pending" and stage ~= "rollback_incomplete" and stage ~= "rolling_back" then return nil, stage == "applying" and "applying" or "gone" end
    if stage ~= "rolling_back" then
      local ok, why = decide("rolling_back", stage == "pending" and "user" or reason == "service" and reason or "retry")
      if not ok then return nil, "space", why end
    end
    -- After an incomplete rollback the executor has nothing left to wait for and exits.
    if (stage == "rollback_incomplete" or not runner_alive()) and not launch_and_wait() then return nil, "executor" end
    return true
  end)
end

-- Gives up the way back: the files stay as they are now.
function M.discard(id)
  return with_lock(function()
    if M.active() ~= "rollback_incomplete" then return nil, "gone" end
    if id and trim(utils.read_file(txn("id"))) ~= id then return nil, "gone" end
    M.retire()
    log("the copies of an incomplete rollback are given up by the user")
    if not clear_txn() then return nil, "space", M.ROOT end
    clear_ram()
    return true
  end)
end

function M.status()
  local stage, reason = read_stage()
  local r = { stage = M.active() or (stage == "prepared" and "prepared") or "idle", reason = reason }
  if r.stage ~= "idle" then
    r.id = trim(utils.read_file(txn("id")))
    r.errors = kept_errors()
    if r.stage == "pending" then
      r.left = math.max(0, math.ceil((tonumber(utils.read_file(ram("deadline"))) or 0) - M.uptime()))
      r.checks = trim(utils.read_file(ram("checks")))
    end
  else
    r.last = M.last()
  end
  return r
end

--------------------------------------------------------------------------
-- The executor
--------------------------------------------------------------------------
-- Every change is made by a child in its own process group. When its time is over the
-- whole group is killed first, so nothing of it can write after the way back has begun.
local function limited(command, seconds)
  local pid = nixio.fork()
  if pid == 0 then
    nixio.setsid()
    nixio.exec("/bin/sh", "-c", command)
    os.exit(127)
  end
  if not pid then return nil end
  write_durable(ram("step"), pid .. " " .. (utils.proc_starttime(pid) or "") .. "\n")
  local till, code = M.uptime() + seconds, nil
  while true do
    local done, how, status = nixio.waitpid(pid, "nohang")
    if done == pid then code = how == "exited" and status or 255; break end
    if M.uptime() >= till then
      nixio.kill(-pid, 9)
      nixio.waitpid(pid)
      code = nil
      break
    end
    nixio.nanosleep(0, 100000000)
  end
  -- Also what outlived the leader of the group.
  nixio.kill(-pid, 9)
  fs.remove(ram("step"))
  return code
end

-- The step of an executor that was killed goes on without it, holding its locks.
local function stop_orphan()
  local pid, started = utils.read_file(ram("step")):match("^(%d+) (%S+)")
  if pid and utils.proc_starttime(pid) == started then
    log("a step left by a killed executor is stopped")
    nixio.kill(-tonumber(pid), 9)
  end
  fs.remove(ram("step"))
end

local function result(ok, code, detail)
  write_durable(ram("result"), (ok and "ok" or "failed") .. " " .. (code or "") .. "\n" .. (detail or "") .. "\n")
  return ok and 0 or 1
end

-- Child: files, rules, checks.
function M.step_apply()
  local t, why, code = read_manifest()
  if not t then return result(false, code, why) end
  local ok
  ok, why = write_files(t)
  if not ok then return result(false, "write", why) end
  -- What the new rules send traffic to comes before them, and goes after them.
  local resources = t.resources and require("tproxy_manager.resource_build")
  if t.resources == "on" then
    local now = resources.applied()
    if not now then return result(false, "resources", "the record of what is applied cannot be read") end
    if now.numbers.reused and not resources.forget(now.numbers) then return result(false, "resources", "connections of earlier settings are still open") end
    ok, why = resources.activate(disk_reader())
    if not ok then return result(false, "resources", why) end
  end
  local state, missing = "off", nil
  -- Only switching resource routing off, with TPROXY stopped: that starts nothing.
  if not (t.resources == "off" and t.network == "off" and #t.options == 0 and not t.list) then
    local rc, out = script("start", { TPM_MODEL = ram("candidate"), TPM_TXN = t.id })
    write_durable(ram("output"), out .. "\n")
    if rc ~= 0 then return result(false, rc == 2 and "state" or "start", table.concat(errors_of(out), "\n")) end
    rc, out = script("verify", { TPM_MODEL = ram("candidate"), TPM_TXN = t.id })
    if rc ~= 0 then return result(false, "verify", table.concat(errors_of(out), "\n")) end
    state, code, missing = engine_check(needs(), trim(utils.read_file(ram("engine"))) == "ok", 2)
    if not state then return result(false, code, missing) end
  else write_durable(ram("needs"), "") end
  if t.resources == "off" then
    -- Xray may still work with the addition that has just been removed.
    local had = false
    for __, f in ipairs(t.files) do had = had or f.path == resources.overlay_path(disk_reader()) and f.exists end
    ok, why = resources.activate(disk_reader(), had)
    if not ok then return result(false, "resources", why) end
  end
  local gone = resources_gone(t)
  if gone ~= "" then return result(false, "resources", gone) end
  write_durable(ram("checks"), "engine " .. state .. "\n")
  return result(true)
end

-- The previous rules, from RAM: neither the files nor the flash are needed for it.
-- Notes are what the user should know though the way back has worked.
local function restore_network(t, errors, notes)
  local base, rc, out = ram("base"), nil, nil
  local function failed() for __, e in ipairs(errors_of(out)) do errors[#errors + 1] = e end end
  if t.network == "off" then
    script("stop", { TPM_TXN = t.id })
    rc, out = script("verify", {})
    if rc ~= 0 then failed()
    elseif fs.stat(ram("waiting")) then write_durable(M.STATE .. ".pending", utils.read_file(ram("waiting"))) end
    return
  end
  if not model_ok(base) then errors[#errors + 1] = "the settings of the previous rules are gone from memory"; return end
  -- Refused before the rules were replaced: they are still the previous ones, and
  -- whatever stopped the new ones would stop a rebuild too.
  local env = { TPM_MODEL = base, TPM_TXN = t.id, TPM_RESTORE = "1" }
  if same_model(applied_dir(), base) and script("verify", env) == 0 then return end
  rc, out = script("start", env)
  if rc ~= 0 and rc ~= 2 then failed() end
  for line in out:gmatch("warning: ([^\n]*restor[^\n]*)") do notes[#notes + 1] = line end
  rc, out = script("verify", env)
  if rc ~= 0 then failed() end
end

-- Since the router has started, TPROXY was refused: the settings were not back. Now they are,
-- and nothing else would start it before the next restart, with the traffic going past the
-- proxy. As in the start of the system it may wait for an interface.
function M.autostart() return engines.autostart_on("/etc/init.d/tproxy-manager") end
local function start_refused(t, errors, notes)
  if not M.autostart() then return end
  local works = { TPM_MODEL = applied_dir() }
  if network_on() and script("verify", works) == 0 then return end
  local rc, out = script("start", { TPM_TXN = t.id, TPM_WAIT = "1" })
  if rc ~= 0 and fs.stat(M.STATE .. ".pending") then
    notes[#notes + 1] = "TPROXY waits for the LAN interfaces: " .. (disk_reader()("ifaces") or M.DEFAULTS.ifaces)
    return
  end
  if rc == 0 or rc == 2 then rc, out = script("verify", works) end
  if rc ~= 0 then for __, e in ipairs(errors_of(out)) do errors[#errors + 1] = "TPROXY did not start: " .. e end end
end

-- Child: previous rules, previous files, checks. Safe to repeat. The network goes first:
-- nothing that is wrong with the files or with the flash may keep the trial working.
function M.step_rollback()
  local errors, notes = {}, {}
  local t, why, code = record()
  if not t then return result(false, code, why) end
  if code == "damaged" then errors[1] = why end
  if trim(utils.read_file(txn("boot"))) == M.boot_id() and t.network ~= "none" then restore_network(t, errors, notes) end
  local __, reason = read_stage()
  set_stage("rolling_back", reason)
  local restarted = trim(utils.read_file(txn("boot"))) ~= M.boot_id()
  local routing = remakes(t) and require("tproxy_manager.resource_build")
  local function addition() return routing and utils.read_file_checked(routing.overlay_path(disk_reader())) or nil end
  local was = addition()
  local had = was ~= nil
  local failed, kept = restore_files(t)
  for __, e in ipairs(failed) do errors[#errors + 1] = e end
  for __, n in ipairs(kept) do notes[#notes + 1] = n end
  -- The files are back: what is wrong now is only the service, see rollback_incomplete.
  local back = restarted and #errors == 0
  code = back and "service" or "errors"
  if routing then
    local ok
    -- After a reboot Xray has started with the addition that recover() had put back.
    if restarted and routing.applied() and addition() == was then ok, why = routing.start_again()
    else ok, why = routing.activate(disk_reader(), had, true) end
    if not ok then errors[#errors + 1] = why end
  end
  -- With "service" it was not refused, and the start of the system may still be on its way to it.
  if back and reason ~= "service" then
    local before = #errors
    start_refused(t, errors, notes)
    if #errors > before then code = "errors" end
  end
  if #errors > 0 then return result(false, code, table.concat(errors, "\n")) end
  return result(true, nil, table.concat(notes, "\n"))
end

local function read_result()
  local head, detail = utils.read_file(ram("result")):match("^([^\n]*)\n(.*)$")
  local state, code = (head or ""):match("^(%S+) ?(%S*)")
  return state == "ok", code or "", trim(detail or "")
end

local function do_apply(id)
  fs.remove(ram("result"))
  local recorded, why = with_lock(function()
    if read_stage() ~= "prepared" or trim(utils.read_file(txn("id"))) ~= id then return nil, "gone" end
    local ok = set_stage("applying")
    if ok then fs.remove(ram("go")) end
    return ok, "record"
  end)
  if not recorded then
    -- Without a record on disk a reboot would not undo it, so nothing is begun.
    if why == "record" then write_last(id, "rolled_back", "record"); decide("rolled_back", "record") end
    return
  end
  if not wait_others(M.OTHERS_WAIT) then decide("rolling_back", "others"); return end
  local t = record()
  local code = limited(quote(M.RUNNER) .. " step-apply", (not t or remakes(t)) and M.CORE_LIMIT or M.APPLY_LIMIT)
  local ok, detail
  ok, why, detail = read_result()
  if code == 0 and ok then
    with_lock(function()
      if write_durable(ram("deadline"), string.format("%.2f\n", M.uptime() + M.WINDOW)) and set_stage("pending") then return true end
      return decide("rolling_back", "record")
    end)
  else
    if code == nil then why, detail = "timeout_apply", "" elseif why == "" then why = "crash" end
    keep_errors(detail)
    decide("rolling_back", why)
  end
end

-- The way back from a trial that works. The holder of the lock may hang on the flash: it is
-- neither waited for nor killed, after this decision it cannot confirm.
local function give_up(reason, detail)
  local function now()
    if read_stage() == "pending" then
      if detail then keep_errors(detail) end
      decide("rolling_back", reason)
    end
    return true
  end
  if not with_lock(now, 2) then
    log("the lock is held for too long, going on without it")
    now()
  end
end

local function do_wait()
  local deadline = tonumber(utils.read_file(ram("deadline"))) or 0
  -- An engine that worked with these rules must go on doing so.
  local list = needs()
  local watched = trim(utils.read_file(ram("checks"))) == "engine ok" and #list > 0
  local held, lost, ask = nil, nil, 0
  -- Resource routing is watched on its own: also when nothing is known of the engine. What the
  -- trial is about has to be known for that, so a record that cannot be read ends it as well.
  local t, gone_since
  while read_stage() == "pending" do
    local now = M.uptime()
    if now >= deadline then give_up("timeout")
    elseif now >= ask then
      ask = now + 1
      if watched and not still_held(held) then
        local state, code, missing = engine_check(list, true)
        if state then held, lost = code, nil
        else
          held, lost = nil, lost or now
          if now - lost >= M.LOST_LIMIT then give_up(code, missing) end
        end
      end
      local why, code
      if not t then t, why, code = record() end
      -- procd brings a handler back within a second, the process that watches them within two,
      -- and that one has to read the rules first.
      local gone = t and resources_gone(t) or not t and why or ""
      if gone == "" then gone_since = nil
      else
        gone_since = gone_since or now
        if now - gone_since >= (gone:match("^watch") and M.WATCH_LIMIT or M.LOST_LIMIT) then give_up(t and "resources" or code, gone) end
      end
    end
    if read_stage() == "pending" then nixio.nanosleep(0, math.max(100000000, math.min(500000000, math.floor((deadline - M.uptime()) * 1e9)))) end
  end
end

local function do_rollback()
  local id = trim(utils.read_file(txn("id")))
  local __, reason = read_stage()
  local first = kept_errors()
  local code, ok, why, detail
  -- Until now the Watchdog could go on, see settings_trial_active() there.
  if reason == "service" then wait_others(M.OTHERS_WAIT) end
  local t = record()
  local limit = (not t or remakes(t)) and M.CORE_LIMIT or M.ROLLBACK_LIMIT
  for try = 1, M.ROLLBACK_TRIES do
    if try > 1 then nixio.nanosleep(1) end
    fs.remove(ram("result"))
    code = limited(quote(M.RUNNER) .. " step-rollback", limit)
    ok, why, detail = read_result()
    if code == 0 and ok then break end
    ok = false
  end
  -- "service" says what is left to do, not why the trial is over.
  if reason == "service" then reason = "boot" end
  if ok then
    local notes = {}
    if first ~= "" and reason ~= "retry" then notes[1] = first end
    if detail ~= "" then notes[#notes + 1] = detail end
    -- In this order: who sees that the trial is over must also find how it ended.
    write_last(id, "rolled_back", reason, notes)
    decide("rolled_back", reason)
  else
    if code ~= nil and why == "service" then reason = why end
    keep_errors(code == nil and "the time for the rollback is over" or detail)
    decide("rollback_incomplete", reason)
    set_stage("rollback_incomplete", reason)
  end
end

-- Under the lock, so that a trial starting now either comes first and stops this executor
-- itself, or finds nothing of it.
local function leave()
  while not with_lock(function()
    -- procd answers the removal with a signal, which must not leave the lock behind.
    nixio.signal(15, "ign")
    local stage = read_stage()
    if stage == "confirmed" or stage == "rolled_back" then clear_txn(); clear_ram() end
    M.retire()
    return true
  end) do nixio.nanosleep(2) end
  return 0
end

-- Runs until the trial has an outcome. Started again after a crash it goes by the record:
-- what was being applied is undone, the time to confirm is not extended.
function M.run()
  if not private(M.ROOT) or not private(M.RAM) then return 1 end
  local lock = nixio.open(ram("run.lock"), nixio.open_flags("rdwr", "creat"), "600")
  if not lock or not lock:lock("tlock") then return 1 end
  local pid = utils.self_pid()
  write_durable(ram("runner"), pid .. " " .. (utils.proc_starttime(pid) or "") .. "\n")
  stop_orphan()
  if read_stage() == "prepared" then
    local till = M.uptime() + M.ACCEPT_WAIT + 5
    local id = trim(utils.read_file(txn("id")))
    while trim(utils.read_file(ram("go"))) ~= id do
      if M.uptime() > till or read_stage() ~= "prepared" then return leave() end
      nixio.nanosleep(0, 100000000)
    end
    do_apply(id)
  end
  while true do
    local stage = read_stage()
    if stage == "pending" then do_wait()
    elseif stage == "rolling_back" then do_rollback()
    elseif stage == "applying" then decide("rolling_back", "crash")
    else break end
  end
  return leave()
end

--------------------------------------------------------------------------
-- After a reboot or a crash
--------------------------------------------------------------------------
-- A record of an earlier boot, or a save whose process is gone: the files are put back
-- before anything reads them. A trial of this boot belongs to its executor.
function M.recover()
  if not fs.stat(txn()) then
    if fs.stat(M.ROOT .. "/new") or fs.stat(M.ROOT .. "/old") then rmrf(M.ROOT .. "/new"); rmrf(M.ROOT .. "/old") end
    return true
  end
  if not private(M.ROOT) or not private(M.RAM) then return nil end
  local stage = read_stage()
  local old = trim(utils.read_file(txn("boot"))) ~= M.boot_id()
  if stage == "saving" and not old then
    local pid, started = utils.read_file(ram("owner")):match("^(%d+) (%S*)")
    if pid and utils.proc_starttime(pid) == started then return nil end
    old = true
  end
  if not old then
    -- Finished, but nobody was left to clean up.
    if (stage == "confirmed" or stage == "rolled_back") and not runner_alive() then clear_txn(); clear_ram() end
    return true
  end
  if stage == "prepared" or stage == "confirmed" or stage == "rolled_back" then clear_txn(); return true end
  -- Repeated by the user in this boot: that is being done, and tells how it ended.
  if stage == "rolling_back" and runner_alive() then return nil end
  local t, why = read_manifest()
  local errors, notes = { why }, {}
  if t then errors, notes = restore_files(t) end
  local kind = "boot"
  if #errors == 0 and remakes(t) then
    local ok, unstarted, __, soon = require("tproxy_manager.resource_build").start_again(true)
    if not ok then errors[1], kind = unstarted, "service" end
    -- The start of the router does not wait for a process that needs a moment, and nothing is
    -- over without it: the executor waits, and says how it ended.
    if soon and decide("rolling_back", kind) then
      if launch_and_wait() then
        log("the settings are back after an interrupted change, waiting for resource routing")
        return nil
      end
      M.retire()
    end
  end
  if #errors > 0 then
    keep_errors(table.concat(errors, "\n"))
    decide("rollback_incomplete", kind)
    set_stage("rollback_incomplete", kind)
    log("could not restore the settings after an interrupted change: " .. table.concat(errors, "; "))
    return nil
  end
  if stage ~= "saving" then write_last(t.id, "rolled_back", "boot", notes) end
  log("an unfinished change (" .. tostring(stage) .. ") was undone")
  if not clear_txn() then decide("rolled_back", "boot") end
  clear_ram()
  return true
end
function M.recover_locked() return with_lock(function() return M.recover() end) end

return M
