-- Gives an outbound of a running Xray another content.
--
-- The API has no call for that: "xray api rmo" removes the outbound, "xray api ado" adds
-- the new one. In between nobody has the tag, and Xray refuses every new connection routed
-- to it. So both commands are started first, and both reach Xray through a relay here. It
-- passes on everything except the call itself. When both calls are here in full, Xray gets
-- the removal and the adding right behind it: in between no process starts and nothing is
-- read or prepared. No file is created or written either.
--
-- The answer to the removal is not waited for: since 26.12.22 it comes after all connections
-- of the old outbound are closed. The adding may then overtake the removal and is refused,
-- as the tag is taken, which changes nothing. So it is sent up to TRIES times on spare
-- connections, and for the last time, after the answer, by the command itself. With a tag
-- that nobody has, an adding that overtakes would succeed and then be removed: there it is
-- sent after the answer only.

local nixio = require "nixio"
require "nixio.util"

local M = {}

local IN = nixio.poll_flags("in")
local TIMEOUT = 10             -- seconds, for the commands to get ready and for the answers
local TRIES = 3
local PREFACE = 24             -- bytes a client of HTTP/2 sends before its first frame
local DATA, HEADERS = 0, 1     -- kinds of frames
local started = 0

local function uptime() return nixio.sysinfo().uptime end

-- Calls see(kind, flags, place) for every whole frame from `at` on and returns the place of
-- the first one that is not whole yet.
local function frames(text, at, see)
  while #text >= at + 8 do
    local a, b, c, kind, flags = text:byte(at, at + 4)
    local after = at + 9 + a * 65536 + b * 256 + c
    if #text < after - 1 then break end
    see(kind, flags, at)
    at = after
  end
  return at
end

-- Starts "xray api <name> ..." with the relay as its server.
local function start(name, argument)
  started = started + 1
  local address = "tproxy-manager-hot-" .. nixio.getpid() .. "-" .. started
  local listener = nixio.socket("unix", "stream")
  if not listener or not listener:bind("\0" .. address) or not listener:listen(1) then return nil end
  local pid = nixio.fork()
  if pid == 0 then
    local null = nixio.open("/dev/null", "r")
    if null then nixio.dup(null, nixio.stdin) end
    nixio.dup(nixio.stderr, nixio.stdout)
    nixio.execp("xray", "api", name, "--server=unix-abstract:" .. address, "-t", tostring(TIMEOUT), argument)
    os.exit(127)
  end
  if not pid then listener:close(); return nil end
  return { pid = pid, listener = listener, asked = "", place = PREFACE + 1, passed = 0, said = "", heard = 1 }
end

-- The exit code once the command has ended; false when a signal ended it.
local function code(command, wait)
  if command.code == nil then
    local pid, how, value
    if wait then pid, how, value = nixio.waitpid(command.pid) else pid, how, value = nixio.waitpid(command.pid, "nohang") end
    -- false: it still runs; nil: there is nobody to wait for.
    if pid == nil then command.code = false elseif pid then command.code = how == "exited" and value end
  end
  return command.code
end

local function receive(from)
  local got = from:recv(65536)
  return got and #got > 0 and got or nil
end

-- Until it is let through, the first HEADERS frame waits here with all that follows it.
local function pass_on(command)
  local last = command.let and #command.asked or (command.call or command.place) - 1
  if last <= command.passed then return end
  if not command.server:sendall(command.asked:sub(command.passed + 1, last)) then command.over = true end
  command.passed = last
end

local function from_command(command)
  local got = receive(command.client)
  if not got then command.over = true; return end
  command.asked = command.asked .. got
  command.place = frames(command.asked, command.place, function(kind, flags, place)
    if kind == HEADERS and not command.call then command.call = place end
    if command.call and kind <= HEADERS and flags % 2 == 1 then command.whole = true end
  end)
  pass_on(command)
end

local function from_xray(command)
  local got = receive(command.server)
  if not got then command.over = true; return end
  command.said = command.said .. got
  command.heard = frames(command.said, command.heard, function(kind)
    if kind == HEADERS or kind == DATA then command.answered = true end
  end)
  if not command.client:sendall(got) then command.over = true end
end

local function connect(command, api)
  command.client = command.listener:accept()
  command.server = nixio.socket("unix", "stream")
  if not command.client or not command.server or not command.server:connect(api) then command.over = true end
end

-- Waits until one of the commands or Xray says something and passes it on.
local function turn(commands, api, ms)
  local fds, todo = {}, {}
  local function add(fd, act, command) fds[#fds + 1] = { fd = fd, events = IN }; todo[#todo + 1] = { act, command } end
  for _, command in ipairs(commands) do
    if command.over then -- nothing more to hear
    elseif not command.client then add(command.listener, connect, command)
    else add(command.server, from_xray, command); add(command.client, from_command, command) end
  end
  if #fds == 0 or (nixio.poll(fds, ms) or 0) <= 0 then return end
  for i, fd in ipairs(fds) do
    local act, command = todo[i][1], todo[i][2]
    if (fd.revents or 0) ~= 0 and not command.over then act(command, api) end
  end
end

local function let_through(command) command.let = true; pass_on(command) end

-- A connection on which the call of the command, held back here, can be made once more.
local function spare_of(command, api)
  local server = nixio.socket("unix", "stream")
  if not server or not server:connect(api) then return nil end
  if not server:sendall(command.asked:sub(1, command.call - 1)) then server:close(); return nil end
  return { server = server, call = command.asked:sub(command.call) }
end

-- Whether Xray does what the call says; nil when it does not answer. A refusal is an answer
-- without data.
local function made(spare, till)
  local said, heard, answer = "", 1, nil
  if not spare.server:sendall(spare.call) then return nil end
  while answer == nil and uptime() <= till do
    if (nixio.poll({ { fd = spare.server, events = IN } }, 1000) or 0) > 0 then
      local got = receive(spare.server)
      if not got then return nil end
      said = said .. got
      heard = frames(said, heard, function(kind, flags)
        if answer ~= nil then return end
        if kind == DATA then answer = true elseif kind == HEADERS and flags % 2 == 1 then answer = false end
      end)
    end
  end
  return answer
end

local function finish(command)
  for _, name in ipairs({ "client", "server", "listener" }) do if command[name] then command[name]:close() end end
  -- Its connection is closed: it ends by itself, but nobody waits for one that does not.
  local till = uptime() + 3
  while code(command) == nil and uptime() <= till do nixio.nanosleep(0, 5000000) end
  if code(command) == nil then nixio.kill(command.pid, 9); code(command, true) end
end

-- `listen` is the address of the API, "@name"; `file` holds the new outbound; `taken`: Xray is
-- known to have an outbound with the tag. Returns whether it has the new one now, and whether
-- it was asked for anything at all: if not, the outbound is what it was.
function M.replace(listen, tag, file, taken)
  local api = "\0" .. listen:sub(2)
  local removal = start("rmo", tag)
  local adding = removal and start("ado", file)
  if not adding then
    if removal then finish(removal) end
    return false, false
  end
  local both = { removal, adding }

  local till = uptime() + TIMEOUT
  local function hopeless(command) return command.over or (not command.whole and code(command) ~= nil) end
  while not (removal.whole and adding.whole) and not hopeless(removal) and not hopeless(adding) and uptime() <= till do
    turn(both, api, 50)
  end
  local ready = removal.whole and adding.whole and not removal.over and not adding.over or false
  local done = false
  if ready then
    local spares = {}
    for i = 1, taken and TRIES or 0 do spares[i] = spare_of(adding, api) end
    till = uptime() + TIMEOUT
    let_through(removal)
    for i = 1, TRIES do
      local answer = spares[i] and made(spares[i], till)
      if answer then done = true end
      if answer ~= false then break end
    end
    for i = 1, TRIES do if spares[i] then spares[i].server:close() end end
    -- What the removal answers does not matter: while the tag is taken, the adding fails.
    while not removal.over and (done or not removal.answered) and uptime() <= till do turn({ removal }, api, 1000) end
    if done then
      nixio.kill(adding.pid, 9) -- it would complain that its call was not made
    else
      let_through(adding)
      while not (removal.over and adding.over) and uptime() <= till do turn(both, api, 1000) end
    end
  end
  finish(removal); finish(adding)
  return done or ready and adding.code == 0, ready
end

return M
