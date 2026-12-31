-- How much traffic went which way. Plain Lua without a system around it: the process of
-- resource routing feeds it, the tests do the same with a clock of their own.
--
-- What is counted: bytes of the IP packets between a client and the router, headers
-- included, both directions, as the kernel counts a connection. One connection is counted
-- once, on the side of the client: what the engine then sends, and its tunnel, is another
-- plane and never added. Kept in memory only, at most a day, with a bounded number of rows.
--
-- The way is a fact: the mark of the connection when the router decided, the record of the
-- engine when it did. The rule is what the settings say about the same connection.

local M = {}

M.WAYS = { "direct", "zapret", "proxy", "engine_direct", "block", "outside", "unknown", "tunnel" }
M.ROWS = 200          -- in one interval; the rest is added up in one row for each way
M.FLOWS = 20000
M.STEP, M.HOUR, M.DAY = 300, 3600, 86400
M.GONE = 30
M.WAIT = 15           -- for the record of the engine
M.EVENTS, M.EVENT_LIFE = 8192, 60   -- records that no connection was found for yet
M.OTHER = "*"
M.ADVICE_BYTES, M.ADVICE_SESSIONS = 50 * 1024 * 1024, 3

-- "ipv4 2 tcp 6 89 TIME_WAIT src=.. dst=.. sport=.. dport=.. packets=.. bytes=.. src=.."
-- Returns the original direction, bytes of both, or nil for what is not TCP or UDP.
function M.connection(line)
  local proto = line:match("^%S+%s+%d+ (%a+)")
  if proto ~= "tcp" and proto ~= "udp" then return nil end
  local src, dst, sport, dport, at = line:match(" src=(%S+) dst=(%S+) sport=(%d+) dport=(%d+)()")
  if not src then return nil end
  local up = line:match("^ packets=%d+ bytes=(%d+)", at)
  local down = line:match(" src=%S+ dst=%S+ sport=%d+ dport=%d+ packets=%d+ bytes=(%d+)", at)
  return { proto = proto, src = src, dst = dst, sport = sport, dport = dport, up = tonumber(up), down = tonumber(down),
    mark = tonumber(line:match(" mark=(%d+)")) or 0 }
end

-- A connection that is followed, a list and not named fields: there may be thousands.
local ID, KEY, AT, PROTO, SRC, DST, MARK, UP, DOWN, LAST_UP, LAST_DOWN, SESSIONS, ROW, GONE, FLAGS = 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
local BEFORE, COUNTED, UNSURE = 1, 2, 4
local function is(f, flag) return f[FLAGS] % (flag * 2) >= flag end
local function flag(f, which, on) if is(f, which) ~= on then f[FLAGS] = f[FLAGS] + (on and which or -which) end end

-- o.client(address): is it a client whose traffic is counted. o.meaning(mark): the way a
-- mark of the router names, and the number of the profile. o.rule(flow, name): the rule of
-- the settings for it, an id or nil. o.canonical(address): one spelling of an address.
-- o.tunnel(connection): is it one of the engine to its server; those are added up apart.
-- o.now: seconds of a clock that only goes forward. o.flows: how many connections are
-- followed at once, those that ended a moment ago included.
function M.new(o)
  local self = { since = o.now, short = {}, long = {}, flows = {}, held = 0, ports = {}, names = {}, queue = {}, head = 1, tail = 0, first = true }
  local canonical = o.canonical or function(a) return a end
  local limit = o.flows or M.FLOWS
  -- Many connections have the same row.
  local rows = setmetatable({}, { __mode = "v" })
  local function row(way, rule, name, client)
    local key = way .. "\0" .. rule .. "\0" .. name .. "\0" .. client
    local r = rows[key]
    if not r then r = { way = way, rule = rule, name = name, client = client, key = key }; rows[key] = r end
    return r
  end

  local function add(ring, index, key, row, up, down, sessions)
    local bucket = ring[index]
    if not bucket then bucket = { rows = {}, count = 0 }; ring[index] = bucket end
    local r = bucket.rows[key]
    if not r and bucket.count >= M.ROWS then
      key = "\1" .. row.way
      row, r = { way = row.way, rule = "", name = M.OTHER, client = M.OTHER }, bucket.rows[key]
    end
    if not r then
      r = { way = row.way, rule = row.rule, name = row.name, client = row.client, up = 0, down = 0, sessions = 0 }
      bucket.rows[key], bucket.count = r, bucket.count + 1
    end
    r.up, r.down, r.sessions = r.up + up, r.down + down, r.sessions + sessions
  end

  local function settle(f, now)
    if f[UP] == 0 and f[DOWN] == 0 and f[SESSIONS] == 0 then return end
    local r = f[ROW]
    add(self.short, math.floor(now / M.STEP), r.key, r, f[UP], f[DOWN], f[SESSIONS])
    add(self.long, math.floor(now / M.HOUR), r.key, r, f[UP], f[DOWN], f[SESSIONS])
    f[UP], f[DOWN], f[SESSIONS] = 0, 0, 0
  end

  local function decide(f, now)
    local way, name = o.meaning(f[MARK]), f[DST]
    local engine = way == "engine"
    local ev = engine and self.ports[f[KEY]] == f[ID] and self.names[f[KEY]] or nil
    if ev then
      way = ev.way
      if ev.name ~= "" then name = ev.name end
      self.names[f[KEY]] = nil
    elseif engine then
      if now - f[AT] < M.WAIT then return end
      way, name = "unknown", ""
      flag(f, UNSURE, true)
    end
    local rule = not is(f, UNSURE) and way ~= "outside" and o.rule({ src = f[SRC], dst = f[DST], proto = f[PROTO] }, ev and ev.name ~= "" and ev.name or nil) or ""
    f[ROW] = row(way, rule, name, f[SRC])
  end

  -- A record of the engine: src, sport, proto, name, way.
  function self.event(e, now)
    local key = e.proto .. "|" .. canonical(e.src) .. "|" .. e.sport
    -- The record names no address that can be relied on: it is about the latest connection.
    local f = self.flows[self.ports[key]]
    if f and is(f, UNSURE) then flag(f, UNSURE, false); f[ROW] = false end
    if f and f[ROW] and e.name ~= "" and f[ROW].name == f[DST] and o.meaning(f[MARK]) == "engine" then f[ROW] = false end
    local record = { name = e.name:sub(1, 253), way = e.way, at = now, key = key }
    self.names[key] = record
    if f and not f[ROW] then decide(f, now) end
    if self.names[key] ~= record then return end
    self.tail = self.tail + 1
    self.queue[self.tail] = record
    self.tidy(now)
  end

  -- Forgets records that were not needed, by the clock and not by the connections: these may
  -- not be there to read. The oldest go when there are too many.
  function self.tidy(now)
    while self.head <= self.tail do
      local record = self.queue[self.head]
      local many = self.tail - self.head >= (o.events or M.EVENTS)
      if not many and now - record.at <= M.EVENT_LIFE then break end
      if self.names[record.key] == record then
        self.names[record.key] = nil
        if many and now - record.at <= M.EVENT_LIFE then self.full = true end
      end
      self.queue[self.head], self.head = nil, self.head + 1
    end
  end

  -- The connections cannot be read: what is known of them stays as it is, and it is said.
  function self.blind(now) self.blind_at = self.blind_at or now end

  -- The text of /proc/net/nf_conntrack, or a function that gives its lines. failed():
  -- whether they ended before the end.
  function self.connections(text, now, failed)
    local seen, full = {}, false
    for line in type(text) == "string" and text:gmatch("[^\n]+") or text do
      local c = M.connection(line)
      local tunnel = c and c.up and o.tunnel and o.tunnel(c)
      if c and c.up and c.down and (tunnel or o.client(c.src, c.dst)) then
        c.src, c.dst = canonical(c.src), canonical(c.dst)
        local key = c.proto .. "|" .. c.src .. "|" .. c.sport
        local id = key .. "|" .. c.dst .. "|" .. c.dport
        local f = self.flows[id]
        if f and (c.up < f[LAST_UP] or c.down < f[LAST_DOWN]) then
          -- The same port again: another connection.
          if f[ROW] then settle(f, now) end
          f, self.flows[id], self.held = nil, nil, self.held - 1
        end
        if not f and self.held >= limit then full = true
        else
          if not f then
            f = { id, key, now, c.proto, c.src, c.dst, c.mark, 0, 0, 0, 0, 0, false, false, 0 }
            -- What was there before the counting began is not of this window.
            if self.first then f[LAST_UP], f[LAST_DOWN], f[FLAGS] = c.up, c.down, BEFORE end
            self.flows[id], self.held = f, self.held + 1
            -- An earlier one of the same port still has the time to end.
            if not is(f, BEFORE) then self.ports[key] = id end
          end
          if f[MARK] ~= c.mark and not tunnel then f[MARK] = c.mark; if o.meaning(c.mark) ~= "engine" then f[ROW] = false end end
          f[UP], f[DOWN] = f[UP] + c.up - f[LAST_UP], f[DOWN] + c.down - f[LAST_DOWN]
          f[LAST_UP], f[LAST_DOWN] = c.up, c.down
          if c.down > 0 and not is(f, COUNTED) and not is(f, BEFORE) then flag(f, COUNTED, true); f[SESSIONS] = 1 end
          seen[id], f[GONE] = true, false
          if tunnel then f[ROW] = f[ROW] or row("tunnel", "", "", "") end
          if not f[ROW] then decide(f, now) end
          if f[ROW] then settle(f, now) end
        end
      end
    end
    self.full = self.full or full
    if failed and failed() then return self.blind(now) end
    self.blind_at = nil
    for id, f in pairs(self.flows) do
      if not seen[id] then
        if not f[ROW] then f[AT] = now - M.WAIT; decide(f, now) end
        settle(f, now)
        f[GONE] = f[GONE] or now
        -- The kernel may leave out a living connection while others come and go.
        if now - f[GONE] >= M.GONE then
          self.flows[id], self.held = nil, self.held - 1
          if self.ports[f[KEY]] == id then self.ports[f[KEY]] = nil end
        end
      end
    end
    self.tidy(now)
    for i in pairs(self.short) do if i <= math.floor(now / M.STEP) - M.HOUR / M.STEP then self.short[i] = nil end end
    for i in pairs(self.long) do if i <= math.floor(now / M.HOUR) - M.DAY / M.HOUR then self.long[i] = nil end end
    self.first = false
    self.at = now
  end

  local function window(ring, length, now)
    local by, rows = {}, {}
    for _, bucket in pairs(ring) do
      for key, r in pairs(bucket.rows) do
        local sum = by[key]
        if not sum then
          sum = { way = r.way, rule = r.rule, name = r.name, client = r.client, up = 0, down = 0, sessions = 0 }
          by[key], rows[#rows + 1] = sum, sum
        end
        sum.up, sum.down, sum.sessions = sum.up + r.up, sum.down + r.down, sum.sessions + r.sessions
      end
    end
    table.sort(rows, function(a, b)
      local x, y = a.up + a.down, b.up + b.down
      if x ~= y then return x > y end
      for _, k in ipairs({ "name", "client", "way", "rule" }) do if a[k] ~= b[k] then return a[k] < b[k] end end
      return false
    end)
    local total = {}
    for _, way in ipairs(M.WAYS) do total[way] = { up = 0, down = 0, sessions = 0 } end
    for _, r in ipairs(rows) do for _, k in ipairs({ "up", "down", "sessions" }) do total[r.way][k] = total[r.way][k] + r[k] end end
    for i = #rows, 1, -1 do if rows[i].way == "tunnel" then table.remove(rows, i) end end
    -- Whether the counting has lasted as long as the window.
    return { rows = rows, total = total, whole = now - self.since >= length }
  end
  function self.report(now)
    local open = 0
    for _, f in pairs(self.flows) do if not f[GONE] then open = open + 1 end end
    return { seconds = now - self.since, open = open, lost = self.full or false, blind = self.blind_at and now - self.blind_at or nil,
      hour = window(self.short, M.HOUR, now), day = window(self.long, M.DAY, now) }
  end
  function self.clear(now)
    self.short, self.long, self.since, self.full = {}, {}, now, nil
    for _, f in pairs(self.flows) do f[UP], f[DOWN], f[SESSIONS] = 0, 0, 0; flag(f, BEFORE, true) end
  end
  return self
end

-- Resources whose traffic goes through the proxy although nothing says it must. rows: of a
-- window. o.rules: rules by id. o.hidden: names the user does not want to see. o.address:
-- tells addresses from names. The order: by volume, then by name.
function M.advice(rows, o)
  local by, out = {}, {}
  for _, r in ipairs(rows) do
    local rule = r.rule ~= "" and o.rules[r.rule]
    if r.way == "proxy" and r.name ~= "" and r.name ~= M.OTHER and not o.address(r.name) then
      local one = by[r.name] or { name = r.name, bytes = 0, sessions = 0, clients = 0, rules = {} }
      by[r.name] = one
      one.bytes, one.sessions, one.clients = one.bytes + r.up + r.down, one.sessions + r.sessions, one.clients + 1
      if rule then one.rules[r.rule] = true; if rule.mode == "proxy" then one.strict = true end end
    end
  end
  for name, one in pairs(by) do
    if not one.strict and not o.hidden[name] and one.bytes >= M.ADVICE_BYTES and one.sessions >= M.ADVICE_SESSIONS then out[#out + 1] = one end
  end
  table.sort(out, function(a, b) if a.bytes ~= b.bytes then return a.bytes > b.bytes end return a.name < b.name end)
  return out
end

return M
