-- DPI diagnostics: the parts that need structured data. watchdog/dpi_run.sh does the
-- rest. Nothing here touches the network, and no function returns link credentials.

local jsonc = require "luci.jsonc"
local shape = require "tproxy_manager.xray_outbound"

local M = {}

local function read_file(path)
  local fh = io.open(path, "rb")
  local text = fh and fh:read("*a") or ""
  if fh then fh:close() end
  return text
end

local function has_bit(value, bit) return math.floor(value / bit) % 2 == 1 end


--------------------------------------------------------------------------
-- The outbound under test
--------------------------------------------------------------------------

local NOT_A_PROXY = { freedom = true, blackhole = true, dns = true, loopback = true }

local function filled(value)
  return value ~= nil and value ~= false and value ~= "" and value ~= 0
    and not (type(value) == "table" and next(value) == nil)
end

-- The endpoint of the outbound, or nil when it has several or none.
local function endpoint(outbound)
  local s = outbound.settings
  if type(s) ~= "table" then return nil end
  if outbound.protocol == "vless" then
    if type(s.vnext) == "table"
      and (s.vnext[2] or type(s.vnext[1]) ~= "table" or (s.vnext[1].users or {})[2]) then return nil end
    return shape.endpoint(s)
  end
  if type(s.servers) == "table" then return not s.servers[2] and s.servers[1] or nil end
  return s
end

-- Decides by the generated outbound, not by the link. Returns the outbound and
-- { host, port, security }, or nil and the reason.
function M.inspect(rendered)
  local list = type(rendered) == "table" and (type(rendered.outbounds) == "table" and rendered.outbounds
    or rendered.protocol and { rendered } or rendered) or {}
  local outbound
  for _, item in ipairs(list) do
    if type(item) == "table" and not NOT_A_PROXY[item.protocol] then
      if outbound then return nil, "template_ambiguous" end
      outbound = item
    end
  end
  -- The working configuration sends traffic to the first outbound.
  if not outbound or list[1] ~= outbound then return nil, "template_ambiguous" end
  if outbound.protocol ~= "vless" and outbound.protocol ~= "trojan" then return nil, "protocol" end

  local stream = type(outbound.streamSettings) == "table" and outbound.streamSettings or {}
  local network = tostring(stream.method or stream.network or "tcp"):lower()
  if network ~= "tcp" and network ~= "raw" and network ~= "" then return nil, "transport" end
  for _, key in ipairs({ "tcpSettings", "rawSettings" }) do
    local header = type(stream[key]) == "table" and stream[key].header
    local kind = type(header) == "table" and header.type
    if filled(kind) and kind ~= "none" then return nil, "transport" end
  end
  if filled(stream.finalmask) then return nil, "transport" end
  local security = tostring(stream.security or "none"):lower()
  if security ~= "tls" and not (security == "reality" and outbound.protocol == "vless") then
    return nil, "security"
  end

  -- The connection of a chained outbound is opened by another one, and with these
  -- socket options it takes a route, a protocol or a mark of its own.
  if type(outbound.proxySettings) == "table" and filled(outbound.proxySettings.tag) then return nil, "chained" end
  if filled(outbound.sendThrough) then return nil, "sockopt" end
  local sockopt = type(stream.sockopt) == "table" and stream.sockopt or {}
  if filled(sockopt.dialerProxy) then return nil, "chained" end
  if filled(sockopt.mark) then return nil, "mark_in_use" end
  for _, key in ipairs({ "interface", "tcpFastOpen", "tcpMptcp", "customSockopt" }) do
    if filled(sockopt[key]) then return nil, "sockopt" end
  end
  if filled(sockopt.tproxy) and sockopt.tproxy ~= "off" then return nil, "sockopt" end

  local server = endpoint(outbound)
  local host = server and tostring(server.address or "") or ""
  local port = server and tonumber(server.port)
  if not port or port < 1 or port > 65535 or port % 1 ~= 0 then return nil, "template_ambiguous" end
  host = host:match("^%[(.*)%]$") or host
  if host:find(":", 1, true) then return nil, "ipv6_server" end
  if not host:match("^[%w%.%-_]+$") then return nil, "server_address" end
  return outbound, { host = host, port = port, security = security }
end

-- The whole test configuration: one local SOCKS, one outbound, no "direct" to fall
-- back to. Differs from the working outbound in the mark, in the pinned IPv4 address
-- (the server name and SNI stay) and in the absence of mux.
function M.build(outbound, info, opts)
  outbound.tag = "dpi-test"
  outbound.mux = nil
  local stream = outbound.streamSettings
  if type(stream.sockopt) ~= "table" then stream.sockopt = {} end
  stream.sockopt.mark = opts.mark
  local dns
  if info.host ~= opts.ip then
    stream.sockopt.domainStrategy = "ForceIPv4"
    stream.sockopt.happyEyeballs = nil
    dns = { hosts = { [info.host] = opts.ip } }
  end
  return {
    log = { loglevel = "info", access = "none" },
    dns = dns,
    inbounds = { {
      tag = "dpi-in", listen = "127.0.0.1", port = opts.port, protocol = "socks",
      settings = { auth = "noauth", udp = false },
    } },
    outbounds = { outbound },
  }
end

--------------------------------------------------------------------------
-- Free marks and a free queue
--------------------------------------------------------------------------

local MARK_BITS = {
  0x08000000, 0x04000000, 0x02000000, 0x01000000, 0x00800000, 0x00400000,
  0x00200000, 0x00100000, 0x00080000, 0x00040000, 0x10000000, 0x20000000,
}
local QUEUE_FIRST, QUEUE_LAST = 61000, 61063

-- Whether "443", "{ 80, 443 }" or "1000-2000" has the port; nil when unknown.
local function port_in(text, port)
  local set = text:match("^{(.-)}") or text:match("^([%d%-]+)")
  if not set then return nil end
  for item in set:gmatch("[^,%s]+") do
    local from, to = item:match("^(%d+)%-?(%d*)$")
    if not from then return nil end
    if port >= tonumber(from) and port <= (tonumber(to) or tonumber(from)) then return true end
  end
  return false
end

-- True when a rule that sends packets to a queue certainly leaves IPv4 TCP packets to
-- and from the port of the server alone. Conditions of the calling chains are not
-- looked at, so a doubt counts as "may take them".
local function spares(line, port)
  if line:find("udp [ds]port") or line:find("l4proto udp") or line:find("icmp") or line:find("nfproto ipv6")
    or line:find("ip6 ") then return true end
  if line:find("mark & 0x%x+ != 0x0+%f[%X]") then return true end -- a mark ours does not have
  for _, field in ipairs({ "tcp dport ", "th dport ", "tcp sport ", "th sport " }) do
    local _, stop = line:find(field, 1, true)
    if stop and port_in(line:sub(stop + 1), port) == false then return true end
  end
  return false
end

-- Looks for three mark bits and a queue nobody uses. ruleset: `nft list ruleset`, and
-- iptables-save where legacy tables exist; rules: `ip rule` of both families; queues:
-- /proc/net/netfilter/nfnetlink_queue. Returns { m, g, h, queue } or nil and a reason.
function M.network(ruleset, rules, queues, port, reserved)
  local used, queue_used = {}, {}
  local function use(value)
    if value then used[#used + 1] = value end
  end
  for value in tostring(reserved or ""):gmatch("%S+") do use(tonumber(value)) end
  for line in rules:gmatch("[^\n]+") do
    local mark, mask = line:match("fwmark (%w+)/?(%w*)")
    if mark then
      use(tonumber(mark))
      -- Without a mask the whole mark is compared: only that very value matches.
      use(tonumber(mask))
    end
  end
  for raw in ruleset:gmatch("[^\n]+") do
    local line = raw:gsub('"[^"]*"', '""')
    if line:find("mark", 1, true) then
      -- A rule for unmarked packets would treat the test client differently.
      if line:find("meta mark 0x0+%f[%X]") or line:find("meta mark != 0x0+%f[%X]") then return nil, "mark_conflict" end
      for value in line:gmatch("0x%x+") do use(tonumber(value)) end
    end
    if raw:find('xt %w+ "[%u]*MARK"') or raw:find('xt match "c?o?n?n?mark"') then return nil, "mark_conflict" end
    if raw:find("NFQUEUE", 1, true) then return nil, "foreign_queue" end
    local to = line:match("%f[%w]queue .-to ([%d%-]+)") or line:match("%f[%w]queue num ([%d%-]+)")
    if to or line:find("%f[%w]queue flags") or line:find("%f[%w]queue to") then
      if not spares(line, port) then return nil, "foreign_queue" end
      local from, last = tostring(to):match("^(%d+)%-?(%d*)$")
      for n = tonumber(from) or QUEUE_FIRST, from and (tonumber(last) or tonumber(from)) or QUEUE_LAST do
        queue_used[n] = true
      end
    end
  end
  local free = {}
  for _, bit in ipairs(MARK_BITS) do
    local taken = false
    for _, value in ipairs(used) do taken = taken or has_bit(value, bit) end
    if not taken and #free < 3 then free[#free + 1] = bit end
  end
  if #free < 3 then return nil, "mark_conflict" end
  for line in queues:gmatch("[^\n]+") do queue_used[tonumber(line:match("^%s*(%d+)")) or -1] = true end
  for n = QUEUE_FIRST, QUEUE_LAST do
    if not queue_used[n] then return { m = free[1], g = free[2], h = free[3], queue = n } end
  end
  return nil, "queue_busy"
end

-- What a check after an attempt has to find again: nobody took our marks or our
-- traffic meanwhile. own: name of our table, already removed or left out.
function M.network_same(ruleset, rules, queues, port, reserved, marks)
  local now, why = M.network(ruleset, rules, queues, port, reserved)
  if not now then return false, why end
  return now.m == marks.m and now.g == marks.g and now.h == marks.h, "mark_conflict"
end

--------------------------------------------------------------------------
-- Our nft table
--------------------------------------------------------------------------

-- o: table, ip, port, m, g, h, queue (nil without the handler). Only packets with our
-- mark are looked at, only connections opened after the table was loaded are queued,
-- and "bypass" lets them pass when nobody listens to the queue.
function M.ruleset(o)
  local all = o.m + o.g + o.h
  local to = string.format("ip daddr %s tcp dport %d", o.ip, o.port)
  local out = { "table inet " .. o.table .. " {" }
  for _, name in ipairs({ "opened", "sent", "handled" }) do
    out[#out + 1] = "  set " .. name .. " { type inet_service; size 512; flags dynamic; }"
  end
  out[#out + 1] = "  set seen { type ipv4_addr . inet_service . ipv4_addr . ifname; size 64; flags dynamic; }"
  out[#out + 1] = "  counter stray { }"
  out[#out + 1] = "  counter queued { }"
  out[#out + 1] = "  chain post {"
  -- After NAT, so that segments made by the handler carry the final addresses.
  out[#out + 1] = "    type filter hook postrouting priority 101; policy accept;"
  out[#out + 1] = string.format("    meta mark & %d == %d %s add @handled { tcp sport }", all, o.g + o.h, to)
  out[#out + 1] = string.format("    meta mark & %d != %d accept", all, o.m)
  out[#out + 1] = "    meta nfproto ipv6 counter name stray drop"
  out[#out + 1] = "    meta l4proto != tcp counter name stray drop"
  -- Only opening packets count: closed connections of an earlier test may still be
  -- repeating their last ones.
  out[#out + 1] = "    tcp flags & (syn | ack) == syn add @seen { ip daddr . tcp dport . ip saddr . oifname }"
  out[#out + 1] = "    tcp flags & (syn | ack) == syn " .. to .. " add @opened { tcp sport }"
  out[#out + 1] = "    " .. to .. " ip length > 120 add @sent { tcp sport }"
  if o.queue then
    out[#out + 1] = "    " .. to .. " tcp sport @opened counter name queued queue num " .. o.queue .. " bypass"
  end
  out[#out + 1] = "  }"
  out[#out + 1] = "}"
  return table.concat(out, "\n") .. "\n"
end

local function set_elements(text, name)
  local body = text:match("set " .. name .. " {.-\n\t}") or ""
  local out = {}
  for item in (body:match("elements = {(.-)}") or ""):gmatch("[^,]+") do
    out[#out + 1] = item:gsub("^%s+", ""):gsub("%s+$", "")
  end
  return out
end

-- Reads `nft list table` after an attempt: how many connections were opened, how many
-- of them sent a TLS hello, whether the profile handled every one of those, and where
-- they went ("ip.port.source.interface", "none" or "many").
function M.observe(text)
  local opened, handled = {}, {}
  local count, sent, hits = 0, 0, 0
  for _, port in ipairs(set_elements(text, "opened")) do opened[port] = true; count = count + 1 end
  for _, port in ipairs(set_elements(text, "handled")) do handled[port] = true end
  for _, port in ipairs(set_elements(text, "sent")) do
    -- Late retransmissions of the previous attempt are not in "opened".
    if opened[port] then
      sent = sent + 1
      if handled[port] then hits = hits + 1 end
    end
  end
  local seen = set_elements(text, "seen")
  local stray = tonumber(text:match("counter stray {%s*packets (%d+)")) or 0
  return {
    opened = count, sent = sent, hits = hits, stray = stray,
    path = #seen == 0 and "none" or #seen > 1 and "many" or (seen[1]:gsub(" %. ", "/"):gsub('"', "")),
    hit = sent > 0 and hits == sent,
  }
end

--------------------------------------------------------------------------
-- What the test Xray said
--------------------------------------------------------------------------

-- Only messages with one meaning; everything else is "unknown". A reset or a timeout
-- is never called blocking.
function M.classify(log)
  if log:find("received real certificate", 1, true) or log:find("x509: ", 1, true) then return "server_identity" end
  if log:find("network is unreachable", 1, true) then return "wan_down" end
  if log:find("connect: connection refused", 1, true) then return "refused" end
  return "unknown"
end

--------------------------------------------------------------------------
-- Command line of dpi_run.sh
--------------------------------------------------------------------------

local function write_private(path, text)
  local fh = io.open(path, "w")
  local ok = fh and fh:write(text)
  if fh then ok = fh:close() and ok end
  if ok then return 0 end
  return 1, "no_space"
end

local COMMANDS = {}

-- inspect <rendered> -> "host port security"
function COMMANDS.inspect(path)
  local outbound, info = M.inspect(jsonc.parse(read_file(path)))
  if not outbound then return 3, info end
  return 0, info.host .. " " .. info.port .. " " .. info.security
end

-- resolve <host> -> the lowest IPv4 address, so that every attempt uses the same one
function COMMANDS.resolve(host)
  if host:match("^%d+%.%d+%.%d+%.%d+$") then return 0, host end
  local best, best_key
  for _, item in ipairs(require("nixio").getaddrinfo(host, "inet") or {}) do
    local key = item.address and item.address:gsub("%d+", function(n) return string.format("%03d", n) end)
    if key and (not best or key < best_key) then best, best_key = item.address, key end
  end
  if not best then return 1, "server_dns" end
  return 0, best
end

-- network <ruleset> <rules> <queues> <port> <reserved marks> [m g h] -> "m g h queue"
function COMMANDS.network(ruleset, rules, queues, port, reserved, m, g, h)
  ruleset, rules, queues, port = read_file(ruleset), read_file(rules), read_file(queues), tonumber(port)
  if m then
    local same, why = M.network_same(ruleset, rules, queues, port, reserved,
      { m = tonumber(m), g = tonumber(g), h = tonumber(h) })
    return same and 0 or 1, same and "" or why
  end
  local found, why = M.network(ruleset, rules, queues, port, reserved)
  if not found then return 1, why end
  return 0, found.m .. " " .. found.g .. " " .. found.h .. " " .. found.queue
end

-- build <rendered> <config> <socks port> <mark> <ip>
function COMMANDS.build(path, target, port, mark, ip)
  local outbound, info = M.inspect(jsonc.parse(read_file(path)))
  if not outbound then return 3, info end
  local config = M.build(outbound, info, { port = tonumber(port), mark = tonumber(mark), ip = ip })
  return write_private(target, jsonc.stringify(config, true))
end

-- ruleset <file> <table> <ip> <port> <m> <g> <h> [queue]
function COMMANDS.ruleset(target, name, ip, port, m, g, h, queue)
  return write_private(target, M.ruleset({
    table = name, ip = ip, port = tonumber(port), m = tonumber(m), g = tonumber(g), h = tonumber(h),
    queue = tonumber(queue or ""),
  }))
end

-- observe <listing> <xray log> -> "opened sent hit stray path event"
function COMMANDS.observe(listing, log)
  local o = M.observe(read_file(listing))
  return 0, table.concat({ o.opened, o.sent, o.hit and 1 or 0, o.stray, o.path, M.classify(read_file(log)) }, " ")
end

function M.main(args)
  local command = COMMANDS[args[1] or ""]
  if not command then return 2 end
  local rc, text = command(unpack(args, 2))
  if text and text ~= "" then print(text) end
  return rc
end

return M
