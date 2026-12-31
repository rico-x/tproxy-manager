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
  0x00200000, 0x00100000, 0x00080000, 0x00040000, 0x10000000,
}
-- zapret2 leaves packets with this mark alone. Its other mark, 0x20000000, switches
-- connection tracking off and is not in the list above.
local ZAPRET_MARK = 0x40000000
local QUEUE_FIRST, QUEUE_LAST = 61000, 61063
M.MARK_BITS, M.ZAPRET_MARK = MARK_BITS, ZAPRET_MARK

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
-- and from the ports of the servers alone. Conditions of the calling chains are not
-- looked at, so a doubt counts as "may take them".
local function spares(line, ports)
  if line:find("udp [ds]port") or line:find("l4proto udp") or line:find("icmp") or line:find("nfproto ipv6")
    or line:find("ip6 ") then return true end
  -- Marks ours do not have.
  if line:find("mark & 0x%x+ != 0x0+%f[%X]") or line:find("mark & 0x%x+ == 0x0*[1-9a-f]") then return true end
  for _, field in ipairs({ "tcp dport ", "th dport ", "tcp sport ", "th sport " }) do
    local _, stop = line:find(field, 1, true)
    local outside = stop and #ports > 0
    for _, port in ipairs(outside and ports or {}) do
      outside = outside and port_in(line:sub(stop + 1), port) == false
    end
    if outside then return true end
  end
  return false
end

-- The values of a rule whose bits it looks at or changes. "mark set mark & X | Y" leaves
-- the bits of X as they are, so those it clears count.
function M.marks_in(line)
  local out = {}
  local kept = line:match("mark set %a+ mark & (0x%x+)")
  for value in line:gmatch("0x%x+") do
    if value == kept then out[#out + 1] = 0xffffffff - tonumber(value); kept = nil else out[#out + 1] = tonumber(value) end
  end
  return out
end

-- Looks for three mark bits and a queue nobody uses. ruleset: `nft list ruleset`, and
-- iptables-save where legacy tables exist; rules: `ip rule` of both families; queues:
-- /proc/net/netfilter/nfnetlink_queue. port: of the server, or a list. Returns
-- { m, g, h, queue, aside } or nil and a reason. aside: bits that keep a handler such as
-- zapret2 away from packets that have them. last: takes the last free ones, so that a
-- working strategy and a test do not reach for the same.
function M.network(ruleset, rules, queues, port, reserved, last)
  local used, queue_used, aside, routed = {}, {}, ZAPRET_MARK, 0
  local ports = type(port) == "table" and port or { port }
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
      if has_bit(tonumber(mask) or tonumber(mark) or 0, ZAPRET_MARK) then routed = ZAPRET_MARK end
    end
  end
  for raw in ruleset:gmatch("[^\n]+") do
    local line = raw:gsub('"[^"]*"', '""')
    if line:find("mark", 1, true) then
      -- A rule for unmarked packets would treat the test client differently.
      if line:find("meta mark 0x0+%f[%X]") or line:find("meta mark != 0x0+%f[%X]") then return nil, "mark_conflict" end
      for _, value in ipairs(M.marks_in(line)) do use(value) end
    end
    if raw:find('xt %w+ "[%u]*MARK"') or raw:find('xt match "c?o?n?n?mark"') then return nil, "mark_conflict" end
    if raw:find("NFQUEUE", 1, true) then return nil, "foreign_queue" end
    local to = line:match("%f[%w]queue .-to ([%d%-]+)") or line:match("%f[%w]queue num ([%d%-]+)")
    if to or line:find("%f[%w]queue flags") or line:find("%f[%w]queue to") then
      if not spares(line, ports) then
        -- Only packets without this bit are taken.
        local bit = tonumber(line:match("mark & (0x%x+) == 0x0+%f[%X]") or "")
        if bit ~= ZAPRET_MARK or routed ~= 0 then return nil, "foreign_queue" end
      end
      local from, last = tostring(to):match("^(%d+)%-?(%d*)$")
      for n = tonumber(from) or QUEUE_FIRST, from and (tonumber(last) or tonumber(from)) or QUEUE_LAST do
        queue_used[n] = true
      end
    end
  end
  if routed ~= 0 then aside = 0 end
  local free = {}
  for i = 1, #MARK_BITS do
    local bit, taken = MARK_BITS[last and #MARK_BITS + 1 - i or i], false
    for _, value in ipairs(used) do taken = taken or has_bit(value, bit) end
    if not taken and #free < 3 then free[#free + 1] = bit end
  end
  if #free < 3 then return nil, "mark_conflict" end
  for line in queues:gmatch("[^\n]+") do queue_used[tonumber(line:match("^%s*(%d+)")) or -1] = true end
  for n = last and QUEUE_LAST or QUEUE_FIRST, last and QUEUE_FIRST or QUEUE_LAST, last and -1 or 1 do
    if not queue_used[n] then return { m = free[1], g = free[2], h = free[3], queue = n, aside = aside } end
  end
  return nil, "queue_busy"
end

-- What a check after an attempt has to find again: nobody took our marks or our
-- traffic meanwhile. own: name of our table, already removed or left out.
function M.network_same(ruleset, rules, queues, port, reserved, marks)
  local now, why = M.network(ruleset, rules, queues, port, reserved)
  if not now then return false, why end
  return now.m == marks.m and now.g == marks.g and now.h == marks.h
    and (not marks.aside or now.aside == marks.aside), "mark_conflict"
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

-- The table of a strategy in use: packets with mark m go to the handler, those it sent
-- have mark g as well. The first packets of a connection are enough, as in zapret2. The
-- strategy is checked over IPv4 only, so IPv6 is refused and Xray takes the other address.
function M.lane(o)
  return string.format([[
table inet %s {
  chain out {
    type filter hook output priority 0; policy accept;
    meta nfproto ipv6 meta l4proto tcp meta mark & %d == %d reject with tcp reset
  }
  chain post {
    type filter hook postrouting priority 101; policy accept;
    meta nfproto ipv4 meta l4proto tcp meta mark & %d == %d ct original packets 1-20 counter queue num %d bypass
  }
}
]], o.table, o.m, o.m, o.m + o.g, o.m, o.queue)
end

-- Gives the proxy outbound a packet mark. Text is changed, not the parsed value: a trip
-- through the parser turns empty lists into objects. Returns nil and a reason when the
-- outbound is not one a strategy can work with.
function M.mark(text, mark)
  local ok, before = pcall(jsonc.parse, text)
  local outbound, why = M.inspect(ok and before or nil)
  if not outbound then return nil, why end
  local start = text:find('"streamSettings"%s*:%s*{')
  if not start then return nil, "template_ambiguous" end
  local stream = outbound.streamSettings
  local sockopt = type(stream.sockopt) == "table"
  local _, brace = text:find((sockopt and '"sockopt"' or '"streamSettings"') .. "%s*:%s*{", start)
  if not brace then return nil, "template_ambiguous" end
  local value = '"mark": ' .. string.format("%d", mark)
  if not sockopt then value = '"sockopt": {' .. value .. "}" end
  if not text:match("^%s*}", brace + 1) then value = value .. ", " end
  local changed = text:sub(1, brace) .. value .. text:sub(brace + 1)
  -- The mark has to be there, and nothing else may differ.
  local fine, after = pcall(jsonc.parse, changed)
  local list = fine and type(after) == "table" and (after.outbounds or after.protocol and { after } or after)
  local new = list and list[1] and list[1].streamSettings
  if type(new) ~= "table" or type(new.sockopt) ~= "table" or new.sockopt.mark ~= mark then return nil, "template_ambiguous" end
  return changed
end

-- Whether a mark can be one of ours, with the bit for zapret2 or without it.
local function possible(mark)
  for _, bit in ipairs(MARK_BITS) do
    if mark == bit or mark == ZAPRET_MARK + bit then return true end
  end
  return false
end

-- The mark of the working outbound of a configuration, nil without one.
local function mark_of(text)
  local ok, config = pcall(jsonc.parse, text)
  if ok and type(config) == "table" and config.outbounds == nil then config = { outbounds = config } end
  local outbound = ok and M.working(config)
  local stream = outbound and outbound.streamSettings
  local sockopt = type(stream) == "table" and stream.sockopt
  return type(sockopt) == "table" and tonumber(sockopt.mark) or nil
end

-- Whose mark the working outbound has: "none", "ours", "user" or "unclear".
-- record: the mark of the strategy in use when the configuration was saved, 0 for no
-- strategy, nil when nobody wrote it down. Then a mark that can be ours stays unclear: a
-- user may have chosen the same number, in either form, and nothing else tells whose it is.
-- template: a configuration made from the template of the user; its mark is not ours.
function M.mark_owner(text, record, template)
  local mark = mark_of(text)
  if not mark or mark == 0 then return "none" end
  if not possible(mark) or template and mark_of(template) == mark then return "user" end
  if not record then return "unclear" end
  return record == mark and "ours" or "user"
end

-- Changes the mark of the working outbound, 0 takes it away. Whether the mark is ours is
-- for M.mark_owner() to say. Returns nil when there is none.
function M.remark(text, mark)
  local old = mark_of(text)
  if not old or old == 0 then return nil end
  -- Another outbound may have the same mark, so the right place is the one that counts.
  local from = 1
  while true do
    local first, last, head = text:find('("mark"%s*:%s*)' .. string.format("%d", old) .. "%f[^%d]", from)
    if not first then return nil end
    local changed = text:sub(1, first - 1) .. head .. string.format("%d", mark) .. text:sub(last + 1)
    if mark_of(changed) == mark then return changed end
    from = last + 1
  end
end

--------------------------------------------------------------------------
-- The link behind the working outbound
--------------------------------------------------------------------------

-- The outbound that has the traffic: the one the page takes for it too.
function M.working(config)
  local list = type(config) == "table" and config.outbounds
  if type(list) ~= "table" then return nil end
  for _, item in ipairs(list) do
    if type(item) == "table" and item.tag == "proxy" then return item end
  end
  return type(list[1]) == "table" and list[1] or nil
end

-- Server and account, of an outbound and of a link.
local function outbound_identity(outbound)
  local stream = type(outbound.streamSettings) == "table" and outbound.streamSettings or {}
  local server = type(outbound.settings) == "table" and endpoint(outbound)
  if not server then return nil end
  local reality = type(stream.realitySettings) == "table" and stream.realitySettings or {}
  local tls = type(stream.tlsSettings) == "table" and stream.tlsSettings or {}
  return {
    kind = outbound.protocol, address = server.address, port = server.port,
    user = outbound.protocol == "trojan" and server.password or server.id,
    sni = reality.serverName or tls.serverName, key = reality.publicKey or reality.password, id = reality.shortId,
  }
end

local function link_identity(link)
  local scheme, rest = link:gsub("#.*$", ""):match("^(%a+)://(.*)$")
  scheme = scheme and scheme:lower()
  if scheme ~= "vless" and scheme ~= "trojan" then return nil end
  local base, query = rest:match("^([^?]*)%??(.*)$")
  local user, address, port = base:match("^(.*)@([^@]-):(%d+)/?$")
  if not user then return nil end
  local stream = require("tproxy_manager.proxy_uri").stream(query)
  return {
    kind = scheme, address = address:gsub("[%[%]]", ""), port = port,
    user = user:gsub("%%(%x%x)", function(hex) return string.char(tonumber(hex, 16)) end),
    sni = stream.sni, key = stream.pbk, id = stream.sid,
  }
end

-- Hashes of the links to the server and account of the working outbound, in the order of
-- the list. A choice of candidates only: they may differ in everything else, and
-- M.same_connection() tells which of them it is.
function M.carriers(links, config)
  local outbound, found = M.working(config), {}
  local active = outbound and outbound_identity(outbound)
  if not active then return found end
  local proxy_links = require "tproxy_manager.proxy_links"
  for line in links:gmatch("[^\r\n]+") do
    local link = proxy_links.split_link_comment(line)
    local one = link_identity(link)
    if one then
      local same = true
      for _, key in ipairs({ "kind", "port", "user" }) do same = same and tostring(one[key]) == tostring(active[key]) end
      same = same and one.address:lower() == tostring(active.address):lower()
      -- Either side may leave these to a default.
      for _, key in ipairs({ "sni", "key", "id" }) do
        same = same and (not filled(one[key]) or not filled(active[key]) or one[key] == active[key])
      end
      if same then found[#found + 1] = proxy_links.hash(link) end
    end
  end
  return found
end

-- The same value, whether a number was written as a string or not.
local function equal(a, b)
  if type(a) ~= "table" or type(b) ~= "table" then return tostring(a) == tostring(b) end
  for key, value in pairs(a) do if not equal(value, b[key]) then return false end end
  for key in pairs(b) do if a[key] == nil then return false end end
  return true
end

-- Whether two configurations have the same working connection: server, account, transport,
-- security and every other setting of it. What a strategy adds and the form another
-- version of Xray wants make no difference. The second value: also the same name.
function M.same_connection(a, b)
  local function connection(config)
    if type(config) == "table" and config.outbounds == nil then config = { outbounds = config } end
    local found = M.working(config)
    if not found or type(found.settings) ~= "table" then return nil end
    local outbound = jsonc.parse(jsonc.stringify({ protocol = found.protocol, settings = found.settings, streamSettings = found.streamSettings }))
    require("tproxy_manager.xray_outbound").adapt(outbound, "99.0.0")
    local stream = outbound.streamSettings
    local sockopt = type(stream) == "table" and stream.sockopt
    if type(sockopt) == "table" then
      if possible(tonumber(sockopt.mark)) or tonumber(sockopt.mark) == 0 then sockopt.mark = nil end
      if next(sockopt) == nil then stream.sockopt = nil end
    end
    return outbound, config.remarks
  end
  local one, name = connection(a)
  local other, other_name = connection(b)
  if not one or not other or not equal(one, other) then return false, false end
  return true, name ~= nil and name == other_name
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

-- network <ruleset> <rules> <queues> <port> <reserved marks> [m g h aside] -> "m g h queue aside"
function COMMANDS.network(ruleset, rules, queues, port, reserved, m, g, h, aside)
  ruleset, rules, queues, port = read_file(ruleset), read_file(rules), read_file(queues), tonumber(port)
  if m then
    local same, why = M.network_same(ruleset, rules, queues, port, reserved,
      { m = tonumber(m), g = tonumber(g), h = tonumber(h), aside = tonumber(aside) })
    return same and 0 or 1, same and "" or why
  end
  local found, why = M.network(ruleset, rules, queues, port, reserved)
  if not found then return 1, why end
  return 0, string.format("%d %d %d %d %d", found.m, found.g, found.h, found.queue, found.aside)
end

-- lane <ruleset> <rules> <queues> <ports> <reserved marks> -> "m g queue aside"
function COMMANDS.lane(ruleset, rules, queues, ports, reserved)
  local list = {}
  for port in ports:gmatch("%d+") do list[#list + 1] = tonumber(port) end
  local found, why = M.network(read_file(ruleset), read_file(rules), read_file(queues), list, reserved, true)
  if not found then return 1, why end
  return 0, string.format("%d %d %d %d", found.m, found.g, found.queue, found.aside)
end

-- lane-rules <table> <m> <g> <queue>
COMMANDS["lane-rules"] = function(name, m, g, queue)
  return 0, M.lane({ table = name, m = tonumber(m), g = tonumber(g), queue = tonumber(queue) })
end

-- mark <file> <mark>
function COMMANDS.mark(path, mark)
  local text, why = M.mark(read_file(path), tonumber(mark))
  if not text then return 3, why end
  return write_private(path, text)
end

-- owner <config> <record or ""> <rendered template>
function COMMANDS.owner(path, record, template)
  return 0, M.mark_owner(read_file(path), tonumber(record), read_file(template))
end

-- remark <file> <mark>: 1 when the outbound has no mark
function COMMANDS.remark(path, mark)
  local text = M.remark(read_file(path), tonumber(mark))
  if not text then return 1 end
  return write_private(path, text)
end

-- carriers <links> <config>
function COMMANDS.carriers(links, config)
  local ok, value = pcall(jsonc.parse, read_file(config))
  return 0, table.concat(M.carriers(read_file(links), ok and value or nil), "\n")
end

-- same <rendered> <config>: "name", "same" or nothing
function COMMANDS.same(one, other)
  local ok, a = pcall(jsonc.parse, read_file(one))
  local fine, b = pcall(jsonc.parse, read_file(other))
  local same, name = M.same_connection(ok and a or nil, fine and b or nil)
  return 0, name and "name" or same and "same" or ""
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
