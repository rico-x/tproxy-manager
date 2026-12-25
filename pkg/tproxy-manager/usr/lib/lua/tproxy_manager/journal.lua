-- Connection journal: everything that can be computed without touching the
-- system. Parsing `nft monitor trace` and the three engines' logs, validating
-- the filter, building the observer ruleset and joining both levels into rows.
--
-- Plain Lua on purpose (no nixio, no luci.*): the worker, the LuCI page and the
-- test suite share it, and the suite can run on a developer machine.
--
-- Two levels, two independent sources:
--   router  nftrace. The observer table only marks matching packets for tracing;
--           the verdicts come from the real rules, so nothing here duplicates
--           the interception logic and nothing can drift away from it.
--   engine  the log of the active engine, which is the only place that knows
--           whether it sent a connection to a proxy, directly or nowhere.
-- TPROXY keeps the client's address and port, so protocol + source address +
-- source port joins the two.

local M = {}

M.RUN_DIR = "/var/run/tproxy-manager-journal"
M.NFT_TABLE = "tproxy_mgr_journal"
M.MAX_MINUTES = 240
M.KEEP_EVENTS = 1000
M.MAX_ROWS = 500
M.MAX_RESOURCES = 500

local function trim(value)
  local text = tostring(value or ""):gsub("^%s+", ""):gsub("%s+$", "")
  return text
end
M.trim = trim

-- ---------- addresses ----------

local function parse_v4(text)
  local a, b, c, d = text:match("^(%d%d?%d?)%.(%d%d?%d?)%.(%d%d?%d?)%.(%d%d?%d?)$")
  if not a then return nil end
  local out = { tonumber(a), tonumber(b), tonumber(c), tonumber(d) }
  for i = 1, 4 do if out[i] > 255 then return nil end end
  return out
end

local function parse_v6(text)
  if not text:match("^[%x:%.]+$") or not text:find(":", 1, true) or text:find(":::", 1, true) then return nil end
  local tail4 = text:match(":(%d+%.%d+%.%d+%.%d+)$")
  if tail4 then
    local v4 = parse_v4(tail4)
    if not v4 then return nil end
    text = text:sub(1, #text - #tail4) ..
      string.format("%x:%x", v4[1] * 256 + v4[2], v4[3] * 256 + v4[4])
  elseif text:find(".", 1, true) then
    return nil
  end
  local function groups(part)
    local list = {}
    if part == "" then return list end
    for item in (part .. ":"):gmatch("([^:]*):") do
      if not item:match("^%x%x?%x?%x?$") then return nil end
      list[#list + 1] = tonumber(item, 16)
    end
    return list
  end
  local at = text:find("::", 1, true)
  local words
  if at then
    local left, right = groups(text:sub(1, at - 1)), groups(text:sub(at + 2))
    if not left or not right or #left + #right > 7 then return nil end
    words = left
    for __ = 1, 8 - #left - #right do words[#words + 1] = 0 end
    for __, w in ipairs(right) do words[#words + 1] = w end
  else
    words = groups(text)
    if not words or #words ~= 8 then return nil end
  end
  local out = {}
  for __, w in ipairs(words) do
    out[#out + 1] = math.floor(w / 256)
    out[#out + 1] = w % 256
  end
  return out
end

-- Returns the address as a list of 4 or 16 bytes. An IPv4-mapped IPv6 address
-- comes back as IPv4: engines listening on "::" log clients that way.
function M.parse_ip(text)
  text = trim(text)
  local v4 = parse_v4(text)
  if v4 then return v4 end
  local v6 = parse_v6(text)
  if not v6 then return nil end
  for i = 1, 10 do if v6[i] ~= 0 then return v6 end end
  if v6[11] == 255 and v6[12] == 255 then return { v6[13], v6[14], v6[15], v6[16] } end
  return v6
end

-- One spelling per address, so that keys built from nft and from an engine log
-- are equal whatever way each of them shortens IPv6.
function M.canonical_ip(text)
  local bytes = M.parse_ip(text)
  if not bytes then return trim(text) end
  if #bytes == 4 then return table.concat(bytes, ".") end
  local words = {}
  for i = 1, 16, 2 do words[#words + 1] = string.format("%x", bytes[i] * 256 + bytes[i + 1]) end
  local best, best_len, start = nil, 1, nil
  for i = 1, 9 do
    if words[i] == "0" then
      start = start or i
    elseif start then
      if i - start > best_len then best, best_len = start, i - start end
      start = nil
    end
  end
  if not best then return table.concat(words, ":") end
  return table.concat(words, ":", 1, best - 1) .. "::" .. table.concat(words, ":", best + best_len, 8)
end

-- "a.b.c.d", "a.b.c.d/n", "v6", "v6/n" -> { bytes, prefix, text, family }
function M.parse_net(text)
  text = trim(text)
  local addr, prefix = text:match("^([^/]+)/(%d+)$")
  if not addr then addr = text end
  local plain4 = parse_v4(addr)
  local bytes = plain4 or parse_v6(addr)
  if not bytes then return nil end
  local max = #bytes * 8
  prefix = prefix and tonumber(prefix) or max
  if prefix > max then return nil end
  return { bytes = bytes, prefix = prefix, family = plain4 and 4 or 6,
    text = prefix == max and addr or (addr .. "/" .. prefix) }
end

function M.in_net(ip, net)
  local bytes = type(ip) == "table" and ip or M.parse_ip(ip)
  if not bytes or not net or #bytes ~= #net.bytes then return false end
  local left = net.prefix
  for i = 1, #bytes do
    if left <= 0 then return true end
    if left >= 8 then
      if bytes[i] ~= net.bytes[i] then return false end
    else
      local div = 2 ^ (8 - left)
      if math.floor(bytes[i] / div) ~= math.floor(net.bytes[i] / div) then return false end
    end
    left = left - 8
  end
  return true
end

-- "1.2.3.4:5", "[::1]:5", "example.com:443" -> host, port
function M.split_hostport(text)
  text = trim(text)
  local host, port = text:match("^%[([^%]]+)%]:(%d+)$")
  if not host then host, port = text:match("^(.*):(%d+)$") end
  if not host or host == "" then return nil end
  return host, port
end

-- ---------- filter ----------

local function is_domain(text)
  if #text > 253 or not text:match("^[%w%-%.]+$") or not text:find("%a") then return false end
  if text:find("..", 1, true) or not text:find(".", 1, true) then return false end
  for label in text:gmatch("[^%.]+") do
    if label:sub(1, 1) == "-" or label:sub(-1) == "-" or #label > 63 then return false end
  end
  return text:sub(1, 1) ~= "." and text:sub(-1) ~= "."
end

-- Turns raw form values into a filter, or returns nil plus an error code the UI
-- translates: need_filter, bad_src, bad_dst, bad_port, family, bad_minutes.
function M.parse_filter(raw)
  local f = {
    src = trim(raw.src), dst = trim(raw.dst):lower(), port = trim(raw.port),
    mode = trim(raw.mode) == "all" and "all" or "new",
    minutes = tonumber(trim(raw.minutes) ~= "" and trim(raw.minutes) or "15"),
  }
  if f.src == "" and f.dst == "" then return nil, "need_filter" end
  if not f.minutes or f.minutes ~= math.floor(f.minutes) or f.minutes < 1 or f.minutes > M.MAX_MINUTES then
    return nil, "bad_minutes"
  end
  if f.src ~= "" then
    if f.src:match("^%x%x:%x%x:%x%x:%x%x:%x%x:%x%x$") then
      f.src = f.src:lower()
      f.src_mac = f.src
    else
      f.src_net = M.parse_net(f.src)
      if not f.src_net then return nil, "bad_src" end
      f.src = f.src_net.text
    end
  end
  if f.dst ~= "" then
    f.dst_net = M.parse_net(f.dst)
    if f.dst_net then
      f.dst = f.dst_net.text
    elseif is_domain(f.dst) then
      f.dst_domain = f.dst
    else
      return nil, "bad_dst"
    end
  end
  if f.port ~= "" then
    local n = f.port:match("^%d+$") and tonumber(f.port)
    if not n or n < 1 or n > 65535 then return nil, "bad_port" end
    f.port = tostring(n)
  end
  if f.src_net and f.dst_net and f.src_net.family ~= f.dst_net.family then return nil, "family" end
  return f
end

-- resolved: list of addresses of filter.dst_domain, looked up when the journal
-- starts. mac_ips: set of canonical addresses currently seen behind src_mac.
function M.engine_event_matches(filter, ev, mac_ips)
  if filter.port ~= "" and ev.dport ~= filter.port then return false end
  if filter.src_net and not M.in_net(ev.src, filter.src_net) then return false end
  if filter.src_mac and not (mac_ips and mac_ips[ev.src]) then return false end
  if filter.dst_net and not M.in_net(ev.dst, filter.dst_net) then return false end
  if filter.dst_domain then
    local want = filter.dst_domain
    local function same(name)
      name = tostring(name or ""):lower()
      return name == want or name:sub(-(#want + 1)) == "." .. want
    end
    if not same(ev.host) and not same(ev.dst) then
      local hit = false
      for __, ip in ipairs(filter.resolved or {}) do
        if M.canonical_ip(ip) == ev.dst then hit = true end
      end
      if not hit then return false end
    end
  end
  return true
end

-- The dnsmasq lease file -> IPv4 clients in address order. An expiry of 0 is an
-- infinite lease; dnsmasq drops expired ones from the file only now and then.
function M.parse_leases(text, now)
  local out = {}
  for line in tostring(text or ""):gmatch("[^\r\n]+") do
    local expiry, mac, ip, name = line:match("^(%d+)%s+(%S+)%s+(%S+)%s+(%S+)")
    local bytes = ip and parse_v4(ip)
    expiry = tonumber(expiry)
    if bytes and (expiry == 0 or expiry > (now or 0)) then
      out[#out + 1] = { ip = ip, mac = mac:lower(), name = name ~= "*" and name or "",
        order = ((bytes[1] * 256 + bytes[2]) * 256 + bytes[3]) * 256 + bytes[4] }
    end
  end
  table.sort(out, function(a, b) return a.order < b.order end)
  return out
end

-- ---------- observer ruleset ----------

-- A table of its own, hooked right after conntrack (-200) and before anything
-- that can decide: it never returns a verdict and never sets a mark, so the
-- path of a packet is the same with and without it. The rate limit bounds the
-- cost: a traced packet is roughly thirty netlink messages.
function M.build_ruleset(filter)
  local v4, v6 = {}, {}
  if filter.dst_net then
    local list = filter.dst_net.family == 4 and v4 or v6
    list[1] = filter.dst_net.text
  end
  for __, ip in ipairs(filter.resolved or {}) do
    local net = M.parse_net(ip)
    if net then
      local list = net.family == 4 and v4 or v6
      list[#list + 1] = net.text
    end
  end
  local has_dst = filter.dst ~= ""
  local families = {}
  if filter.src_net then
    families[1] = filter.src_net.family
  elseif has_dst then
    if #v4 > 0 then families[#families + 1] = 4 end
    if #v6 > 0 then families[#families + 1] = 6 end
  else
    families[1] = 0
  end

  local rules = {}
  for __, fam in ipairs(families) do
    local proto = fam == 6 and "ip6" or "ip"
    local dst = fam == 6 and v6 or v4
    if fam == 0 or not has_dst or #dst > 0 then
      local parts = {}
      if filter.src_mac then parts[#parts + 1] = "ether saddr " .. filter.src_mac end
      if filter.src_net then parts[#parts + 1] = proto .. " saddr " .. filter.src_net.text end
      if has_dst then parts[#parts + 1] = proto .. " daddr { " .. table.concat(dst, ", ") .. " }" end
      if filter.port ~= "" then
        parts[#parts + 1] = "meta l4proto { tcp, udp } th dport " .. filter.port
      end
      if filter.mode ~= "all" then parts[#parts + 1] = "ct state new" end
      parts[#parts + 1] = "limit rate 40/second burst 80 packets meta nftrace set 1"
      rules[#rules + 1] = "    " .. table.concat(parts, " ")
    end
  end
  if #rules == 0 then return nil, "family" end
  return table.concat({
    "table inet " .. M.NFT_TABLE .. " {}",
    "delete table inet " .. M.NFT_TABLE,
    "table inet " .. M.NFT_TABLE .. " {",
    "  chain prerouting {",
    "    type filter hook prerouting priority -151; policy accept;",
    "    iifname \"lo\" return",
    table.concat(rules, "\n"),
    "  }",
    "}",
    "",
  }, "\n")
end

-- ---------- router level ----------

-- Which of the rules generated by tproxy-manager.sh let the packet past the
-- proxy. The text is what nft prints back, the code is what the UI translates.
local REASONS = {
  { "iifname != ", "iface" },
  { "fib daddr type", "local" },
  { "meta mark ", "marked" },
  { "@lan_saddr", "not_lan" },
  { "@src_only", "src_only" },
  { "meta nfproto", "src_only" },
  { "@src_bypass", "src_bypass" },
  { "@direct_cidrs", "onlink" },
  { "@bypass_cidrs", "dst_net" },
  { "@bypass_hosts", "dst_host" },
  { "@ports_", "port" },
  { "meta l4proto != ", "l4proto" },
}
function M.classify_rule(text)
  for __, item in ipairs(REASONS) do
    if text:find(item[1], 1, true) then return item[2] end
  end
  if trim(text) == "return" then return "port_only" end
  return "other"
end

local function field(text, name)
  return (" " .. text):match(" " .. name .. " (%S+)")
end

local function parse_packet(text)
  local p = {
    iif = text:match('iif "([^"]*)"') or field(text, "iif") or "",
    oif = text:match('oif "([^"]*)"') or field(text, "oif") or "",
    mac = field(text, "ether saddr") or "",
    src = field(text, "ip saddr") or field(text, "ip6 saddr"),
    dst = field(text, "ip daddr") or field(text, "ip6 daddr"),
    sport = "", dport = "",
  }
  for __, proto in ipairs({ "tcp", "udp" }) do
    local dport = field(text, proto .. " dport")
    if dport then
      p.proto, p.sport, p.dport = proto, field(text, proto .. " sport") or "", dport
    end
  end
  if not p.proto then
    p.proto = field(text, "ip protocol") or field(text, "ip6 nexthdr") or "?"
    if p.proto == "ipv6-icmp" then p.proto = "icmpv6" end
  end
  if p.src then p.src = M.canonical_ip(p.src) end
  if p.dst then p.dst = M.canonical_ip(p.dst) end
  return p
end

-- opts.table_name: the interception table. emit(event) is called once per
-- packet. Call the returned object's line() for every output line and tick()
-- about once a second: the end of a trace is not announced by the kernel, so a
-- trace is complete when nothing was added to it between two ticks.
function M.router_parser(opts, emit)
  local pending, order = {}, {}
  local self = {}

  local function finish(id)
    local t = pending[id]
    pending[id] = nil
    if not t or not t.src or not t.dst then return end
    if t.route == "" then t.route, t.reason = "direct", "inactive" end
    emit({
      time = t.time, proto = t.proto, src = t.src, sport = t.sport, dst = t.dst, dport = t.dport,
      iif = t.iif, oif = t.oif, mac = t.mac, route = t.route, reason = t.reason, rule = t.rule,
      blocked = t.blocked and "1" or "0", block_rule = t.block_rule,
    })
  end

  function self.line(line)
    local id, tbl, chain, rest = line:match("^trace id (%x+) %S+ (%S+) (%S+) (.*)$")
    if not id or tbl == M.NFT_TABLE then return end
    local t = pending[id]
    if not t then
      t = { time = os.time(), route = "", reason = "", rule = "", block_rule = "", path = {} }
      pending[id] = t
      order[#order + 1] = id
    end
    t.idle = 0

    local packet = rest:match("^packet: (.*)$")
    if packet then
      local p = parse_packet(packet)
      if not t.src then
        for k, v in pairs(p) do t[k] = v end
      elseif p.oif ~= "" then
        t.oif = p.oif
      end
      t.path = {}
      return
    end

    local text, verdict = rest:match("^rule (.*) %(verdict (.-)%)%s*$")
    if not text then
      verdict = rest:match("^unknown rule handle %d+ %(verdict (.-)%)%s*$")
      text = verdict and "" or nil
    end
    local policy = rest:match("^policy (%S+)")

    if tbl == opts.table_name and t.route == "" then
      if text and verdict == "accept" then
        t.route, t.rule = "proxy", text
      elseif text and verdict == "return" then
        t.route, t.reason, t.rule = "direct", M.classify_rule(text), text
      elseif policy == "accept" then
        -- The mark is set before `tproxy` looks for a socket. Marked, but no
        -- accept: nothing is listening on the port, and the policy rule still
        -- sends the packet to the router itself: it dies there or reaches one of
        -- the router's own services.
        local mark = tonumber(rest:match("meta mark (0x%x+)") or "0") or 0
        if mark ~= 0 and (mark == opts.mark_tcp or mark == opts.mark_udp) then
          t.route, t.reason, t.blocked = "proxy", "no_listener", true
        else
          t.route, t.reason = "direct", "other"
        end
      end
    end

    if text and verdict ~= "continue" then
      local label = text:match('comment "!?f?w?4?:? ?([^"]*)"') or text
      t.path[#t.path + 1] = label
    end
    if verdict == "drop" or policy == "drop" then
      t.blocked = true
      if policy then t.path[#t.path + 1] = "policy drop" end
      local from = math.max(1, #t.path - 2)
      t.block_rule = tbl .. " " .. chain .. ": " .. table.concat(t.path, " > ", from)
      finish(id)
    end
  end

  function self.tick(force)
    local keep = {}
    for __, id in ipairs(order) do
      local t = pending[id]
      if t then
        if force or t.idle >= 1 then
          finish(id)
        else
          t.idle = t.idle + 1
          keep[#keep + 1] = id
        end
      end
    end
    order = keep
  end

  return self
end

-- ---------- engine level ----------

-- Bounded memory for per-connection state: two generations, so an id seen
-- recently survives the switch and the table cannot grow without limit.
local function bounded(limit)
  local new, old, count = {}, {}, 0
  return {
    get = function(key)
      local v = new[key]
      if v == nil then v = old[key] end
      return v
    end,
    set = function(key, value)
      if new[key] == nil then count = count + 1 end
      new[key] = value
      if count > limit then old, new, count = new, {}, 0 end
    end,
  }
end

-- Outbound type to decision. Everything that is not direct, a block or the
-- engine's own DNS is a proxy.
function M.decision_for_type(kind)
  kind = tostring(kind or ""):lower()
  if kind == "" then return "unknown" end
  if kind == "freedom" or kind == "direct" then return "direct" end
  if kind == "blackhole" or kind == "block" or kind == "reject" then return "block" end
  if kind == "dns" then return "dns" end
  return "proxy"
end

local function endpoint(text)
  local proto, rest = text:match("^(%a+):(.*)$")
  if proto == "tcp" or proto == "udp" then text = rest else proto = nil end
  local host, port = M.split_hostport(text)
  if not host then return nil end
  return proto, M.canonical_ip(host), port
end

-- Xray. The access record carries the decision; `info` lines around it carry
-- the sniffed domain, tied together by the session id and then by the source.
function M.xray_parser(types)
  local by_id, by_src = bounded(500), bounded(500)
  -- Decisions whose "received request" line has not been seen yet.
  local early = bounded(500)
  return function(line)
    local id, msg = line:match("%[%a+%] %[(%d+)%] (.*)$")
    if id then
      local s = by_id.get(id) or {}
      local from = msg:match("received request for (%S+)")
      if from then
        local __, src, sport = endpoint(from)
        if src then
          s.src, s.sport, s.host = src, sport, nil
          by_id.set(id, s)
          by_src.set(src .. "|" .. sport, s)
          local e = early.get(src .. "|" .. sport)
          if e and e.ev then s.last, e.ev = e.ev, nil end
        end
        return nil
      end
      local host = msg:match("sniffed domain: (%S+)")
      if host then
        s.host = host
        by_id.set(id, s)
        -- Xray writes these lines from different threads, so the decision may
        -- come first: repeat that event with the domain, merge() joins the two.
        if s.last and s.last.host == "" then
          local ev = {}
          for k, v in pairs(s.last) do ev[k] = v end
          ev.host, s.last = host, ev
          return ev
        end
        return nil
      end
      if s.last and msg:find("failed to process outbound traffic", 1, true) then
        local ev = {}
        for k, v in pairs(s.last) do ev[k] = v end
        ev.error = msg:match("failed to process outbound traffic > (.*)$") or msg
        return ev
      end
      return nil
    end

    local from, status, to, rest = line:match("from (%S+) (%a+)%s+(%S+)(.*)$")
    if status ~= "accepted" and status ~= "rejected" then return nil end
    local __, src, sport = endpoint(from)
    if not src then return nil end
    local proto, dst, dport = endpoint(to)
    if status == "rejected" and not dst then
      return { src = src, sport = sport, dst = "", dport = "", proto = "tcp", host = "",
        decision = "block", outbound = "", rule = "", error = trim(to .. rest) }
    end
    if not dst then return nil end
    local detour = rest:match("^ %[(.-)%]") or ""
    local tag = detour:match("^.* [%-=>]+> (.*)$") or detour:match("^.* >> (.*)$") or detour
    local s = by_src.get(src .. "|" .. sport)
    -- Already has its decision: this is a new connection from a reused port.
    if s and s.last then s = nil end
    local ev = { proto = proto or "tcp", src = src, sport = sport, dst = dst, dport = dport,
      host = s and s.host or "", outbound = tag, rule = "", error = "",
      decision = status == "rejected" and "block" or M.decision_for_type(types(tag)) }
    if s then s.last = ev else early.set(src .. "|" .. sport, { ev = ev }) end
    return ev
  end
end

-- sing-box. Every line of a connection carries its id; the outbound line names
-- the outbound's type, so no configuration lookup is needed.
function M.singbox_parser()
  local by_id = bounded(500)
  return function(line)
    line = line:gsub("\27%[[%d;]*m", "")
    local id, msg = line:match("%[(%d+) [%w%.]+%] (.*)$")
    if not id then return nil end
    local s = by_id.get(id)
    local kind, from = msg:match("^inbound/%S+: inbound (.-)connection from (%S+)")
    if from then
      local __, src, sport = endpoint(from)
      if src then
        by_id.set(id, { src = src, sport = sport, proto = kind == "" and "tcp" or "udp", rule = "", host = "" })
      end
      return nil
    end
    if not s then return nil end
    local to = msg:match("^inbound/%S+: inbound .-connection to (%S+)")
    if to then
      local __, dst, dport = endpoint(to)
      s.dst, s.dport = dst, dport
      return nil
    end
    local host = msg:match("domain: ([^,%s]+)")
    if host and msg:find("^router: sniffed") then s.host = host; return nil end

    local function event(decision, outbound, err)
      return { proto = s.proto, src = s.src, sport = s.sport, dst = s.dst or "", dport = s.dport or "",
        host = s.host, decision = decision, outbound = outbound, rule = s.rule, error = err or "" }
    end
    local rule, action = msg:match("^router: match%[%d+%] ?(.-) ?=> (.*)$")
    if action then
      if action:match("^reject") then
        s.rule, s.done = rule, true
        return event("block", "reject")
      elseif action:match("^hijack%-dns") then
        s.rule, s.done = rule, true
        return event("dns", "hijack-dns")
      elseif action:match("^route%(") or action:match("^bypass") then
        s.rule = rule
      end
      return nil
    end
    local otype, tag, what = msg:match("^outbound/([^%[]+)%[(.-)%]: (.*)$")
    if otype and not s.done and (what:find("connection", 1, true)) then
      -- The applied link has a tag of its own behind the "proxy" selector.
      if tag:match("^tpm%-%x+$") then tag = "proxy" end
      s.done, s.otag = true, tag
      s.decision = M.decision_for_type(otype)
      return event(s.decision, tag)
    end
    if s.decision and line:find("ERROR %[%d+ ") then
      return event(s.decision, s.otag, msg)
    end
    return nil
  end
end

-- Mihomo. One info line per connection; the chain is printed as
-- "group[final proxy]", and only the final one decides.
function M.mihomo_parser(types)
  local function parse_from(text)
    local __, src, sport = endpoint((text:gsub("%(.*%)$", "")))
    return src, sport
  end
  local function to_event(proto, from, to, chain, rule, err)
    local src, sport = parse_from(from)
    local __, dst, dport = endpoint(to)
    if not src or not dst then return nil end
    local last = chain:match("%[(.*)%]$") or chain
    local upper = last:upper()
    local decision
    if upper == "DIRECT" or upper == "COMPATIBLE" then
      decision = "direct"
    elseif upper == "REJECT" or upper == "REJECT-DROP" then
      decision = "block"
    else
      decision = M.decision_for_type(types(last))
      if decision == "unknown" then decision = "proxy" end
    end
    return { proto = proto:lower(), src = src, sport = sport, dst = dst, dport = dport,
      host = M.parse_ip(dst) and "" or dst, decision = decision, outbound = chain, rule = rule, error = err or "" }
  end
  return function(line)
    local msg = line:match('msg="(.*)"%s*$')
    if not msg then return nil end
    msg = msg:gsub('\\"', '"'):gsub("\\\\", "\\")
    local proto, rest = msg:match("^%[(%u+)%] (.*)$")
    if proto ~= "TCP" and proto ~= "UDP" then return nil end

    local chain, rule, from, to, err = rest:match("^dial (.-) %(match (.-)%) (%S+) %-%-> (%S+) error: (.*)$")
    if not chain then
      rule = ""
      chain, from, to, err = rest:match("^dial (.-) (%S+) %-%-> (%S+) error: (.*)$")
    end
    -- The catch-all rule has no payload and is printed as "Match/" here.
    if chain then return to_event(proto, from, to, chain, (rule:gsub("/$", "")), err) end

    from, to, rest = rest:match("^(%S+) %-%-> (%S+) (.*)$")
    if not from then return nil end
    chain = rest:match("using (.*)$")
    if not chain then return nil end
    rule = rest:match("^match (.-) using ") or ""
    return to_event(proto, from, to, chain, rule)
  end
end

-- Names of `type: direct` / `type: reject` proxies the user defined under names
-- of their own. Line based: both the block and the flow form are covered.
function M.mihomo_types(text, out)
  out = out or {}
  local name
  for line in (tostring(text or "") .. "\n"):gmatch("([^\n]*)\n") do
    line = line:gsub("\r", ""):gsub("%s+#.*$", "")
    local function value(key)
      local v = line:match("[%s{,%-]" .. key .. ":%s*\"([^\"]*)\"") or line:match("[%s{,%-]" .. key .. ":%s*'([^']*)'")
        or line:match("[%s{,%-]" .. key .. ":%s*([^,}]+)")
      return v and trim(v)
    end
    if line:match("^%s*%-") then name = nil end
    name = value("name") or name
    local kind = value("type")
    if name and (kind == "direct" or kind == "reject" or kind == "dns") then out[name] = kind end
  end
  return out
end

-- A syslog line as printed by logread -> time, program, message.
local MONTHS = { Jan = 1, Feb = 2, Mar = 3, Apr = 4, May = 5, Jun = 6, Jul = 7, Aug = 8, Sep = 9, Oct = 10, Nov = 11, Dec = 12 }
function M.parse_syslog(line)
  local mon, day, h, mi, s, year, prog, msg =
    line:match("^%a+ (%a+) +(%d+) (%d+):(%d+):(%d+) (%d+) %S+ ([^%[:]+)%S*: (.*)$")
  if not mon or not MONTHS[mon] then return nil end
  return os.time({ year = tonumber(year), month = MONTHS[mon], day = tonumber(day),
    hour = tonumber(h), min = tonumber(mi), sec = tonumber(s) }), prog, msg
end

-- ---------- storage ----------

function M.parse_session(text)
  local s = {}
  for line in tostring(text or ""):gmatch("[^\n]+") do
    local k, v = line:match("^([A-Z_]+)=(.*)$")
    if k then s[k] = v end
  end
  return s
end

M.ROUTER_FIELDS = { "time", "proto", "src", "sport", "dst", "dport", "iif", "oif", "mac",
  "route", "reason", "rule", "blocked", "block_rule" }
M.ENGINE_FIELDS = { "time", "proto", "src", "sport", "dst", "dport", "host", "decision",
  "outbound", "rule", "error" }

function M.encode(fields, ev)
  local out = {}
  for i, name in ipairs(fields) do
    out[i] = tostring(ev[name] == nil and "" or ev[name]):gsub("[%c]", " "):sub(1, 400)
  end
  return table.concat(out, "\t")
end

function M.decode(fields, line)
  local ev, i = {}, 0
  for value in (line .. "\t"):gmatch("([^\t]*)\t") do
    i = i + 1
    if fields[i] then ev[fields[i]] = value end
  end
  if i ~= #fields then return nil end
  ev.time = tonumber(ev.time)
  return ev.time and ev or nil
end

-- ---------- joining both levels ----------

function M.group_of(row)
  if row.blocked then return "blocked_router" end
  if row.route == "direct" then return "direct_router" end
  if row.decision == "direct" then return "direct_engine" end
  if row.decision == "block" then return "blocked_engine" end
  if row.decision == "proxy" then return "proxy" end
  return "other"
end

-- Zones where the registered name is one label deeper ("bbc.co.uk"). Not the
-- public suffix list: a miss only makes the summary group too much or too little.
local SECOND_LEVEL = { co = true, com = true, net = true, org = true, gov = true, edu = true,
  ac = true, ["or"] = true, ne = true, go = true }

function M.base_domain(host)
  if M.parse_ip(host) then return host end
  local rest, second, tld = host:match("^(.-)([^%.]+)%.([^%.]+)$")
  if not second then return host end
  if #tld == 2 and SECOND_LEVEL[second] then
    local third = rest:match("([^%.]+)%.$")
    if third then return third .. "." .. second .. "." .. tld end
  end
  return second .. "." .. tld
end

local KIND_OF = { proxy = "proxy", direct_router = "direct", direct_engine = "direct",
  blocked_router = "blocked", blocked_engine = "blocked" }

-- Connections per destination, busiest first. Works on every joined row, not on
-- the ones the table shows. What is over the limit is folded into `rest`, so the
-- totals always add up.
function M.summarize(rows, limit)
  local out = { total = 0, proxy = 0, direct = 0, blocked = 0, other = 0, resources = {} }
  local by_name = {}
  for __, row in ipairs(rows) do
    local kind = KIND_OF[row.group] or "other"
    local item = by_name[row.resource]
    if not item then
      item = { name = row.resource, domain = row.domain, total = 0, proxy = 0, direct = 0,
        blocked = 0, other = 0, ports = {}, seen = {} }
      by_name[row.resource] = item
      out.resources[#out.resources + 1] = item
    end
    item.total, item[kind] = item.total + 1, item[kind] + 1
    out.total, out[kind] = out.total + 1, out[kind] + 1
    local port = row.proto .. (row.dport ~= "" and "/" .. row.dport or "")
    if not item.seen[port] and #item.ports < 6 then
      item.seen[port] = true
      item.ports[#item.ports + 1] = port
    end
    if not out.from or row.time < out.from then out.from = row.time end
    if not out.to or row.last > out.to then out.to = row.last end
  end
  table.sort(out.resources, function(a, b)
    if a.total ~= b.total then return a.total > b.total end
    return a.name < b.name
  end)
  for i = #out.resources, (limit or M.MAX_RESOURCES) + 1, -1 do
    local item = out.resources[i]
    out.rest = out.rest or { count = 0, total = 0, proxy = 0, direct = 0, blocked = 0, other = 0 }
    out.rest.count = out.rest.count + 1
    for __, k in ipairs({ "total", "proxy", "direct", "blocked", "other" }) do
      out.rest[k] = out.rest[k] + item[k]
    end
    out.resources[i] = nil
  end
  for __, item in ipairs(out.resources) do item.seen = nil end
  return out
end

local JOIN_WINDOW = 120

-- Returns the newest rows for the table and the summary of all of them.
function M.merge(router, engine, limit)
  local rows, by_tuple, by_source = {}, {}, {}
  local function add(ev)
    local row = { time = ev.time, last = ev.time, count = 1, proto = ev.proto, src = ev.src, sport = ev.sport,
      dst = ev.dst, dport = ev.dport, host = "", route = "", reason = "", rule = "", blocked = false,
      block_rule = "", iif = "", oif = "", mac = "", decision = "", outbound = "", engine_rule = "", error = "" }
    rows[#rows + 1] = row
    local key = ev.proto .. "|" .. ev.src .. "|" .. ev.sport
    by_source[key] = by_source[key] or {}
    table.insert(by_source[key], row)
    return row
  end

  for __, ev in ipairs(router) do
    local key = table.concat({ ev.proto, ev.src, ev.sport, ev.dst, ev.dport }, "|")
    local row = by_tuple[key]
    if row and ev.time - row.last <= JOIN_WINDOW then
      row.count, row.last = row.count + 1, ev.time
    else
      row = add(ev)
      by_tuple[key] = row
    end
    for __, name in ipairs({ "iif", "oif", "mac", "route", "reason", "rule", "block_rule" }) do
      if ev[name] ~= "" then row[name] = ev[name] end
    end
    row.blocked = ev.blocked == "1"
  end

  for __, ev in ipairs(engine) do
    local best
    for __, row in ipairs(by_source[ev.proto .. "|" .. ev.src .. "|" .. ev.sport] or {}) do
      local near = ev.time >= row.time - 5 and ev.time <= row.last + JOIN_WINDOW
      -- An error may arrive long after the connection it belongs to.
      if ev.error ~= "" then near = ev.time >= row.time - 5 end
      local same_dst = ev.dst == row.dst or ev.dst == row.host or ev.dst == "" or not M.parse_ip(ev.dst)
      if near and same_dst and (ev.dport == row.dport or ev.dport == "") and row.route ~= "direct" then best = row end
    end
    best = best or add(ev)
    best.decision, best.outbound = ev.decision, ev.outbound
    if ev.rule ~= "" then best.engine_rule = ev.rule end
    if ev.host ~= "" then best.host = ev.host end
    if ev.error ~= "" then best.error = ev.error end
  end

  for i, row in ipairs(rows) do
    row.group, row.seq = M.group_of(row), i
    local name = (row.host ~= "" and row.host or row.dst):lower():gsub("%.$", "")
    row.resource = name ~= "" and name or "?"
    row.domain = M.base_domain(row.resource)
  end
  local summary = M.summarize(rows)
  table.sort(rows, function(a, b)
    if a.time ~= b.time then return a.time > b.time end
    return a.seq > b.seq
  end)
  for i = #rows, (limit or M.MAX_ROWS) + 1, -1 do rows[i] = nil end
  return rows, summary
end

-- What the tab shows: the state of the session and everything recorded so far.
function M.snapshot(read_file)
  local function events(name, fields)
    local out = {}
    for line in (read_file(M.RUN_DIR .. "/" .. name) or ""):gmatch("[^\n]+") do
      out[#out + 1] = M.decode(fields, line)
    end
    return out
  end
  local session = M.parse_session(read_file(M.RUN_DIR .. "/session"))
  local rows, summary = M.merge(events("router.tsv", M.ROUTER_FIELDS), events("engine.tsv", M.ENGINE_FIELDS))
  return {
    active = session.ACTIVE == "1",
    ["until"] = tonumber(session.UNTIL) or 0,
    now = os.time(),
    rows = rows,
    summary = summary,
  }
end

return M
