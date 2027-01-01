-- The process of resource routing. It watches the handlers, uses the reserve of a rule and
-- returns from it, counts traffic and starts checks. It only looks at files of the kernel
-- unless something changes, and asks the internet nothing without a permission.
--
--   /var/run/tproxy-manager-resources/state.json    what the page shows
--                                    /stats.json    the traffic
--                                    /alive         who it is, its record and its last round
--                                    /ask/<name>    what the user asked for, one JSON each
--                                    /probe/        a check while it runs
--                                    /last/<id>     how the last check of a rule ended

local fs = require "nixio.fs"
local nixio = require "nixio"
local jsonc = require "luci.jsonc"
local sys = require "luci.sys"
local utils = require "luci.model.cbi.tproxy_manager.utils"
local engines = require "tproxy_manager.engines"
local net = require "tproxy_manager.resource_net"
local model = require "tproxy_manager.resource_model"
local compile = require "tproxy_manager.resource_compile"
local build = require "tproxy_manager.resource_build"
local recovery = require "tproxy_manager.resource_recovery"
local probe = require "tproxy_manager.resource_probe"
local stats = require "tproxy_manager.resource_stats"

local M = {}
local quote = utils.shellescape
local RAM = build.RAM
local TICK, COUNT, REPORT = 2, 5, 10
M.QUOTA, M.QUOTA_TIME = 12, 900

local function read(path) return utils.read_file(path) end
local function log(level, text) sys.call("logger -t tproxy-manager -p daemon." .. level .. " " .. quote("resource routing: " .. text)) end
local unwritten = false
local function write(path, value)
  local data = jsonc.stringify(value)
  local ok = fs.writefile(path .. ".new", data) and fs.readfile(path .. ".new") == data and fs.rename(path .. ".new", path) or false
  if not ok then
    fs.remove(path .. ".new")
    if not unwritten then log("err", path .. " could not be written") end
  end
  unwritten = not ok
  return ok
end
local clock = probe.clock

-- For build.watcher(): this process works by this record and goes on with its rounds.
local function beat(w)
  local now, pid = clock(), nixio.getpid()
  if now - (w.beat or 0) < 1 then return end
  w.beat, w.started = now, w.started or utils.proc_starttime(pid)
  local data = string.format("%d %s %s %.2f\n", pid, tostring(w.started), w.mark, now)
  if fs.writefile(RAM .. "/alive.new", data) then fs.rename(RAM .. "/alive.new", RAM .. "/alive") end
end

--------------------------------------------------------------------------
-- The way of a rule
--------------------------------------------------------------------------

-- What the router has to do: "profile", "reserve" or "reserve-tcp". A check says nothing
-- about UDP; without the handler nothing can go with the profile.
local function wanted(one)
  local s = one.state
  return s.way == "reserve" and one.part and s.reason == "failed" and not s.gone and "reserve-tcp" or s.way
end
local function switch(w, id, way)
  local one = w.rules[id]
  for tag, reserve in pairs(one.balancer and { [compile.PREFIX .. id] = way ~= "profile", [one.balancer_udp or 0] = way == "reserve" } or {}) do
    if tag ~= 0 then
      local cmd = "xray api bo --server=" .. quote(w.api) .. " --timeout=5 -b " .. quote(tag) .. (reserve and " proxy" or " -r")
      if sys.call(cmd .. " >/dev/null 2>&1") ~= 0 then return false end
    end
  end
  if one.p.early then
    local chain, lines = "inet " .. w.table .. " res_do_" .. id, {}
    lines[1] = "flush chain " .. chain
    for _, line in ipairs(compile.early_body(nil, w.numbers, one, way ~= "profile" and way or nil)) do lines[#lines + 1] = "add rule " .. chain .. " " .. line end
    if not utils.write_whole(RAM .. "/way.nft", table.concat(lines, "\n") .. "\n") then return false end
    if sys.call("nft -f " .. quote(RAM .. "/way.nft") .. " 2>/dev/null") ~= 0 then return false end
  end
  return true
end

local function show(w, now)
  local out = { rev = w.config.rev, pid = nixio.getpid(), up = now, at = os.time(), rules = {}, handlers = w.handlers, probe = w.job and w.job.id or nil, probes = #w.quota, uncounted = w.uncounted }
  for id, one in pairs(w.rules) do
    local s = one.state
    if s then
      out.rules[id] = { way = s.way, reason = s.reason, since = os.time() - math.floor(now - s.since), ready = s.ready or nil, hold = s.hold or nil, set = one.set == wanted(one), part = wanted(one) == "reserve-tcp" or nil,
        pause = s.pause and s.pause > now and math.ceil(s.pause - now) or nil, next = s.due and math.max(0, math.ceil(s.due - now)) or nil, last = s.last }
    elseif one.slot then out.rules[id] = { way = w.handlers[one.slot] and "profile" or "refused", set = true } end
  end
  local text = jsonc.stringify(out)
  if out.at - (w.shown_at or 0) >= REPORT or w.dirty then
    w.shown_at, w.dirty = out.at, nil
    fs.writefile(RAM .. "/state.json.new", text); fs.rename(RAM .. "/state.json.new", RAM .. "/state.json")
  end
end
local function remember(w)
  local out = { rev = w.config.rev, ways = {} }
  for id, one in pairs(w.rules) do if one.state then out.ways[id] = recovery.saved(one.state) end end
  write(RAM .. "/ways.json", out)
end

--------------------------------------------------------------------------
-- Traffic
--------------------------------------------------------------------------

local function prefixes(ifaces)
  local lan, own = { [4] = {}, [6] = {} }, {}
  for name, a, b in sys.exec("ip -o addr show 2>/dev/null"):gmatch("%d+: (%S+)%s+inet6? (%S+)/(%d+)") do
    local h, fam = net.ip(a)
    if h then
      own[h] = true
      for _, i in ipairs(ifaces) do if i == name and a:sub(1, 5) ~= "fe80:" then table.insert(lan[fam], (net.network(h, tonumber(b), fam, true))) end end
    end
  end
  return { [4] = net.merge(lan[4]), [6] = net.merge(lan[6]) }, own
end

local function engine_events(w)
  local journal = require "tproxy_manager.journal"
  local id = w.engine
  if id == "xray" then
    local types, read_at = nil, 0
    local function kinds(tag)
      if not types or not types[tag] and clock() - read_at > 10 then
        types, read_at = {}, clock()
        local core = build.core(w.get)
        for _, o in ipairs(core and require("tproxy_manager.json_tree").get(core, "outbounds") or {}) do
          local json = require "tproxy_manager.json_tree"
          types[json.text(json.get(o, "tag")) or ""] = json.text(json.get(o, "protocol"))
        end
      end
      return types[tag]
    end
    local parse = journal.xray_parser(kinds)
    return "xray", function(line)
      local ev = parse(line)
      if not ev then return nil end
      local rule = ev.outbound:match("^" .. compile.PREFIX:gsub("%p", "%%%0") .. "(r%d+)%.$")
      if rule then
        local one = w.rules[rule]
        ev.way, ev.rule = one and one.p.mode == "direct" and "direct" or "zapret", rule
      elseif ev.outbound:sub(1, #compile.PREFIX) == compile.PREFIX then ev.way = "block"
      end
      return ev
    end
  end
  if id == "singbox" then return "sing-box", journal.singbox_parser() end
  local types = {}
  local dir = w.get("mihomo_config_dir") or "/etc/mihomo"
  for name in fs.dir(dir) or function() end do if name:match("%.ya?ml$") then journal.mihomo_types(read(dir .. "/" .. name), types) end end
  return "mihomo", journal.mihomo_parser(function(tag) return types[tag] end)
end
-- The server the engine sends everything to, as its config names it: a name is not looked
-- up, then its port alone tells the connection.
local function server(w)
  if w.engine ~= "xray" then return nil end
  local json = require "tproxy_manager.json_tree"
  local core = build.core(w.get)
  for _, o in ipairs(core and json.get(core, "outbounds") or {}) do
    if json.text(json.get(o, "tag")) == "proxy" then
      local s = json.get(o, "settings")
      local at = s and ((json.get(s, "servers") or json.get(s, "vnext") or {})[1] or s)
      local address, port = at and json.text(json.get(at, "address")), at and json.text(json.get(at, "port"))
      if port then return { address = address and net.ip(address) or nil, port = port } end
    end
  end
end
local WAY = { direct = "engine_direct", dns = "engine_direct", proxy = "proxy", block = "block" }

local function start_counting(w, now)
  local program, parse = engine_events(w)
  local count = { program = program, parse = parse, rest = "", at = 0, addresses = 0 }
  local canonical = function(a) local h = net.ip(a); return h and net.show(h) or a end
  -- The settings opened once; a decision for each connection must not read the GEO files.
  local built = model.build(w.config, build.geo(), { nets = true, names = true })
  local macs = {}
  count.s = stats.new({ now = now, canonical = canonical,
    client = function(src, dst)
      local h, fam = net.ip(src)
      local to = net.ip(dst)
      return h and to and net.inside(count.lan[fam], h) and not count.own[to] and not count.own[h]
    end,
    meaning = function(mark)
      local code = compile.meaning(w.numbers, mark)
      if code == "none" or code == 0 then return "engine" elseif code == "outside" then return "outside" elseif code == 1 then return "direct" end
      return "zapret"
    end,
    tunnel = function(c)
      return count.server and c.dport == count.server.port and count.own[net.ip(c.src) or ""] and (not count.server.address or net.ip(c.dst) == count.server.address) or false
    end,
    rule = function(c, name)
      if not built then return nil end
      local to, fam = net.ip(c.dst)
      local from = net.ip(c.src)
      if not to or not from then return nil end
      return model.decide(built, { address = to, family = fam, source = from, proto = c.proto, name = name, mac = count.macs[c.src] }).policy
    end })
  function count.refresh()
    count.lan, count.own = prefixes(w.ifaces)
    macs = {}
    for ip, mac in sys.exec("ip neigh show 2>/dev/null; ip -6 neigh show 2>/dev/null"):gmatch("(%S+) dev %S+ lladdr (%S+)") do macs[canonical(ip)] = mac:lower() end
    count.macs = macs
    count.server = server(w)
  end
  count.refresh()
  local r, wr = nixio.pipe()
  local pid = nixio.fork()
  if pid == 0 then
    nixio.dup(wr, nixio.stdout); r:close(); wr:close()
    nixio.exec("/sbin/logread", "-f", "-e", program)
    os.exit(1)
  end
  wr:close(); r:setblocking(false)
  fs.writefile(RAM .. "/reader", pid .. "\n")
  count.fd, count.pid = r, pid
  count.journal = require "tproxy_manager.journal"
  count.started = os.time()
  return count
end
local function stop_counting(w)
  if not w.count then return end
  if w.count.pid then nixio.kill(w.count.pid, 15); nixio.waitpid(w.count.pid) end
  w.count.fd:close(); w.count = nil
  fs.remove(RAM .. "/stats.json")
end
-- What a process that was stopped or died has left: the reader of the log and a check.
function M.clean()
  for name, words in pairs({ reader = "logread", job = "tproxy-manager/resources" }) do
    local pid = utils.trim(read(RAM .. "/" .. name))
    if pid:match("^%d+$") and read("/proc/" .. pid .. "/cmdline"):find(words, 1, true) then sys.call("kill " .. pid .. " 2>/dev/null") end
    fs.remove(RAM .. "/" .. name)
  end
  probe.clean()
end
local function read_events(w, now)
  local c = w.count
  while true do
    local chunk = c.fd:read(65536)
    if not chunk or chunk == "" or chunk == false then break end
    c.rest = c.rest .. chunk
    local from = 1
    while true do
      local nl = c.rest:find("\n", from, true)
      if not nl then break end
      local when, program, text = c.journal.parse_syslog(c.rest:sub(from, nl - 1))
      from = nl + 1
      if when and when >= c.started - 1 and program == c.program then
        local ev = c.parse(text)
        if ev and ev.src then c.s.event({ src = ev.src, sport = ev.sport, proto = ev.proto, name = ev.host or "", way = ev.way or WAY[ev.decision] or "unknown" }, now) end
      end
    end
    c.rest = c.rest:sub(from)
    if #c.rest > 65536 then c.rest = "" end
  end
end
local function count_traffic(w, now)
  local c = w.count
  if now - c.addresses >= 30 then c.refresh(); c.addresses = now end
  if now - c.at >= COUNT then
    c.at = now
    -- Line by line: with thousands of connections the text alone is megabytes.
    -- No snapshot, or a part of one, is not a snapshot without connections.
    local f, failed = io.open("/proc/net/nf_conntrack"), nil
    if f then
      c.s.connections(function()
        local text, why = f:read("*l")
        failed = failed or why
        return text
      end, now, function() return failed ~= nil end)
      f:close()
    else c.s.blind(now) end
    c.s.tidy(now)
  end
  if now - (c.told or 0) >= REPORT then
    c.told = now
    local r = c.s.report(now)
    r.tunnel = c.server and (c.server.address and "address" or "port") or nil
    r.at, r.names, r.off = os.time(), w.config.names or w.engine ~= "xray", utils.trim(read("/proc/sys/net/netfilter/nf_conntrack_acct")) ~= "1" or nil
    for _, k in ipairs({ "hour", "day" }) do
      local rows = r[k].rows
      while #rows > stats.ROWS do rows[#rows] = nil; r[k].cut = true end
    end
    write(RAM .. "/stats.json", r)
  end
end

--------------------------------------------------------------------------
-- Checks
--------------------------------------------------------------------------

local function start_job(w, job, now)
  probe.clean()
  fs.mkdirr(probe.DIR); fs.chmod(probe.DIR, "0700")
  fs.remove(RAM .. "/job.out")
  if not write(RAM .. "/job.json", job) then
    if job.kind == "watch" then w.rules[job.id].state.result("unsure", now)
    else fs.mkdirr(RAM .. "/last"); write(RAM .. "/last/" .. job.id, { outcome = "unsure", why = "memory", log = {}, requests = 0, at = os.time() }) end
    return
  end
  local pid = utils.trim(sys.exec("/usr/libexec/tproxy-manager/resources job >/dev/null 2>&1 & echo $!"))
  fs.writefile(RAM .. "/job", pid .. "\n")
  w.job = { id = job.id, kind = job.kind, check = job.check, pid = pid, from = now, rev = w.config.rev }
  w.dirty = true
end
-- Something more important goes on.
local function busy(w)
  if require("tproxy_manager.safe_apply").active() then return "trial" end
  for name in fs.dir("/var/lock/tproxy-manager") or function() end do
    local pid = utils.trim(read("/var/lock/tproxy-manager/" .. name .. "/pid"))
    if pid ~= "" and fs.lstat("/proc/" .. pid) then return "watchdog" end
  end
  local free = tonumber(read("/proc/meminfo"):match("MemAvailable:%s*(%d+)")) or 0
  if free < build.RESERVE_KB + build.HANDLER_KB then return "memory" end
end
local function end_job(w, now)
  local j = w.job
  local out = jsonc.parse(read(RAM .. "/job.out"))
  -- An answer of an earlier check is not the one that is waited for.
  if type(out) ~= "table" or out.id ~= j.id then out = nil end
  local alive = fs.lstat("/proc/" .. j.pid) and read("/proc/" .. j.pid .. "/cmdline") ~= ""
  if not out and alive and now - j.from < probe.SECONDS + 15 then
    if not j.cancel then return end
  end
  if alive and not out then sys.call("kill " .. quote(j.pid) .. " 2>/dev/null"); nixio.nanosleep(0, 200000000) end
  probe.clean()
  w.job, w.dirty = nil, true
  out = type(out) == "table" and out or { outcome = j.cancel and "cancelled" or "unsure", why = "internal", log = {}, requests = 0, at = os.time() }
  for _ = 1, j.kind == "watch" and tonumber(out.requests) or 0 do w.quota[#w.quota + 1] = now end
  fs.mkdirr(RAM .. "/last")
  write(RAM .. "/last/" .. j.id, out)
  if j.kind == "select" and out.outcome == "profile" then
    local p = model.by_id(w.config.profiles)[out.profile]
    local name = j.check.url:match("^https?://([^/:]+)")
    if p and out.context and out.context.rev == w.mark then
      require("tproxy_manager.resource_notes").remember({ name = name, args = p.args, family = out.family, proto = "tcp", line = out.context.line,
        program = out.context.program, url = j.check.url, at = os.time() })
    end
  end
  local one = w.rules[j.id]
  if j.kind == "watch" and one and one.state then
    if one.state.result(out.outcome, now, j.from) then one.told = nil end
    remember(w)
  end
end

local function line()
  return build.md5_text(sys.exec("ip route show default 2>/dev/null; ip -6 route show default 2>/dev/null"):gsub(" metric %d+", ""):gsub(" expires %S+", ""))
end

local function asked(w, now)
  for name in fs.dir(RAM .. "/ask") or function() end do
    local path = RAM .. "/ask/" .. name
    if name:match("%.new$") then
      -- The one who wrote it is gone.
      local st = fs.stat(path)
      if st and os.time() - st.mtime > 60 then fs.remove(path) end
    else
      local q = jsonc.parse(read(path))
      fs.remove(path)
      if type(q) == "table" then
        local one = w.rules[q.id]
        if q.act == "clear" then
          if w.count then w.count.s.clear(now); w.count.told = nil end
        elseif q.act == "cancel" then if w.job then w.job.cancel = true end
        elseif q.act == "way" and one and one.state and (q.way == "reserve" or q.way == "profile") then
          one.state.manual(q.way, now); one.set = nil; remember(w); w.dirty = true
        elseif q.act == "test" and type(q.id) == "string" and q.id:match("^t[%d%-]+$") and not (w.job and w.job.id == q.id) then
          local why = w.job and "running" or busy(w)
          if why then fs.mkdirr(RAM .. "/last"); write(RAM .. "/last/" .. q.id, { outcome = "unsure", why = why, log = {}, requests = 0, at = os.time() })
          else start_job(w, { id = q.id, kind = "select", check = q.check, family = q.family, direct = q.direct, order = q.order }, now) end
        end
      end
    end
  end
end

--------------------------------------------------------------------------
-- The loop
--------------------------------------------------------------------------

local function begin(old)
  -- The mark is that of the record that was read, also when another one comes meanwhile.
  local a, mark
  repeat
    mark = build.md5(build.DIR .. "/applied.json")
    a = build.applied()
    if not a then return nil end
  until build.md5(build.DIR .. "/applied.json") == mark
  local all = require("uci").cursor():get_all("tproxy-manager", "main") or {}
  local w = { config = a.config, numbers = a.numbers, pool = a.pool, engine = a.engine, get = function(k) return all[k] end, rules = {}, handlers = {},
    quota = old and old.quota or {}, mark = mark }
  w.table = all.nft_table and all.nft_table ~= "" and all.nft_table or "tp_mgr"
  w.ifaces = build.tproxy(w.get).ifaces
  local now, profiles = clock(), model.by_id(a.config.profiles)
  local overlay = read(build.overlay_path(w.get))
  -- Only this part: with hundreds of rules the whole file takes tens of megabytes to parse.
  local api = jsonc.parse(overlay:match('"api":(%b{})') or "")
  local listen = type(api) == "table" and tostring(api.listen or "") or ""
  w.api = listen:sub(1, 1) == "@" and "unix-abstract:" .. listen:sub(2) or listen:sub(1, 1) == "/" and "unix:" .. listen or listen
  local was = jsonc.parse(read(RAM .. "/ways.json"))
  math.randomseed(nixio.getpid() * 7919 + os.time() % 100000)
  for _, p in ipairs(a.config.policies) do
    if p.on then
      local one = { p = p, profile = p.profile and profiles[p.profile] }
      for k, id in ipairs(a.pool) do if id == p.profile then one.slot = k end end
      if p.mode == "zapret_proxy" then
        one.balancer = overlay:find('"balancerTag":"' .. compile.PREFIX .. p.id .. '"', 1, true) ~= nil
        local about = model.checked(p, one.profile)
        if about == "part" then
          local tag = compile.PREFIX .. p.id .. "-udp"
          one.balancer_udp = overlay:find('"balancerTag":"' .. tag .. '"', 1, true) and tag or nil
          one.part = true
          -- Rules of an earlier version move both together: not by a check of one of them.
          if one.balancer and not one.balancer_udp then about = nil end
        end
        one.state = recovery.new({ now = now, probes = a.config.probes and p.test and p.check ~= nil and about ~= nil, comeback = a.config.comeback and p.comeback,
          spread = function(n) return n > 0 and math.random(0, n) or 0 end })
        -- Another revision of the settings begins anew.
        if type(was) == "table" and was.rev == a.config.rev and type(was.ways) == "table" then
          local last = was.ways[p.id]
          if about or type(last) == "table" and last.reason ~= "failed" then recovery.restore(one.state, last, now) end
        end
      end
      w.rules[p.id] = one
    end
  end
  return w
end

function M.run()
  -- It lives for weeks on a router with little memory: collect sooner than Lua would.
  collectgarbage("setpause", 120)
  fs.mkdirr(RAM .. "/ask"); fs.chmod(RAM, "0700")
  M.clean()
  local w = begin()
  if not w then return 0 end
  local pid
  while true do
    local now = clock()
    beat(w)
    local quick = build.md5_quick(build.DIR .. "/applied.json")
    if quick ~= w.quick then
      if build.md5(build.DIR .. "/applied.json") ~= w.mark then
        if w.job then w.job.cancel = true; end_job(w, now) end
        stop_counting(w)
        w = begin(w)
        if not w then return 0 end
        beat(w)
        pid = nil
      end
      w.quick = quick
    end

    local queues = read(build.QUEUES)
    for k, q in ipairs(w.numbers.queues) do
      local there = build.queue_held(q, queues)
      if w.handlers[k] ~= there then
        if w.handlers[k] ~= nil or not there then log(there and "notice" or "err", "the handler of profile " .. tostring(w.pool[k]) .. (there and " works again" or " is not there")) end
        w.handlers[k], w.dirty = there, true
      end
    end
    -- Xray has started anew, whoever did it: the Watchdog, the user, or procd after a crash.
    -- It knows nothing of what was said to the earlier one. Without any there is nobody to tell.
    local core = w.engine == "xray" and build.core_now(w.get, pid or "") or ""
    if core ~= "" and core ~= pid then
      if pid then for _, one in pairs(w.rules) do if one.balancer then one.set = nil end end end
      pid = core
    end
    -- What was asked for and what a check has found come first, to be done in this very round.
    asked(w, now)
    if w.job then end_job(w, now) end
    for id, one in pairs(w.rules) do
      local s = one.state
      if s then
        if s.handler(w.handlers[one.slot], now) then remember(w) end
        -- The table of TPROXY may have been built anew as well.
        if one.set and one.set ~= "profile" and one.p.early and now - (one.looked or 0) >= 10 then
          one.looked = now
          local chain = sys.exec("nft list chain inet " .. w.table .. " res_do_" .. id .. " 2>/dev/null")
          if chain == "" or chain:find((one.set == "reserve" and "" or "l4proto tcp ") .. "ct mark set", 1, true) then one.set = nil end
        end
        -- Also once in the beginning: an earlier process may have left another way.
        local way = wanted(one)
        if one.set == way then -- nothing to do
        elseif switch(w, id, way) then
          if one.said ~= way and (one.said or way ~= "profile") then
            log("notice", "rule " .. id .. ": new " .. (way == "reserve-tcp" and "TCP " or "") .. "connections go " .. (way ~= "profile" and "through the proxy (" .. s.reason .. ")" or "through the profile again"))
          end
          one.set, one.said, w.dirty = way, way, true
        -- Xray may let every rule wait: a new record comes before the rest of them.
        elseif build.md5_quick(build.DIR .. "/applied.json") ~= w.quick then break
        end
        beat(w)
      end
    end

    if not w.job then
      local keep = {}
      for _, at in ipairs(w.quota) do if now - at < M.QUOTA_TIME then keep[#keep + 1] = at end end
      w.quota = keep
      -- The one that has waited longest. Two requests may be needed.
      local next_id, due
      for id, one in pairs(w.rules) do
        local d = one.state and one.state.due
        if d and d <= now and (not due or d < due or d == due and id < next_id) then next_id, due = id, d end
      end
      if next_id and #w.quota + 2 <= M.QUOTA and not busy(w) then start_job(w, { id = next_id, kind = "watch" }, now) end
    end

    -- What counts must not stop what protects.
    if w.config.stats and not w.uncounted then
      local ok, why = pcall(function()
        w.count = w.count or start_counting(w, now)
        beat(w)
        read_events(w, now); count_traffic(w, now)
      end)
      if not ok then w.uncounted, w.dirty = true, true; log("err", "the traffic is not counted: " .. tostring(why)); stop_counting(w) end
    end
    show(w, now)

    if w.count then nixio.poll({ { fd = w.count.fd, events = nixio.poll_flags("in") } }, TICK * 1000)
      if nixio.waitpid(w.count.pid, "nohang") == w.count.pid then w.count.pid = nil; stop_counting(w); nixio.nanosleep(1) end
      nixio.nanosleep(0, 500000000)
    else nixio.nanosleep(TICK) end
  end
end

-- The part that runs on its own: one check.
function M.job()
  local job = jsonc.parse(read(RAM .. "/job.json"))
  if type(job) ~= "table" then return 1 end
  local mark = build.md5(build.DIR .. "/applied.json")
  local out
  if job.kind == "watch" then out = probe.watch(job.id)
  else out = probe.select(job, function() return build.md5(build.DIR .. "/applied.json") ~= mark end) end
  out.id = job.id
  out.context = { line = line(), rev = mark, program = M.program() }
  write(RAM .. "/job.out", out)
  return 0
end

M.line = line
function M.program() local st = fs.stat(build.ZAPRET .. "/nfq2/nfqws2"); return st and st.size .. "." .. st.mtime or "none" end
-- For tests/resource-files.lua.
M._asked, M._end_job, M._start_job, M._count, M._wanted, M._switch = asked, end_job, start_job, count_traffic, wanted, switch
return M
