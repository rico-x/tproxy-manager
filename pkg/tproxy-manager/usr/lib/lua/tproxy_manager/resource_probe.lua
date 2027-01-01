-- Asks one resource for its test answer over a way that is chosen here: straight out,
-- through a profile of zapret2, or through the proxy. Runs as a process of its own, one at
-- a time on the router, and says in the end what it saw. Everything it needs besides the
-- applied rules is in one nft table and one directory, both gone afterwards.
--
-- The way is proved, not supposed: the packets of a request are counted where the way
-- begins, and a request that was not seen there is no success.

local fs = require "nixio.fs"
local nixio = require "nixio"
local sys = require "luci.sys"
local utils = require "luci.model.cbi.tproxy_manager.utils"
local net = require "tproxy_manager.resource_net"
local model = require "tproxy_manager.resource_model"
local compile = require "tproxy_manager.resource_compile"
local build = require "tproxy_manager.resource_build"

local M = {}
local quote = utils.shellescape

M.TABLE = "tproxy_mgr_probe"
M.DIR = build.RAM .. "/probe"
M.PORT = 61300                -- 80 ports from here on: outside of what the kernel gives out
M.CANDIDATES, M.REQUESTS, M.SECONDS, M.BYTES, M.WAIT = 4, 12, 60, 2 * 1024 * 1024, 5

local hex = compile.hex
local function clock() return tonumber((utils.read_file("/proc/uptime"):match("^(%S+)"))) or 0 end
M.clock = clock

-- Addresses that a resource on the internet does not have: this router, its networks,
-- everything private, special and made up.
local CLOSED = { "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16",
  "198.18.0.0/15", "224.0.0.0/3", "::/8", "64:ff9b:1::/48", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8" }
function M.allowed(address, own)
  local hex_, fam = net.ip(address)
  if not hex_ then return false end
  local ranges = {}
  for _, list in ipairs({ CLOSED, own or {} }) do
    for _, c in ipairs(list) do
      local r, f = net.cidr(c)
      if r and f == fam then ranges[#ranges + 1] = r end
    end
  end
  return not net.inside(net.merge(ranges), hex_)
end
-- Networks of the router itself, those of its addresses included.
local function own_networks()
  local out = {}
  for a, b in sys.exec("ip -o addr show 2>/dev/null"):gmatch("inet6? (%S+)/(%d+)") do
    local h, fam = net.ip(a)
    -- An address of the provider is not its whole network.
    if h then
      out[#out + 1] = net.show(h)
      local bits = tonumber(b)
      if fam == 4 and M.allowed(a) == false then out[#out + 1] = net.cidrs({ (net.network(h, bits, fam, true)) })[1] end
    end
  end
  return out
end

-- The addresses of a name, as the clients of this router get them.
function M.resolve(name)
  local out, answer = { [4] = {}, [6] = {} }, false
  for line in sys.exec("nslookup -timeout=2 -retry=1 " .. quote(name) .. " 127.0.0.1 2>/dev/null"):gmatch("[^\n]+") do
    if line:match("^Name:") then answer = true end
    local a = answer and line:match("^Address[ %d]*:%s*(%S+)")
    local h, fam = net.ip(a or "")
    if h then table.insert(out[fam], net.show(h)) end
  end
  return out
end

-- One way for the ports from..to of this router.
local function rules(numbers, way, from, to)
  local field = compile.field(numbers)
  local set = "ct mark set ct mark & " .. hex(0xffffffff - field) .. " | "
  local ports, original = "tcp sport " .. from .. "-" .. to, "ct original proto-src " .. from .. "-" .. to
  local out = { "table inet " .. M.TABLE .. " { }", "delete table inet " .. M.TABLE, "table inet " .. M.TABLE .. " {",
    "  comment \"check of a resource, tproxy-manager\"", "  counter way { }",
    "  chain output { type filter hook output priority mangle - 1; policy accept;",
    "    " .. ports .. " " .. set .. hex(compile.value(numbers, way.slot and way.slot + 1 or 1)) .. ((way.queue or way.slot) and numbers.aside ~= 0 and " meta mark set meta mark | " .. hex(numbers.aside) or "") .. (way.queue and "" or " counter name way"),
    "  }" }
  if way.queue then
    out[#out + 1] = "  chain raw { type filter hook output priority raw; policy accept; meta mark & " .. hex(numbers.own) .. " == " .. hex(numbers.own) .. " notrack; }"
    out[#out + 1] = "  chain post { type filter hook postrouting priority 102; policy accept;"
    out[#out + 1] = "    meta mark & " .. hex(numbers.own) .. " == " .. hex(numbers.own) .. " accept"
    out[#out + 1] = "    ct direction original meta l4proto tcp " .. original .. " ct original packets <= " .. compile.FIRST_PACKETS .. " counter name way queue num " .. way.queue
    out[#out + 1] = "  }"
  end
  out[#out + 1] = "}"
  return table.concat(out, "\n") .. "\n"
end
M.rules = rules

local function counter(name, table_)
  return tonumber(sys.exec("nft list counter inet " .. table_ .. " " .. name .. " 2>/dev/null"):match("packets (%d+)")) or 0
end

-- What an answer says: "ok", "other" (somebody answered something else), "limited",
-- "login", "network" (no answer).
function M.verdict(got, check)
  if got.code == 0 then return "network" end
  if got.code == 429 then return "limited" end
  if got.code ~= check.status and (got.code == 401 or got.code == 403 or got.code == 407) then return "login" end
  if got.code ~= check.status then return "other" end
  if check.marker and not got.body:find(check.marker, 1, true) then return "other" end
  return "ok"
end

-- s: numbers, check, address, dir, budget. way: { kind = "direct" | "slot" | "queue" |
-- "proxy", slot, queue, port }. Returns the verdict and what was measured.
function M.request(s, way)
  local b = s.budget
  if b.requests >= M.REQUESTS or b.bytes >= M.BYTES or clock() - b.from > M.SECONDS - 1 then return "budget" end
  b.requests = b.requests + 1
  local scheme, host, port, path = s.check.url:match("^(https?)://([^/:]+):?(%d*)(.*)$")
  port = port ~= "" and port or scheme == "https" and "443" or "80"
  local from = M.PORT + (b.requests - 1) * 4
  local where, before = "", 0
  if way.kind == "proxy" then where = " --socks5-hostname 127.0.0.1:" .. way.port
  else
    local file = s.dir .. "/way.nft"
    if not utils.write_whole(file, rules(s.numbers, way, from, from + 3)) then return "internal" end
    if sys.call("nft -f " .. quote(file) .. " 2>/dev/null") ~= 0 then return "internal" end
    where = " --noproxy '*' --local-port " .. from .. "-" .. from + 3 .. " --resolve " .. quote(host .. ":" .. port .. ":" .. (s.address:find(":", 1, true) and "[" .. s.address .. "]" or s.address))
    if way.kind == "slot" then before = counter("queued" .. way.slot, compile.TABLE) end
  end
  local left = math.min(M.WAIT, M.SECONDS - (clock() - b.from))
  local body = s.dir .. "/body"
  fs.remove(body)
  local said = sys.exec("curl -q -s -g --proto '=http,https' --max-time " .. string.format("%.1f", left) .. " --max-filesize 262144 -A Mozilla/5.0 -o " .. quote(body)
    .. " -w '%{http_code} %{size_download} %{time_total}'" .. where .. " " .. quote(scheme .. "://" .. host .. ":" .. port .. (path ~= "" and path or "/")) .. " 2>/dev/null; echo \" $?\"")
  local code, size, took, rc = said:match("^(%d+) (%d+) ([%d.]+) (%d+)")
  local got = { code = tonumber(code) or 0, size = tonumber(size) or 0, took = tonumber(took) or 0, body = utils.read_file(body) }
  if rc ~= "0" then got.code = 0 end
  b.bytes = b.bytes + math.max(got.size, #got.body)
  fs.remove(body)
  local verdict = M.verdict(got, s.check)
  if verdict == "ok" and way.kind ~= "proxy" then
    if counter("way", M.TABLE) == 0 or way.kind == "slot" and counter("queued" .. way.slot, compile.TABLE) <= before then verdict = "unproved" end
  end
  s.log[#s.log + 1] = { way = way.name or way.kind, verdict = verdict, code = got.code, ms = math.floor(got.took * 1000) }
  return verdict
end

--------------------------------------------------------------------------
-- A handler for a profile that is not in use
--------------------------------------------------------------------------

local function start_handler(s, profile)
  local queues, queue = utils.read_file(build.QUEUES), nil
  for q = build.QUEUE_LAST, build.QUEUE_FIRST, -1 do if not build.queue_held(q, queues) then queue = q; break end end
  local lib = build.library()
  if not queue or not lib then return nil end
  local pid = utils.trim(sys.exec(quote(build.ZAPRET .. "/nfq2/nfqws2") .. " --comment=tpm-resources-probe --qnum=" .. queue .. " --fwmark=" .. s.numbers.own
    .. lib .. " " .. build.handler_args(profile) .. " >/dev/null 2>&1 & echo $!"))
  fs.writefile(s.dir .. "/handler", pid .. "\n")
  for _ = 1, 30 do
    if build.queue_held(queue) then return { kind = "queue", queue = queue, name = profile.id }, pid end
    nixio.nanosleep(0, 100000000)
  end
  sys.call("kill " .. pid .. " 2>/dev/null")
end
local function stop_handler(s, pid)
  if pid then sys.call("kill " .. pid .. " 2>/dev/null") end
  fs.remove(s.dir .. "/handler")
end

-- Nothing of a check stays, however it ended.
function M.clean()
  local pid = utils.trim(utils.read_file(M.DIR .. "/handler"))
  if pid:match("^%d+$") and utils.read_file("/proc/" .. pid .. "/cmdline"):find("tpm-resources-probe", 1, true) then sys.call("kill " .. pid .. " 2>/dev/null") end
  sys.call("nft delete table inet " .. M.TABLE .. " 2>/dev/null; rm -rf " .. quote(M.DIR))
end

--------------------------------------------------------------------------
-- Tasks
--------------------------------------------------------------------------

-- What must go through the proxy for anybody is never asked for past it.
function M.protected(config, name, address)
  local strict = {}
  for _, p in ipairs(config.policies) do
    if p.on and p.mode == "proxy" then strict[#strict + 1] = { id = p.id, name = p.name, on = true, mode = "proxy", list = p.list, proto = "any", family = "any" } end
  end
  if #strict == 0 then return false end
  local built = model.build({ lists = config.lists, devices = {}, profiles = {}, policies = strict }, build.geo(), { nets = true, names = true })
  if not built then return true end
  local h, fam = net.ip(address)
  local d = model.decide(built, { address = h, family = fam, proto = "tcp", name = name })
  return d.way ~= "as_before" or #d.unsure > 0
end

local function session(check, family)
  local a = build.applied()
  if not a then return nil, "off" end
  fs.mkdirr(M.DIR); fs.chmod(M.DIR, "0700")
  local s = { applied = a, numbers = a.numbers, check = check, dir = M.DIR, log = {}, budget = { requests = 0, bytes = 0, from = clock() } }
  local name = check.url:match("^https?://([^/:]+)")
  local h = net.ip(name)
  local found = h and { [#h == 8 and 4 or 6] = { net.show(h) } } or M.resolve(name)
  local own, closed = own_networks(), false
  for _, fam in ipairs(family == 4 and { 4 } or family == 6 and { 6 } or { 4, 6 }) do
    for _, address in ipairs(found[fam] or {}) do
      if M.allowed(address, own) then s.address = s.address or address else closed = address end
    end
  end
  -- An answer that mixes both is somebody trying: nothing is asked then.
  if closed then return nil, "closed_address", closed end
  if not s.address then return nil, "no_address" end
  s.family = s.address:find(":", 1, true) and 6 or 4
  if M.protected(a.config, not h and name or nil, s.address) then return nil, "protected" end
  return s
end

local function result(s, outcome, more)
  local out = { outcome = outcome, log = s and s.log or {}, requests = s and s.budget.requests or 0, at = os.time() }
  for k, v in pairs(more or {}) do out[k] = v end
  return out
end

-- Does the profile of a rule work now? "ok", "fail" (the reserve works and it does not) or
-- "unsure" with the reason.
function M.watch(rule)
  local a = build.applied()
  local p = a and model.by_id(a.config.policies)[rule]
  if not p or not p.check or not p.profile then return result(nil, "unsure", { why = "off" }) end
  if not model.checked(p, model.by_id(a.config.profiles)[p.profile]) then return result(nil, "unsure", { why = "no_tcp" }) end
  local slot
  for k, id in ipairs(a.pool) do if id == p.profile then slot = k end end
  local s, why, detail = session(p.check, p.family)
  if not s then return result(nil, "unsure", { why = why, detail = detail }) end
  local through = M.request(s, { kind = "slot", slot = slot, name = p.profile })
  if through == "ok" then return result(s, "ok") end
  local reserve = a.numbers.ports.probe and M.request(s, { kind = "proxy", port = a.numbers.ports.probe }) or "none"
  if reserve == "ok" and (through == "network" or through == "other") then return result(s, "fail") end
  return result(s, "unsure", { why = through == "network" and "both" or through })
end

-- Which way works for a resource. job: check, family, direct (may be asked without
-- anything), order (profiles, those with a success first), rule (its rule, if any).
-- cancelled(): the user gave up or the settings are other ones.
function M.select(job, cancelled)
  local s, why, detail = session(job.check, job.family)
  if not s then return result(nil, "unsure", { why = why, detail = detail }) end
  local a = s.applied
  local function twice(way)
    local first = M.request(s, way)
    if first ~= "ok" then return first end
    return M.request(s, way)
  end
  local control = "none"
  if a.numbers.ports.probe then
    control = M.request(s, { kind = "proxy", port = a.numbers.ports.probe })
    -- The control does not work: nothing can be said about a profile either.
    if control ~= "ok" then return result(s, "control", { why = control }) end
  end
  if cancelled() then return result(s, "cancelled") end
  if job.direct then
    local direct = twice({ kind = "direct" })
    if direct == "ok" then return result(s, "direct") end
    if direct == "budget" then return result(s, "unsure", { why = "budget" }) end
  end
  local profiles, tried, seen = model.by_id(a.config.profiles), 0, {}
  for _, id in ipairs(job.order) do
    local profile = profiles[id]
    if profile and profile.tcp and not seen[id] and tried < M.CANDIDATES then
      seen[id], tried = true, tried + 1
      if cancelled() then return result(s, "cancelled") end
      local way, pid
      for k, used in ipairs(a.pool) do if used == id then way = { kind = "slot", slot = k, name = id } end end
      if not way then way, pid = start_handler(s, profile) end
      local got = way and twice(way) or "internal"
      stop_handler(s, pid)
      if got == "ok" then return result(s, "profile", { profile = id, tried = tried, family = s.family }) end
      if got == "budget" then return result(s, "unsure", { why = "budget" }) end
    end
  end
  if tried == 0 then return result(s, "unsure", { why = "no_candidates" }) end
  if control ~= "ok" then return result(s, "unsure", { why = "no_control" }) end
  return result(s, "none", { tried = tried })
end

return M
