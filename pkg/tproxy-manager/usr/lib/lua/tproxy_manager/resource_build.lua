-- Resource routing on this router: reads what the compiler needs, produces the files of a
-- generation and makes them work. The files change only in a transaction of Safe Apply.
--
--   /etc/tproxy-manager/resources.json         the settings, as the page saves them
--   /etc/tproxy-manager/resources/applied.json the settings and numbers that work now
--   .../prerouting.nft, table.nft, handlers, names    what they were turned into
--   <Xray configs>/zy-tproxy-manager-resources_tail.json   the addition to Xray
--
-- Without the settings none of these exist.

local fs = require "nixio.fs"
local nixio = require "nixio"
local jsonc = require "luci.jsonc"
local sys = require "luci.sys"
local utils = require "luci.model.cbi.tproxy_manager.utils"
local engines = require "tproxy_manager.engines"
local net = require "tproxy_manager.resource_net"
local model = require "tproxy_manager.resource_model"
local compile = require "tproxy_manager.resource_compile"
local json = require "tproxy_manager.json_tree"
local dpi = require "tproxy_manager.dpi"

local M = {}

local PKG = "tproxy-manager"
local quote = utils.shellescape
M.CONFIG = os.getenv("TPM_RESOURCES_JSON") or "/etc/tproxy-manager/resources.json"
M.DIR = os.getenv("TPM_RESOURCES_DIR") or "/etc/tproxy-manager/resources"
M.RAM = "/var/run/tproxy-manager-resources"
M.SERVICE = "/etc/init.d/tproxy-manager-resources"
M.PROGRAM = "/usr/libexec/tproxy-manager/resources"
M.AUTOSTART = "/etc/rc.d"
M.CORE = "/var/run/tproxy-manager-resources.core"
M.ZAPRET = os.getenv("TPM_DPI_ZAPRET_DIR") or "/opt/zapret2"
M.QUEUES = "/proc/net/netfilter/nfnetlink_queue"
M.PORT_FIRST, M.PORT_LAST = 61500, 61999
M.QUEUE_FIRST, M.QUEUE_LAST = 61100, 61163

local function read(path) return utils.read_file(path) end
function M.md5(path) return sys.exec("md5sum < " .. quote(path) .. " 2>/dev/null"):match("^%x+") or "-" end

--------------------------------------------------------------------------
-- The settings
--------------------------------------------------------------------------

-- JSON as a table, for normalize(). null is refused here: a table cannot tell it from a
-- field that is not there, and that would be read as its default.
function M.parse(data)
  local ok, raw = pcall(jsonc.parse, data)
  if not ok or type(raw) ~= "table" then return nil, { { "version" } } end
  if data:find("null", 1, true) and data:gsub("\\.", ""):gsub('"[^"]*"', '""'):find("null", 1, true) then return nil, { { "value", nil, "null" } } end
  return raw
end

-- The settings of a file, the saved ones without a path. No saved settings are an empty set
-- of them: nothing was set up yet. Everything else that is not read comes with a second
-- value, the reasons; what is returned then is for the page and never to be written. The
-- third one is the text that was read, nil without a file.
function M.load(path)
  local file = path or M.CONFIG
  local st, code = fs.stat(file)
  if not st then
    if not path and code == nixio.const.ENOENT and not fs.lstat(file) then return model.empty() end
    return model.empty(), { { code == nixio.const.ENOENT and "no_file" or "not_read", nil, file } }
  end
  if st.type ~= "reg" then return model.empty(), { { "not_read", nil, file } } end
  if st.size > model.LIMITS.file then return model.empty(), { { "file_large" } } end
  local fh = io.open(file, "rb")
  local data = fh and fh:read("*a")
  if fh then fh:close() end
  if not data or #data < st.size then return model.empty(), { { "not_read", nil, file } } end
  local raw, wrong = M.parse(data)
  if wrong then return model.empty(), wrong end
  local config, bad = model.normalize(raw)
  if not config then return model.empty(), bad end
  return config, nil, data
end

-- Stable text: the same settings give the same bytes.
function M.text(config) return json.write(json.node(M.lists_marked(config))) .. "\n" end

-- One item, or all settings, as stable text.
function M.item_text(item) return json.write(json.node(M.lists_marked({ lists = { item }, devices = {}, profiles = {}, policies = {} }).lists)) end

-- Empty lists would be written as objects.
local LISTS = { "lists", "devices", "profiles", "policies" }
function M.lists_marked(config)
  local out = {}
  for k, v in pairs(config) do out[k] = v end
  for _, name in ipairs(LISTS) do
    local items = { list = true }
    for i, item in ipairs(config[name]) do
      local one = {}
      for k, v in pairs(item) do
        if type(v) == "table" and (v[1] ~= nil or next(v) == nil) then local l = { list = true }; for j, x in ipairs(v) do l[j] = x end; v = l end
        one[k] = v
      end
      items[i] = one
    end
    out[name] = items
  end
  return out
end

-- What works now. nil when resource routing is off; nil and a reason when the record is
-- there and cannot be read, which is never the same as "off".
function M.applied()
  if not fs.lstat(M.DIR .. "/applied.json") then return nil end
  local a = M.parse(read(M.DIR .. "/applied.json"))
  if type(a) ~= "table" or type(a.numbers) ~= "table" then return nil, "record" end
  local config = model.normalize(a.config)
  if not config then return nil, "record" end
  a.config = config
  a.numbers.ports, a.numbers.queues = a.numbers.ports or {}, a.numbers.queues or {}
  return a
end

--------------------------------------------------------------------------
-- What the compiler looks at
--------------------------------------------------------------------------

function M.assets()
  local dir = utils.trim(sys.exec("uci -q get xray.config.datadir 2>/dev/null"))
  dir = dir ~= "" and dir:gsub("/+$", "") or "/usr/share/xray"
  return dir
end

-- The GEO files, opened when they are asked for.
function M.geo(dir)
  dir = dir or M.assets()
  local index = {}
  local function open(name)
    if index[name] == nil then
      local found, why = net.geo_index(dir .. "/" .. name)
      index[name] = found or false
      index[name .. "?"] = why
    end
    return index[name], index[name .. "?"]
  end
  return {
    dir = dir,
    ip = function(name)
      local i, why = open("geoip.dat")
      if not i then return nil, why end
      return net.geoip(dir .. "/geoip.dat", i, name, model.LIMITS.networks)
    end,
    site = function(name, attr)
      local i, why = open("geosite.dat")
      if not i then return nil, why end
      return net.geosite(dir .. "/geosite.dat", i, name, attr, model.LIMITS.names)
    end,
    has_site = function(name)
      local i, why = open("geosite.dat")
      if not i then return nil, why end
      return i[name:match("^[^@]+"):upper()] ~= nil, "geo_category"
    end,
  }
end

local DEFAULTS
local function setting(get, key)
  DEFAULTS = DEFAULTS or require("tproxy_manager.safe_apply").DEFAULTS
  local v = get(key)
  if type(v) == "table" then v = table.concat(v, " ") end
  if v == nil or v == false or v == "" then return DEFAULTS[key] end
  return tostring(v)
end

-- The settings of TPROXY as the interception script will read them. list: { path, text },
-- a list that is not written yet.
function M.tproxy(get, list)
  local out = { ifaces = {}, bypass = { [4] = {}, [6] = {} } }
  local function lines(key)
    local path, r = setting(get, key), {}
    local text = list and list.path == path and list.text or read(path)
    for line in (text .. "\n"):gmatch("([^\n]*)\n") do
      line = utils.trim((line:gsub("#.*$", "")))
      if line ~= "" then r[#r + 1] = line end
    end
    return r
  end
  for name in setting(get, "ifaces"):gmatch("%S+") do out.ifaces[#out.ifaces + 1] = name end
  out.ipv6 = setting(get, "ipv6_enabled") == "1"
  local common = setting(get, "tproxy_port")
  local tcp, udp = setting(get, "tproxy_port_tcp"), setting(get, "tproxy_port_udp")
  out.port_tcp, out.port_udp = tonumber(tcp ~= "" and tcp or common), tonumber(udp ~= "" and udp or common)
  out.mode, out.src_mode = setting(get, "port_mode"), setting(get, "src_mode")
  out.ports = #lines("ports_file") > 0
  for fam, key in pairs({ [4] = "bypass_v4_file", [6] = "bypass_v6_file" }) do
    for _, line in ipairs(lines(key)) do
      local addr, bits = line:match("^([^/%s]+)/?(%d*)")
      local h, f = net.ip(addr or "")
      if h and f == fam then
        local r = net.network(h, math.min(tonumber(bits) or #h * 4, #h * 4), f, true)
        out.bypass[fam][#out.bypass[fam] + 1] = r
      end
    end
    out.bypass[fam] = net.merge(out.bypass[fam])
  end
  out.table = setting(get, "nft_table")
  out.marks = setting(get, "fwmark_tcp") .. " " .. setting(get, "fwmark_udp")
  return out
end

local function engine_dir(get, id)
  local v = get(id .. "_profile_config_dir")
  if v and v ~= "" then return v end
  return engines.def(id).config_dir
end
function M.overlay_path(get) return engine_dir(get, "xray") .. "/" .. compile.OVERLAY end

-- The config of Xray with everything but our addition, or with `overlay` in its place.
local function xray_dir(get, overlay)
  local from = engine_dir(get, "xray")
  local dir = utils.private_dir("/tmp", "tpm-resources")
  if not dir then return nil end
  for name in fs.dir(from) or function() end do
    if name:match("%.json$") and name ~= compile.OVERLAY then fs.symlink(from .. "/" .. name, dir .. "/" .. name) end
  end
  if overlay then
    local fd = utils.create_exclusive(dir .. "/" .. compile.OVERLAY)
    if fd then fd:write(overlay); fd:close() end
  end
  return dir
end
local function xray(dir, command)
  local bin = engines.binary_path("xray")
  if bin == "" then return 127, "" end
  local out = sys.exec("XRAY_LOCATION_ASSET=" .. quote(M.assets()) .. " " .. quote(bin) .. " run " .. command .. " -confdir " .. quote(dir) .. " 2>" ..
    quote(dir .. "/errors.txt") .. "; printf '\\n__rc__%d' $?")
  return tonumber(out:match("\n__rc__(%d+)$")) or 1, (out:gsub("\n__rc__%d+$", ""))
end
local function drop_dir(dir) sys.call("rm -rf " .. quote(dir) .. " >/dev/null 2>&1") end

function M.core(get)
  local dir = xray_dir(get)
  if not dir then return nil, "no temporary directory" end
  local rc, out = xray(dir, "-dump")
  local said = read(dir .. "/errors.txt")
  drop_dir(dir)
  if rc ~= 0 then return nil, said:match("([^\n]+)\n*$") or "xray" end
  local start = out:find("{", 1, true)
  local tree, why = json.parse(start and out:sub(start) or out)
  return tree, why
end
-- Whether Xray takes its config with the addition.
function M.core_accepts(get, overlay)
  local dir = xray_dir(get, overlay)
  if not dir then return nil, "no temporary directory" end
  local rc, out = xray(dir, "-test")
  local said = out .. "\n" .. read(dir .. "/errors.txt")
  drop_dir(dir)
  if rc == 0 then return true end
  return nil, require("tproxy_manager.engine_service").reason(said)
end

-- Addresses a DNS of the engine may give out instead of the real ones: the usual pools
-- and those that the configs name.
function M.fake_pools(get)
  local out = { [4] = {}, [6] = {} }
  local function add(text) local r, fam = net.cidr(text); if r then out[fam][#out[fam] + 1] = r end end
  add("198.18.0.0/15"); add("fc00:18::/32")
  for _, id in ipairs(engines.ORDER) do
    local dir = engine_dir(get, id)
    for name in dir and fs.dir(dir) or function() end do
      if name:match("%.json$") or name:match("%.ya?ml$") then
        local text = read(dir .. "/" .. name)
        for _, key in ipairs({ "inet4_range", "inet6_range", "ipPool", "fake%-ip%-range6?" }) do
          for value in text:gmatch(key .. "[\"']?%s*:%s*[\"']?([%x.:]+/%d+)") do
            local addr, bits = value:match("^(.-)/(%d+)$")
            local h, fam = net.ip(addr)
            if h and tonumber(bits) <= #h * 4 then out[fam][#out[fam] + 1] = net.network(h, tonumber(bits), fam, true) end
          end
        end
      end
    end
  end
  out[4], out[6] = net.merge(out[4]), net.merge(out[6])
  return out
end

-- The rules of nft without the tables of this package that are built anew.
local function without_own(ruleset)
  local blocks, out = {}, {}
  for block in (ruleset .. "\n"):gmatch("(table .-\n}\n)") do blocks[#blocks + 1] = block end
  for _, block in ipairs(blocks) do
    -- A check that goes on has a table for its minute; its queue is seen in the kernel's list.
    if not block:match("^table inet " .. compile.TABLE .. " ") and not block:match("^table inet tproxy_mgr_probe ") and not block:find('\tcomment "TPROXY rules of tproxy%-manager"') and not (block:find("\tset bypass_cidrs {", 1, true) and block:find("\tset src_bypass4 {", 1, true)) then
      out[#out + 1] = block
    end
  end
  return table.concat(out)
end

function M.offloaded(ruleset)
  return ruleset:find("flow add @", 1, true) ~= nil or ruleset:find("flow offload @", 1, true) ~= nil or ruleset:find("\n\tflowtable ", 1, true) ~= nil
end

local function has(value, bit) return math.floor(value / bit) % 2 == 1 end

-- Living connections that were let out by a decision of some generation. Those of the
-- engine are not here: that decision means the same in all of them. A closed connection
-- does not matter either, a new one with the same ports is a new entry.
function M.connections(numbers, text)
  local out = {}
  for line in text:gmatch("[^\n]+") do
    local mark = tonumber(line:match(" mark=(%d+)"))
    if mark and mark ~= 0 and not line:find(" TIME_WAIT ", 1, true) and not line:find(" CLOSE ", 1, true) then
      local code, gen = compile.meaning(numbers, mark)
      if gen and code ~= 0 then out[#out + 1] = { gen = gen, dst = line:match(" dst=(%S+)") } end
    end
  end
  return out
end
-- Forgets the connections of a generation whose number is taken again. The kernel of
-- OpenWrt does that by address. Returns whether none is left.
function M.forget(numbers)
  local path = "/proc/net/nf_conntrack"
  for _ = 1, 3 do
    local done, left = {}, false
    for _i, c in ipairs(M.connections(numbers, read(path))) do
      if c.gen == numbers.gen then
        left = true
        if not done[c.dst] then done[c.dst] = true; local fd = io.open(path, "w"); if fd then fd:write(c.dst .. "\n"); fd:close() end end
      end
    end
    if not left then return true end
  end
  return false
end

-- Marks, queues and ports nobody else uses; those in use already stay when they can.
function M.numbers(plan, s, old, stay)
  local used, queue_used, aside = {}, {}, 0
  local function use(v) v = tonumber(v); if v then used[#used + 1] = v end end
  for word in s.marks:gmatch("%S+") do use(word) end
  for line in s.rules:gmatch("[^\n]+") do
    local mark, mask = line:match("fwmark (%w+)/?(%w*)")
    use(mark); use(mask)
  end
  for raw in s.ruleset:gmatch("[^\n]+") do
    local line = raw:gsub('"[^"]*"', '""')
    if line:find("mark", 1, true) then for _, value in ipairs(dpi.marks_in(line)) do use(value) end end
    -- Somebody writes the whole mark of a connection: ours would be lost.
    if line:find("ct mark set ", 1, true) and not line:find("ct mark set ct mark", 1, true) then return nil, "mark_conflict", utils.trim(line) end
    if raw:find('xt %w+ "CONNMARK"') then return nil, "mark_conflict", utils.trim(line) end
    if #plan.pool > 0 then
      if raw:find("NFQUEUE", 1, true) then return nil, "foreign_queue", utils.trim(line) end
      local to = line:match("%f[%w]queue .-to ([%d%-]+)") or line:match("%f[%w]queue num ([%d%-]+)")
      if to or line:find("%f[%w]queue flags") or line:find("%f[%w]queue to") then
        if line:find("mark & 0x40000000 == 0x00000000", 1, true) then aside = dpi.ZAPRET_MARK
        elseif not (line:find("mark & 0x%x+ == 0x0*[1-9a-f]") or line:find("mark & 0x%x+ != 0x0+%f[%X]") or line:find("ct reply packets", 1, true) or line:find("ct direction reply", 1, true)) then
          return nil, "foreign_queue", utils.trim(line)
        end
      end
    end
    local from, to = raw:match("queue .-to (%d+)%-?(%d*)")
    if not from then from, to = raw:match("queue num (%d+)%-?(%d*)") end
    if from then for n = tonumber(from), tonumber(to) or tonumber(from) do queue_used[n] = true end end
  end
  local free = {}
  for _, bit in ipairs(dpi.MARK_BITS) do
    local taken = false
    for _, value in ipairs(used) do taken = taken or has(value, bit) end
    if not taken then free[#free + 1] = bit end
  end
  local numbers = { aside = aside, ports = {}, queues = {} }
  local keep = old ~= nil
  for _, bit in ipairs(old and { old.own, unpack(old.bits) } or {}) do
    local ok = false
    for _, f in ipairs(free) do ok = ok or f == bit end
    keep = keep and ok
  end
  -- The checks of links and the working strategy of the Watchdog need three of their own.
  if #free < 9 then return nil, "mark_bits", tostring(#free) end
  if keep then numbers.bits, numbers.own = old.bits, old.own
  else numbers.bits, numbers.own = { free[1], free[2], free[3], free[4], free[5] }, free[6] end

  -- A generation that no living connection remembers. When every one is in use, the
  -- oldest: what is left of it is forgotten when the new rules are applied.
  local was, alive = old and keep and old.gen or -1, {}
  for _, c in ipairs(M.connections(numbers, s.conntrack)) do alive[c.gen] = true end
  if stay and was >= 0 then numbers.gen, numbers.reused = was, old.reused end
  for i = 1, numbers.gen and 0 or compile.GENERATIONS do
    local gen = (was + i) % compile.GENERATIONS
    if gen ~= was and not alive[gen] then numbers.gen = gen; break end
  end
  if not numbers.gen then numbers.gen, numbers.reused = (was + 1) % compile.GENERATIONS, true end

  local mine = {}
  for _, q in ipairs(old and old.queues or {}) do mine[q] = true end
  for line in s.queues:gmatch("[^\n]+") do
    local n = tonumber(line:match("^%s*(%d+)"))
    if n and not mine[n] then queue_used[n] = true end
  end
  local n = M.QUEUE_FIRST
  for k = 1, #plan.pool do
    local was = old and old.queues[k]
    if was and not queue_used[was] then numbers.queues[k] = was; queue_used[was] = true
    else
      while n <= M.QUEUE_LAST and (queue_used[n] or mine[n]) do n = n + 1 end
      if n > M.QUEUE_LAST then return nil, "queue_busy" end
      numbers.queues[k], queue_used[n] = n, true
    end
  end

  local own, taken = {}, {}
  for _, port in pairs(old and old.ports or {}) do own[port] = true end
  for port in s.sockets:gmatch("\n%s*%d+: %x+:(%x+) ") do
    port = tonumber(port, 16)
    if not own[port] then taken[port] = true end
  end
  taken[s.port_tcp], taken[s.port_udp] = true, true
  local keys = {}
  for i, class in ipairs(plan.classes) do keys[i] = class.key end
  if plan.probe then keys[#keys + 1] = "probe" end
  for _, key in ipairs(keys) do
    local was = old and old.ports[key]
    if was and not taken[was] then numbers.ports[key] = was; taken[was] = true end
  end
  local port = M.PORT_FIRST
  for _, key in ipairs(keys) do
    if not numbers.ports[key] then
      while port <= M.PORT_LAST and (taken[port] or own[port]) do port = port + 1 end
      if port > M.PORT_LAST then return nil, "ports_busy" end
      numbers.ports[key], taken[port] = port, true
    end
  end
  return numbers
end

--------------------------------------------------------------------------
-- A generation
--------------------------------------------------------------------------

function M.library()
  local out = ""
  for _, name in ipairs({ "zapret-lib", "zapret-antidpi" }) do
    local file = M.ZAPRET .. "/lua/" .. name .. ".lua"
    if not fs.access(file) then file = file .. ".gz" end
    if not fs.access(file) then return nil end
    out = out .. " --lua-init=@" .. file
  end
  return out
end
-- The options of a handler. The program is the user's own zapret2.
function M.handler_args(profile)
  local kinds = {}
  if profile.tcp then kinds[#kinds + 1] = "tls"; kinds[#kinds + 1] = "http" end
  if profile.udp then kinds[#kinds + 1] = "quic" end
  return "--filter-l7=" .. table.concat(kinds, ",") .. " " .. profile.args
end

local function memory_kb() return tonumber(read("/proc/meminfo"):match("MemAvailable:%s*(%d+)")) or 0 end
M.HANDLER_KB = 6000
M.RESERVE_KB = 16000

-- The network of the router, as numbers() needs it.
function M.state(get, tproxy)
  local s = { marks = tproxy.marks, port_tcp = tproxy.port_tcp, port_udp = tproxy.port_udp }
  local ruleset = sys.exec("nft -t list ruleset 2>/dev/null")
  if read("/proc/net/ip_tables_names") ~= "" then ruleset = ruleset .. sys.exec("iptables-legacy-save 2>/dev/null") end
  s.offload = M.offloaded(ruleset) or utils.trim(sys.exec("uci -q get firewall.@defaults[0].flow_offloading 2>/dev/null")) == "1"
  s.ruleset = without_own(ruleset)
  s.rules = sys.exec("ip rule 2>/dev/null; ip -6 rule 2>/dev/null")
  s.queues = read(M.QUEUES)
  s.conntrack = read("/proc/net/nf_conntrack")
  s.sockets = read("/proc/net/tcp") .. "\n" .. read("/proc/net/udp") .. "\n" .. read("/proc/net/tcp6") .. "\n" .. read("/proc/net/udp6")
  return s
end

-- config: normalized settings. get: reads options of the TPROXY settings that will work
-- with them. Returns { files = { { path, text or false } }, plan, warnings, numbers } or
-- nil and errors.
function M.generate(config, get, list, stay)
  local old = M.applied()
  local overlay_path = M.overlay_path(get)
  local paths = { M.CONFIG, M.DIR .. "/applied.json", M.DIR .. "/prerouting.nft", M.DIR .. "/table.nft", M.DIR .. "/handlers", overlay_path, M.DIR .. "/names" }
  local function files(...)
    local out = {}
    for i, text in ipairs({ ... }) do out[i] = { path = paths[i], text = text } end
    return out
  end
  -- An address may be given to another device, and a permission would go with it.
  local notes = {}
  local devices = model.by_id(config.devices)
  for _, p in ipairs(config.policies) do
    local d = p.on and p.mode ~= "proxy" and p.device and devices[p.device]
    if d and #d.macs == 0 then notes[#notes + 1] = { "device_by_address", p.id, d.name } end
    if p.on and p.mode == "zapret_proxy" and p.test and p.check and not model.checked(p, model.by_id(config.profiles)[p.profile]) then notes[#notes + 1] = { "check_udp", p.id } end
  end
  if not config.enabled then return { files = files(M.text(config), false, false, false, false, false, false), warnings = {} } end
  local on = false
  for _, p in ipairs(config.policies) do on = on or p.on end
  if not on then return nil, { { "no_policies" } } end

  local tproxy = M.tproxy(get, list)
  local engine = engines.normalize(get("proxy_engine"))
  local state = M.state(get, tproxy)
  local env = { config = config, geo = M.geo(), engine = engine, tproxy = tproxy, pools = M.fake_pools(get), offload = state.offload,
    answers = fs.access("/usr/bin/ucode", "x") and fs.access("/usr/lib/ucode/socket.so") or false }
  if engine == "xray" then
    local why
    env.core, why = M.core(get)
    if not env.core then return nil, { { "core_config", nil, why } } end
  end
  local plan, bad = compile.plan(env)
  if not plan then return nil, bad end
  for _, one in ipairs(plan.policies) do
    for _, name in ipairs(one.set.sites) do
      local ok, why = env.geo.has_site(name)
      if not ok then return nil, { { why, one.p.list, "geosite:" .. name } } end
    end
  end
  if #plan.pool > 0 then
    if not fs.access(M.ZAPRET .. "/nfq2/nfqws2", "x") or not M.library() then return nil, { { "no_zapret" } } end
    if not fs.access(M.QUEUES) then return nil, { { "no_queue" } } end
    if memory_kb() < M.RESERVE_KB + M.HANDLER_KB * #plan.pool then return nil, { { "no_memory", nil, tostring(memory_kb()) } } end
    for _, profile in ipairs(plan.pool) do
      if sys.call(quote(M.ZAPRET .. "/nfq2/nfqws2") .. " --dry-run --qnum=1" .. M.library() .. " " .. M.handler_args(profile) .. " >/dev/null 2>&1") ~= 0 then
        return nil, { { "profile_refused", profile.id } }
      end
    end
  end
  for _, n in ipairs(notes) do bad[#bad + 1] = n end
  local numbers, why, detail = M.numbers(plan, state, old and old.numbers, stay)
  if not numbers then return nil, { { why, nil, detail } } end

  local function build(n)
    local handlers = {}
    for k, profile in ipairs(plan.pool) do
      handlers[k] = string.format("%d %d %d %s", k, n.queues[k], n.own, M.handler_args(profile))
    end
    return compile.fragment(plan, n), compile.table(plan, n, tproxy), table.concat(handlers, "\n") .. "\n", compile.overlay(env, plan, n) or false
  end
  local fragment, table_, handlers, overlay = build(numbers)
  if old then
    -- Nothing has changed but the generation: then nothing has to change.
    local same = {}
    for k, v in pairs(numbers) do same[k] = v end
    same.gen, same.reused = old.numbers.gen, old.numbers.reused
    local a, b, c, d = build(same)
    if a == read(paths[3]) and b == read(paths[4]) and c == read(paths[5]) and (d or "") == read(paths[6]) then
      numbers, fragment, table_, handlers, overlay = same, a, b, c, d
    end
  end
  if overlay and overlay ~= read(overlay_path) then
    local ok, said = M.core_accepts(get, overlay)
    if not ok then return nil, { { "core_refused", nil, said } } end
  end
  local tmp = utils.private_dir("/tmp", "tpm-resources")
  if tmp then
    -- The part for TPROXY is checked by its own script, with the rest of that table.
    local said = utils.write_whole(tmp .. "/table.nft", table_) and sys.exec("nft --check -f " .. quote(tmp .. "/table.nft") .. " 2>&1")
      or "Error: no space for a temporary file in /tmp"
    drop_dir(tmp)
    if said:find("Error", 1, true) then return nil, { { "nft_refused", nil, said:match("[^\n]*Error[^\n]*") } } end
  end

  local counted = {}
  for _, one in ipairs(plan.policies) do counted[one.p.id] = { v4 = #one.nets[4], v6 = #one.nets[6], names = one.domains and #one.domains or 0 } end
  local pool = { list = true }
  for k, profile in ipairs(plan.pool) do pool[k] = profile.id end
  local record = {
    config = M.lists_marked(config), numbers = { bits = numbers.bits, own = numbers.own, aside = numbers.aside, gen = numbers.gen, reused = numbers.reused,
      queues = #numbers.queues > 0 and numbers.queues or { list = true }, ports = numbers.ports },
    geo = { dir = env.geo.dir, ip = M.md5(env.geo.dir .. "/geoip.dat"), site = M.md5(env.geo.dir .. "/geosite.dat") },
    pool = pool, engine = engine, counted = counted, core = overlay and M.core_mark(get) or nil,
  }
  -- What the settings of TPROXY were when the rules were built.
  record.tproxy = M.tproxy_mark(get, list)
  return { files = files(M.text(config), json.write(json.node(record)) .. "\n", fragment, table_, handlers, overlay, compile.names(plan, tproxy) or false), plan = plan, warnings = bad,
    numbers = numbers, counted = counted }
end

-- The rules that work now, for a config of Xray or an engine that has changed since: the
-- addition to Xray repeats rules of the user and has to follow them. Everything else must
-- stay as it is, or a trial is needed. Returns true and whether a file was written, or nil
-- and errors. The addition and the record change together or not at all; a third value puts
-- the earlier ones back, it returns true or nil and errors. try: only looks.
function M.refresh(get, try)
  local a, damaged = M.applied()
  if damaged then return nil, { { "record" } } end
  if not a then return true, false end
  local engine = engines.normalize(get("proxy_engine"))
  if engine == a.engine and (engine ~= "xray" or M.core_mark(get) == a.core or not a.core) then return true, false end
  local made, wrong = M.generate(a.config, get, nil, true)
  if not made then return nil, wrong end
  for _, i in ipairs({ 3, 4, 5, 7 }) do
    if (made.files[i].text or "") ~= read(made.files[i].path) then return nil, { { "needs_trial" } } end
  end
  if try then return true, false end
  local function put(path, data)
    if data then utils.secure_write(path, data) else fs.remove(path) end
    if data then return fs.readfile(path) == data end
    return not fs.lstat(path)
  end
  local before, done = {}, {}
  for _, i in ipairs({ 6, 2 }) do
    local path = made.files[i].path
    before[path] = fs.readfile(path)
    if not before[path] and fs.lstat(path) then return nil, { { "not_read", nil, path } } end
  end
  local function undo()
    local left = {}
    for k = #done, 1, -1 do if not put(done[k], before[done[k]]) then left[#left + 1] = { "not_restored", nil, done[k] } end end
    if #left > 0 then return nil, left end
    return true
  end
  for _, i in ipairs({ 6, 2 }) do
    local f = made.files[i]
    done[#done + 1] = f.path
    if not put(f.path, f.text or nil) then
      local errors_ = { { "not_written", nil, f.path } }
      for _, e in ipairs(select(2, undo()) or {}) do errors_[#errors_ + 1] = e end
      return nil, errors_
    end
  end
  return true, true, undo
end
-- What to say when refresh() refuses.
function M.refused(errors)
  local text, out = require "tproxy_manager.resource_text", {}
  for _, e in ipairs(errors) do out[#out + 1] = text.reason(e) end
  return "resource routing: " .. table.concat(out, "; ")
end
-- Whether the applied rules can work with another engine. true, or nil and errors.
function M.fits_engine(get, id)
  return M.refresh(function(k) if k == "proxy_engine" then return id end return get(k) end, true)
end

-- Whether a new GEO file can take the place of the one in use. Xray reads its categories
-- by itself, so what a rule lets out directly would grow without anybody looking.
M.GROWTH, M.GROWTH_MIN = 2, 200
function M.geo_fits(file, name)
  local a, damaged = M.applied()
  if damaged then return nil, { { "record" } } end
  if not a then return true end
  local kind = name == "geosite.dat" and "geosite" or name == "geoip.dat" and "geoip"
  if not kind then return true end
  local dir = M.assets()
  local now, why = net.geo_index(file)
  if not now then return nil, { { why, nil, name } } end
  local before = net.geo_index(dir .. "/" .. name)
  local lists, bad = model.by_id(a.config.lists), {}
  local function check(list, direct, seen)
    if not list or seen[list.id] then return end
    seen[list.id] = true
    for _, e in ipairs(list.entries) do
      local out, body = e:match("^(!?)(.*)$")
      local category, attr = body:match("^" .. kind .. ":([^@]+)@?(.*)$")
      if category then
        attr = attr ~= "" and attr or nil
        local function read_one(path, index)
          if kind == "geosite" then return net.geosite(path, index, category, attr, model.LIMITS.names) end
          return net.geoip(path, index, category, model.LIMITS.networks)
        end
        local fresh, wrong = read_one(file, now)
        if not fresh then bad[#bad + 1] = { wrong, list.id, body }
        elseif kind == "geosite" and direct and out == "" and before then
          local old = read_one(dir .. "/" .. name, before)
          if old and #fresh > #old * M.GROWTH and #fresh - #old > M.GROWTH_MIN then bad[#bad + 1] = { "geo_grown", list.id, body .. ": " .. #old .. " -> " .. #fresh } end
        end
      end
      if body:match("^include:") then check(lists[body:match("^include:(.*)$")], direct, seen) end
    end
  end
  for _, p in ipairs(a.config.policies) do if p.on then check(lists[p.list], p.mode ~= "proxy", {}) end end
  if #bad > 0 then return nil, bad end
  return true
end

-- Short marks of what a generation was built from, to see that it has changed since.
-- Whether a file may have changed, without starting a program.
function M.md5_quick(path) local st = fs.stat(path); return st and st.mtime .. " " .. st.size .. " " .. st.ino or "none" end
local function sum(text)
  local h = 5381
  for i = 1, #text do h = (h * 33 + text:byte(i)) % 2147483648 end
  return string.format("%08x", h)
end
M.md5_text = function(text) return sum(text) end
function M.tproxy_mark(get, list)
  local t, out = M.tproxy(get, list), {}
  for _, k in ipairs({ "ipv6", "port_tcp", "port_udp", "mode", "src_mode", "ports", "marks", "table" }) do out[#out + 1] = tostring(t[k]) end
  out[#out + 1] = table.concat(t.ifaces, " ")
  for _, fam in ipairs({ 4, 6 }) do for _, r in ipairs(t.bypass[fam]) do out[#out + 1] = net.nft_range(r) end end
  return sum(table.concat(out, "|"))
end
-- The files the Watchdog writes change with every server and have no rules.
function M.core_mark(get)
  local dir, names = engine_dir(get, "xray"), {}
  local managed = get("xray_profile_managed_file") or engines.def("xray").managed_file
  for name in fs.dir(dir) or function() end do
    if name:match("%.json$") and name ~= compile.OVERLAY and dir .. "/" .. name ~= managed and not name:match("^zz%-tproxy%-manager") then names[#names + 1] = name end
  end
  table.sort(names)
  local text = {}
  for _, name in ipairs(names) do text[#text + 1] = name .. "\n" .. read(dir .. "/" .. name) end
  return sum(table.concat(text, "\n"))
end

--------------------------------------------------------------------------
-- Making it work
--------------------------------------------------------------------------

function M.queue_held(queue, queues)
  for line in (queues or read(M.QUEUES)):gmatch("[^\n]+") do if tonumber(line:match("^%s*(%d+)")) == queue then return true end end
  return false
end
-- The process that uses the reserve of a rule. It says who it is, which record it works by and
-- when it was last about its work; the last report of a process that is gone, or one of
-- another record, is no sign of life. Returns "" or what is wrong, and the process.
M.WATCH_STALE = 20 -- a round takes two seconds, a call of Xray in it up to five
function M.needs_watch(config)
  for _, p in ipairs(config.enabled and config.policies or {}) do if p.on and p.mode == "zapret_proxy" then return true end end
  return false
end
local function uptime() return tonumber(read("/proc/uptime"):match("^%S+")) or 0 end
function M.watcher()
  local pid, started, mark, at = read(M.RAM .. "/alive"):match("^(%d+) (%d+) (%x+) ([%d.]+)\n$")
  if not pid or utils.proc_starttime(pid) ~= started or not read("/proc/" .. pid .. "/cmdline"):find(M.PROGRAM .. "\0watch\0", 1, true) then return "watch" end
  local age = uptime() - tonumber(at)
  if age > M.WATCH_STALE or age < -1 then return "watch_stuck", pid end
  if mark ~= M.md5(M.DIR .. "/applied.json") then return "watch_old", pid end
  return "", pid
end

-- What is not there: "" when everything is. want: resource routing has to work, with this
-- generation if it is a text; without it "off" is as good. The words are those of
-- resource_text.parts().
function M.missing(want)
  local a, damaged = M.applied()
  if not a then return damaged or want and "record" or "" end
  if type(want) == "string" and tostring(a.numbers.gen) ~= want then return "generation " .. want end
  if sys.call("nft list table inet " .. compile.TABLE .. " >/dev/null 2>&1") ~= 0 then return "table" end
  local queues = read(M.QUEUES)
  for _, q in ipairs(a.numbers.queues) do if not M.queue_held(q, queues) then return "handler " .. q end end
  if fs.lstat(M.DIR .. "/names") then
    local pid = read(M.RAM .. "/names"):match("^pid (%d+)\n")
    if not pid or not read("/proc/" .. pid .. "/cmdline"):find("resource-names", 1, true) then return "names" end
  end
  return M.needs_watch(a.config) and (M.watcher()) or ""
end

-- The opposite: what is still there after resource routing was switched off, "" when nothing
-- is. What cannot be looked at is not taken for absent. The second value: some of it are
-- processes, which procd ends a moment after they were stopped.
function M.left(get)
  local out, ending = {}, false
  local rules = sys.exec("nft list tables 2>&1 && nft list chains 2>&1 && printf '\\n__read__'")
  if rules:sub(-9) ~= "\n__read__" then out[1] = "left_unread"
  else
    if rules:find("table inet " .. compile.TABLE .. "\n", 1, true) then out[#out + 1] = "left_table" end
    local own = ("\n" .. rules):match("\ntable inet " .. setting(get, "nft_table"):gsub("%p", "%%%0") .. " (%b{})")
    if own and own:find("\tchain resources {", 1, true) then out[#out + 1] = "left_rules" end
  end
  local seen = false
  for pid in fs.dir("/proc") or function() end do
    if pid:match("^%d+$") then
      seen = true
      local line, what = read("/proc/" .. pid .. "/cmdline"), nil
      if line:find("%z%-%-comment=tpm%-resources%-%d+%z") then what = "left_handler " .. (line:match("%z%-%-qnum=(%d+)%z") or "?")
      elseif line:find(M.PROGRAM:match("^(.*)/") .. "/resource-names\0", 1, true) then what = "left_names"
      elseif line:find(M.PROGRAM .. "\0watch\0", 1, true) then what = "left_watch" end
      if what then out[#out + 1], ending = what, true end
    end
  end
  local start = fs.dir(M.AUTOSTART)
  if not seen or not start then out[#out + 1] = "left_unread" end
  for name in start or function() end do
    if name:match("^S%d%d(.*)$") == M.SERVICE:match("[^/]*$") then out[#out + 1] = "left_autostart" end
  end
  if fs.lstat(M.overlay_path(get)) or read(M.CORE) ~= "" then out[#out + 1] = "left_core" end
  return table.concat(out, ", "), ending
end

-- Runs a command: nil, or what it said when it failed.
local function failure(command)
  local out = sys.exec("{ " .. command .. "; } 2>&1; printf '\\n__rc__%d' $?")
  local said, rc = out:match("^(.-)%s*\n__rc__(%d+)$")
  if rc == "0" then return nil end
  return (command:gsub("'", "")) .. ": " .. (said and said:match("([^\n]+)$") or "code " .. tostring(rc))
end

-- Stops everything of resource routing and looks whether it is gone. A command that fails is
-- a failure also when nothing seems to be left: procd may start again what it still has.
M.STOP_WAIT = 10
local function switch_off(get)
  local wrong = {}
  local function act(command) wrong[#wrong + 1] = failure(command) end
  if fs.lstat(M.SERVICE) then act(quote(M.SERVICE) .. " stop"); act(quote(M.SERVICE) .. " disable") end
  if (M.left(get)):find("left_table", 1, true) then act("nft delete table inet " .. compile.TABLE) end
  local till, left, ending = uptime() + M.STOP_WAIT, M.left(get)
  while ending and uptime() < till do nixio.nanosleep(0, 200000000); left, ending = M.left(get) end
  sys.call("rm -rf " .. quote(M.RAM) .. " >/dev/null 2>&1")
  if fs.lstat(M.RAM) then wrong[#wrong + 1] = "could not remove " .. M.RAM end
  if left ~= "" then table.insert(wrong, 1, "resource routing: not switched off: " .. left) end
  if #wrong > 0 then return nil, table.concat(wrong, "\n") end
  return true
end

local function autostart()
  local name = M.SERVICE:match("[^/]*$")
  for link in fs.dir(M.AUTOSTART) or function() end do if link:match("^S%d%d(.*)$") == name then return true end end
  return false
end

-- The service of what is applied: in the start of the system, started, and all of its parts
-- there. Returns true, or nil, why, and whether it works all the same: then only the next
-- start of the router would do without it. early: the system is starting and is not held up
-- by the process that uses the reserve; the fourth value says that only this one is not
-- there yet, so that somebody else has to wait for it.
M.START_WAIT, M.WATCH_WAIT, M.WATCH_AGAIN = 5, 25, 10
function M.start_again(early)
  local a, damaged = M.applied()
  if damaged then return nil, "resource routing: the record of what is applied is damaged" end
  if not a then return true end
  local kept = failure(quote(M.SERVICE) .. " enable")
  if kept or not autostart() then kept = "resource routing: not started: autostart" .. (kept and "\n" .. kept or "") end
  local why = failure(quote(M.SERVICE) .. " start")
  if why then why = "resource routing: not started: service\n" .. why end
  local from, ended, soon = uptime(), false, false
  while not why do
    local gone = M.missing()
    local passed, watch = uptime() - from, gone:match("^watch")
    if gone == "" then break end
    soon = early and watch and not kept or false
    if passed >= (watch and (early and 0 or M.WATCH_WAIT) or M.START_WAIT) then why = "resource routing: not started: " .. gone; break end
    -- One that hangs does not take the new record; procd starts another in its place.
    if watch and not ended and passed >= M.WATCH_AGAIN then
      local pid = select(2, M.watcher())
      if pid then nixio.kill(tonumber(pid), 9) end
      ended = true
    end
    nixio.nanosleep(0, 100000000)
  end
  if why and kept then return nil, why .. "\n" .. kept end
  if why or kept then return nil, why or kept, not why, soon end
  return true
end

-- Makes the files on disk work: the handlers and their table, then Xray. The rules of
-- TPROXY are switched by its own script, before or after this. Returns true or nil and why.
-- had: the addition to Xray was on disk until this change. back: these are the earlier files.
-- The rules of TPROXY lead to the ports of the addition already, so Xray has to read it even
-- if the service did not start: protected resources would be refused otherwise.
function M.activate(get, had, back)
  local a, damaged = M.applied()
  if damaged then return nil, "resource routing: the record of what is applied is damaged" end
  local started, unstarted, works = M.start_again()
  if not started and not works and not back then return nil, unstarted end
  local ok, why = M.restart_core(get, had)
  if not ok then return nil, started and why or unstarted .. "\n" .. why end
  if not a then
    -- Without a running Xray there is nothing it could still work with.
    if not fs.lstat(M.overlay_path(get)) then fs.remove(M.CORE) end
    return switch_off(get)
  end
  if not started then return nil, unstarted end
  return true
end

-- The settings that switch everything off, for a trial, or nil when there is nothing to
-- switch off. nil and errors when the saved settings cannot be read: they are not replaced.
-- The third value is what they were made from: a trial is prepared only while it is the same.
function M.off_settings(get)
  local base = { applied = fs.readfile(M.DIR .. "/applied.json") }
  local a, damaged = M.applied()
  if not a and not damaged and not fs.lstat(M.overlay_path(get)) then return nil end
  local config, bad, text = M.load()
  if bad then return nil, bad end
  base.saved = text
  if not text then
    -- Without the file the lists that work now are the only copy. The revision is that of the
    -- file, and there is none: the first one follows.
    if damaged then return nil, { { damaged } } end
    if a then config, a.config.rev = a.config, 0 end
  end
  config.enabled, config.rev = false, config.rev + 1
  return config, nil, base
end

-- Takes everything away at once, without a trial: the package is being removed and TPROXY
-- is stopped. The settings stay. Goes on after a failure; true, or nil and what is left.
function M.purge(get)
  local left = {}
  local function gone(path)
    if not fs.lstat(path) then return end
    sys.call("rm -rf " .. quote(path) .. " >/dev/null 2>&1")
    if fs.lstat(path) then left[#left + 1] = "could not remove " .. path end
  end
  local overlay, a = M.overlay_path(get), M.applied()
  local had = fs.lstat(overlay) ~= nil
  gone(overlay)
  gone(M.DIR)
  sys.call(quote(M.SERVICE) .. " stop >/dev/null 2>&1; " .. quote(M.SERVICE) .. " disable >/dev/null 2>&1; nft delete table inet " .. compile.TABLE .. " >/dev/null 2>&1")
  if sys.call("nft list table inet " .. compile.TABLE .. " >/dev/null 2>&1") == 0 then left[#left + 1] = "could not remove the table inet " .. compile.TABLE end
  -- procd ends the handlers after the command has returned.
  local tries = 50
  for _, q in ipairs(a and a.numbers.queues or {}) do
    while M.queue_held(q) and tries > 0 do tries = tries - 1; nixio.nanosleep(0, 100000000) end
    if M.queue_held(q) then left[#left + 1] = "the handler of queue " .. q .. " still runs" end
  end
  gone(M.RAM)
  local ok, why = M.restart_core(get, had)
  if not ok then left[#left + 1] = why .. "; restart it, or it goes on with the rules it has loaded" end
  if #left > 0 then return nil, table.concat(left, "; ") end
  return true
end

-- Whether a file belongs to resource routing: its settings or what is made of them.
function M.owns(path)
  return path == M.CONFIG or path:sub(1, #M.DIR + 1) == M.DIR .. "/" or path:match("[^/]*$") == compile.OVERLAY
end

-- Xray reads the addition when it starts; it is restarted only when what it runs with is
-- another one.
local function xray_pid(get)
  local cursor = require("uci").cursor()
  if engines.current(cursor, PKG) ~= "xray" then return nil end
  local pids = engines.pids(cursor, PKG, "xray")
  table.sort(pids, function(x, y) return tonumber(x) < tonumber(y) end)
  return pids[1]
end
-- The Xray that works now, as "pid start", or "" without one. known: the answer before, which
-- stays the same while that process lives; only then nothing but its own file is read.
-- It is looked for in a child: a process that has asked ubus no longer ends by a signal.
function M.core_now(get, known)
  local pid, started = known:match("^(%d+) (%d+)$")
  if pid and utils.proc_starttime(pid) == started then return known end
  local from, to = nixio.pipe()
  local child = from and nixio.fork()
  if not child then if from then from:close(); to:close() end return "" end
  if child == 0 then
    from:close()
    local ok, found = pcall(xray_pid, get)
    to:write(ok and found or "")
    os.exit(0)
  end
  to:close()
  pid = (from:read(32) or ""):match("^%d+$")
  from:close(); nixio.waitpid(child)
  started = pid and utils.proc_starttime(pid)
  return started and pid .. " " .. started or ""
end
function M.restart_core(get, had)
  local path = M.overlay_path(get)
  local want = fs.access(path) and M.md5(path) or "none"
  local pid = xray_pid(get)
  if not pid then return true end
  local mark = pid .. " " .. (utils.proc_starttime(pid) or "") .. " " .. want
  if utils.trim(read(M.CORE)) == mark then return true end
  -- No mark is no proof: it is gone after a reboot, and Xray has started with the addition.
  if want == "none" and not had and read(M.CORE) == "" then return true end
  local def = engines.def("xray")
  local service = require("tproxy_manager.engine_service")
  -- An attempt that is cut short leaves Xray with one or the other.
  fs.writefile(M.CORE, "changing\n")
  local ok, said = service.apply_config({ id = "xray", label = def.label, service = def.service_path, reload = def.reload })
  if not ok then return nil, "Xray: " .. tostring(said) end
  M.note_core(get)
  return true
end
function M.note_core(get)
  local path, pid = M.overlay_path(get), xray_pid(get)
  if not pid then return end
  if not fs.access(path) then fs.remove(M.CORE); return end
  fs.writefile(M.CORE, pid .. " " .. (utils.proc_starttime(pid) or "") .. " " .. M.md5(path) .. "\n")
end

return M
