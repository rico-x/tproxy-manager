-- Outbounds of every engine for the links parsed by proxy_uri.lua.
--
-- Ask unsupported() first: the generators assume that the engine can run the link.

local uri = require "tproxy_manager.proxy_uri"

local M = {}

local function set(list)
  local out = {}
  for name in list:gmatch("%S+") do out[name] = true end
  return out
end

-- Transports per engine and protocol. A protocol missing from an engine's table
-- does not exist in that engine.
local XRAY = set "tcp ws httpupgrade grpc xhttp"
local TRANSPORTS = {
  xray = { vmess = XRAY, trojan = XRAY, ss = XRAY },
  mihomo = {
    vmess = set "tcp ws httpupgrade grpc http", trojan = set "tcp ws httpupgrade grpc",
    ss = set "tcp", tuic = set "udp", anytls = set "tcp",
  },
  singbox = {
    vmess = set "tcp ws httpupgrade grpc http", trojan = set "tcp ws httpupgrade grpc http",
    ss = set "tcp", tuic = set "udp", anytls = set "tcp",
  },
}
local ENGINE_LABELS = { xray = "Xray", mihomo = "Mihomo", singbox = "sing-box" }
local PLUGINS = set "obfs-local v2ray-plugin"

local function plugin_options(link)
  local out = {}
  for item in tostring(link.plugin_opts or ""):gmatch("[^;]+") do
    local key, value = item:match("^([^=]*)=?(.*)$")
    out[key] = value
  end
  return out
end

-- nil when the engine can run the link, otherwise the reason it cannot.
function M.unsupported(engine, link)
  local label, name = uri.LABELS[link.protocol], ENGINE_LABELS[engine]
  local transports = TRANSPORTS[engine][link.protocol]
  if not transports then return label .. " is not supported by " .. name end
  if not transports[link.network] then
    return string.format("%s transport %s is not supported by %s", label,
      link.network:gsub("[^%w%-]", "?"):sub(1, 20), name)
  end
  if link.network == "tcp" and link.header_type == "http" then
    if link.protocol ~= "vmess" and engine ~= "xray" then
      return label .. " with an HTTP header is not supported by " .. name
    end
  end
  if link.protocol == "trojan" and link.security == "none" and engine ~= "singbox" then
    return "Trojan without TLS is not supported by " .. name
  end
  if link.protocol == "ss" then
    if engine ~= "xray" and link.security ~= "none" then
      return "Shadowsocks over TLS is not supported by " .. name
    end
    if link.plugin ~= "" then
      if engine == "xray" or not PLUGINS[link.plugin] then
        return string.format("Shadowsocks plugin %s is not supported by %s",
          link.plugin:gsub("[^%w%-]", "?"):sub(1, 30), name)
      end
      if link.plugin == "v2ray-plugin" and (plugin_options(link).mode or "websocket") ~= "websocket" then
        return "v2ray-plugin mode is not supported by " .. name
      end
    end
  end
  return nil
end

-- Checked with the binaries: 25.8.3 refuses it, 25.8.29 talks to 26.12.22.
local XRAY_ENCRYPTION_SINCE = { 25, 8, 29 }

-- mlkem768x25519plus.<native|xorpub|random>.<0rtt|1rtt>[.<padding>...].<key>[.<key>...]
-- A malformed value makes some Xray releases crash instead of refusing the config.
local function valid_encryption(value)
  local mode, rtt, rest = value:match("^mlkem768x25519plus%.(%a+)%.([01]rtt)%.(.+)$")
  if not rest or not (mode == "native" or mode == "xorpub" or mode == "random") then return false end
  local first, keys = true, 0
  for part in (rest .. "."):gmatch("([^.]*)%.") do
    local chance, from, to = part:match("^(%d+)%-(%d+)%-(%d+)$") -- padding
    if chance then
      if keys > 0 or first and (tonumber(chance) < 100 or tonumber(from) < 35 or tonumber(to) < 35) then return false end
    -- X25519 public key or ML-KEM-768 encapsulation key, base64url.
    elseif (#part == 43 or #part == 1579) and not part:find("[^%w%-_]") then
      keys = keys + 1
    else
      return false
    end
    first = false
  end
  return keys > 0
end

-- The "encryption" of a VLESS link: nil when there is none, false and a reason when
-- the engine cannot use it. Any other word was always ignored and still is.
function M.vless_encryption(engine, value, version)
  value = tostring(value or "")
  if value:sub(1, 8) ~= "mlkem768" then return nil end
  if engine == "singbox" then return false, "VLESS encryption is not supported by sing-box" end
  if engine == "xray" and version then
    for i = 1, 3 do
      if version[i] < XRAY_ENCRYPTION_SINCE[i] then
        return false, "VLESS encryption needs Xray " .. table.concat(XRAY_ENCRYPTION_SINCE, ".") .. " or newer"
      elseif version[i] > XRAY_ENCRYPTION_SINCE[i] then
        break
      end
    end
  end
  if not valid_encryption(value) then return false, "VLESS: invalid encryption value" end
  return value
end

local function some(value)
  if value == "" then return nil end
  return value
end

local function list_or_nil(list)
  return #list > 0 and list or nil
end

local function path_of(link)
  return link.path ~= "" and link.path or "/"
end

---------------------------------------------------------------------------
-- Xray
---------------------------------------------------------------------------

-- "extra" of an XHTTP link is a JSON object. Empty tables are dropped: they would
-- be written as "[]", which Xray refuses where it expects an object.
local function xhttp_extra(text)
  if not text or text == "" then return nil end
  local ok, extra = pcall(require("luci.jsonc").parse, text)
  local function prune(node)
    for key, value in pairs(node) do
      if type(value) == "table" and not prune(value) then node[key] = nil end
    end
    return next(node) ~= nil
  end
  return ok and type(extra) == "table" and extra[1] == nil and prune(extra) and extra or nil
end

local function xray_stream(link, version)
  local stream = { network = link.network, security = link.security }
  if link.network == "tcp" and link.header_type == "http" then
    stream.tcpSettings = { header = { type = "http", request = {
      path = { path_of(link) }, headers = link.host ~= "" and { Host = { link.host } } or nil,
    } } }
  elseif link.network == "ws" then
    stream.wsSettings = { path = path_of(link), host = some(link.host) }
  elseif link.network == "httpupgrade" then
    stream.httpupgradeSettings = { path = path_of(link), host = some(link.host) }
  elseif link.network == "grpc" then
    stream.grpcSettings = { serviceName = link.service_name, multiMode = link.mode == "multi",
      authority = some(link.authority) }
  elseif link.network == "xhttp" then
    local modes = set "auto packet-up stream-up stream-one"
    stream.xhttpSettings = {
      path = path_of(link), host = some(link.host), mode = modes[link.mode] and link.mode or "auto",
      extra = xhttp_extra(link.extra),
    }
  end
  if link.security == "reality" then
    stream.realitySettings = {
      serverName = link.sni, fingerprint = link.fp, publicKey = link.pbk, shortId = link.sid, spiderX = link.spx,
    }
  elseif link.security == "tls" then
    -- Xray 26 refuses a config with "allowInsecure". Without it the link still
    -- works as long as the server's certificate is valid.
    local insecure = link.allow_insecure and version and version[1] < 26 or nil
    local tls = {
      serverName = some(link.sni), fingerprint = some(link.fp), alpn = list_or_nil(link.alpn), allowInsecure = insecure,
      pinnedPeerCertSha256 = version and version[1] >= 26 and some(link.pin) or nil,
    }
    -- An empty table would be written as "[]", which Xray refuses.
    if next(tls) then stream.tlsSettings = tls end
  end
  return stream
end

local SETTINGS = {
  ws = { "wsSettings" }, httpupgrade = { "httpupgradeSettings" }, grpc = { "grpcSettings" },
  xhttp = { "xhttpSettings", "splithttpSettings" },
}

-- Adds to a VLESS outbound rendered from a template the transport and TLS settings
-- the template has no block for. A block that is there belongs to the template's
-- owner and is left alone.
function M.complete_vless(outbound, query, version)
  local stream = outbound.streamSettings
  if type(stream) ~= "table" then return end
  local link = uri.stream(query)
  -- Someone's template may fix either of them.
  local function same(value, from_link) return tostring(value or ""):lower() == from_link end
  if not same(stream.security, link.security) or not same(stream.network or stream.method, link.raw_network) then return end
  local made = xray_stream(link, version)
  local present = false
  for _, key in ipairs(SETTINGS[link.network] or {}) do present = present or stream[key] ~= nil end
  if not present then
    local key = (SETTINGS[link.network] or {})[1]
    if key then stream[key] = made[key] end
  end
  if link.security == "tls" and stream.tlsSettings == nil then stream.tlsSettings = made.tlsSettings end
  local header = type(stream.tcpSettings) == "table" and stream.tcpSettings.header
  if made.tcpSettings and type(header) == "table" and header.type == "http" and header.request == nil then
    stream.tcpSettings.header = made.tcpSettings.header
  end
end

-- The nested form; xray_outbound.adapt() flattens it for the releases that need it.
function M.xray(link, version)
  local settings
  if link.protocol == "vmess" then
    settings = { vnext = { { address = link.address, port = link.port,
      users = { { id = link.uuid, security = link.cipher } } } } }
  else
    settings = { servers = { { address = link.address, port = link.port,
      password = link.password, method = link.method } } }
  end
  return {
    tag = "proxy",
    protocol = link.protocol == "ss" and "shadowsocks" or link.protocol,
    settings = settings,
    streamSettings = xray_stream(link, version),
  }
end

---------------------------------------------------------------------------
-- sing-box
---------------------------------------------------------------------------

function M.singbox(link, tag)
  local ob = {
    type = link.protocol == "ss" and "shadowsocks" or link.protocol,
    tag = tag, server = link.address, server_port = link.port,
    uuid = link.uuid, password = link.password, method = link.method,
  }
  if link.protocol == "vmess" then
    ob.security, ob.alter_id = link.cipher, link.alter_id
  elseif link.protocol == "tuic" then
    ob.congestion_control, ob.udp_relay_mode = link.congestion, link.udp_relay_mode
  elseif link.protocol == "ss" then
    ob.plugin, ob.plugin_opts = some(link.plugin), some(link.plugin_opts)
    return ob
  end
  if link.security ~= "none" then
    ob.tls = {
      enabled = true,
      server_name = link.sni ~= "" and link.sni or link.address,
      insecure = link.allow_insecure or nil,
      alpn = list_or_nil(link.alpn),
      -- QUIC cannot use uTLS.
      utls = link.fp ~= "" and link.protocol ~= "tuic" and { enabled = true, fingerprint = link.fp } or nil,
      reality = link.security == "reality"
        and { enabled = true, public_key = link.pbk, short_id = some(link.sid) } or nil,
    }
  end
  if link.network == "ws" then
    ob.transport = { type = "ws", path = path_of(link), headers = link.host ~= "" and { Host = link.host } or nil }
  elseif link.network == "httpupgrade" then
    ob.transport = { type = "httpupgrade", path = path_of(link), host = some(link.host) }
  elseif link.network == "grpc" then
    ob.transport = { type = "grpc", service_name = link.service_name }
  elseif link.network == "http" or link.header_type == "http" then
    ob.transport = { type = "http", path = path_of(link), host = link.host ~= "" and { link.host } or nil }
  end
  return ob
end

---------------------------------------------------------------------------
-- Mihomo
---------------------------------------------------------------------------

local function yaml_scalar(value)
  if type(value) ~= "string" then return tostring(value) end
  return "'" .. value:gsub("%c", " "):gsub("'", "''") .. "'"
end

-- Ordered { key, value } pairs; a value is a scalar, a list of scalars or, with
-- "map" set, another list of pairs. A nil value drops the key.
local function yaml(out, indent, fields)
  for i = 1, fields.n do
    local key, value = fields[i][1], fields[i][2]
    if type(value) == "table" and value.map then
      out[#out + 1] = indent .. key .. ":"
      yaml(out, indent .. "  ", value)
    elseif type(value) == "table" then
      out[#out + 1] = indent .. key .. ":"
      for _, item in ipairs(value) do out[#out + 1] = indent .. "  - " .. yaml_scalar(item) end
    elseif value ~= nil then
      out[#out + 1] = indent .. key .. ": " .. yaml_scalar(value)
    end
  end
end

local function map(...)
  return { map = true, n = select("#", ...), ... }
end

local function mihomo_transport(link)
  if link.network == "ws" or link.network == "httpupgrade" then
    return "ws", { "ws-opts", map(
      { "path", path_of(link) },
      { "headers", link.host ~= "" and map({ "Host", link.host }) or nil },
      { "v2ray-http-upgrade", link.network == "httpupgrade" or nil }) }
  elseif link.network == "grpc" then
    return "grpc", { "grpc-opts", map({ "grpc-service-name", link.service_name }) }
  elseif link.network == "http" then
    return "h2", { "h2-opts", map({ "host", link.host ~= "" and { link.host } or nil }, { "path", path_of(link) }) }
  elseif link.header_type == "http" then
    return "http", { "http-opts", map(
      { "path", { path_of(link) } },
      { "headers", link.host ~= "" and map({ "Host", { link.host } }) or nil }) }
  end
  return "tcp", { "ws-opts" }
end

local function mihomo_plugin(link)
  if link.plugin == "" then return nil end
  local opts = plugin_options(link)
  if link.plugin == "obfs-local" then
    return "obfs", map({ "mode", opts.obfs or "http" }, { "host", opts["obfs-host"] or "bing.com" })
  end
  return "v2ray-plugin", map(
    { "mode", "websocket" }, { "tls", opts.tls ~= nil or nil },
    { "host", opts.host }, { "path", opts.path or "/" })
end

-- The block of one proxy, indented for the "proxies" key.
function M.mihomo(link, name)
  local network, transport = mihomo_transport(link)
  local streamed = link.protocol == "vmess" or link.protocol == "trojan"
  local tls = link.security ~= "none"
  local plugin, plugin_opts = mihomo_plugin({ plugin = link.plugin or "", plugin_opts = link.plugin_opts })
  local fields = map(
    { "type", link.protocol },
    { "server", link.address },
    { "port", link.port },
    { "uuid", link.uuid },
    { "alterId", link.alter_id },
    { "cipher", link.cipher or link.method },
    { "password", link.password },
    { "udp", link.protocol ~= "tuic" or nil },
    { "tls", link.protocol == "vmess" and tls or nil },
    { link.protocol == "vmess" and "servername" or "sni", tls and some(link.sni) or nil },
    { "alpn", tls and list_or_nil(link.alpn) or nil },
    { "client-fingerprint", tls and link.protocol ~= "tuic" and some(link.fp) or nil },
    { "fingerprint", tls and link.security == "tls" and some(link.pin) or nil },
    { "skip-cert-verify", tls and link.allow_insecure or nil },
    { "reality-opts", link.security == "reality"
      and map({ "public-key", link.pbk }, { "short-id", some(link.sid) }) or nil },
    { "congestion-controller", link.congestion },
    { "udp-relay-mode", link.udp_relay_mode },
    { "plugin", plugin },
    { "plugin-opts", plugin_opts },
    { "network", streamed and network or nil },
    { transport[1], streamed and transport[2] or nil })
  local out = { "  - name: " .. yaml_scalar(name) }
  yaml(out, "    ", fields)
  return table.concat(out, "\n")
end

return M
