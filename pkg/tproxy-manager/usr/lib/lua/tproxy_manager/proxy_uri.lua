-- Share links other than VLESS and Hysteria 2: vmess, trojan, ss, tuic, anytls.
--
-- parse() returns one flat table that proxy_outbound.lua turns into an outbound
-- of any engine, or nil and a reason. Values an engine would refuse to start with
-- are rejected here: in a batch probe one such link takes the whole config down.

local M = {}

M.LABELS = { vmess = "VMess", trojan = "Trojan", ss = "Shadowsocks", tuic = "TUIC", anytls = "AnyTLS" }

local FINGERPRINTS = {}
for name in ("chrome firefox safari ios android edge 360 qq random randomized"):gmatch("%S+") do
  FINGERPRINTS[name] = true
end

local VMESS_SECURITY = {
  auto = true, none = true, zero = true, ["aes-128-gcm"] = true, ["chacha20-poly1305"] = true,
}

-- Stream ciphers (rc4-md5, aes-*-cfb, ...) are left out on purpose: they are
-- broken and Xray dropped them. The value is the key size of a 2022 cipher.
local SS_METHODS = {
  ["aes-128-gcm"] = 0, ["aes-256-gcm"] = 0,
  ["chacha20-ietf-poly1305"] = 0, ["xchacha20-ietf-poly1305"] = 0,
  ["2022-blake3-aes-128-gcm"] = 16, ["2022-blake3-aes-256-gcm"] = 32,
  ["2022-blake3-chacha20-poly1305"] = 32,
}
local SS_ALIASES = {
  ["chacha20-poly1305"] = "chacha20-ietf-poly1305",
  ["xchacha20-poly1305"] = "xchacha20-ietf-poly1305",
  ["aead_aes_128_gcm"] = "aes-128-gcm",
  ["aead_aes_256_gcm"] = "aes-256-gcm",
  ["aead_chacha20_poly1305"] = "chacha20-ietf-poly1305",
}

local NETWORKS = {
  [""] = "tcp", raw = "tcp", websocket = "ws", h2 = "http", splithttp = "xhttp", mkcp = "kcp",
}

local function trim(value)
  local text = tostring(value or ""):gsub("^%s+", ""):gsub("%s+$", "")
  return text
end

-- Not the decoder of proxy_parse: there "+" means a space, which silently breaks
-- a password or a base64 key.
local function unescape(value)
  return (tostring(value or ""):gsub("%%(%x%x)", function(hex) return string.char(tonumber(hex, 16)) end))
end

local function base64_decode(data)
  data = tostring(data or ""):gsub("%s+", ""):gsub("-", "+"):gsub("_", "/"):gsub("=+$", "")
  if data == "" or #data % 4 == 1 or data:find("[^A-Za-z0-9+/]") then return nil end
  local out = require("nixio").bin.b64decode(data .. ("="):rep(-#data % 4))
  return out ~= "" and out or nil
end

-- The JSON of a vmess://<base64> link, nil for the vmess://uuid@host form.
function M.vmess_json(raw_link)
  local body = tostring(raw_link or ""):match("^%a+://([^#?@]+)")
  local text = body and base64_decode(body)
  if not text or not text:match("^%s*{") then return nil end
  local ok, parsed = pcall(require("luci.jsonc").parse, text)
  return ok and type(parsed) == "table" and parsed or nil
end

local function parse_query(query)
  local out = {}
  for pair in query:gmatch("[^&]+") do
    local key, value = pair:match("^([^=]*)=?(.*)$")
    if key ~= "" then out[unescape(key)] = trim(unescape(value)) end
  end
  return out
end

local function first(...)
  for i = 1, select("#", ...) do
    local value = select(i, ...)
    if value ~= nil and value ~= "" then return value end
  end
  return ""
end

local function truthy(value)
  value = tostring(value or ""):lower()
  return value == "1" or value == "true"
end

local function csv(value)
  local out = {}
  if type(value) == "table" then value = table.concat(value, ",") end
  for item in tostring(value or ""):gmatch("[^,%s]+") do out[#out + 1] = item end
  return out
end

local function is_uuid(value)
  return #value == 36 and value:match("^%x+%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x+$") ~= nil and value:sub(9, 9) == "-"
end

local function split(raw_link)
  local fragment = raw_link:match("#(.*)$") or ""
  local rest = raw_link:gsub("#.*$", ""):gsub("^%a+://", "")
  local base, query = rest:match("^([^?]*)%??(.*)$")
  return base, parse_query(query), fragment
end

-- Sets address and port, or returns nil and a reason.
local function set_endpoint(link, address, port)
  address = trim(address):gsub("^%[", ""):gsub("%]$", "")
  port = tonumber(port)
  if address == "" or address:find("[^%w%.%-_:]") then return nil, "invalid server address" end
  if not port or port < 1 or port > 65535 or port % 1 ~= 0 then return nil, "invalid port" end
  link.address, link.port = address, port
  return true
end

-- "user@host:port", the user part still percent-encoded.
local function split_authority(link, base)
  -- Up to the last "@": a password or a base64 user part may hold a "/".
  local userinfo, hostport = base:match("^(.*)@([^@/]*)")
  if not hostport then return nil, "missing credentials" end
  local address, port = hostport:match("^(%[[%x:%.]+%]):(%d+)$")
  if not address then address, port = hostport:match("^([^:]+):(%d+)$") end
  if not address then return nil, "invalid host:port" end
  local ok, err = set_endpoint(link, address, port)
  if not ok then return nil, err end
  return userinfo
end

local function set_stream(link, p)
  local network = tostring(first(p.type, p.network, "tcp")):lower()
  link.raw_network = network
  link.network = NETWORKS[network] or network
  link.header_type = tostring(first(p.headerType, "none")):lower()
  link.host = first(p.host)
  link.path = first(p.path)
  if link.header_type == "http" or link.network == "http" then
    -- Both may be lists here; one entry is enough for a client.
    link.host, link.path = link.host:match("^[^,]*"), link.path:match("^[^,]*")
  end
  link.service_name = first(p.serviceName)
  link.mode = first(p.mode)
  link.authority = first(p.authority)
  link.extra = first(p.extra)
end

local function set_tls(link, p, default)
  link.security = tostring(first(p.security, default)):lower()
  link.sni = first(p.sni, p.peer, p.serverName, p.servername, link.host)
  link.alpn = csv(p.alpn)
  local fp = tostring(first(p.fp, p.fingerprint)):lower()
  link.fp = FINGERPRINTS[fp] and fp or ""
  link.allow_insecure = truthy(first(p.allowInsecure, p.allowinsecure, p.allow_insecure, p.insecure,
    p["skip-cert-verify"]))
  -- SHA-256 of the server certificate: how a self-signed one is accepted by Xray 26.
  link.pin = tostring(first(p.pcs)):gsub(":", ""):lower()
  if #link.pin ~= 64 or link.pin:find("%X") then link.pin = "" end
  if link.security == "xtls" then return nil, "XTLS is obsolete" end
  if link.security ~= "none" and link.security ~= "tls" and link.security ~= "reality" then
    return nil, "unknown security " .. link.security
  end
  if link.security == "reality" then
    link.pbk, link.sid = first(p.pbk, p.publicKey), first(p.sid, p.shortId)
    link.spx = first(p.spx, p.spiderX, "/")
    if #link.pbk ~= 43 or link.pbk:find("[^%w%-_]") then return nil, "invalid REALITY public key" end
    if #link.sid > 16 or #link.sid % 2 ~= 0 or link.sid:find("%X") then return nil, "invalid REALITY short id" end
    if link.fp == "" then link.fp = "chrome" end
  elseif (link.network == "ws" or link.network == "httpupgrade") and #link.alpn > 0 then
    -- An "h2" picked by the server would break both transports.
    link.alpn = { "http/1.1" }
  end
  return true
end

-- Transport and TLS fields of a VLESS query, for the converter that has its own
-- parser for the rest of the link.
function M.stream(query)
  local link, p = {}, parse_query(query)
  set_stream(link, p)
  set_tls(link, p, "none")
  return link
end

local parsers = {}

function parsers.vmess(raw_link, link)
  local json = M.vmess_json(raw_link)
  local p, ok, err
  if json then
    local v = {}
    for key, value in pairs(json) do
      if type(value) == "string" or type(value) == "number" or type(value) == "boolean" then v[key] = trim(value) end
    end
    ok, err = set_endpoint(link, v.add, v.port)
    if not ok then return nil, err end
    link.uuid, link.remarks = first(v.id), first(v.ps)
    link.cipher, link.alter_id = first(v.scy, v.security, "auto"), tonumber(v.aid) or 0
    -- One "type" key carries the header, the gRPC mode or the XHTTP mode.
    p = {
      type = v.net, headerType = v.type, mode = v.type, host = v.host, path = v.path, serviceName = v.path,
      security = v.tls, sni = v.sni, alpn = v.alpn, fp = v.fp, pbk = v.pbk, sid = v.sid, spx = v.spx, pcs = v.pcs,
      allowInsecure = first(v.allowInsecure, v.insecure, v["skip-cert-verify"]),
    }
  else
    local base
    base, p = split(raw_link)
    local uuid
    uuid, err = split_authority(link, base)
    if not uuid then return nil, err end
    link.uuid, link.cipher, link.alter_id = unescape(uuid), first(p.encryption, "auto"), 0
  end
  if not is_uuid(link.uuid) then return nil, "invalid UUID" end
  link.cipher = tostring(link.cipher):lower()
  if not VMESS_SECURITY[link.cipher] then link.cipher = "auto" end
  set_stream(link, p)
  return set_tls(link, p, "none")
end

function parsers.trojan(raw_link, link)
  local base, p = split(raw_link)
  local password, err = split_authority(link, base)
  if not password then return nil, err end
  link.password = unescape(password)
  if link.password == "" then return nil, "missing password" end
  set_stream(link, p)
  return set_tls(link, p, "tls")
end

function parsers.anytls(raw_link, link)
  local ok, err = parsers.trojan(raw_link, link)
  if not ok then return nil, err end
  if link.security ~= "tls" then return nil, "only TLS is supported" end
  link.network = "tcp"
  return true
end

function parsers.tuic(raw_link, link)
  local base, p = split(raw_link)
  local userinfo, err = split_authority(link, base)
  if not userinfo then return nil, err end
  -- The separator may itself be escaped.
  local uuid, password = unescape(userinfo):match("^([^:]*):(.*)$")
  if not uuid then return nil, "missing password (TUIC v4 is not supported)" end
  if not is_uuid(uuid) then return nil, "invalid UUID" end
  link.uuid, link.password = uuid, password
  local cc = tostring(first(p.congestion_control, p["congestion-control"], "cubic")):lower():gsub("_", "-")
  if cc == "new-reno" or cc == "newreno" then cc = "new_reno" end
  link.congestion = (cc == "bbr" or cc == "new_reno") and cc or "cubic"
  local mode = tostring(first(p.udp_relay_mode, p["udp-relay-mode"])):lower()
  link.udp_relay_mode = mode == "quic" and "quic" or "native"
  link.network = "udp"
  local ok
  ok, err = set_tls(link, p, "tls")
  if not ok then return nil, err end
  if link.security ~= "tls" then return nil, "only TLS is supported" end
  if #link.alpn == 0 then link.alpn = { "h3" } end
  return true
end

local function check_ss_key(method, password)
  local size = SS_METHODS[method]
  if size == 0 then return true end
  -- "server key:user key" is only defined for the AES variants.
  if method == "2022-blake3-chacha20-poly1305" and password:find(":", 1, true) then return false end
  for key in (password .. ":"):gmatch("([^:]*):") do
    local decoded = not key:find("[-_]") and base64_decode(key)
    if not decoded or #decoded ~= size then return false end
  end
  return true
end

function parsers.ss(raw_link, link)
  local base, p = split(raw_link)
  if not base:find("@", 1, true) then
    -- The form that predates SIP002 encodes the whole authority.
    base = base64_decode((base:gsub("/$", "")))
    if not base then return nil, "invalid link" end
  end
  local userinfo, err = split_authority(link, base)
  if not userinfo then return nil, err end
  userinfo = unescape(userinfo)
  if not userinfo:find(":", 1, true) then userinfo = base64_decode(userinfo) or "" end
  local method, password = userinfo:match("^([^:]*):(.*)$")
  if not method or password == "" then return nil, "invalid credentials" end
  method = method:lower()
  method = SS_ALIASES[method] or method
  if not SS_METHODS[method] then return nil, "unsupported cipher " .. method end
  if not check_ss_key(method, password) then return nil, "invalid key for " .. method end
  link.method, link.password = method, password

  local plugin, opts = first(p.plugin):match("^([^;]*);?(.*)$")
  if plugin == "simple-obfs" then plugin = "obfs-local" end
  link.plugin, link.plugin_opts = plugin, opts
  set_stream(link, p)
  return set_tls(link, p, "none")
end

-- The remark of a link, "" when it has none. Cheap except for vmess JSON.
function M.remark(raw_link)
  local json = raw_link:match("^[Vv][Mm]") and M.vmess_json(raw_link)
  return json and trim(json.ps) or nil
end

function M.parse(protocol, raw_link)
  local parser = parsers[protocol]
  if not parser then return nil, "unsupported scheme" end
  local link = { protocol = protocol, raw_link = raw_link, remarks = "" }
  local ok, err = parser(raw_link, link)
  if ok then return link end
  -- The reason ends up in a one-line state file and may quote the link.
  err = tostring(err):gsub("[^%w%p ]", "?"):sub(1, 80)
  return nil, M.LABELS[protocol] .. ": " .. err
end

return M
