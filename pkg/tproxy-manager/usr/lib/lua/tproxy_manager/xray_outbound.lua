-- Xray outbounds whose form depends on the Xray version.
--
-- VLESS:
--
--   nested: settings.vnext[1].users[1]        every release before 26.12.22
--   flat:   address, port, id in settings     25.9.11 and newer
--
-- Releases in between read both, so an outbound is rewritten only when the
-- installed Xray cannot read the shape it already has. VMess ("vnext"), Trojan and
-- Shadowsocks ("servers") changed the same way, but learned the flat form later.
--
-- Block: "blackhole" is deprecated since 26.12.22 in favour of a "freedom"
-- outbound with a blocking "firewall" rule.

local M = {}

M.FLAT_SINCE = { 25, 9, 11 }
-- Checked with the binaries: 25.9.11 refuses the flat form of these, 25.12.8 reads it.
M.OTHERS_FLAT_SINCE = { 25, 12, 8 }
M.NESTED_REMOVED_IN = { 26, 12, 22 }
M.FIREWALL_SINCE = { 26, 12, 22 }

-- The API section written next to the managed outbound, see hot-switch. An Xray
-- that cannot listen on a unix socket refuses to start with it.
M.API = { tag = "tproxy-manager-api", listen = "@tproxy-manager-xray", services = { "HandlerService" } }
M.API_UNIX_SINCE = { 26, 5, 3 }
-- Since this release removing an outbound also closes its connections.
M.REMOVAL_CLOSES_SINCE = { 26, 12, 22 }

function M.parse_version(text)
  local a, b, c = tostring(text or ""):match("(%d+)%.(%d+)%.(%d+)")
  return a and { tonumber(a), tonumber(b), tonumber(c) } or nil
end

local function older(a, b)
  for i = 1, 3 do
    if a[i] ~= b[i] then return a[i] < b[i] end
  end
  return false
end

function M.has_unix_api(version)
  return version ~= nil and not older(version, M.API_UNIX_SINCE)
end

function M.removal_closes(version)
  return version ~= nil and not older(version, M.REMOVAL_CLOSES_SINCE)
end

local function nested_endpoint(settings)
  local server = type(settings.vnext) == "table" and settings.vnext[1] or nil
  local user = type(server) == "table" and type(server.users) == "table" and server.users[1] or nil
  if type(user) ~= "table" then return nil end
  return server, user
end

-- address, port, id, flow, encryption of either shape; nil when there is none.
function M.endpoint(settings)
  if type(settings) ~= "table" then return nil end
  local server, user = nested_endpoint(settings)
  if not server then
    if settings.address == nil then return nil end
    server, user = settings, settings
  end
  return {
    address = server.address, port = server.port,
    id = user.id, flow = user.flow, encryption = user.encryption,
  }
end

local USER_KEYS = { "id", "flow", "encryption", "level", "email", "seed", "testpre", "testseed", "reverse" }
local VMESS_KEYS = { "id", "security", "level", "email", "experiments" }
local SERVER_KEYS = { "address", "port", "method", "password", "email", "level", "uot", "UoTVersion" }

local function flatten_servers(settings)
  local server = type(settings.servers) == "table" and settings.servers[1] or nil
  if type(server) ~= "table" or settings.servers[2] then return false end
  settings.servers = nil
  for _i, key in ipairs(SERVER_KEYS) do settings[key] = server[key] end
  return true
end

local function nest_servers(settings)
  if settings.servers ~= nil or settings.address == nil then return false end
  local server = {}
  for _i, key in ipairs(SERVER_KEYS) do server[key], settings[key] = settings[key], nil end
  settings.servers = { server }
  return true
end

local function flatten(settings, keys)
  local server, user = nested_endpoint(settings)
  -- Several servers or users have no flat equivalent.
  if not server or settings.vnext[2] or server.users[2] then return false end
  settings.vnext = nil
  settings.address, settings.port = server.address, server.port
  for _i, key in ipairs(keys or USER_KEYS) do settings[key] = user[key] end
  if not keys and settings.encryption == nil then settings.encryption = "none" end
  return true
end

local function nest(settings, keys)
  if settings.vnext ~= nil or settings.address == nil then return false end
  local user = {}
  for _i, key in ipairs(keys or USER_KEYS) do user[key], settings[key] = settings[key], nil end
  settings.vnext = { { address = settings.address, port = settings.port, users = { user } } }
  settings.address, settings.port = nil, nil
  return true
end

-- An older Xray ignores the unknown "firewall" key and would send blocked traffic
-- out directly. The firewall applies before the redirect, so a new Xray never uses
-- this address, while an old one fails to connect instead of leaking.
local DEAD_END = "127.0.0.1:1"

local function unconditional_block(rule)
  return type(rule) == "table" and tostring(rule.action):lower() == "block"
    and rule.network == nil and rule.port == nil and rule.ip == nil
end

-- True for an outbound that drops everything, in either form.
function M.is_block(outbound)
  if type(outbound) ~= "table" then return false end
  if outbound.protocol == "blackhole" then return true end
  local settings = outbound.settings
  if outbound.protocol ~= "freedom" or type(settings) ~= "table" then return false end
  local rules = settings.firewall or settings.finalRules
  return type(rules) == "table" and unconditional_block(rules[1])
end

-- The delay and log level are what Xray itself gives a blackhole.
local function to_firewall(outbound)
  if outbound.protocol ~= "blackhole" then return false end
  local response = type(outbound.settings) == "table" and outbound.settings.response or nil
  outbound.protocol = "freedom"
  outbound.settings = {
    firewall = { { action = "block", delay = 0, logLevel = "none", reply = response } },
    redirect = DEAD_END,
  }
  return true
end

-- Only the form written above; a firewall of the user's own is left alone.
local function to_blackhole(outbound)
  local settings = outbound.settings
  if outbound.protocol ~= "freedom" or type(settings) ~= "table"
    or settings.redirect ~= DEAD_END or type(settings.firewall) ~= "table"
    or settings.firewall[2] or not unconditional_block(settings.firewall[1]) then
    return false
  end
  outbound.protocol = "blackhole"
  outbound.settings = { response = settings.firewall[1].reply or { type = "none" } }
  return true
end

-- protocol -> { to the flat form, to the nested form, extra argument }
local OTHERS = {
  vmess = { flatten, nest, VMESS_KEYS },
  trojan = { flatten_servers, nest_servers },
  shadowsocks = { flatten_servers, nest_servers },
}

-- Rewrites the outbounds of a config, an outbound array or one outbound in place.
-- Returns true when something changed. An unknown version changes nothing.
function M.adapt(node, version)
  version = type(version) == "table" and version or M.parse_version(version)
  if type(node) ~= "table" or not version then return false end
  local vless
  if not older(version, M.NESTED_REMOVED_IN) then vless = flatten
  elseif older(version, M.FLAT_SINCE) then vless = nest end
  local others
  if not older(version, M.NESTED_REMOVED_IN) then others = 1
  elseif older(version, M.OTHERS_FLAT_SINCE) then others = 2 end
  local block = older(version, M.FIREWALL_SINCE) and to_blackhole or to_firewall

  local list = type(node.outbounds) == "table" and node.outbounds
    or (node.protocol ~= nil and { node }) or node
  local changed = false
  if type(node.api) == "table" and node.api.tag == M.API.tag and not M.has_unix_api(version) then
    node.api = nil
    changed = true
  end
  for _i, outbound in ipairs(list) do
    if type(outbound) == "table" then
      if outbound.protocol == "vless" then
        if vless and type(outbound.settings) == "table" and vless(outbound.settings) then changed = true end
      elseif OTHERS[outbound.protocol] then
        local how = OTHERS[outbound.protocol]
        if others and type(outbound.settings) == "table" and how[others](outbound.settings, how[3]) then changed = true end
      elseif block(outbound) then
        changed = true
      end
    end
  end
  return changed
end

return M
