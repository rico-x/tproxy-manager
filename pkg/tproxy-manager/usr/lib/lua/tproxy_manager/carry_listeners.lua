-- Moving a single-file Mihomo or sing-box profile to the role directory: the new
-- 02-inbounds role keeps listening where the old profile did. Watchdog and the
-- LAN clients use those ports, so shipped defaults would cut them off.
--
-- The TPROXY listener is not taken over: the package owns it, and its port comes
-- from tproxy_port, the same setting the interception rules use.

local M = {}

local function read(path)
  local fh = path ~= "" and io.open(path, "rb")
  local text = fh and fh:read("*a") or ""
  if fh then fh:close() end
  return (text:gsub("\r\n", "\n"))
end

-- Port of a proxy address on this router, or nil.
local function local_port(url)
  local address = (url or ""):gsub("^%w+://", ""):gsub("^.*@", ""):gsub("/.*$", "")
  local host, port = address:match("^(.*):(%d+)$")
  if host and (host:match("^127%.") or host == "localhost" or host == "[::1]") then return tonumber(port) end
end

--------------------------------------------------------------------------
-- Mihomo: there is no YAML parser on the router, so top-level keys are moved as
-- blocks of text and never interpreted. Whatever this reader is not sure about
-- stops the move: a password it silently missed would open the proxy to the LAN.
--------------------------------------------------------------------------

local PORT_KEYS = { ["port"] = true, ["socks-port"] = true, ["mixed-port"] = true, ["redir-port"] = true }
local ACCESS_KEYS = {
  ["allow-lan"] = true, ["bind-address"] = true, ["authentication"] = true,
  ["skip-auth-prefixes"] = true, ["lan-allowed-ips"] = true, ["lan-disallowed-ips"] = true,
}
-- Other ways in that stay behind; the log names them.
local LEFT_KEYS = {
  ["tun"] = true, ["tunnels"] = true, ["ss-config"] = true, ["vmess-config"] = true,
  ["tuic-server"] = true, ["external-controller"] = true, ["external-controller-tls"] = true,
}

-- Key and the rest of a line that starts a top-level entry, or nil.
local function top_key(line)
  local quote, key, rest = line:match("^([\"'])(.-)%1%s*:(.*)$")
  if quote then
    if key:find("[\\'\"]") then return nil end
  else
    key, rest = line:match("^([%w_.\128-\255][^:#\"']*):(.*)$")
  end
  if key and (rest == "" or rest:match("^%s")) then return (key:gsub("%s+$", "")), (rest:gsub("^%s+", "")) end
end

-- Whether a value that starts as [..], {..} or a quoted string goes on below.
local function value_open(block)
  local value = block.value
  while value:match("^[&!]") do value = value:gsub("^%S+%s*", "") end -- anchor, tag
  if not value:match("^[%[{\"']") then return false end
  local text = value .. "\n" .. table.concat(block.lines, "\n", 2)
  local depth, quote, i = 0, nil, 1
  while i <= #text do
    local c = text:sub(i, i)
    if quote then
      if c == "\\" and quote == '"' then i = i + 1 elseif c == quote then quote = nil end
    elseif c == "#" and text:sub(i - 1, i - 1):match("^%s") then
      i = text:find("\n", i, true) or #text
    elseif c:match("[\"']") and text:sub(i - 1, i - 1):match("^[%s%[{,:]?$") then quote = c
    elseif c:match("[%[{]") then depth = depth + 1
    elseif c:match("[%]}]") then depth = depth - 1 end
    if depth == 0 and not quote then return false end
    i = i + 1
  end
  return true
end

-- Top-level blocks in order: { key = "mixed-port", value = "7890", comment = {...},
-- lines = {...} }, "lines" starting with the key itself. Comments belong to the key
-- below them. nil and the reason when the text is not understood for certain.
local function yaml_blocks(text)
  text = text:gsub("^\239\187\191", ""):gsub("\r\n", "\n")
  if text:find("[%z\r]") or text:find("\194\133", 1, true) or text:find("\226\128[\168\169]") then
    return nil, "необычная кодировка или переводы строк"
  end
  local blocks, current, pending = {}, nil, {}
  local number = 0
  for line in (text:gsub("\n*$", "\n")):gmatch("([^\n]*)\n") do
    number = number + 1
    local key, value = top_key(line)
    if line:match("^%s*#") or not line:match("%S") then
      pending[#pending + 1] = line
    elseif key then
      if current and value_open(current) then return nil, "строка " .. number .. ": значение без отступа" end
      current = { key = key, value = value, comment = pending, lines = { line } }
      blocks[#blocks + 1] = current
      pending = {}
    elseif current and line:match("^[%s%]}]") or current and (line .. " "):match("^%-%s") then
      for _, held in ipairs(pending) do current.lines[#current.lines + 1] = held end
      pending = {}
      current.lines[#current.lines + 1] = line
    elseif current or not line:match("^%-%-%-%s*$") then
      return nil, "строка " .. number .. ": запись не распознана"
    end
  end
  return blocks
end

local function without_comment(line) return ((" " .. line):gsub("%s#.*$", "")) end

-- Port 0 means "off", like a missing key.
local function is_zero(value) return without_comment(value):match("^%s*0+%s*$") ~= nil end

-- Items of a "listeners:" block, indented by two spaces; nil and the reason when it
-- is not a plain list.
local function listener_items(block)
  local value = without_comment(block.value):gsub("%s+", "")
  if value ~= "" and value ~= "[]" and value ~= "~" and value ~= "null" then
    return nil, "listeners записаны в одну строку, запишите их списком"
  end
  local items, indent = {}, nil
  for i = 2, #block.lines do
    local line = block.lines[i]
    local lead = (line .. " "):match("^(%s*)%-%s")
    if lead and (not indent or #lead == #indent) then
      indent = lead
      items[#items + 1] = {}
    end
    if line:match("^%s*[^%s#]") then
      if #items == 0 or line:sub(1, #indent):match("%S") then return nil, "список listeners не распознан" end
      local item = items[#items]
      item[#item + 1] = "  " .. line:sub(#indent + 1)
    end
  end
  return items
end

-- Value of a field, "" when it is not on the same line, nil when there is none.
local function item_field(item, name)
  for _, line in ipairs(item) do
    local value = without_comment(line):match("[%s{,][\"']?" .. name:gsub("%-", "%%-") .. "[\"']?%s*:%s*(.*)$")
    if value then return value:match("^[\"']?([^%s\"',}]*)") end
  end
end

function M.mihomo(old_text, role_text, proxy_url)
  local carried, listeners, notes = {}, {}, {}
  local own_port, access = false, {}
  local blocks, why = yaml_blocks(old_text)
  if not blocks then return nil, why end
  for _, block in ipairs(blocks) do
    if PORT_KEYS[block.key] or ACCESS_KEYS[block.key] then
      if ACCESS_KEYS[block.key] then
        access[block.key] = true
      elseif block.key ~= "redir-port" then
        own_port = own_port or not is_zero(block.value)
      end
      if not (PORT_KEYS[block.key] and is_zero(block.value)) then
        for _, line in ipairs(block.lines) do carried[#carried + 1] = line end
      end
    elseif block.key == "listeners" then
      local items
      items, why = listener_items(block)
      if not items then return nil, why end
      for _, item in ipairs(items) do
        local kind = (item_field(item, "type") or ""):lower()
        if kind == "" or table.concat(item, "\n"):find("<<", 1, true) then
          return nil, "не удалось определить тип одного из listeners"
        end
        if kind == "tproxy" then -- the package's own
        elseif item_field(item, "proxy") or item_field(item, "rule") then
          notes[#notes + 1] = item_field(item, "name") or kind
        else
          own_port = own_port or kind == "mixed" or kind == "socks" or kind == "http"
          for _, line in ipairs(item) do listeners[#listeners + 1] = line end
        end
      end
    elseif LEFT_KEYS[block.key] then
      notes[#notes + 1] = block.key
    end
  end

  local role_blocks = yaml_blocks(role_text)
  if not role_blocks then return nil, "не прочитана роль входящих подключений" end
  local out = {}
  local function add(lines) for _, line in ipairs(lines) do out[#out + 1] = line end end
  for _, block in ipairs(role_blocks) do
    local key = block.key
    if key == "mixed-port" then
      if not own_port then out[#out + 1] = "mixed-port: " .. (local_port(proxy_url) or 10808) end
      add(carried)
    elseif key == "allow-lan" and access[key] or key == "bind-address" and (access[key] or access["allow-lan"]) then
      -- Mihomo's own bind-address default is every address, so the shipped
      -- loopback one must not stay next to the user's allow-lan.
    else
      add(block.comment)
      add(block.lines)
      if key == "listeners" then add(listeners) end
    end
  end
  return table.concat(out, "\n") .. "\n", notes
end

--------------------------------------------------------------------------
-- sing-box
--------------------------------------------------------------------------

local function parse_json(text)
  local ok, value = pcall(function()
    return require("luci.jsonc").parse(
      require("luci.model.cbi.tproxy_manager.utils").strip_json_comments(text))
  end)
  return ok and type(value) == "table" and value or nil
end

-- An empty table would come back from the serializer as {} even where it was [].
local function drop_empty(value)
  for key, item in pairs(value) do
    if type(item) == "table" then
      drop_empty(item)
      if next(item) == nil then value[key] = nil end
    end
  end
  return value
end

-- Removes a field and returns its value. sing-box itself ignores the case of names.
local function take(object, name)
  local value
  for key in pairs(object) do
    if type(key) == "string" and key:lower() == name then value = object[key] end
  end
  if value ~= nil then
    for key in pairs(object) do
      if type(key) == "string" and key:lower() == name then object[key] = nil end
    end
  end
  return value
end

local function append(list, value)
  for _, item in ipairs(type(value) == "table" and value or { value }) do list[#list + 1] = item end
  return list
end

-- Fields sing-box no longer accepts, in the form that replaced them: rule actions
-- since 1.11 (the fields went away in 1.13), single TUN address lists since 1.10
-- (gone in 1.12). Returns the rules for this inbound.
local function modernize(inbound, number, notes)
  local sniff, timeout = take(inbound, "sniff"), take(inbound, "sniff_timeout")
  local strategy = take(inbound, "domain_strategy")
  local unmapping = take(inbound, "udp_disable_domain_unmapping")
  local rules = {}
  if strategy and strategy ~= "" then rules[#rules + 1] = { action = "resolve", strategy = strategy } end
  -- A plain sniff is already in the role, for every inbound.
  if sniff == true and timeout and timeout ~= "" then rules[#rules + 1] = { action = "sniff", timeout = timeout } end
  if unmapping == true then rules[#rules + 1] = { action = "route-options", udp_disable_domain_unmapping = true } end
  if #rules > 0 and not inbound.tag then inbound.tag = "inbound-" .. number end
  for _, rule in ipairs(rules) do rule.inbound = { inbound.tag } end
  if take(inbound, "sniff_override_destination") == true then
    notes[#notes + 1] = "sniff_override_destination (" .. (inbound.tag or inbound.type) .. ")"
  end
  if inbound.type == "tun" then
    take(inbound, "gso")
    for _, field in ipairs({ "address", "route_address", "route_exclude_address" }) do
      local v4, v6 = take(inbound, "inet4_" .. field), take(inbound, "inet6_" .. field)
      if v4 or v6 then
        inbound[field] = append(append(append({}, take(inbound, field) or {}), v4 or {}), v6 or {})
      end
    end
  end
  return rules
end

function M.singbox(old_text, role_text, proxy_url)
  local role = parse_json(role_text)
  if not role then return nil, "не прочитана роль входящих подключений" end
  local old = {}
  if old_text:match("%S") then
    old = parse_json(old_text)
    if not old then return nil, "прежний профиль не читается как JSON" end
  end
  local inbounds, rules, notes, own_port = {}, {}, {}, false
  for number, inbound in ipairs(take(old, "inbounds") or {}) do
    if type(inbound) ~= "table" or type(inbound.type) ~= "string" then
      return nil, "не удалось определить тип входящего подключения " .. number
    end
    if inbound.type ~= "tproxy" then
      append(rules, modernize(inbound, number, notes))
      inbounds[#inbounds + 1] = drop_empty(inbound)
      own_port = own_port or inbound.type == "mixed" or inbound.type == "socks" or inbound.type == "http"
    end
  end
  for _, inbound in ipairs(role.inbounds) do
    if inbound.type == "mixed" then
      if not own_port then
        inbound.listen_port = local_port(proxy_url) or inbound.listen_port
        inbounds[#inbounds + 1] = inbound
      end
    else
      inbounds[#inbounds + 1] = inbound
    end
  end
  role.inbounds = inbounds
  role.route.rules = append(rules, role.route.rules)
  return require("luci.jsonc").stringify(role, true) .. "\n", notes
end

-- <mihomo|singbox> <old profile> <role file> <proxy url>: rewrites the role file.
-- Prints what could not be moved; when it returns false, the reason instead.
function M.run(engine, old, role, proxy_url)
  local text, notes = M[engine](read(old), read(role), proxy_url)
  if not text then print(notes); return false end
  local fh = io.open(role, "wb")
  local ok = fh and fh:write(text)
  if fh then ok = fh:close() and ok end
  if not ok then print("не записан " .. role); return false end
  if #notes > 0 then print(table.concat(notes, ", ")) end
  return true
end

return M
