-- JSON that can be changed in one place and written back with everything else as it was:
-- numbers and strings keep their text, objects keep the order of keys, an empty list stays
-- a list. A node is { kind = "object", keys, map } | { kind = "array", ... } | { kind =
-- "raw", text }.

local M = {}

local DEPTH = 100

function M.parse(text)
  local at = 1
  local function fail(why) error({ why = why .. " at " .. at }, 0) end
  local function blank() at = text:match("^[ \t\r\n]*()", at) end
  local function str()
    local stop = at + 1
    while true do
      stop = text:find('["\\]', stop)
      if not stop then fail("a string is not closed") end
      if text:byte(stop) == 34 then break end
      stop = stop + 2
    end
    local raw = text:sub(at, stop)
    at = stop + 1
    return raw
  end
  local value
  local function object(depth)
    local node = { kind = "object", keys = {}, map = {} }
    at = at + 1
    blank()
    if text:sub(at, at) == "}" then at = at + 1; return node end
    while true do
      blank()
      if text:sub(at, at) ~= '"' then fail("a key is expected") end
      local key = str():sub(2, -2)
      blank()
      if text:sub(at, at) ~= ":" then fail("a colon is expected") end
      at = at + 1
      if not node.map[key] then node.keys[#node.keys + 1] = key end
      node.map[key] = value(depth)
      blank()
      local c = text:sub(at, at)
      at = at + 1
      if c == "}" then return node end
      if c ~= "," then at = at - 1; fail("a comma is expected") end
    end
  end
  local function array(depth)
    local node = { kind = "array" }
    at = at + 1
    blank()
    if text:sub(at, at) == "]" then at = at + 1; return node end
    while true do
      node[#node + 1] = value(depth)
      blank()
      local c = text:sub(at, at)
      at = at + 1
      if c == "]" then return node end
      if c ~= "," then at = at - 1; fail("a comma is expected") end
    end
  end
  function value(depth)
    if depth > DEPTH then fail("too deep") end
    blank()
    local c = text:sub(at, at)
    if c == "{" then return object(depth + 1) end
    if c == "[" then return array(depth + 1) end
    if c == '"' then return { kind = "raw", text = str() } end
    local word = text:match("^[%w%.%+%-]+", at)
    if not word or not (word == "true" or word == "false" or word == "null" or tonumber(word)) then fail("a value is expected") end
    at = at + #word
    return { kind = "raw", text = word }
  end
  local ok, node = pcall(value, 0)
  if not ok then return nil, type(node) == "table" and node.why or tostring(node) end
  blank()
  if at <= #text then return nil, "text after the end at " .. at end
  return node
end

function M.write(node, out)
  local top = not out
  out = out or {}
  if node.kind == "raw" then out[#out + 1] = node.text
  elseif node.kind == "array" then
    out[#out + 1] = "["
    for i, item in ipairs(node) do if i > 1 then out[#out + 1] = "," end; M.write(item, out) end
    out[#out + 1] = "]"
  else
    out[#out + 1] = "{"
    for i, key in ipairs(node.keys) do
      out[#out + 1] = (i > 1 and "," or "") .. '"' .. key .. '":'
      M.write(node.map[key], out)
    end
    out[#out + 1] = "}"
  end
  return top and table.concat(out) or nil
end

function M.str(text)
  return { kind = "raw", text = '"' .. text:gsub('[%c"\\\127]', function(c) return string.format("\\u%04x", c:byte()) end) .. '"' }
end

-- A Lua value as a node: a table with [1] or marked as list is an array, a node stays.
function M.node(value)
  if type(value) == "table" then
    if value.kind and (value.map or value.text or value.kind == "array") then return value end
    if value[1] ~= nil or value.list == true then
      local out = { kind = "array" }
      for i, item in ipairs(value) do out[i] = M.node(item) end
      return out
    end
    local out = { kind = "object", keys = {}, map = {} }
    for key, item in pairs(value) do out.keys[#out.keys + 1] = key; out.map[key] = M.node(item) end
    table.sort(out.keys)
    return out
  end
  if type(value) == "string" then return M.str(value) end
  if type(value) == "number" then return { kind = "raw", text = string.format("%d", value) } end
  return { kind = "raw", text = tostring(value) }
end

function M.copy(node) return M.parse(M.write(node)) end

-- The text of a string or of a number, nil for anything else.
function M.text(node)
  if not node or node.kind ~= "raw" then return nil end
  local s = node.text:match('^"(.*)"$')
  if not s then return node.text ~= "null" and node.text or nil end
  if not s:find("\\", 1, true) then return s end
  return (s:gsub("\\(.)(%x?%x?%x?%x?)", function(c, hex)
    if c == "u" and #hex == 4 and tonumber(hex, 16) < 128 then return string.char(tonumber(hex, 16)) end
    return (({ n = "\n", t = "\t", r = "\r", b = "\b", f = "\f" })[c] or c) .. hex
  end))
end
function M.get(node, ...)
  for _, key in ipairs({ ... }) do
    if not node or node.kind ~= "object" then return nil end
    node = node.map[key]
  end
  return node
end
function M.set(node, key, value)
  if not node.map[key] then node.keys[#node.keys + 1] = key end
  node.map[key] = M.node(value)
end
function M.drop(node, key)
  if not node.map[key] then return end
  node.map[key] = nil
  for i, k in ipairs(node.keys) do if k == key then table.remove(node.keys, i); break end end
end

-- The strings of "a", or of ["a", "b"], or of "a, b".
function M.words(node)
  local out = {}
  if not node then return out end
  if node.kind == "array" then for _, item in ipairs(node) do out[#out + 1] = M.text(item) end
  else for word in (M.text(node) or ""):gmatch("[^,%s]+") do out[#out + 1] = word end end
  return out
end

return M
