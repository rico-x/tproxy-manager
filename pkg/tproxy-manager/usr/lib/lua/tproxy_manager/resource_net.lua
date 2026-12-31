-- Addresses and names of resource routing: parsing, ranges, the GeoIP and GeoSite files of
-- Xray. Nothing here reads settings or changes anything.
--
-- An address is a string of hex digits, 8 for IPv4 and 32 for IPv6, so that addresses of a
-- family compare as strings. A set of networks is a sorted list of { from, to } without
-- overlaps, one list for each family: { [4] = {...}, [6] = {...} }.

local M = {}

--------------------------------------------------------------------------
-- Addresses
--------------------------------------------------------------------------

local function parse4(text)
  local a, b, c, d = text:match("^(%d%d?%d?)%.(%d%d?%d?)%.(%d%d?%d?)%.(%d%d?%d?)$")
  if not a then return nil end
  for _, part in ipairs({ a, b, c, d }) do
    -- "010" is octal for some programs and decimal for others.
    if tonumber(part) > 255 or #part > 1 and part:sub(1, 1) == "0" then return nil end
  end
  return string.format("%02x%02x%02x%02x", a, b, c, d)
end

local function parse6(text)
  local tail = text:match(":(%d+%.%d+%.%d+%.%d+)$")
  if tail then
    local hex = parse4(tail)
    if not hex then return nil end
    text = text:sub(1, #text - #tail) .. hex:sub(1, 4) .. ":" .. hex:sub(5)
  end
  if text:find("[^%x:]") or text:find(":::", 1, true) then return nil end
  local head, rest = text, nil
  local at = text:find("::", 1, true)
  if at then
    head, rest = text:sub(1, at - 1), text:sub(at + 2)
    if rest:find("::", 1, true) then return nil end
  end
  local function groups(part)
    local out = {}
    if part == "" then return out end
    for group in (part .. ":"):gmatch("([^:]*):") do
      if group == "" or #group > 4 then return nil end
      out[#out + 1] = string.rep("0", 4 - #group) .. group:lower()
    end
    return out
  end
  local a, b = groups(head), groups(rest or "")
  if not a or not b then return nil end
  local missing = 8 - #a - #b
  if at and missing < 1 or not at and missing ~= 0 then return nil end
  return table.concat(a) .. string.rep("0000", missing) .. table.concat(b)
end

-- The address and its family, nil for anything else. IPv4 inside IPv6 is IPv4.
function M.ip(text)
  text = tostring(text or "")
  local hex = parse4(text)
  if hex then return hex, 4 end
  hex = parse6(text)
  if not hex then return nil end
  if hex:sub(1, 24) == "00000000000000000000ffff" then return hex:sub(25), 4 end
  return hex, 6
end

function M.show(hex)
  if #hex == 8 then
    return (hex:gsub("%x%x", function(b) return tonumber(b, 16) .. "." end):sub(1, -2))
  end
  local groups, best, len, at, n = {}, nil, 1, nil, 0
  for group in hex:gmatch("%x%x%x%x") do
    groups[#groups + 1] = (group:gsub("^0+(%x)", "%1"))
    if group == "0000" then
      if not at then at, n = #groups, 0 end
      n = n + 1
      if n > len then best, len = at, n end
    else at = nil end
  end
  if not best then return table.concat(groups, ":") end
  return table.concat(groups, ":", 1, best - 1) .. "::" .. table.concat(groups, ":", best + len)
end

-- The first and the last address of a network. Host bits have to be zero: a mistyped mask
-- must not silently become another network.
function M.cidr(text)
  local addr, bits = tostring(text or ""):match("^([^/]+)/?(%d*)$")
  local hex, fam = M.ip(addr)
  if not hex then return nil, "address" end
  local size = fam == 4 and 32 or 128
  if text:find("/", 1, true) then
    bits = tonumber(bits)
    if not bits or bits > size then return nil, "mask" end
    if fam == 4 and addr:find(":", 1, true) then return nil, "mask" end
  else bits = size end
  return M.network(hex, bits, fam)
end

function M.network(hex, bits, fam, loose)
  local digits, rest = math.floor(bits / 4), bits % 4
  local from, to = hex:sub(1, digits), hex:sub(1, digits)
  if rest > 0 then
    local low = 2 ^ (4 - rest)
    local digit = tonumber(hex:sub(digits + 1, digits + 1), 16)
    digit = digit - digit % low
    from, to = from .. string.format("%x", digit), to .. string.format("%x", digit + low - 1)
  end
  from = from .. string.rep("0", #hex - #from)
  to = to .. string.rep("f", #hex - #to)
  if from ~= hex and not loose then return nil, "host_bits" end
  return { from, to }, fam, bits
end

local function step(hex, up)
  local wrap, edge = up and "f" or "0", up and "0" or "f"
  local i = #hex
  while i > 0 and hex:sub(i, i) == wrap do i = i - 1 end
  if i == 0 then return nil end
  return hex:sub(1, i - 1) .. string.format("%x", tonumber(hex:sub(i, i), 16) + (up and 1 or -1)) .. string.rep(edge, #hex - i)
end
function M.next(hex) return step(hex, true) end
function M.prev(hex) return step(hex, false) end

--------------------------------------------------------------------------
-- Sets of networks
--------------------------------------------------------------------------

function M.merge(list)
  table.sort(list, function(a, b) if a[1] ~= b[1] then return a[1] < b[1] end return a[2] < b[2] end)
  local out, last = {}, nil
  for _, r in ipairs(list) do
    if last and (r[1] <= last[2] or r[1] == M.next(last[2])) then
      if r[2] > last[2] then last[2] = r[2] end
    else
      last = { r[1], r[2] }
      out[#out + 1] = last
    end
  end
  return out
end

-- Whether the address is in a merged list; the range it is in.
function M.inside(list, hex)
  local a, b = 1, #list
  while a <= b do
    local m = math.floor((a + b) / 2)
    if hex < list[m][1] then b = m - 1
    elseif hex > list[m][2] then a = m + 1
    else return list[m] end
  end
  return nil
end

function M.subtract(list, minus)
  local out, j = {}, 1
  for _, r in ipairs(list) do
    local from = r[1]
    while minus[j] and minus[j][2] < from do j = j + 1 end
    local k = j
    while from and minus[k] and minus[k][1] <= r[2] do
      if minus[k][1] > from then out[#out + 1] = { from, M.prev(minus[k][1]) } end
      from = minus[k][2] < r[2] and M.next(minus[k][2]) or nil
      k = k + 1
    end
    if from then out[#out + 1] = { from, r[2] } end
  end
  return out
end

function M.intersect(a, b)
  local out, i, j = {}, 1, 1
  while a[i] and b[j] do
    local from = a[i][1] > b[j][1] and a[i][1] or b[j][1]
    local to = a[i][2] < b[j][2] and a[i][2] or b[j][2]
    if from <= to then out[#out + 1] = { from, to } end
    if a[i][2] < b[j][2] then i = i + 1 else j = j + 1 end
  end
  return out
end

M.ALL = {
  [4] = { { string.rep("0", 8), string.rep("f", 8) } },
  [6] = { { string.rep("0", 32), string.rep("f", 32) } },
}

-- As nft writes them.
function M.nft_range(r)
  if r[1] == r[2] then return M.show(r[1]) end
  return M.show(r[1]) .. "-" .. M.show(r[2])
end

local ZEROS = { ["0"] = 4, ["1"] = 0, ["2"] = 1, ["3"] = 0, ["4"] = 2, ["5"] = 0, ["6"] = 1, ["7"] = 0,
  ["8"] = 3, ["9"] = 0, a = 1, b = 0, c = 2, d = 0, e = 1, f = 0 }

-- The networks a range consists of, for programs that know masks only.
function M.cidrs(list, out)
  out = out or {}
  for _, r in ipairs(list) do
    local from, size, fam = r[1], #r[1] * 4, #r[1] == 8 and 4 or 6
    while from do
      -- The largest block that starts here and does not go over the end.
      local free = 0
      for i = #from, 1, -1 do
        local z = ZEROS[from:sub(i, i)]
        free = free + z
        if z < 4 then break end
      end
      local net
      repeat
        net = M.network(from, size - free, fam)
        free = free - 1
      until net[2] <= r[2]
      out[#out + 1] = M.show(from) .. "/" .. (size - free - 1)
      from = net[2] < r[2] and M.next(net[2]) or nil
    end
  end
  return out
end

--------------------------------------------------------------------------
-- Names
--------------------------------------------------------------------------

local function utf8_points(text)
  local out, i = {}, 1
  while i <= #text do
    local c = text:byte(i)
    local n = c < 0x80 and 0 or c >= 0xC2 and c < 0xE0 and 1 or c >= 0xE0 and c < 0xF0 and 2 or c >= 0xF0 and c < 0xF5 and 3 or nil
    if not n then return nil end
    local v = n == 0 and c or n == 1 and c % 32 or n == 2 and c % 16 or c % 8
    for k = 1, n do
      local t = text:byte(i + k)
      if not t or t < 0x80 or t > 0xBF then return nil end
      v = v * 64 + t % 64
    end
    -- Lower case of the alphabets that are met in names.
    if v >= 0x41 and v <= 0x5A or v >= 0xC0 and v <= 0xDE and v ~= 0xD7 or v >= 0x391 and v <= 0x3A9 or v >= 0x410 and v <= 0x42F then v = v + 32
    elseif v >= 0x400 and v <= 0x40F then v = v + 80
    elseif v >= 0x100 and v <= 0x17F and v ~= 0x130 and v ~= 0x131 and v ~= 0x138 and v ~= 0x149 and v ~= 0x178 and v ~= 0x17F then
      local odd = v >= 0x139 and v <= 0x148 or v >= 0x179 and v <= 0x17E
      if v % 2 == (odd and 1 or 0) then v = v + 1 end
    end
    out[#out + 1] = v
    i = i + n + 1
  end
  return out
end

-- RFC 3492.
local function punycode(points)
  local out, rest = {}, 0
  for _, v in ipairs(points) do if v < 128 then out[#out + 1] = string.char(v) else rest = rest + 1 end end
  if rest == 0 then return table.concat(out) end
  local basic = #out
  if basic > 0 then out[#out + 1] = "-" end
  local n, delta, bias, done = 128, 0, 72, basic
  while done < #points do
    local m = math.huge
    for _, v in ipairs(points) do if v >= n and v < m then m = v end end
    delta = delta + (m - n) * (done + 1)
    n = m
    for _, v in ipairs(points) do
      if v < n then delta = delta + 1 end
      if v == n then
        local q, k = delta, 36
        while true do
          local t = k <= bias and 1 or k >= bias + 26 and 26 or k - bias
          if q < t then break end
          local digit = t + (q - t) % (36 - t)
          out[#out + 1] = string.char(digit < 26 and digit + 97 or digit + 22)
          q = math.floor((q - t) / (36 - t))
          k = k + 36
        end
        out[#out + 1] = string.char(q < 26 and q + 97 or q + 22)
        delta = done == basic and math.floor(delta / 700) or math.floor(delta / 2)
        delta = delta + math.floor(delta / (done + 1))
        k = 0
        while delta > 455 do delta = math.floor(delta / 35); k = k + 36 end
        bias = k + math.floor(36 * delta / (delta + 38))
        delta, done = 0, done + 1
      end
    end
    delta, n = delta + 1, n + 1
  end
  return "xn--" .. table.concat(out)
end

-- A name as it is on the wire, or nil.
function M.name(text)
  text = tostring(text or ""):gsub("%.$", "")
  if text == "" then return nil end
  local out = {}
  for label in (text .. "."):gmatch("([^.]*)%.") do
    if label:find("[\128-\255]") then
      local points = utf8_points(label)
      if not points then return nil end
      label = punycode(points)
    end
    label = label:lower()
    if #label > 63 or not label:match("^[%w_][%w_%-]*$") or label:sub(-1) == "-" then return nil end
    out[#out + 1] = label
  end
  local name = table.concat(out, ".")
  if #name > 253 or not name:find("%a") then return nil end
  return name
end

--------------------------------------------------------------------------
-- GeoIP and GeoSite files of Xray (protocol buffers)
--------------------------------------------------------------------------

local function varint(text, at)
  local value, scale = 0, 1
  for i = at, at + 9 do
    local b = text:byte(i)
    if not b then return nil end
    value = value + b % 128 * scale
    if b < 128 then return value, i + 1 end
    scale = scale * 128
  end
  return nil
end

-- Calls fn(field, value) for the fields of a message; false when it is damaged.
local function fields(text, fn)
  local at = 1
  while at <= #text do
    local key, value
    key, at = varint(text, at)
    if not key then return false end
    local kind = key % 8
    if kind == 0 then
      value, at = varint(text, at)
      if not value then return false end
    elseif kind == 2 then
      local size
      size, at = varint(text, at)
      if not size or at + size - 1 > #text then return false end
      value = text:sub(at, at + size - 1)
      at = at + size
    elseif kind == 1 then at = at + 8
    elseif kind == 5 then at = at + 4
    else return false end
    if at > #text + 1 or fn((key - kind) / 8, value) == false then return false end
  end
  return true
end

-- Where every category is: upper-case name -> { offset, size }. Only the heads are read.
function M.geo_index(path)
  local fh = io.open(path, "rb")
  if not fh then return nil, "geo_missing" end
  local size = fh:seek("end")
  local at, index, count = 0, {}, 0
  while at < size do
    fh:seek("set", at)
    local head = fh:read(80) or ""
    local len, body
    if head:byte(1) == 10 then len, body = varint(head, 2) end
    if not len or at + body - 1 + len > size then fh:close(); return nil, "geo_damaged" end
    local name
    if head:byte(body) == 10 then
      local n, start = varint(head, body + 1)
      name = n and n <= 64 and head:sub(start, start + n - 1)
    end
    if not name or not name:match("^[%w%-_!.@]+$") then fh:close(); return nil, "geo_damaged" end
    index[name:upper()] = { at + body - 1, len }
    at, count = at + body - 1 + len, count + 1
  end
  fh:close()
  if count == 0 then return nil, "geo_damaged" end
  return index
end

local function entry(path, index, name)
  local place = index[name:upper()]
  if not place then return nil, "geo_category" end
  local fh = io.open(path, "rb")
  if not fh then return nil, "geo_missing" end
  fh:seek("set", place[1])
  local text = fh:read(place[2])
  fh:close()
  if not text or #text ~= place[2] then return nil, "geo_damaged" end
  return text
end

local function hex_of(bytes) return (bytes:gsub(".", function(c) return string.format("%02x", c:byte()) end)) end

-- The networks of a category: { [4] = ranges, [6] = ranges }.
function M.geoip(path, index, name, limit)
  local text, why = entry(path, index, name)
  if not text then return nil, why end
  local out, count, reverse, over = { [4] = {}, [6] = {} }, 0, false, false
  local ok = fields(text, function(field, value)
    if field == 2 then
      local ip, bits = "", 0
      if not fields(value, function(f, v) if f == 1 then ip = v elseif f == 2 then bits = v end end) then return false end
      local fam = #ip == 4 and 4 or #ip == 16 and 6 or nil
      if not fam or bits > #ip * 8 then return false end
      count = count + 1
      if count > limit then over = true; return false end
      local list = out[fam]
      list[#list + 1] = M.network(hex_of(ip), bits, fam, true)
    elseif field == 3 then reverse = value ~= 0 end
  end)
  if over then return nil, "geo_large" end
  -- "Everything but these" would turn an allowed list into the whole internet.
  if not ok or reverse then return nil, reverse and "geo_reverse" or "geo_damaged" end
  out[4], out[6] = M.merge(out[4]), M.merge(out[6])
  return out
end

local KINDS = { [0] = "keyword", [1] = "regexp", [2] = "domain", [3] = "full" }

-- The names of a category: a list of { kind, value }. attr: only those that have it.
function M.geosite(path, index, name, attr, limit)
  local text, why = entry(path, index, name)
  if not text then return nil, why end
  local out, over = {}, false
  local ok = fields(text, function(field, value)
    if field ~= 2 then return end
    local kind, name_, has = 0, nil, attr == nil
    if not fields(value, function(f, v)
      if f == 1 then kind = v elseif f == 2 then name_ = v
      elseif f == 3 then
        if not fields(v, function(g, w) if g == 1 and w == attr then has = true end end) then return false end
      end
    end) then return false end
    if not name_ or not KINDS[kind] then return false end
    if has then
      if #out >= limit then over = true; return false end
      out[#out + 1] = { KINDS[kind], KINDS[kind] == "regexp" and name_ or name_:lower() }
    end
  end)
  if over then return nil, "geo_large" end
  if not ok then return nil, "geo_damaged" end
  if #out == 0 then return nil, "geo_empty" end
  return out
end

return M
