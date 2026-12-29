local sys = require "luci.sys"

local M = {}

local function trim(value)
  -- Assigning first truncates gsub's second return value (the replacement
  -- count). Returning it straight through made every caller receive two
  -- values, and `tonumber(trim(x))` then read that count as the numeric
  -- base -- an outright error for a count of 0 or 1.
  local text = tostring(value or ""):gsub("\r", ""):gsub("^%s+", ""):gsub("%s+$", "")
  return text
end

local function shellescape(value)
  value = tostring(value or "")
  if value == "" then return "''" end
  return "'" .. value:gsub("'", "'\\''") .. "'"
end

local function urldecode_component(s)
  s = tostring(s or ""):gsub("+", " ")
  return (s:gsub("%%(%x%x)", function(hex)
    return string.char(tonumber(hex, 16))
  end))
end

function M.scheme(raw_link)
  local scheme = trim(raw_link):match("^([A-Za-z][A-Za-z0-9+.-]*)://")
  return scheme and scheme:lower() or ""
end

-- Keep in step with valid_link() and link_protocol() in watchdog/links.sh.
local PROTOCOLS = {
  vless = "vless", hysteria2 = "hy2", hy2 = "hy2",
  vmess = "vmess", trojan = "trojan", ss = "ss", tuic = "tuic", anytls = "anytls",
}
local LABELS = {
  vless = "VLESS", hy2 = "HY2", vmess = "VMess", trojan = "Trojan", ss = "SS", tuic = "TUIC", anytls = "AnyTLS",
}

M.SCHEMES_TEXT = "vless://, hysteria2://, hy2://, vmess://, trojan://, ss://, tuic://, anytls://"

function M.is_supported(raw_link)
  return PROTOCOLS[M.scheme(raw_link)] ~= nil
end

function M.protocol(raw_link)
  return PROTOCOLS[M.scheme(raw_link)] or ""
end

function M.protocol_label(raw_link)
  return LABELS[M.protocol(raw_link)] or "-"
end

-- Link -> md5, kept for the life of the process: one page asks for every link
-- several times, and each answer used to cost three processes.
local hashes = {}

function M.hash(raw_link)
  raw_link = tostring(raw_link or "")
  if hashes[raw_link] then return hashes[raw_link] end
  local out = sys.exec("printf %s " .. shellescape(raw_link) .. " | md5sum 2>/dev/null | awk '{print $1}'") or ""
  local hash = trim(out):match("^[0-9a-fA-F]+$") and trim(out):lower() or ""
  if hash ~= "" then hashes[raw_link] = hash end
  return hash
end

-- A hash known from elsewhere: the subscription database keeps links under it.
function M.learn_hash(raw_link, hash)
  raw_link = tostring(raw_link or "")
  if not hashes[raw_link] and #tostring(hash) == 32 and tostring(hash):match("^%x+$") then hashes[raw_link] = hash:lower() end
end

-- prime_hashes: hash every link of a list file with one md5sum run. Purely an
-- optimisation: whatever it does not cover, hash() computes one by one. With `whole` the
-- text itself is hashed in the same run and its hash is returned, or nil.
function M.prime_hashes(text, whole)
  local pending, seen = {}, {}
  for line in (tostring(text or "") .. "\n"):gmatch("([^\n]*)\n") do
    local value = trim(line)
    if value ~= "" and not value:match("^#") then
      local link = M.split_link_comment(value)
      if M.is_supported(link) and not hashes[link] and not seen[link] then
        seen[link] = true
        pending[#pending + 1] = link
      end
    end
  end
  if #pending < 2 and not whole then return end
  if whole then pending[#pending + 1] = tostring(text or "") end

  local fs = require "nixio.fs"
  local utils = require "luci.model.cbi.tproxy_manager.utils"
  local dir = utils.private_tmpdir("/tmp/links")
  if not dir then return end
  for i, link in ipairs(pending) do
    if not fs.writefile(dir .. "/" .. i, link) then pending[i] = false end
  end
  local out = sys.exec("cd " .. shellescape(dir) .. " && md5sum * 2>/dev/null; rm -rf " .. shellescape(dir)) or ""
  local sum
  for hash, index in out:gmatch("(%x+)%s+%*?(%d+)\n") do
    local link = pending[tonumber(index)]
    if whole and tonumber(index) == #pending then sum = link and #hash == 32 and hash:lower() or nil
    elseif link and #hash == 32 then hashes[link] = hash:lower() end
  end
  return sum
end

function M.split_link_comment(line)
  local value = trim(line)
  local raw_link, external_comment = value, ""
  if value:find(" # ", 1, true) then
    raw_link = value:match("^(.-) # ") or value
    external_comment = trim(value:match(" # (.*)$") or "")
  end
  return trim(raw_link), external_comment
end

function M.display_comment(raw_link, external_comment)
  local fragment = tostring(raw_link or ""):match("#(.*)$") or ""
  local comment = trim(external_comment)
  if comment == "" then comment = trim(urldecode_component(fragment)) end
  -- A vmess link keeps its name inside the base64 body.
  if comment == "" and M.scheme(raw_link) == "vmess" then
    comment = require("tproxy_manager.proxy_uri").remark(raw_link) or ""
  end
  return comment
end

function M.display_link(raw_link)
  return tostring(raw_link or ""):gsub("#.*$", "")
end

function M.parse_link_line(line)
  local value = trim(line)
  if value == "" or value:match("^#") then return nil end

  local raw_link, external_comment = M.split_link_comment(value)
  -- Once for the line: a list of hundreds of links is parsed for every page.
  local protocol = PROTOCOLS[M.scheme(raw_link)]
  if not protocol then return nil end

  local hash = M.hash(raw_link)
  if hash == "" then return nil end

  return {
    hash = hash,
    raw_link = raw_link,
    display_link = M.display_link(raw_link),
    comment = M.display_comment(raw_link, external_comment),
    external_comment = external_comment,
    protocol = protocol,
    protocol_label = LABELS[protocol] or "-",
  }
end

function M.extract_from_text(text)
  local out, seen = {}, {}
  local source = tostring(text or "")
  for link in source:gmatch("([A-Za-z0-9+.-]+://[^%s\"'<>]+)") do
    if M.is_supported(link) then
      local hash = M.hash(link)
      if hash ~= "" and not seen[hash] then
        out[#out + 1] = {
          hash = hash,
          raw_link = link,
          protocol = M.protocol(link),
          protocol_label = M.protocol_label(link),
        }
        seen[hash] = true
      end
    end
  end
  return out, seen
end

M.trim = trim
M.shellescape = shellescape
M.urldecode_component = urldecode_component

-- The link with this hash in the text of a list, nil when there is none.
function M.find_by_hash(text, hash)
  M.prime_hashes(text)
  for line in (tostring(text or "") .. "\n"):gmatch("([^\n]*)\n") do
    local value = trim(line)
    if value ~= "" and not value:match("^#") then
      local link = M.split_link_comment(value)
      if M.is_supported(link) and M.hash(link) == hash then return link end
    end
  end
end

return M
