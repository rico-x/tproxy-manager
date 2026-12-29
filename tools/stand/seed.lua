-- Synthetic data for a guest: lua seed.lua <links> [ports lines]
-- No real server, key or subscription: addresses come from documentation ranges.
local json = require "luci.jsonc"
local n, list_lines = tonumber(arg[1]) or 0, tonumber(arg[2]) or 6

local function write(path, text)
  local f = assert(io.open(path, "w")); f:write(text); f:close()
  os.execute("chmod 600 " .. path)
end
local function md5(list)
  os.execute("rm -rf /tmp/seed && mkdir -p /tmp/seed")
  for i, s in ipairs(list) do local f = io.open("/tmp/seed/" .. i, "w"); f:write(s); f:close() end
  local out = {}
  if #list > 0 then
    local p = io.popen("cd /tmp/seed && md5sum *")
    for line in p:lines() do local h, i = line:match("^(%x+)%s+(%d+)$"); out[tonumber(i)] = h end
    p:close()
  end
  os.execute("rm -rf /tmp/seed")
  return out
end

local COUNTRIES = { "DE", "NL", "FI", "US", "SE", "PL", "FR" }
local links = {}
for i = 1, n do
  local host = string.format("198.18.%d.%d", math.floor(i / 250), i % 250 + 1)
  local id = string.format("00000000-0000-4000-8000-%012d", i)
  local kind = i % 5
  if kind == 0 then
    links[i] = string.format("trojan://password%d@%s:443?security=tls&sni=site%d.test&type=ws&path=%%2Fws#Trojan%%20%d", i, host, i, i)
  elseif kind == 1 then
    links[i] = string.format("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@%s:8388#SS%%20%d", host, i)
  else
    links[i] = string.format("vless://%s@%s:443?encryption=none&security=reality&sni=site%d.test&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=%04x&type=tcp&flow=xtls-rprx-vision#VLESS%%20%d", id, host, i, i % 65536, i)
  end
end
-- The working link is the 60% one: with paging it is not on the first page.
local active = math.max(1, math.floor(n * 0.6))
if n > 0 then
  links[active] = "ss://YWVzLTI1Ni1nY206c3RhbmQtcGFzc3dvcmQ=@203.0.113.50:8443#Stand%20proxy"
end
local hashes = md5(links)

local db = { version = 1, next_id = 3, links = {}, excluded = {}, removed = {}, subscriptions = {
  { id = 1, name = "Synthetic A", type = "url", url = "http://198.51.100.1/a", enabled = true, interval = 86400, headers = {} },
  { id = 2, name = "Synthetic B", type = "url", url = "http://198.51.100.1/b", enabled = true, interval = 86400, headers = {} },
} }
local lines, countries = {}, {}
os.execute("rm -rf /tmp/tproxy-manager-watchdog-links; mkdir -p /tmp/tproxy-manager-watchdog-links; chmod 700 /tmp/tproxy-manager-watchdog-links")
for i, link in ipairs(links) do
  local h = hashes[i]
  local managed = i % 2 == 0 and i ~= active
  local excluded = managed and i % 20 == 0
  if managed then
    local id = i % 4 == 0 and 1 or 2
    db.links[h] = { hash = h, raw_link = link, first_seen = 1790000000, last_seen = 1790000000,
      sources = { ["url:" .. id] = { type = "url", id = id, label = db.subscriptions[id].name, last_seen = 1790000000 } } }
    if excluded then db.excluded["url:" .. id .. "|" .. h] = 1790000000 end
  end
  if not excluded then lines[#lines + 1] = link end
  if i % 50 == 7 then lines[#lines + 1] = link end -- a duplicate
  if i % 4 ~= 3 then countries[#countries + 1] = h .. " " .. COUNTRIES[i % #COUNTRIES + 1] .. "\n" end
  local st = i % 6
  if st ~= 5 then
    local alive = st < 3
    local f = io.open("/tmp/tproxy-manager-watchdog-links/" .. h .. ".state", "w")
    f:write("LINK_HASH=", h, "\nLAST_STATUS=", alive and "alive" or (st == 3 and "dead" or "unsupported"),
      "\nLAST_HTTP_CODE=", alive and "200" or "000", "\nLAST_CHECKED_TS=1790000000\nLAST_CHECKED_HUMAN=2026-09-21 12:00:00",
      "\nLAST_REQUEST_TIME_MS=", alive and 100 + i or 0, "\nLAST_REQUEST_TIME_TEXT=", alive and (100 + i) .. " ms" or "-",
      "\nCOOLDOWN_UNTIL_TS=0\nCOOLDOWN_UNTIL_HUMAN=-\n")
    if alive and st == 2 then f:write("LAST_URLS=1/2\nLAST_URLS_FAILED=http://check.example/204\n") end
    f:close()
  end
end
write("/etc/tproxy-manager/watchdog.links", table.concat(lines, "\n") .. (#lines > 0 and "\n" or ""))
write("/etc/tproxy-manager/watchdog-subscriptions.json", json.stringify(db))
write("/etc/tproxy-manager/watchdog.countries", table.concat(countries))
os.execute("rm -f /tmp/tproxy-manager-active-link")

local ports = { "# synthetic list" }
for i = 1, list_lines do ports[#ports + 1] = (i % 2 == 0 and "tcp:" or "udp:") .. (20000 + i) end
write("/etc/tproxy-manager/tproxy-manager.ports", table.concat(ports, "\n") .. "\n")
print(#lines .. " lines, active " .. (hashes[active] or "-"))
