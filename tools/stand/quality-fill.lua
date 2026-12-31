-- A full window of checks for every link of the list: lua quality-fill.lua [checks]
-- The results go through the program that keeps the real ones, thirty checks of all links.
local rounds = tonumber(arg[1]) or 30
local STORE = "/usr/libexec/tproxy-manager/watchdog-quality"
os.execute(STORE .. " explain >/dev/null 2>&1; " .. STORE .. " order </dev/null >/dev/null 2>&1")
local hashes = {}
for line in io.lines("/etc/tproxy-manager/watchdog.links") do
  local link = line:match("^%s*(%a[%w+.-]*://%S+)")
  if link then
    local f = io.open("/tmp/fill.link", "w"); f:write(link); f:close()
    local p = io.popen("md5sum /tmp/fill.link"); hashes[#hashes + 1] = p:read("*a"):sub(1, 32); p:close()
  end
end
os.remove("/tmp/fill.link")
local f = io.open("/proc/uptime"); local now = math.floor(tonumber(f:read("*a"):match("^[%d.]+"))); f:close()
for round = 1, rounds do
  local p = io.popen(STORE .. " record c up prune", "w")
  for i, hash in ipairs(hashes) do
    p:write(string.format("%d\t%s\t200\t%d\t2/2\t\n", math.max(1, now - rounds + round), hash, 60 + (i * 7 + round * 13) % 900))
  end
  p:close()
end
print(#hashes .. " links, " .. rounds .. " checks each")
