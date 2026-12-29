-- What a command costs on the router itself: lua commands.lua <label> <tags> <n> <file> <name>=<command> ...
-- One JSON line a command: time, processor, processes, sectors written, temporary files, rules
-- and routes, and for a Lua script the peak of its memory in one more run.
local n, fs = require "nixio", require "nixio.fs"
local label, tags, count, out = arg[1], arg[2], tonumber(arg[3]), arg[4]
local function read(p) local f = io.open(p); local s = f and f:read("*a") or ""; if f then f:close() end return s end
local function now() local s, u = n.gettimeofday(); return s * 1000 + u / 1000 end
local function lines(cmd) local p = io.popen(cmd); local __, c = p:read("*a"):gsub("\n", ""); p:close(); return c end
local function files() return lines("ls -A /tmp /var/run /etc/tproxy-manager 2>/dev/null") end
local function network() return lines("ip rule; ip -6 rule; ip -4 route show table all; ip -6 route show table all; nft list tables") end
local function counters()
  local cpu, stat = {}, read("/proc/stat"); for v in stat:match("cpu +([^\n]+)"):gmatch("%d+") do cpu[#cpu + 1] = tonumber(v) end
  local all = 0; for i, v in ipairs(cpu) do if i ~= 4 and i ~= 5 then all = all + v end end
  local wrote = 0; for name, w in read("/proc/diskstats"):gmatch("%s(vda)%s+%d+ %d+ %d+ %d+ %d+ %d+ (%d+)") do if name then wrote = tonumber(w) end end
  return all * 10, tonumber(stat:match("processes (%d+)")), wrote
end
local function pct(v, q) table.sort(v); return string.format("%.1f", v[math.min(#v, math.floor(q * (#v - 1) + 0.5) + 1)]) end
for i = 5, #arg do
  local name, cmd = arg[i]:match("^([^=]+)=(.*)$")
  for _ = 1, 3 do os.execute(cmd .. " >/dev/null 2>&1") end
  os.execute("sync")
  local f0, r0 = files(), network()
  local c0, p0, w0 = counters()
  local took, failed = {}, 0
  for _ = 1, count do
    local t = now()
    if os.execute(cmd .. " >/dev/null 2>&1") ~= 0 then failed = failed + 1 end
    took[#took + 1] = now() - t
  end
  local c1, p1 = counters()
  os.execute("sync"); local __, ___, w1 = counters()
  local left, net, peak = files() - f0, network() - r0, 0
  if cmd:match("^lua ") then
    local h = io.open("/tmp/peak.lua", "w")
    h:write([[local e = os.exit
local function peak() local f = io.open("/tmp/peak", "w"); f:write(io.open("/proc/self/status"):read("*a"):match("VmHWM:%s*(%d+)")); f:close() end
os.exit = function(...) peak(); e(...) end
local script = table.remove(arg, 1); arg[0] = script; dofile(script); peak()]]); h:close()
    os.execute("lua /tmp/peak.lua " .. cmd:sub(5) .. " >/dev/null 2>&1"); peak = tonumber(read("/tmp/peak")) or 0
    os.execute("rm -f /tmp/peak /tmp/peak.lua")
  end
  local f = io.open(out, "a")
  f:write(string.format('{"label":"%s","action":"%s","n":%d,"failed":%d,"p50":%s,"p95":%s,"cpu_ms":%.1f,"forks":%.1f,"sectors_written":%d,"tmp_files_delta":%d,"network_delta":%d,"peak_rss_kib":%d%s}\n',
    label, name, count, failed, pct(took, .5), pct(took, .95), (c1 - c0) / count, (p1 - p0) / count, w1 - w0, left, net, peak,
    tags:gsub("([^=,]+)=([^,]*),?", ',"%1":"%2"')))
  f:close()
end
