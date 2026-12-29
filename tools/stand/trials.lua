-- How long a trial of TPROXY settings takes: lua trials.lua <label> <tags> <n> <file>
-- n trials that are confirmed and n that are undone, from the press of the button to the end.
local M, n = require "tproxy_manager.safe_apply", require "nixio"
local label, tags, count, out = arg[1], arg[2], tonumber(arg[3]), arg[4]
local function now() local s, u = n.gettimeofday(); return s * 1000 + u / 1000 end
local function until_stage(want) while M.active() ~= want do n.nanosleep(0, 20000000) end end
local function run(cmd) local p = io.popen(cmd); local s = p:read("*a"); p:close(); return s end
local function network() return select(2, run("ip rule; ip -6 rule; ip -4 route show table all; ip -6 route show table all; nft list tables"):gsub("\n", "")) end
local function forks() return tonumber(run("cat /proc/stat"):match("processes (%d+)")) end
local took, started, before = { apply = {}, confirm = {}, rollback = {} }, {}, network()
local table_no = tonumber(run("uci -q get tproxy-manager.main.rttab_tcp")) or 100
for i = 1, 2 * count + 2 do
  local how = i % 2 == 1 and "confirm" or "rollback"
  local t = assert(M.prepare({ set = { rttab_tcp = tostring(table_no == 100 and 102 or 100) } }))
  local at, p = now(), forks()
  assert(M.start(t.id)); until_stage("pending")
  local mid = now(); assert(M[how](t.id)); until_stage(nil)
  while M.registered() do n.nanosleep(0, 20000000) end
  if how == "confirm" then table_no = table_no == 100 and 102 or 100 end
  -- The first two are the warm-up.
  if i > 2 then table.insert(took.apply, mid - at); table.insert(took[how], now() - mid); started[#started + 1] = forks() - p end
end
local function pct(v, q) table.sort(v); return v[math.min(#v, math.floor(q * (#v - 1) + 0.5) + 1)] end
local f = io.open(out, "a")
for __, name in ipairs({ "apply", "confirm", "rollback" }) do
  f:write(string.format('{"label":"%s","action":"trial: %s","n":%d,"failed":0,"p50":%.1f,"p95":%.1f,"forks":%d,"network_delta":%d%s}\n', label, name, #took[name],
    pct(took[name], .5), pct(took[name], .95), pct(started, .5), network() - before, tags:gsub("([^=,]+)=([^,]*),?", ',"%1":"%2"')))
end
f:close()
