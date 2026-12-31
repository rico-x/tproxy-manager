#!/bin/sh
#
# "Apply config" of an engine: checked first, read again without a restart by an engine that
# can, else a restart, and the engine has to work on the ports it worked on before. Uses a
# stand-in engine and service of its own, so no real engine is touched; the real ones are
# in tools/stand/engine_apply.py.

BASE="${TPM_TEST_BASE:-/tmp/tpm-test-run}/engine-apply"
rm -rf "${BASE:?}"; mkdir -p "$BASE/bin"
pass=0; fail=0
check() {
  if [ "$2" = "$3" ]; then pass=$((pass + 1)); printf '  PASS %s\n' "$1"
  else fail=$((fail + 1)); printf "  FAIL %s  <- got '%s', want '%s'\n" "$1" "$2" "$3"; fi
}
if [ "${TPM_DISPOSABLE:-0}" != 1 ]; then echo "  SKIP needs a disposable system"; exit 0; fi
export TPM_START_TIMEOUT=8 TPM_WATCHDOG_WAIT=5 TPM_RELOAD_TIMEOUT=4 TPM_RELOADED="$BASE/reloaded"

# The engine: opens the TCP ports of $BASE/ports and the UDP ports of $BASE/udp, and those that are there by then on $BASE/hup.
cat > "$BASE/engine" <<X
#!/usr/bin/lua
local nixio = require "nixio"
local function exists(f) local h = io.open("$BASE/" .. f); if h then h:close() end; return h end
local open = {}
local function listen(name, kind)
  local h = io.open("$BASE/" .. name)
  for port in (h and h:read("*a") or ""):gmatch("%d+") do
    local s = nixio.bind("127.0.0.1", port, "inet", kind)
    if s then if kind == "stream" then s:listen(5) end; open[#open + 1] = s end
  end
  if h then h:close() end
end
local function read()
  for _, s in ipairs(open) do s:close() end; open = {}
  if exists("crash") then os.exit(1) end
  listen("ports", "stream"); listen("udp", "dgram")
end
read()
while true do
  nixio.nanosleep(0, 200000000)
  if exists("hup") then os.remove("$BASE/hup"); if not exists("deaf") then read() end end
end
X
cat > "$BASE/service" <<X
#!/bin/sh
echo "\$1" >> "$BASE/calls"
if [ "\$1" = reload ] && [ ! -e "$BASE/newcommand" ]; then touch "$BASE/hup"; exit 0; fi
[ ! -f "$BASE/pid" ] || kill "\$(cat "$BASE/pid")" 2>/dev/null
"$BASE/engine" >/dev/null 2>&1 &
echo \$! > "$BASE/pid"
X
cat > "$BASE/bin/ubus" <<X
#!/bin/sh
[ -e "$BASE/pid" ] || { echo '{}'; exit 0; }
p="\$(cat "$BASE/pid")"
if [ -d "/proc/\$p" ] && ! grep -q '^State:.*Z' "/proc/\$p/status"; then r="\"running\":true,\"pid\":\$p"; else r='"running":false'; fi
echo "{\"service\":{\"instances\":{\"instance1\":{\$r}}}}"
X
cat > "$BASE/bin/uci" <<'X'
#!/bin/sh
case "$*" in *tproxy_port_udp) cat "${0%/*}/../udp_port" 2>/dev/null ;; *tproxy_port) echo 18201 ;; *watchdog_proxy_url) echo socks5h://127.0.0.1:18202 ;; *proxy_engine) echo singbox ;; esac
X
printf '#!/bin/sh\nshift 2; echo "Tue Dec 29 17:22:08 2026 daemon.info tproxy-manager: $*" >> "%s/log"\n' "$BASE" > "$BASE/bin/logger"
printf '#!/bin/sh\ncat "%s/log" "%s/said" 2>/dev/null\n' "$BASE" "$BASE" > "$BASE/bin/logread"
chmod +x "$BASE/engine" "$BASE/service" "$BASE/bin/"*
cat > "$BASE/run.lua" <<X
local s = require "tproxy_manager.engine_service"
s.CHECKS.singbox = "[ ! -e '$BASE/reject' ] || { echo first; printf '\\\\033[31mbad option\\\\033[0m\\\\nfile test failed\\\\n'; exit 1; }"
local e = { id = "singbox", label = "sing-box", service = "$BASE/service", reload = arg[1] == "reload" }
local ok, said = s.change(e, function() return s.without_watchdog(function() return s.apply_config(e) end) end)
print((ok and 0 or 1) .. " " .. said)
X
apply() { : > "$BASE/calls"; PATH="$BASE/bin:$PATH" lua "$BASE/run.lua" "$1" 2>&1; }
pid() { cat "$BASE/pid" 2>/dev/null; }
calls() { tr '\n' ' ' < "$BASE/calls"; }
start() { rm -f "$BASE/crash" "$BASE/deaf" "$BASE/reject" "$BASE/newcommand" "$BASE/said" "$BASE/hup"; rm -f "$BASE/udp_port"; echo "18201 18202" > "$BASE/ports"; echo 18201 > "$BASE/udp"; "$BASE/service" start; sleep 1; old="$(pid)"; }
same() { [ "$(pid)" = "$old" ] && echo same || echo another; }

echo "== AN ENGINE THAT READS ITS CONFIG AGAIN =="
start; echo "18201 18202 18203" > "$BASE/ports"
check "without a restart" "$(apply reload) $(same) $(calls)" "0 reloaded same reload "
check "  noted for the hot switch: the process and the time" "$(cut -d' ' -f1 "$BASE/reloaded-service") $(($(date +%s) - $(cut -d' ' -f2 "$BASE/reloaded-service") < 30))" "$old 1"
check "  the result is in the system log" "$(grep -c 'sing-box: reloaded' "$BASE/log")" "1"
start; touch "$BASE/deaf"
check "one that does not react is restarted" "$(apply reload) $(same) $(calls)" "0 restarted_instead another reload restart "
start; touch "$BASE/newcommand"
check "one with another command is restarted once" "$(apply reload) $(same) $(calls)" "0 restarted_instead another reload "

echo "== AN ENGINE THAT CANNOT =="
start
check "is restarted" "$(apply restart) $(same) $(calls)" "0 restarted another restart "

echo "== A CONFIG THAT DOES NOT WORK =="
for how in reload restart; do
  start; touch "$BASE/reject"
  check "$how: rejected, nothing is touched" "$(apply $how) $(same) $(calls)" "1 config_rejected: bad option same "
done
start; touch "$BASE/crash"; echo 'Tue Dec 29 17:22:09 2026 daemon.info sing-box[7]: FATAL[0000] no such interface' > "$BASE/said"
check "accepted, but the engine ends: its own words" "$(apply restart)" "1 not_started: FATAL[0000] no such interface"
rm "$BASE/crash" "$BASE/said"
check "  started again once it is corrected" "$(apply restart) $(calls)" "0 restarted restart "
start; echo "18201 18203" > "$BASE/ports"
check "the port of the Watchdog is gone" "$(apply reload)" "1 port_lost: 18202 (TCP)"
for how in reload restart; do
  start; : > "$BASE/udp"
  check "$how: the UDP port of TPROXY is gone, the TCP one is there" "$(apply $how)" "1 port_lost: 18201 (UDP)"
  check "  it was not there before either: no complaint" "$(apply $how | cut -c1-2)" "0 "
done
start; echo 18204 > "$BASE/udp"; "$BASE/service" restart; sleep 1; echo 18204 > "$BASE/udp_port"; : > "$BASE/udp"
check "a UDP port of its own" "$(apply reload)" "1 port_lost: 18204 (UDP)"
start; echo "18202" > "$BASE/ports"; : > "$BASE/udp"
check "both" "$(apply reload)" "1 port_lost: 18201 (TCP), 18201 (UDP)"
start; echo 'Tue Dec 29 17:22:09 2026 daemon.info mihomo[7]: level=error msg="Start server error: listen tcp :1: bind: address already in use"' > "$BASE/said"
check "a port that could not be opened" "$(apply reload)" '1 port_busy: level=error msg="Start server error: listen tcp :1: bind: address already in use"'

echo "== NOT NOW =="
start; kill "$(pid)"; rm "$BASE/pid"
check "a stopped engine is not started" "$(apply reload) $(calls)" "1 not_running "
start; mkdir /tmp/tproxy-manager-watchdog.lock; sleep 60 & holder=$!; echo $holder > /tmp/tproxy-manager-watchdog.lock/pid
check "the Watchdog is busy" "$(apply reload | cut -c1-20) $(same) $(calls)" "1 Watchdog is busy c same "
kill $holder; rm -rf /tmp/tproxy-manager-watchdog.lock
kill "$(pid)" 2>/dev/null

echo; echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
