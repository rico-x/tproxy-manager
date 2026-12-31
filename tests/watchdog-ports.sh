#!/bin/sh
#
# The ports of the checks are kept out of the kernel's choice of source ports: a connection
# that was closed a moment ago would hold one, and the engine of a check would not start.

LIB="${TPM_STAGE_LIBEXEC:-$(dirname "$0")/../pkg/tproxy-manager/usr/libexec/tproxy-manager/watchdog}"
BASE="${TPM_TEST_BASE:-/tmp/tpm-test-run}/watchdog-ports"
rm -rf "${BASE:?}"; mkdir -p "$BASE"
pass=0; fail=0
check() {
  if [ "$2" = "$3" ]; then pass=$((pass + 1)); printf '  PASS %s\n' "$1"
  else fail=$((fail + 1)); printf "  FAIL %s  <- got '%s', want '%s'\n" "$1" "$2" "$3"; fi
}
{ sed -n '/^validate_number() {/,/^}/p' "$LIB/common.sh"; sed -n '/^RESERVED_PORTS_FILE=/p; /^reserve_ports() {/,/^}/p' "$LIB/common.sh"; } > "$BASE/part.sh"
RESERVED_PORTS_FILE="$BASE/list"
. "$BASE/part.sh"
reserved() { # <list before> [setting=value...]: the list after
  TEST_PORT=10881 BATCH_CHECK_PORT_START=10882 BATCH_CHECK_BATCH_SIZE=64 TPROXY_PORT=61219 PROXY_URL=socks5h://127.0.0.1:10808
  printf '%s\n' "$1" > "$BASE/list"; shift
  for setting in "$@"; do eval "${setting%%=*}=\"\${setting#*=}\""; done
  reserve_ports; cat "$BASE/list"
}
ALL="10879-10883,10880-10947,61219-61219,10808-10808"

check "an empty list" "$(reserved "")" "$ALL"
check "entries of the user stay" "$(reserved "8080,9000-9100")" "8080,9000-9100,$ALL"
check "nothing is written twice, in the form the kernel shows" "$(reserved "8080,10808,10879-10947,61219")" "8080,10808,10879-10947,61219"
check "a wider range of the user is enough" "$(reserved "10000-20000,61219")" "10000-20000,61219"
check "other ports and a longer batch" "$(reserved "" TEST_PORT=20000 BATCH_CHECK_PORT_START=30000 BATCH_CHECK_BATCH_SIZE=200 TPROXY_PORT=12345 PROXY_URL=http://u:p@127.0.0.1:1080/)" \
  "19998-20002,29998-30201,12345-12345,1080-1080"
check "a proxy on another machine has no port here" "$(reserved "" PROXY_URL=socks5h://192.0.2.1:1080)" "10879-10883,10880-10947,61219-61219"
check "the ends of the range" "$(reserved "" TEST_PORT=1 BATCH_CHECK_PORT_START=65530 BATCH_CHECK_BATCH_SIZE=6)" "1-3,65528-65535,61219-61219,10808-10808"
rm "$BASE/list"; reserve_ports; check "a kernel without the list" "$? $(ls "$BASE")" "0 part.sh"

for file in probe.sh loop_status.sh; do
  check "$file asks for it" "$(grep -c '^    reserve_ports$' "$LIB/$file")" 1
done

# The kernel itself, where a test may write to it: with every other port taken away, no
# connection gets one of ours.
KERNEL=/proc/sys/net/ipv4/ip_local_reserved_ports; RANGE=/proc/sys/net/ipv4/ip_local_port_range
if [ "${TPM_DISPOSABLE:-}" = 1 ] && (cat "$RANGE" > "$RANGE") 2>/dev/null && command -v lua >/dev/null 2>&1; then
  before="$(cat "$KERNEL")"; range="$(cat "$RANGE")"
  cat > "$BASE/ports.lua" <<'L'
local nixio, inside = require "nixio", 0
local server = nixio.bind("127.0.0.1", arg[1]); server:listen(64)
for _ = 1, 40 do
  local c = assert(nixio.connect("127.0.0.1", arg[1])); local s = server:accept()
  local _, port = c:getsockname(); port = tonumber(port)
  if port >= 10880 and port <= 10947 then inside = inside + 1 end
  c:close(); s:close()
end
print(inside > 0 and "taken" or "free")
L
  echo "10870 10960" > "$RANGE"; echo > "$KERNEL"
  check "without the list connections take them" "$(lua "$BASE/ports.lua" 7998)" taken
  TEST_PORT=10881 BATCH_CHECK_PORT_START=10882 BATCH_CHECK_BATCH_SIZE=64 TPROXY_PORT=61219 PROXY_URL=socks5h://127.0.0.1:10808
  RESERVED_PORTS_FILE="$KERNEL"; reserve_ports; echo "10860 10990" > "$RANGE"
  check "with it they do not" "$(lua "$BASE/ports.lua" 7999)" free
  printf '%s\n' "$before" > "$KERNEL"; echo "$range" > "$RANGE"
else echo "  SKIP the kernel itself: needs a disposable system with a writable /proc/sys"; fi

echo; echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
