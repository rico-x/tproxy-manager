#!/bin/sh
#
# Progress of a full link check: the counters the checker writes, in batch and in
# single mode, and what LuCI makes of them, including a check that was killed.
#
# Engines, UCI and the network are stubbed; everything is written under $BASE.

BASE="${TPM_TEST_BASE:-/tmp/tpm-test-run}/scan-progress"
LIB="${TPM_STAGE_LIBEXEC:-/usr/libexec/tproxy-manager/watchdog}"
rm -rf "$BASE"; mkdir -p "$BASE/links" "$BASE/batch"

pass=0; fail=0
check() {
  if [ "$2" = "$3" ]; then pass=$((pass + 1)); printf '  PASS %s\n' "$1"
  else fail=$((fail + 1)); printf "  FAIL %s  <- got '%s', want '%s'\n" "$1" "$2" "$3"; fi
}
group() { printf '\n== %s ==\n' "$1"; }

wd() {
  (
    for part in common links probe batch render_apply loop_status; do
      # shellcheck source=/dev/null
      . "$LIB/$part.sh"
    done
    STATE_FILE="$BASE/state"; LOG_FILE="$BASE/log"; LOG_TAG=tpm-test
    LINK_STATE_DIR="$BASE/links"; CHECK_URL_STATE="$BASE/urls"
    SCAN_LOCK_DIR="$BASE/lock"; SCAN_PROGRESS_FILE="$BASE/progress"
    BATCH_DIR="$BASE/batch"; PROBE_KIND=template; MAX_TIME=1; EXCLUDE_DEAD=0
    BATCH_CHECK_ENABLED=1; BATCH_CHECK_FALLBACK=1; BATCH_CHECK_CONCURRENCY=2; BATCH_CHECK_PORT_START=20000
    logger() { :; }
    start_test_instance() { :; }
    # Every value the file takes, in order.
    printf() {
      command printf "$@"
      case "$1" in '%s %s %s %s %s %s\n') shift; echo "$*" >> "$BASE/trace" ;; esac
    }
    eval "$1"
  )
}
trace() { tr '\n' ',' < "$BASE/trace"; rm -f "$BASE/trace"; }

group "BATCH MODE"
# a answers, b fails, c is unsupported by the engine; two at once.
wd '
  build_batch_config() {
    mark_link_unsupported c test; scan_progress_note unsupported
    command printf "a\t1\tx\nb\t2\tx\nd\t3\tx\n" > "$3"
  }
  probe_proxy_url_with_time() {
    case "$1" in *:2) sleep 1; command printf "000\t0\ttimeout\n" ;; *) command printf "200\t5\t5 ms\n" ;; esac
  }
  scan_progress_start 4
  probe_batch_chunk /dev/null 1 vless
' > "$BASE/out" 2>&1
check "total done ok failed unsupported now" "$(trace)" \
  "4 0 0 0 0 0,4 1 0 0 1 0,4 1 0 0 1 1,4 1 0 0 1 2,4 2 1 0 1 1,4 2 1 0 1 2,4 3 2 0 1 1,4 4 2 1 1 0,"

group "FULL CHECK"
LINKS='build_links_index() { command printf "a\tl\t\t1\nb\tl\t\t2\nc\tl\t\t3\n"; }
  probe_link_runtime() {
    case "$1" in a) mark_link_alive a 200 ;; b) mark_link_dead b 000; return 1 ;; *) mark_link_unsupported c test; return 1 ;; esac
  }'
wd "$LINKS"'
  probe_links_batch_runtime() { scan_progress_note ok; return 1; }
  run_check_all
' > "$BASE/out" 2>&1
check "a failed batch run starts the count over" "$(trace)" \
  "0 0 0 0 0 0,3 0 0 0 0 0,3 1 1 0 0 0,3 0 0 0 0 0,3 0 0 0 0 1,3 1 1 0 0 0,3 1 1 0 0 1,3 2 1 1 0 0,3 2 1 1 0 1,3 3 1 1 1 0,"
check "the file is gone afterwards" "$(ls "$BASE/progress" 2>/dev/null)" ""
check "the result is stored" "$(sed -n 's/^LAST_LINK_SCAN_STATUS=//p' "$BASE/state")" "OK"
wd "$LINKS"'
  probe_links_batch_runtime() { return 1; }
  BATCH_CHECK_FALLBACK=0
  run_check_all
' > "$BASE/out" 2>&1
check "removed after a failure too" "$(ls "$BASE/progress" 2>/dev/null)" ""
rm -f "$BASE/trace"
wd 'probe_link_runtime() { mark_link_dead a 000; }; probe_link_runtime a; scan_progress_note failed' > /dev/null 2>&1
check "nothing is written outside a full check" "$(ls "$BASE/progress" "$BASE/trace" 2>/dev/null)" ""

group "WHAT LUCI SHOWS"
cat > "$BASE/read.lua" <<'E2'
local base = arg[1]
local scan = require "tproxy_manager.scan_progress"
scan.PROGRESS_FILE, scan.LOCK_PID_FILE, scan.STATE_FILE = base .. "/progress", base .. "/lock-pid", base .. "/state"
local p = scan.read(function(path)
  local f = io.open(path, "r"); if not f then return nil end
  local s = f:read("*a"); f:close(); return s
end)
local html = scan.html(p, function(s) return s end)
print(p.state, p.done .. "/" .. p.total, "queued " .. p.queued, (html:gsub("<[^>]*>", "")))
E2
show() { lua "$BASE/read.lua" "$BASE" 2>&1 | tr '\t' '|'; }
sed -i 's/^LAST_LINK_SCAN_STATUS=.*/LAST_LINK_SCAN_STATUS=OK/' "$BASE/state"
check "no check, last one fine" "$(show)" "idle|0/0|queued 0|"
sed -i 's/^LAST_LINK_SCAN_STATUS=.*/LAST_LINK_SCAN_STATUS=BATCH_FAILED/' "$BASE/state"
check "no check, last one failed" "$(show)" "idle|0/0|queued 0|The last full link check failed, see the Watchdog log."
sh -c 'sleep 60; :' /usr/bin/tproxy-manager-watchdog.sh check-all & owner=$!
echo "$owner" > "$BASE/lock-pid"
echo "85 34 25 9 0 8" > "$BASE/progress"
check "running" "$(show)" \
  "running|34/85|queued 43| Full link check: 34 of 85 checked Being checked: 8 Queued: 43 OK: 25 Error: 9"
: > "$BASE/progress"
check "read while the line is being rewritten" "$(show)" "running|0/0|queued 0|Full link check: preparing the list"
echo "85 34 25 9 0 8" > "$BASE/progress"
kill "$owner"; wait "$owner" 2>/dev/null
check "killed halfway" "$(show)" \
  "interrupted|34/85|queued 43|The full link check was interrupted: 34 of 85 checked."
echo "$$" > "$BASE/lock-pid"
check "the pid now belongs to another program" "$(show | cut -d'|' -f1)" "interrupted"

rm -rf "$BASE"
printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
