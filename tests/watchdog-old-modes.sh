#!/bin/sh
#
# The modes random, ordered and fastest: what they ask of the network, in which order they
# try the links and what they leave behind. The expected lines were recorded on 26.12.31,
# before the "stable" mode was added, so a new request, file or change of server fails here.

BASE="${TPM_TEST_BASE:-/tmp/tpm-test-run}/old-modes"
[ "${TPM_DISPOSABLE:-}" = 1 ] || { echo "SKIP: needs a disposable system (TPM_DISPOSABLE=1)"; exit 0; }
. "$(dirname "$0")/lib/watchdog-fake.sh"

pass=0; fail=0
check() {
  if [ "$2" = "$3" ]; then pass=$((pass + 1)); printf '  PASS %s\n' "$1"
  else fail=$((fail + 1)); printf "  FAIL %s  <- got '%s', want '%s'\n" "$1" "$2" "$3"; fi
}
group() { printf '\n== %s ==\n' "$1"; }
# What the suites before this one have left, TPROXY for one, is not of the Watchdog.
files() { (cd / && ls -d tmp/tproxy-manager* var/run/tproxy-manager* 2>/dev/null) | grep -vxF "${LEFT:--}" | tr '\n' ' '; }

fake_start; fake_forget
LEFT="$(files | tr ' ' '\n' | sed '/^$/d')"
for mode in "" random ordered fastest nonsense; do
  group "MODE '${mode:-not set}'"
  fake_uci "watchdog_selection_mode=$mode"
  known="$mode"; case "$mode" in ''|nonsense) known=random ;; esac
  fake_links a b c d
  check "the mode in use" "$("$WATCHDOG" status | sed -n 's/^SELECTION_MODE=//p')" "$known"
  check "the old keys of the status" "$("$WATCHDOG" status | cut -d= -f1 | grep -v '^QUALITY_\|^PREFERRED_' | tr '\n' ' ' | md5sum | cut -c1-8)" "8101b565"
  fake_ticks 4
  check "a healthy exit: one request per check" "$(fake_calls)" "live a.test 1;tick;live a.test 1;tick;live a.test 1;tick;live a.test 1;tick;"
  check "  files of the Watchdog" "$(files)" \
    "tmp/tproxy-manager-watchdog-links tmp/tproxy-manager-watchdog.log tmp/tproxy-manager-watchdog.state "
  "$WATCHDOG" once >/dev/null 2>&1
  check "check now" "$(fake_calls)" "live a.test 1;"
  "$WATCHDOG" test-link "$(fake_hash b)" >/dev/null 2>&1; rc=$?
  check "test-link" "$rc $(fake_calls)" "0 b.test 1;"
  "$WATCHDOG" check-all >/dev/null 2>&1; rc=$?
  check "check-all, all at once" "$rc $(sort "$CALLS" | tr '\n' ';')" "0 a.test 1;b.test 1;c.test 1;d.test 1;"; : > "$CALLS"
  fake_uci watchdog_batch_check_enabled=0
  "$WATCHDOG" check-all >/dev/null 2>&1; rc=$?
  check "check-all, one by one" "$rc $(fake_calls)" "0 a.test 1;b.test 1;c.test 1;d.test 1;"
  fake_uci watchdog_batch_check_enabled=1

  # The exit fails; b is dead as well, c is slow and d is quick.
  fake_answers a "000 0"; fake_answers b "000 0"; fake_answers c "200 0.900"; fake_answers d "200 0.050"
  "$WATCHDOG" check-all >/dev/null 2>&1; : > "$CALLS"
  fake_ticks 2
  check "failures below the threshold" "$(fake_calls) $(fake_active) $(fake_state FAILCOUNT)" "live a.test 1;tick;live a.test 1;tick; a 2"
  fake_ticks 1
  case "$known" in
    ordered) check "the threshold: links in the order of the list" "$(fake_calls)" "live a.test 1;ping;b.test 1;c.test 1;service restart c.test;tick;"; want=c ;;
    fastest) check "the threshold: the quickest" "$(fake_calls)" "live a.test 1;ping;d.test 1;service restart d.test;tick;"; want=d ;;
    *) check "the threshold: some working link" "$(grep -c '^service restart [cd]' "$CALLS") $(grep -c ping "$CALLS")" "1 1"; : > "$CALLS"; want="$(fake_active)" ;;
  esac
  check "  the state after it" "$(fake_active) $(fake_state LAST_STATUS) $(fake_state FAILCOUNT)" "$want ROTATED 0"

  # The router has no internet, then nothing works.
  fake_answers "$want" "000 0"; echo down > "$FAKE/wan"
  fake_ticks 3
  check "no internet: no search" "$(fake_calls) $(fake_state LAST_STATUS)" \
    "live $want.test 1;tick;live $want.test 1;tick;live $want.test 1;ping;ping;ping;direct http://check.test/204;tick; WAN_DOWN"
  echo up > "$FAKE/wan"; for name in a b c d; do fake_answers "$name" "000 0"; done
  fake_ticks 2
  check "nothing works: one pass, then a pause" "$(grep -c '^[a-d].test' "$CALLS") $(fake_state LAST_STATUS) $(fake_state ROTATE_FAILS)" "4 FAIL 1"
  check "  the pause is in force" "$(tail -n 3 "$CALLS" | tr '\n' ';')" "live $want.test 1;ping;tick;"
  : > "$CALLS"
done

group "THE CHOICE FOR ONE ROTATION"
fake_uci watchdog_selection_mode=random
fake_links a b c d
fake_answers c "200 0.020"; fake_answers b "200 0.300"; "$WATCHDOG" check-all >/dev/null 2>&1; : > "$CALLS"
WATCHDOG_SELECTION_MODE=fastest "$WATCHDOG" test-rotate >/dev/null 2>&1
check "fastest, once" "$(fake_calls) $(fake_active)" "c.test 1;service restart c.test; c"
WATCHDOG_SELECTION_MODE=ordered "$WATCHDOG" test-rotate >/dev/null 2>&1
check "ordered, once: the one after it" "$(fake_calls) $(fake_active)" "d.test 1;service restart d.test; d"
check "the saved mode is as it was" "$(uci get tproxy-manager.main.watchdog_selection_mode)" "random"

group "SEVERAL ADDRESSES"
fake_uci watchdog_selection_mode=ordered "watchdog_check_url=http://one.test/ http://two.test/"
fake_links a b c d
fake_answers a "200 0.100,000 0"; fake_ticks 3
check "some answers are no failure" "$(fake_calls) $(fake_state FAILCOUNT)" "live a.test 2;tick;live a.test 2;tick;live a.test 2;tick; 0"
fake_answers a "000 0,000 0"; fake_answers b "200 0.100,000 0"; fake_answers c "200 0.500,200 0.700"; fake_ticks 3
check "a link with every answer goes first" "$(fake_calls) $(fake_active)" \
  "live a.test 2;tick;live a.test 2;tick;live a.test 2;ping;b.test 2;c.test 2;service restart c.test;tick; c"

printf '\n%s passed, %s failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
