#!/bin/sh
#
# Regression suite: watchdog_subscriptions_only.
#
# With the option on, the loop must keep fetching subscriptions and running the
# background link check while never probing or rotating the active connection.
# With it off, the loop must behave exactly as before.
#
# The watchdog library is sourced into subshells with UCI, the probe and the
# rotation stubbed, so nothing here touches the router's own configuration.

BASE="${TPM_TEST_BASE:-/tmp/tpm-subs-only-test}"
LIB="${TPM_STAGE_LIBEXEC:-/usr/libexec/tproxy-manager/watchdog}"

pass=0
fail=0

check() {
    if [ "$2" = "$3" ]; then
        pass=$((pass + 1))
        printf '  PASS %s\n' "$1"
    else
        fail=$((fail + 1))
        printf "  FAIL %s  <- got '%s', want '%s'\n" "$1" "$2" "$3"
    fi
}

printf '== WATCHDOG SUBSCRIPTIONS ONLY ==\n'
printf '  (watchdog library under test: %s)\n' "$LIB"

# scenario <option per tick, space separated> <probe code> <threshold> <initial failcount>
# Runs one loop tick per option value and records every side effect in $BASE/calls.
scenario() {
    rm -rf "$BASE"
    mkdir -p "$BASE" || exit 1
    : > "$BASE/calls"
    (
        # shellcheck source=/dev/null
        . "$LIB/common.sh"
        # shellcheck source=/dev/null
        . "$LIB/loop_status.sh"
        STATE_FILE="$BASE/state"; LOG_FILE="$BASE/log"; LOG_TAG="tpm-test"
        LOCK_DIR="$BASE/lock"; LINK_STATE_DIR="$BASE/links"
        PROXY_URL="stub"; CHECK_URL="stub"; INTERVAL=1
        BACKGROUND_CHECK_ENABLED=1; BACKGROUND_CHECK_INTERVAL=1
        FAIL_THRESHOLD="$3"
        ticks="$1"
        code="$2"
        logger() { :; }
        uci_get() {
            [ "$1" = "watchdog_subscriptions_only" ] && printf '%s\n' "${ticks%% *}"
            return 0
        }
        probe_proxy_url() { echo probe >> "$BASE/calls"; echo "$code"; }
        # The router itself is online: only the proxy fails.
        wan_reachable() { return 0; }
        rotate_candidates() { echo rotate >> "$BASE/calls"; }
        maybe_run_background_check() { echo background >> "$BASE/calls"; }
        maybe_run_subscription_fetch() { echo fetch >> "$BASE/calls"; }
        # Ends the endless loop once every tick has run.
        sleep() {
            case "$ticks" in
                *" "*) ticks="${ticks#* }" ;;
                *) exit 0 ;;
            esac
        }
        [ "$4" = "0" ] || set_failcount "$4"
        if [ "${5:-}" = "manual" ]; then run_once; else loop_run; fi
    ) >/dev/null 2>&1
}

calls() { grep -c "^$1\$" "$BASE/calls"; }
failcount() { sed -n 's/^FAILCOUNT=//p' "$BASE/state" 2>/dev/null; }

for off in 0 ""; do
    printf '\n-- option "%s": unchanged behaviour --\n' "$off"
    scenario "$off $off $off" 000 3 0
    check "every tick probes the connection" "$(calls probe)" 3
    check "the threshold rotates" "$(calls rotate)" 1
    check "subscriptions are fetched" "$(calls fetch)" 3
    check "background check is offered" "$(calls background)" 3
done

printf '\n-- option on --\n'
scenario "1 1 1" 000 1 2
check "the connection is not probed" "$(calls probe)" 0
check "nothing rotates" "$(calls rotate)" 0
check "subscriptions are fetched" "$(calls fetch)" 3
check "background check is offered" "$(calls background)" 3
check "stale failures are cleared" "$(failcount)" 0
check "the mode is logged once" "$(grep -c 'режим' "$BASE/log")" 1

printf '\n-- toggled while the loop runs --\n'
scenario "0 0 1 0" 000 3 0
check "probing stops and resumes without a restart" "$(calls probe)" 3
check "earlier failures do not add up to a rotation" "$(calls rotate)" 0
check "counting restarts from zero" "$(failcount)" 1

printf '\n-- manual check with the option on --\n'
scenario "1" 000 1 0 manual
check "the check itself runs" "$(calls probe)" 1
check "it does not rotate" "$(calls rotate)" 0

rm -rf "$BASE"
printf '\n%s passed, %s failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
