#!/bin/sh
# The "stable" mode in the installed Watchdog: the order of a rotation, the changes it
# makes of its own accord and the extra checks of the reserve.
[ "${TPM_DISPOSABLE:-}" = 1 ] || { echo "SKIP: needs a disposable system"; exit 0; }
HERE="$(cd "$(dirname "$0")" && pwd)"
BASE="${TPM_TEST_BASE:-/tmp}/watchdog-quality-switch.$$"
. "$HERE/lib/watchdog-fake.sh"
. "$HERE/lib/watchdog-quality.sh"
fake_start
fake_uci watchdog_selection_mode=stable watchdog_batch_check_enabled=0

#--- the choice after a failure ------------------------------------------------------
# What was asked after the threshold, in order: links by a test, "service" a restart.
asked() { grep -E '^([a-z0-9]*\.test|service|hot)' "$CALLS" | sed 's/\.test//;s/ [0-9]*$//' | tr '\n' ' '; }
fail_active() { fake_answers "$1.live" "000 0"; fake_answers "$1" "000 0"; : > "$CALLS"; fake_ticks 3; }
echo 5000 > "$FAKE/uptime"
fake_links a b c d; warm b 300; warm c 50; warm d 100; fail_active a
t "R03: the best rated link is tried first" "$(asked)" "c service restart c "
t "R03: at the usual threshold, in spite of the hold" "$(fake_active) $(fake_state LAST_STATUS) $(count '^live a') $(explain QUALITY_REASON) $(explain QUALITY_HOLD_LEFT)" "c ROTATED 3 ROTATED 539"
fake_links a b c d; warm d 50; fake_answers d "000 0"; warm c 90; fail_active a
t "D: a link that fails its check now is not taken for its rating" "$(asked)$(fake_active)" "d c service restart c c"
fake_links a b c; fail_active a
t "R02: no history, the order of the list" "$(asked)$(events)" "b service restart b ROTATED FAILED_CHECK MANUAL "
fake_links a b c; fake_link b >> /etc/tproxy-manager/watchdog.links; fake_answers b "000 0"; fake_answers c "000 0"; fail_active a
t "R02: copies are tried once, the link to leave last" "$(asked)$(fake_state LAST_STATUS)" "b c a ROTATE_FAILED"
fake_links a; fake_answers a.live "000 0" "000 0" "000 0" "200 0.1"; : > "$CALLS"; fake_ticks 3
t "R02: one link: applied again and not called a change" "$(asked)$(fake_state LAST_STATUS) $(fake_active)" "a service restart a REAPPLIED a"
fake_links a; : > "$CALLS"; "$WATCHDOG" test-rotate > /dev/null 2>&1
t "R02: a forced rotation has nowhere to go" "$? $(asked)$(fake_state LAST_STATUS)" "1 ROTATE_FAILED"
fake_links a b c; warm c 50; : > "$CALLS"; "$WATCHDOG" test-rotate > /dev/null 2>&1
t "D: a forced rotation takes the best one and starts the hold" "$? $(asked)$(events | cut -d' ' -f1) $(explain QUALITY_HOLD_LEFT)" "0 c service restart c FORCED 600"
fake_links a b c; warm b 90; WATCHDOG_SELECTION_MODE=ordered "$WATCHDOG" test-rotate > /dev/null 2>&1
t "D: another mode for one rotation" "$(fake_active)" b
fake_links a b c; warm b 50; echo down > "$FAKE/wan"; fail_active a
t "R04: without internet nothing is tried" "$(asked)$(fake_state LAST_STATUS) $(state_of a QUALITY_SAMPLES)" "WAN_DOWN 1"
echo up > "$FAKE/wan"; for name in b c; do fake_answers $name "000 0"; done; : > "$CALLS"; fake_ticks 1
t "R04: a pass in vain" "$(asked)$(fake_state LAST_STATUS)" "b c a ROTATE_FAILED"
: > "$CALLS"; fake_ticks 1
t "R04: and the pause after it" "$(asked)$(fake_state LAST_STATUS)" "FAIL"
# Two addresses: a link with half of the answers and the best rating waits for a full one.
fake_uci "watchdog_check_url=http://check.test/204 http://two.test/"
fake_links a b c; now="$(cat "$FAKE/uptime")"
for i in 5 4 3 2 1 0; do note $((now - i * 60)) b 200 20 1/2; note $((now - i * 60)) c 200 900 2/2; done | sort -n > "$BASE/notes"
for i in 1 2 3 4 5 6; do sed -n "$((i * 2 - 1)),$((i * 2))p" "$BASE/notes" | "$STORE" record c up; done
fake_answers b "200 0.02,000 0"; "$WATCHDOG" test-link "$(fake_hash b)" > /dev/null 2>&1
fail_active a
t "R11: a partial answer does not go before a full one" "$(asked)$(fake_active)" "c service restart c c"
fake_uci watchdog_check_url=http://check.test/204 watchdog_country_check=1 watchdog_prefer_country=1
fake_links a b c; warm b 20; warm c 500
printf 'home DE\n%s DE\n%s US\n%s DE\n' "$(fake_hash a)" "$(fake_hash b)" "$(fake_hash c)" > /etc/tproxy-manager/watchdog.countries
fail_active a
t "R11: the country goes before the rating" "$(fake_active)" c
fake_uci watchdog_country_check=0 watchdog_prefer_country=
fake_links a b c; warm b 20; warm c 500; fake_uci watchdog_exclude_dead=1 watchdog_dead_cooldown_hours=1
"$STORE" explain > /dev/null; sed -i "s/^COOLDOWN_UNTIL_TS=.*/COOLDOWN_UNTIL_TS=$(($(date +%s) + 3600))/" /tmp/tproxy-manager-watchdog-links/*.state 2> /dev/null
fake_answers b "000 0"; "$WATCHDOG" test-link "$(fake_hash b)" > /dev/null 2>&1; fake_answers b "200 0.1"; fail_active a
t "R10: a link on a pause is left out" "$(asked)" "c service restart c "
fake_uci watchdog_exclude_dead= watchdog_dead_cooldown_hours=

#--- changes of its own accord -------------------------------------------------------
HOT_SWITCH="$BASE/hot-switch"; export HOT_SWITCH; fake_uci watchdog_hot_switch=
MS() { fake_answers "$1" "200 0.$(printf %03d "$2")"; }
# A steady 80 ms, a reserve of 90 ms that is checked once a minute, the hold is over.
prepare() { rm -f "$FAKE/hot"; settings watchdog_quality_proactive=1 "$@"; fake_links a b c
  fake_answers a.live "200 0.080"; MS b 90; MS c 400
  cat > "$FAKE/each-tick" <<'P'
now="$(cat "$FAKE/uptime")"
while read -r name ms; do printf '%s\t%s\t200\t%s\t1/1\t\n' "$now" "$name" "$ms"; done < "$FAKE/reserve" | /usr/libexec/tproxy-manager/watchdog-quality record c up
P
  printf '%s 90\n%s 400\n' "$(fake_hash b)" "$(fake_hash c)" > "$FAKE/reserve"
  fake_ticks "${WARM:-12}"; : > "$CALLS"; }
prepare; fake_answers a.live "200 0.900"; fake_ticks 2
t "R06: two slow checks change nothing" "$(asked)$(fake_active) $(explain QUALITY_REASON) $(explain SLOW_CHECKS)" "a DEGRADED 2"
fake_ticks 1
t "R06: the third one does, without a restart" "$(asked)$(fake_active) $(events | cut -d' ' -f1-2)" "b hot b b SEVERE_LATENCY DEGRADED"
t "R06: and only after an answer of the working proxy" "$(grep -A1 '^hot' "$CALLS" | tail -n 1) $(fake_state LAST_STATUS) $(ls $D | grep -cE 'pending|notes|line')" "live b.test 1 ROTATED 0"
: > "$CALLS"; fake_ticks 5
t "R06: one change" "$(asked)$(fake_active) $(explain QUALITY_REASON)" "b STEADY"
prepare; fake_answers a.live "200 0.900" "200 0.900" "200 0.080"; fake_ticks 6
t "R05: a series that ended" "$(asked)$(fake_active) $(explain SLOW_CHECKS)" "a 0"
prepare watchdog_quality_proactive=; fake_answers a.live "200 0.900"; fake_ticks 8
t "R01: not without a permission" "$(asked)$(fake_active)" "a"
WARM=6; prepare watchdog_quality_hold=900; WARM=""; fake_answers a.live "200 0.900"; fake_ticks 5
t "R06: the hold" "$(asked)$(fake_active) $(explain QUALITY_REASON) $(explain WANTED)" "a HOLD SEVERE_LATENCY"
prepare; printf '%s 850\n%s 800\n' "$(fake_hash b)" "$(fake_hash c)" > "$FAKE/reserve"; fake_answers a.live "200 0.900"; fake_ticks 5
t "R06: no reserve that is better" "$(asked)$(fake_active) $(explain QUALITY_REASON)" "a NO_BETTER_BACKUP"

prepare; fake_answers a.live "200 0.900"; fake_answers b "000 0"; fake_ticks 4
t "R16: the candidate fails its check" "$(asked)$(fake_active) $(events | cut -d' ' -f1-3)" "b a HOLD CANDIDATE_FAILED DEGRADED"
t "R16: and nobody asks whether there is internet" "$(count '^ping')" 0
t "R16: nobody calls it a change" "$(fake_state LAST_STATUS) $(fake_state LAST_APPLIED_HASH)" "OK $(fake_hash a)"
prepare; fake_answers a.live "200 0.900"; fake_answers b.live "000 0"; fake_ticks 3
t "R16: the way through it does not work: back, without a restart" "$(asked)$(fake_active) $(events | cut -d' ' -f1)" "b hot b hot a a SWITCH_REVERTED"
t "R16: the state is that of the old server" "$(fake_state LAST_APPLIED_HASH) $(fake_state LAST_SUCCESS_HASH) $(fake_state LAST_STATUS)" "$(fake_hash a) $(fake_hash a) OK"
: > "$CALLS"; fake_ticks 5
t "R16: and no other attempt during the hold" "$(asked)$(fake_active) $(explain QUALITY_REASON)" "a HOLD"
prepare; echo refuse > "$FAKE/hot"; fake_answers a.live "200 0.900"; fake_ticks 3
t "R16: no change that needs a restart" "$(asked)$(fake_active) $(events | cut -d' ' -f1)" "b hot refused a SWITCH_NEEDS_RESTART"
prepare; echo back > "$FAKE/hot"; fake_answers a.live "200 0.900"; fake_answers b.live "000 0"; fake_ticks 3
t "R16: the engine does not go back: its file and a restart" "$(asked)$(fake_active) $(events | cut -d' ' -f1)" "b hot b hot refused service restart a a SWITCH_REVERTED"
prepare; echo back > "$FAKE/hot"; fake_answers a.live "200 0.900" "200 0.900" "200 0.900" "000 0"; fake_answers b.live "000 0"; fake_ticks 3
t "R16: the old server is gone too" "$(asked)$(fake_active) $(events | cut -d' ' -f1) $(fake_state LAST_STATUS)" "b hot b hot refused service restart a a RECOVERY_FAILED RECOVERY_FAILED"
for name in a b; do fake_answers $name "000 0"; done; : > "$CALLS"; fake_ticks 3
t "R16: and the failures are dealt with as ever" "$(asked | cut -d' ' -f1-3) $(fake_active)" "b c hot c"

# The engine took the candidate and its file could not be written.
kept() { echo "$(asked)$(fake_active) $(events | cut -d' ' -f1) $(fake_state LAST_APPLIED_HASH | sed "s/$(fake_hash a)/old/") $(fake_state LAST_STATUS) $(ls /etc/xray | grep -c hot)"; }
prepare; echo undone > "$FAKE/hot"; fake_answers a.live "200 0.900"; fake_ticks 3
t "R16: half a change, undone in the engine: no restart" "$(kept)" "b hot undone a SWITCH_REVERTED old OK 0"
prepare; echo broken > "$FAKE/hot"; fake_answers a.live "200 0.900"; fake_ticks 3
t "R16: half a change, the engine keeps the new server: a restart with the old file" "$(kept)" "b hot broken hot refused service restart a a SWITCH_REVERTED old OK 0"
prepare; echo broken > "$FAKE/hot"; fake_answers a.live "200 0.900" "200 0.900" "200 0.900" "000 0"; fake_ticks 3
t "R16: half a change, and the old server is gone" "$(kept)" "b hot broken hot refused service restart a a RECOVERY_FAILED old RECOVERY_FAILED 0"
fake_links a b; echo broken > "$FAKE/hot"; : > "$FAKE/bad-config"; : > "$CALLS"; "$WATCHDOG" apply-link "$(fake_hash b)" > /dev/null 2>&1
t "half a change by hand, and the other way fails before its restart: the engine is restarted" "$? $(asked | sed 's/^b //')$(fake_active) $(fake_state LAST_APPLIED_HASH)" "1 hot broken service restart a a $(fake_hash a)"
rm -f "$FAKE/bad-config" "$FAKE/hot"

# Something changes while the candidate is being checked: a hook in its answer.
meanwhile() { # <name> <commands>
  prepare; fake_answers a.live "200 0.900"
  mv /usr/sbin/curl "$BASE/curl"
  printf '#!/bin/sh\ncase " $* " in *:10808*|*noproxy*) ;; *) %s ;; esac\nexec "%s/curl" "$@"\n' "$2" "$BASE" > /usr/sbin/curl; chmod +x /usr/sbin/curl
  fake_ticks 3; mv "$BASE/curl" /usr/sbin/curl
  t "$1" "$(asked)$(fake_active) $(events | cut -d' ' -f1)" "b ${3:-a} SWITCH_CANCELLED"; }
meanwhile "R13: subscriptions only, set during the check" "uci set tproxy-manager.main.watchdog_subscriptions_only=1; uci commit tproxy-manager"
fake_uci watchdog_subscriptions_only=
meanwhile "R15: the permission is taken back" "uci -q delete tproxy-manager.main.watchdog_quality_proactive; uci commit tproxy-manager"
meanwhile "R15: another check address" "uci set tproxy-manager.main.watchdog_check_url=http://new.test/; uci commit tproxy-manager"
fake_uci watchdog_check_url=http://check.test/204
meanwhile "R15: the link left the list" "sed -i /b.test/d /etc/tproxy-manager/watchdog.links"
meanwhile "R15: the server was changed by hand" "sed -i s/a.test/c.test/ /etc/xray/04_outbounds.json" c
meanwhile "R15: a longer hold" "uci set tproxy-manager.main.watchdog_quality_hold=3600; uci commit tproxy-manager"
t "R15: and the next check goes by it" "$(: > "$CALLS"; fake_ticks 2; asked)$(explain QUALITY_REASON) $([ "$(explain QUALITY_HOLD_LEFT)" -gt 600 ] && echo long)" "HOLD long"
meanwhile "R15: another file of the working profile" "cp /etc/xray/04_outbounds.json /etc/xray/05_other.json; uci set tproxy-manager.main.watchdog_outbound_file=/etc/xray/05_other.json; uci commit tproxy-manager"
t "R15: neither file has the candidate" "$(grep -c b.test /etc/xray/04_outbounds.json /etc/xray/05_other.json | cut -d: -f2 | tr '\n' ' ')" "0 0 "
fake_uci watchdog_outbound_file=; rm -f /etc/xray/05_other.json
meanwhile "R15: a setting that only the check of a link uses" "uci set tproxy-manager.main.watchdog_max_time=9; uci commit tproxy-manager"
fake_uci watchdog_max_time=
fake_uci watchdog_subscriptions_only=1; prepare; fake_answers a.live "200 0.900"; fake_ticks 5
t "R13: subscriptions only: not a request" "$(fake_calls | sed 's/tick;//g')$(fake_active)" a
fake_uci watchdog_subscriptions_only=

# The working proxy answers, but it is not certain that the candidate has the traffic.
cat > "$BASE/unsure" <<'P'
#!/bin/sh
[ "$1 $#" != "verify 2" ] || { cp /etc/xray/04_outbounds.json "$FAKE/at-confirm"; ls /etc/xray/*.hot.* > "$FAKE/copies" 2> /dev/null; exit 1; }
exec /usr/libexec/tproxy-manager/watchdog-quality "$@"
P
chmod +x "$BASE/unsure"
unsure() { fake_answers a.live "200 0.900"; TPM_QUALITY="$BASE/unsure" fake_ticks 3; }
prepare; unsure
t "R16: not confirmed: the traffic goes back, without a restart" "$(asked)$(fake_active) $(events | cut -d' ' -f1)" "b hot b hot a a SWITCH_UNCONFIRMED"
t "R16: the old file was still there when it was asked" "$(grep -q b.test "$FAKE/at-confirm" && echo new) $(wc -l < "$FAKE/copies" | tr -d ' ') $(ls /etc/xray | grep -c hot)" "new 1 0"
t "R16: the state is that of the old server" "$(fake_state LAST_APPLIED_HASH) $(fake_state LAST_SUCCESS_HASH) $(fake_state LAST_STATUS)" "$(fake_hash a) $(fake_hash a) OK"
: > "$CALLS"; fake_ticks 5
t "R16: and no other attempt during the hold" "$(asked)$(fake_active) $(explain QUALITY_REASON)" "a HOLD"
prepare; echo back > "$FAKE/hot"; unsure
t "R16: not confirmed and the engine does not go back: its file and a restart" "$(asked)$(fake_active) $(events | cut -d' ' -f1)" "b hot b hot refused service restart a a SWITCH_UNCONFIRMED"
prepare; echo back > "$FAKE/hot"; fake_answers a.live "200 0.900" "200 0.900" "200 0.900" "000 0"; TPM_QUALITY="$BASE/unsure" fake_ticks 3
t "R16: not confirmed and the old server is gone too" "$(fake_active) $(events | cut -d' ' -f1) $(fake_state LAST_STATUS)" "a RECOVERY_FAILED RECOVERY_FAILED"
# After the change: a hook in the first answer of the candidate through the working proxy.
afterwards() { # <name> <commands> <active>
  prepare; fake_answers a.live "200 0.900"; mv /usr/sbin/curl "$BASE/curl"
  printf '#!/bin/sh\ncase " $* " in *:10808*) ! grep -q b.test /etc/xray/04_outbounds.json || { %s; } ;; esac\nexec "%s/curl" "$@"\n' "$2" "$BASE" > /usr/sbin/curl; chmod +x /usr/sbin/curl
  fake_ticks 3; mv "$BASE/curl" /usr/sbin/curl
  t "$1" "$(asked)$(fake_active) $(events | cut -d' ' -f1)" "$3 SWITCH_UNCONFIRMED"; }
afterwards "R15: the path of the profile is another one right after the change: back" "echo '{}' > /etc/xray/05_other.json; uci set tproxy-manager.main.watchdog_outbound_file=/etc/xray/05_other.json; uci commit tproxy-manager" "b hot b hot a a"
fake_uci watchdog_outbound_file=; rm -f /etc/xray/05_other.json
afterwards "R15: a file changed by hand right after the change is not overwritten" "sed -i s/b.test/c.test/ /etc/xray/04_outbounds.json" "b hot b c"

# Killed between the change and its confirmation.
prepare; printf '%s xray %s %s\n' 999999 "$(fake_hash a)" "$(fake_hash b)" > "$D/pending"; : > "$CALLS"; fake_ticks 1
t "R19: a change that was cut off is undone" "$(asked)$(fake_active) $(events | cut -d' ' -f1-2) $(ls $D | grep -c pending)" "a hot a a STEADY SWITCH_INTERRUPTED 0"

#--- the preferred link --------------------------------------------------------------
back() { prepare watchdog_quality_proactive= watchdog_quality_hold=60 "watchdog_quality_preferred=$(fake_hash a)" "$@"
  : > "$FAKE/reserve"; "$WATCHDOG" apply-link "$(fake_hash b)" > /dev/null 2>&1; fake_answers b.live "200 0.090"; fake_ticks 6; : > "$CALLS"; }
good() { for ms in "$@"; do if [ "$ms" = 0 ]; then note "$(cat "$FAKE/uptime")" a 000 0 0/1; else note "$(cat "$FAKE/uptime")" a 200 "$ms" 1/1; fi | "$STORE" record c up; fake_ticks 1; done; }
back watchdog_quality_failback=1; good 80 80 0 80 80
t "R09: two answers, a failure and two answers are not three" "$(asked)$(fake_active) $(explain PREFERRED_GOOD_CHECKS)" "b 2"
good 80 80 80
t "R09: three are, and one change" "$(asked)$(fake_active) $(events | cut -d' ' -f1-2)" "a hot a a STEADY PREFERRED_RECOVERED"
back; good 80 80 80 80
t "R09: not without a permission" "$(asked)$(fake_active)" "b"
back watchdog_quality_failback=1; good 80 80 80 80 > /dev/null; sed -i /a.test/d /etc/tproxy-manager/watchdog.links
t "R12: a preferred link that left the list" "$("$WATCHDOG" status | key PREFERRED_AVAILABLE) $(uci get tproxy-manager.main.watchdog_quality_preferred)" "0 $(fake_hash a)"
fake_link a >> /etc/tproxy-manager/watchdog.links
t "R12: and came back" "$("$WATCHDOG" status | key PREFERRED_AVAILABLE)" 1

#--- extra checks --------------------------------------------------------------------
rm -f "$FAKE/each-tick"; settings watchdog_quality_adaptive=1; fake_links a b c d e
cat > "$FAKE/each-tick" <<'P'
# The check goes on in the background: time stands still meanwhile. On a busy machine it may
# not have begun yet, so its process is waited for and not only its lock.
/bin/sleep 0.1; n=0
while { [ -d /var/run/tproxy-manager.quality/extra.lock ] || pgrep -f '[q]uality-probe' > /dev/null; } && [ $n -lt 200 ]; do /bin/sleep 0.05; n=$((n + 1)); done
P
: > "$CALLS"; fake_ticks 30
t "R17: not more than six extra checks in ten minutes" "$(grep -cE '^[b-e]\.test' "$CALLS")" 15
yes "R17: and nobody is left out" [ "$(grep -oE '^[b-e]\.test' "$CALLS" | sort -u | wc -l)" -eq 4 ]
t "R17: they are observations of their own kind" "$(seen b | tr ';' '\n' | cut -d' ' -f4 | sort -u | tr '\n' ' ')" "a "
t "R17: and touch nothing else" "$(fake_active) $(fake_state FAILCOUNT) $(fake_state LAST_LINK_SCAN_TS) $(fake_state LAST_STATUS)" "a 0 0 OK"
sh "$FAKE/each-tick" # the check that the last tick started
t "R17: no engine stays behind" "$(ps w | grep -c '[/]usr/sbin/xray -c') $(ls -d /tmp/tproxy-manager-watchdog-test.* 2>/dev/null | wc -l | tr -d ' ') $(ls "$D" | grep -cE 'lock$|notes')" "0 0 1"
settings; : > "$CALLS"; fake_ticks 10
t "R17: none without the setting" "$(grep -cE '^[b-e]\.test' "$CALLS")" 0
t "the kept ratings agree with the checks at the end" "$(summaries)" ok
rm -f "$FAKE/each-tick"

echo "$passed passed, $failed failed"
[ "$failed" -eq 0 ]
