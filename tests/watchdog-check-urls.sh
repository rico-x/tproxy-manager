#!/bin/sh
#
# Several check addresses: every link gets a "how many answered" result, links
# that answer on some of them only are the second choice, and a check site that
# is down neither rotates a working proxy nor stops a rotation. The exit country is
# learned by the same request run and never changes the result of a check.
#
# curl, UCI and the engine are stubbed; everything is written under $BASE.

BASE="${TPM_TEST_BASE:-/tmp/tpm-test-run}/check-urls"
LIB="${TPM_STAGE_LIBEXEC:-/usr/libexec/tproxy-manager/watchdog}"
rm -rf "$BASE"; mkdir -p "$BASE/bin" "$BASE/links"

pass=0; fail=0
check() {
  if [ "$2" = "$3" ]; then pass=$((pass + 1)); printf '  PASS %s\n' "$1"
  else fail=$((fail + 1)); printf "  FAIL %s  <- got '%s', want '%s'\n" "$1" "$2" "$3"; fi
}
group() { printf '\n== %s ==\n' "$1"; }

# Answers by the word in the address. One run may carry several addresses, each
# with its own -w and --max-time, separated by --next.
cat > "$BASE/bin/curl" <<'E2'
#!/bin/sh
url=""; fmt=""; max=""; out=/dev/null
one() {
  [ -n "$url" ] || return 0
  echo "$url $max" >> "$CALLS"
  code=200; exit_code=0; t=0.100
  case "$url" in
    *dead*) code=000; exit_code=28; t=9 ;;
    *forbidden*) code=403 ;;
    *nocontent*) code=204; t=0.300 ;;
    *trace-*) printf 'ip=192.0.2.1\nloc=%s\ntls=off\n' "${url##*trace-}" > "$out" ;;
  esac
  out=/dev/null
  [ -n "$fmt" ] || { url=""; return 0; }
  printf '%b' "$(printf '%s' "$fmt" | sed "s/%{exitcode}/$exit_code/; s/%{http_code}/$code/; s/%{time_total}/$t/")\n" | grep .
  url=""; fmt=""
}
while [ "$#" -gt 0 ]; do
  case "$1" in
    --next) one ;;
    -w) fmt="${2%\\n}"; shift ;;
    --max-time) max="$2"; shift ;;
    -o) out="$2"; shift ;;
    --proxy|--connect-timeout) shift ;;
    --url) url="$2"; shift ;;
    http*) url="$1" ;;
  esac
  shift
done
one
exit "$exit_code"
E2
chmod +x "$BASE/bin/curl"
CALLS="$BASE/calls"; export CALLS
OK=http://ok/; OK2=http://nocontent/; DEAD=http://dead/

wd() { # wd <CHECK_URL> <commands>
  (
    for part in common links probe render_apply loop_status; do
      # shellcheck source=/dev/null
      . "$LIB/$part.sh"
    done
    STATE_FILE="$BASE/state"; LOG_FILE="$BASE/log"; LOG_TAG=tpm-test
    LINK_STATE_DIR="$BASE/links"; CHECK_URL_STATE="$BASE/urls"; LINKS_FILE="$BASE/list"
    COUNTRY_FILE="$BASE/countries"; COUNTRY_URL="${TRACE:-http://trace-DE}"
    INTERVAL=60; FAIL_THRESHOLD=1; CONNECT_TIMEOUT=15; MAX_TIME=20
    PROXY_URL=http://127.0.0.1:1; CHECK_URL="$1"; SELECTION_MODE=ordered; EXCLUDE_DEAD=0
    logger() { :; }
    uci_get() { :; }
    engine_supports_protocol() { return 0; }
    PATH="$BASE/bin:$PATH"
    eval "$2"
  )
}
probe() { rm -f "$BASE/urls"; wd "$1" 'probe_proxy_url_with_time "$PROXY_URL"' | tr '\t' '|'; }

group "RESULT OF ONE CHECK"
check "one address: the same three fields as before" "$(probe "$OK")" "200|100|100 ms"
check "  and a failure too" "$(probe "$DEAD")" "000|0|timeout"
check "all answered, time is the average" "$(probe "$OK $OK2")" "200|200|200 ms|2/2|"
check "some answered" "$(probe "$DEAD $OK2")" "204|300|300 ms|1/2|$DEAD"
check "none answered" "$(probe "$DEAD http://forbidden/")" "403|0|timeout|0/2|$DEAD http://forbidden/"

group "A BROKEN CHECK SITE GETS A SHORT TIMEOUT"
limits() { : > "$CALLS"; wd "$1" 'probe_proxy_url "$PROXY_URL" >/dev/null'; cut -d' ' -f2 "$CALLS" | tr '\n' ' '; }
rm -f "$BASE/urls"
for n in 1 2 3; do check "check $n waits for the full time" "$(limits "$DEAD $OK")" "20 20 "; done
check "then only the broken site is cut" "$(limits "$DEAD $OK")" "5 20 "
check "a dead proxy is not held against the sites" "$(limits "$DEAD http://dead2/"; cat "$BASE/urls")" "5 20 $DEAD 4"
wd "$OK $OK2" 'note_check_urls 2 ""'
check "an answer restores the full time" "$(limits "$DEAD $OK")" "20 20 "

group "ACTIVE CONNECTION"
rm -f "$BASE/state" "$BASE/urls" "$BASE/log"
active() { wd "$1" 'rotate_candidates() { echo x >> "$BASE/rotated"; }; wan_reachable() { return 0; }; check_current_proxy' >/dev/null; [ -f "$BASE/rotated" ] && echo rotated || echo kept; rm -f "$BASE/rotated"; }
check "one address silent: no failure" "$(active "$DEAD $OK")" "kept"
check "  counted as success" "$(sed -n 's/^FAILCOUNT=//p' "$BASE/state")" "0"
check "  and named in the log" "$(grep -c "(1/2), нет ответа: $DEAD" "$BASE/log")" "1"
check "all silent: rotation" "$(active "$DEAD http://dead2/")" "rotated"

group "ROTATION ORDER"
# Each link is "vless://<behaviour>"; its state from the last scan is set apart.
hash_of() { printf '%s' "$1" | md5sum | awk '{ print $1 }'; }
state() { # <link> <alive|dead> [answered/total failed]
  wd "$OK" "write_link_state $(hash_of "$1") $2 200 1 x 0 - 1 '1 ms' '${3:-}' '${4:-}'"
}
rotate() { # <CHECK_URL> [prefer the country]; prints links in the order they were tried, then the applied one
  : > "$BASE/tried"
  wd "$1" "PREFER_COUNTRY=${2:-0}; SELECTION_MODE=${MODE:-ordered}; PUT_OFF=${PUT_OFF:-}"'
    probe_link_runtime() {
      echo "${2#vless://}" >> "$BASE/tried"; PROBE_URLS=""; PROBE_FAILED=""
      TEST_DIR=""
      case "$2" in
        *none*) return 1 ;;
        *part*)
          if check_urls_many; then PROBE_URLS=1/2; PROBE_FAILED=x; fi
          [ -z "$PUT_OFF" ] || write_link_state "$1" alive 200 1 x 0 - 1 "1 ms" 1/2 x ;;
      esac
      echo "${2#vless://}" > "$BASE/probed"
    }
    apply_mihomo_generated() { ! grep -q bad "$BASE/probed" && cp "$BASE/probed" "$BASE/applied"; }
    set_last_success_hash() { :; }; set_last_applied_hash() { :; }
    PROXY_ENGINE=mihomo
    rotate_candidates' >/dev/null
  echo "$(tr '\n' ' ' < "$BASE/tried")-> $(cat "$BASE/applied" 2>/dev/null)"
  rm -f "$BASE/applied"
}
links() { rm -rf "$BASE/links"; mkdir -p "$BASE/links"; for l in "$@"; do echo "vless://$l"; done > "$BASE/list"; }

links none1 part1 full1
state vless://none1 dead; state vless://part1 alive 1/2 x; state vless://full1 alive 2/2
check "a link with every answer goes first" "$(rotate "$OK $OK2")" "full1 -> full1"
check "one address: the list order is kept" "$(rotate "$OK")" "none1 part1 -> part1"
links none1 part1 none2
state vless://none1 dead; state vless://part1 alive 1/2 x; state vless://none2 alive 2/2
check "then a partial one, before the dead" "$(rotate "$OK $OK2")" "none2 part1 -> part1"
links part1 full1
check "an unchecked link that turns out partial is put off" "$(rotate "$OK $OK2")" "part1 full1 -> full1"
links part1 part2 part3 part4 part5
check "a check site outage does not walk the whole list" "$(rotate "$OK $OK2")" "part1 part2 part3 part1 -> part1"
links none1 none2
check "links without answers are never applied" "$(rotate "$OK $OK2")" "none1 none2 -> "
# "bad" links answer, but the engine does not take them.
links part-bad1 part-bad2 part-bad3 full4
check "partial links that cannot be applied do not end the search" "$(rotate "$OK $OK2")" \
  "part-bad1 part-bad2 part-bad3 part-bad1 part-bad2 part-bad3 full4 -> full4"
links part-bad1 part-bad2 part-bad3 part4 part5
check "  the next partial one will do as well" "$(rotate "$OK $OK2" | sed 's/.*bad3 //')" "part4 part5 part4 -> part4"
links none-dead part-known-bad part-bad1 part-bad2 part-bad3 full4
state vless://none-dead dead; state vless://part-known-bad alive 1/2 x
check "  links without answers stay the last" "$(rotate "$OK $OK2" | sed 's/.*bad3 //')" "part-known-bad full4 -> full4"
links part-bad1 part-bad2 part-bad3 part-bad4 full-bad5 dead-full
state vless://dead-full dead
check "  and are reached" "$(rotate "$OK $OK2" | sed 's/.*bad5 //')" "part-bad4 dead-full -> dead-full"
links part-bad1 part-bad2 part-bad3 part-bad4
check "  a list without a usable link comes to an end" "$(rotate "$OK $OK2" | sed 's/.*bad3 //')" "part-bad4 part-bad4 -> "

group "EXIT COUNTRY"
country() { # <CHECK_URL> <trace address>: result of the check, then the country
  rm -f "$BASE/urls" "$BASE/trace"
  TRACE="$2" wd "$1" 'COUNTRY_OUT="$BASE/trace"; r="$(probe_proxy_url_with_time "$PROXY_URL")"; read_country "$COUNTRY_OUT"; printf "%s = %s\n" "$r" "$COUNTRY"' | tr '\t' '|'
}
check "one address: same result, country known" "$(country "$OK" http://trace-DE)" "200|100|100 ms = DE"
check "a silent country site changes nothing" "$(country "$OK" "$DEAD")" "200|100|100 ms = "
check "several addresses" "$(country "$DEAD $OK2" http://trace-NL)" "204|300|300 ms|1/2|$DEAD = NL"
check "an unknown country (XX) is no country" "$(country "$OK" http://trace-XX)" "200|100|100 ms = "
check "garbage is no country" "$(country "$OK" 'http://trace-<b>')" "200|100|100 ms = "
: > "$CALLS"
check "the country site as a check address" "$(country http://trace-FR http://trace-FR)" "200|100|100 ms = FR"
check "  is asked once" "$(grep -c . "$CALLS")" "1"
misses() { TRACE="$DEAD" wd "$OK" "COUNTRY_OUT='$1'; note_link_probe 200 '' '' ''"; }
rm -f "$BASE/urls"; misses x; misses x; misses x
: > "$CALLS"; TRACE="$DEAD" wd "$OK" 'COUNTRY_OUT="$BASE/trace"; probe_proxy_url_with_time "$PROXY_URL"' >/dev/null
check "a silent country site gets a short timeout" "$(cut -d' ' -f2 "$CALLS" | tr '\n' ' ')" "20 2 "
misses ""
check "a check without the country keeps that record" "$(cat "$BASE/urls")" "$DEAD 3"

store() { cat "$BASE/countries" 2>/dev/null | tr '\n' ','; }
rm -f "$BASE/countries"
wd "$OK" 'set_country aa DE; set_country bb NL; set_country home DE'
check "countries are stored" "$(store)" "aa DE,bb NL,home DE,"
before="$(ls -i "$BASE/countries")"
wd "$OK" 'set_country aa DE; printf "bb NL\n" > "$BASE/new"; save_countries "$BASE/new"'
check "nothing new: the file is not written" "$(ls -i "$BASE/countries")" "$before"
printf 'bb\tvless://x\n' > "$BASE/index"; echo "bb FR" > "$BASE/new"
wd "$OK" 'save_countries "$BASE/new" "$BASE/index"'
check "a removed link is forgotten, the chosen country is not" "$(store)" "bb FR,home DE,"
wd "$OK" 'set_country home -'
check "the chosen country can be cleared" "$(store)" "bb FR,"

group "SAME COUNTRY FIRST"
prefer() { # <home> <CHECK_URL>
  : > "$BASE/countries"
  for l in $(cat "$BASE/list"); do
    case "$l" in *-de*) echo "$(hash_of "$l") DE" ;; *-nl*) echo "$(hash_of "$l") NL" ;; esac >> "$BASE/countries"
  done
  [ -z "$1" ] || echo "home $1" >> "$BASE/countries"
  rotate "$2" 1
}
links full-nl1 full-xx full-de1
check "one address: the same country goes first" "$(prefer DE "$OK")" "full-de1 -> full-de1"
check "no link there: the list order" "$(prefer FR "$OK")" "full-nl1 -> full-nl1"
links none-de1 full-xx full-nl1
state vless://none-de1 dead
check "a dead link of the country goes last" "$(prefer DE "$OK")" "full-xx -> full-xx"
links part-de1 full-nl1 part-nl1 full-de1
state vless://part-de1 alive 1/2 x; state vless://part-nl1 alive 1/2 x
check "every answer matters more than the country" "$(prefer NL "$OK $OK2")" "full-nl1 -> full-nl1"
links part-nl1 part-de1 none-de2 full-nl2
state vless://part-nl1 alive 1/2 x; state vless://part-de1 alive 1/2 x; state vless://full-nl2 dead
check "among partial ones the country decides" "$(prefer DE "$OK $OK2")" "none-de2 part-de1 -> part-de1"
links part-de1 part-de2 part-de3 part-de4 full-nl1
check "a site out of reach from one country only: the others are tried" "$(prefer DE "$OK $OK2")" \
  "part-de1 part-de2 part-de3 full-nl1 -> full-nl1"
links part-de1 part-de2 part-de3 part-de4 part-nl1 part-nl2 part-nl3 part-nl4
check "a site out of reach from everywhere: the country again" "$(prefer DE "$OK $OK2")" \
  "part-de1 part-de2 part-de3 part-nl1 part-nl2 part-nl3 part-de1 -> part-de1"
links part-bad-de1 part-bad-de2 part-bad-de3 full-de4 part-bad-nl1 part-bad-nl2 part-bad-nl3 full-nl4
check "after partial links that cannot be applied the country still goes first" "$(prefer DE "$OK $OK2" | sed 's/.*bad-nl3 //')" "full-de4 -> full-de4"
links part-nl1 part-de1
state vless://part-de1 alive 1/2 x
check "a link put off does not overtake the country" "$(PUT_OFF=1 prefer DE "$OK $OK2")" "part-nl1 part-de1 -> part-de1"
for mode in random ordered fastest; do
  links none-nl1 full-nl1 part-de1 full-de1 full-nl2 none-de1 full-de2 part-nl1
  for l in full-nl1:10 full-nl2:20 full-de1:200 full-de2:100; do
    wd "$OK" "write_link_state $(hash_of "vless://${l%:*}") alive 200 1 x 0 - ${l#*:} '1 ms' 2/2 ''"
  done
  state vless://none-nl1 dead; state vless://none-de1 dead; state vless://part-de1 alive 1/2 x; state vless://part-nl1 alive 1/2 x
  seen=""
  for n in 1 2 3 4 5 6; do
    r="$(MODE=$mode prefer DE "$OK $OK2")"; r="${r##*-> }"
    case " $seen" in *" $r "*) ;; *) seen="$seen$r " ;; esac
    [ "$mode" != random ] || sleep 1
  done
  case "$mode" in
    random) check "random: only links of the country" "$(echo "$seen" | tr ' ' '\n' | grep -vc '^full-de.$')" "$(echo "$seen" | tr ' ' '\n' | grep -c '^$')" ;;
    ordered) check "ordered: the first link of the country" "$seen" "full-de1 " ;;
    fastest) check "fastest: the fastest of the country, not of all" "$seen" "full-de2 " ;;
  esac
done
links full-nl1 full-de1
echo "$(hash_of vless://full-de1) DE" > "$BASE/countries"
check "off: the list order" "$(rotate "$OK")" "full-nl1 -> full-nl1"
wd "$OK" 'PREFER_COUNTRY=1; state_snapshot() { OVERALL_LAST_APPLIED_HASH='"$(hash_of vless://full-de1)"'; }; ensure_home_country'
check "without a choice the link in use sets the country" "$(sed -n 's/^home //p' "$BASE/countries")" "DE"

check "no temporary files are left" "$(ls /tmp/tproxy-manager-watchdog-candidates.* 2>/dev/null | wc -l | tr -d ' ')" "0"

rm -rf "$BASE"
printf '\n%s passed, %s failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
