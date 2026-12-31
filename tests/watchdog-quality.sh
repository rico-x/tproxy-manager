#!/bin/sh
# The "stable" mode in the installed Watchdog: what the checks leave in the history and how
# it is kept. The calculations are checked by watchdog-quality.lua, what follows from the
# history by watchdog-quality-switch.sh.
[ "${TPM_DISPOSABLE:-}" = 1 ] || { echo "SKIP: needs a disposable system"; exit 0; }
HERE="$(cd "$(dirname "$0")" && pwd)"
BASE="${TPM_TEST_BASE:-/tmp}/watchdog-quality.$$"
. "$HERE/lib/watchdog-fake.sh"
. "$HERE/lib/watchdog-quality.sh"
fake_start
fake_uci watchdog_selection_mode=stable watchdog_batch_check_enabled=0

#--- what a check leaves -----------------------------------------------------------
fake_links a b c; fake_ticks 6
t "C: a scheduled check is one observation" "$(seen a)" "full 1/1 100 s;full 1/1 100 s;full 1/1 100 s;full 1/1 100 s;full 1/1 100 s;full 1/1 100 s;full 1/1 100 k;"
t "C: and one request each, nothing else" "$(fake_calls | sed 's/tick;//g')" "live a.test 1;live a.test 1;live a.test 1;live a.test 1;live a.test 1;live a.test 1;"
t "C: the rating of the link at work" "$("$WATCHDOG" status | grep -E '^(QUALITY|PREFERRED)_' | tr '\n' ' ')" \
  "QUALITY_STATE=ok QUALITY_SCORE=95 QUALITY_SAMPLES=7 QUALITY_REASON=STEADY QUALITY_HOLD_LEFT=234 PREFERRED_AVAILABLE= "
t "C: nobody is changed by watching" "$(fake_active) $(state_of b) $(events)" "a none STEADY COLD_START MANUAL "
t "C: the directory is closed" "$(ls -ld "$D" | cut -c1-10) $(ls -l "$D" | awk 'NR > 1 { print substr($1, 1, 10) }' | sort -u)" "drwx------ -rw-------"
t "C: without addresses and secrets" "$(grep -rlE 'password|test:443|check\.test|trojan://' "$D" | wc -l | tr -d ' ')" 0
t "C: nothing on flash" "$(find /etc -newer "$BASE/service" -type f | grep -c quality)" 0
"$WATCHDOG" once > /dev/null 2>&1
t "C: a check by hand is not a scheduled one" "$(state_of a QUALITY_SAMPLES)" 7
test_link b
t "C: a test of a link is" "$(seen b)" "full 1/1 100 t;"
"$WATCHDOG" reset > /dev/null 2>&1
t "C: the counter reset keeps the history" "$(state_of a QUALITY_SAMPLES)" 7

for code in 301 403 500 000; do fake_answers b "$code 0.100"; test_link b; done
fake_answers b "204 0.200"; test_link b
t "Q03: 204 is an answer, 301, 403, 500 and a timeout are not, and have no time" "$(seen b)" \
  "full 1/1 200 t;failed 0/1 - t;failed 0/1 - t;failed 0/1 - t;failed 0/1 - t;full 1/1 100 t;"
fake_uci "watchdog_check_url=http://check.test/204 http://two.test/ http://three.test/"
fake_links a b c
for answer in "000 0,500 0.1,200 0.150" "200 0.1,200 0.1,200 0.1" "000 0,000 0,000 0"; do
  fake_answers b "$answer"; test_link b; done
t "Q03: several addresses are one observation" "$(seen b)" "failed 0/3 - t;full 3/3 100 t;partial 1/3 150 t;"
fake_answers a.live "000 0,000 0,200 0.120"; fake_ticks 5
t "Q03: one address of three is enough" "$(fake_active) $(fake_state FAILCOUNT) $(seen a | cut -d';' -f1)" "a 0 partial 1/3 120 s"
# The internet is looked for in the pause: the threshold does not come later for it.
fake_uci watchdog_check_url=http://check.test/204; fake_links a b; fake_answers a.live "200 0.1" "000 0" "000 0" "200 0.1"; : > "$CALLS"; fake_ticks 5
t "Q03: two failures below the threshold" "$(fake_active) $(seen a)" "a full 1/1 100 s;full 1/1 100 s;failed 0/1 - s;failed 0/1 - s;full 1/1 100 s;full 1/1 100 k;"
t "Q03: with ping nobody else is asked past the proxy" "$(count '^direct')" 0
fake_links a b; fake_answers a.live "200 0.1" "000 0" "000 0" "200 0.1"; echo 5 > "$FAKE/slow-ping"
began="$(cut -d. -f1 /proc/uptime)"; fake_ticks 5; took=$(($(cut -d. -f1 /proc/uptime) - began))
t "Q03: ping is blocked: the check address itself is asked meanwhile" "$(fake_active) $(seen a) $([ "$took" -lt 9 ] && echo quick)" \
  "a full 1/1 100 s;full 1/1 100 s;failed 0/1 - s;failed 0/1 - s;full 1/1 100 s;full 1/1 100 k; quick"
# A pause of three seconds, and the answer takes five.
fake_links a b; fake_answers a.live "200 0.1" "000 0" "000 0" "200 0.1"
fake_uci watchdog_interval=3; echo 2 > "$FAKE/short"; echo 5 > "$FAKE/slow-direct"
began="$(cut -d. -f1 /proc/uptime)"; fake_ticks 5; took=$(($(cut -d. -f1 /proc/uptime) - began))
rm "$FAKE/slow-ping" "$FAKE/slow-direct" "$FAKE/short"; fake_uci watchdog_interval="$TICK"
t "Q03: a slow answer of the internet: nobody waits for it, and the failures are left out" "$(fake_active) $(seen a) $([ "$took" -lt 10 ] && echo quick)" \
  "a full 1/1 100 s;full 1/1 100 s;full 1/1 100 s;full 1/1 100 s;full 1/1 100 s;full 1/1 100 k; quick"
t "Q03: and nothing is left of it" "$(ls "$D" | grep -cE 'wan|line|notes')" 0
# A link applied by hand while the router looks for the internet: the failure was not its own.
fake_uci watchdog_interval=2000; fake_links a b; fake_answers a.live "200 0.1" "200 0.1" "000 0"
echo "'$WATCHDOG' apply-link $(fake_hash b) > /dev/null 2>&1; echo \$? > '$FAKE/by-hand'" > "$FAKE/one-ping"
echo 5 > "$FAKE/slow-direct"; fake_ticks 5; fake_uci watchdog_interval="$TICK"; rm "$FAKE/slow-direct"
t "Q03: a link applied by hand meanwhile does not get the failure of the previous one" \
  "$(fake_active) $(cat "$FAKE/by-hand") $(seen a | grep -c failed) $(seen b | grep -c failed) $(seen b | grep -o ' s' | wc -l)" "b 0 0 0 2"
# A dead link applied by hand: the internet is looked for when the Watchdog is free again.
fake_links a b; fake_answers b "000 0"; echo "ls -d /tmp/*watchdog.lock 2>/dev/null | wc -l > '$FAKE/held'" > "$FAKE/one-ping"
"$WATCHDOG" apply-link "$(fake_hash b)" > /dev/null 2>&1
t "Q03: a dead link applied by hand" "$? $(fake_active) $(cat "$FAKE/held" | tr -d ' ') $(seen b)" "1 a 0 failed 0/1 - k;"
: > "$D/line.99999"; : > "$D/wan.99999"; test_link a
t "Q03: what a killed Watchdog has left goes away" "$(ls "$D" | grep -cE 'wan|line|notes')" 0
fake_links a b; echo down > "$FAKE/wan"; fake_answers a.live "000 0"; fake_ticks 5; echo up > "$FAKE/wan"
t "Q03: no internet: neither a failure of the server nor a change" "$(fake_active) $(seen a) $(explain QUALITY_REASON)" "a full 1/1 100 k; WAN_DOWN"

fake_uci watchdog_check_url=http://check.test/204
fake_links a b c; for name in a b c; do fake_answers "$name" "503 0.1"; done
"$WATCHDOG" check-all > /dev/null 2>&1
t "Q04: the check address is down for all" "$(seen b)$(seen c)" ""
fake_answers a "200 0.1"; "$WATCHDOG" check-all > /dev/null 2>&1
t "Q04: with one answer the failures count" "$(seen b)$(seen c)" "failed 0/1 - c;failed 0/1 - c;"
t "Q04: and the ratings know them at once" "$(summaries)" ok
echo down > "$FAKE/wan"; test_link c
t "Q04: a failure without internet does not" "$(seen c)" "failed 0/1 - c;"
fake_answers a.live "000 0"; fake_ticks 4
t "Q04: nor for the link at work" "$(state_of a ANSWERED)/$(state_of a QUALITY_SAMPLES) $(explain QUALITY_REASON) $(fake_state LAST_STATUS)" "2/2 WAN_DOWN WAN_DOWN"
echo up > "$FAKE/wan"
fake_links a b c; fake_answers b "000 0"; mv /usr/sbin/xray "$BASE/xray"; printf '#!/bin/sh\nexit 1\n' > /usr/sbin/xray; chmod +x /usr/sbin/xray
test_link b; mv "$BASE/xray" /usr/sbin/xray
t "Q04: an engine that did not start is not a server that failed" "$(seen b)" ""

fake_links a b c; fake_link b >> /etc/tproxy-manager/watchdog.links
cp /etc/tproxy-manager/watchdog.links "$BASE/list"; : > "$CALLS"
"$WATCHDOG" check-all > /dev/null 2>&1
t "Q05: two copies of a link, one observation" "$(seen b) $(fake_state LAST_LINK_SCAN_TOTAL)" "full 1/1 100 c; 4"
yes "Q05: the list is not touched" cmp -s "$BASE/list" /etc/tproxy-manager/watchdog.links
fake_links a b c; fake_uci watchdog_batch_check_enabled=1
"$WATCHDOG" check-all > /dev/null 2>&1
t "Q05: a batch check" "$(seen a)$(seen b)$(seen c)" "full 1/1 100 c;full 1/1 100 k;full 1/1 100 c;full 1/1 100 c;"
fake_links a b c; fake_uci watchdog_batch_test_template_file=/nonexistent
"$WATCHDOG" check-all > /dev/null 2>&1
t "Q05: a batch check that gave up and was repeated" "$(seen b)$(seen c)" "full 1/1 100 c;full 1/1 100 c;"
fake_uci watchdog_batch_test_template_file= watchdog_batch_check_enabled=0

#--- time and context --------------------------------------------------------------
echo 1000 > "$FAKE/uptime"; fake_links a b c
for at in 900 800 950 950; do note "$at" b 200 "$at" 1/1 | "$STORE" record t up; done
t "Q06: the kept rating agrees with the checks" "$(summaries)" ok
t "Q06: a late result does not replace a newer one" "$(seen b)" "full 1/1 950 t;full 1/1 900 t;full 1/1 800 t;"
note 99999 b 200 77 1/1 | "$STORE" record t up
t "Q06: a time that is still to come is not taken" "$(state_of b QUALITY_SAMPLES)" 3
echo 87500 > "$FAKE/uptime"
t "Q06: a day later" "$(state_of b) $(state_of a QUALITY_SAMPLES)" "none 0"
echo 1000 > "$FAKE/uptime"
t "Q06: a result of a check with other settings" "$(note 990 b 200 5 1/1 | QUALITY_ENGINE=xray QUALITY_URLS=http://old.test QUALITY_PROXY=socks5h://127.0.0.1:10808 "$STORE" record t up; state_of b QUALITY_SAMPLES)" "CONTEXT_CHANGED
3"
fake_uci watchdog_check_url=http://other.test/
t "Q06: another check address, no history" "$(state_of b)" none
note 990 b 200 5 1/1 | "$STORE" record t up
t "Q06: and a new one" "$(seen b)" "full 1/1 5 t;"
fake_uci watchdog_check_url=http://check.test/204 proxy_engine=mihomo
t "Q06: another engine" "$(state_of b)" none
fake_uci proxy_engine=xray

# Strategies of DPI bypass: the results of the checks, written here, and the real files.
strategies=/etc/tproxy-manager/dpi-strategies; live=/etc/tproxy-manager/dpi-live
split="--payload=tls_client_hello --lua-desync=multisplit:pos=1,midsld"; mixed="--payload=tls_client_hello --lua-desync=multidisorder:pos=1,midsld"
bind() { : > "$strategies"; while [ $# -gt 0 ]; do printf 'link\t%s\t%s\n' "$(fake_hash "$1")" "$2" >> "$strategies"; shift 2; done; }
with() { printf '%s\t%s\t200\t%s\t1/1\t%s\n' "$1" "$(fake_hash "$2")" "$3" "$4" | "$STORE" record t up; }
plan() { "$STORE" tick "$(printf '200\t%s\tok\t1/1' "$1")" "" "" | key REASON; }
fake_links a b c; echo 2000 > "$FAKE/uptime"; fake_uci watchdog_dpi_enabled=1
bind b "$split"; with 1990 b 70 "$split"; with 1991 b 71 ""; with 1992 b 72 "$mixed"
t "R20: only the checks made with the strategy of the link" "$(seen b)" "full 1/1 70 t;"
bind b "--filter-tcp=443  $split"; t "R20: written another way it is the same one" "$(seen b)" "full 1/1 70 t;"
bind b "$mixed"; with 1993 b 73 "$mixed"
t "R20: another strategy, another history" "$(seen b)" "full 1/1 73 t;"
bind; with 1994 b 74 ""; t "R20: none any more" "$(seen b)" "full 1/1 74 t;"
fake_uci watchdog_dpi_enabled=0; bind b "$split"; t "R20: switched off, strategies mean nothing" "$(seen b)" "full 1/1 74 t;"
fake_uci watchdog_dpi_enabled=1; bind a "$split"; echo "$(fake_hash a) 1 2 610 0 $split" > "$live"
plan 90 > /dev/null; echo 2030 > "$FAKE/uptime"
t "R20: the traffic has the strategy of the link: its checks count" "$(plan 91) $(seen a)" "COLD_START full 1/1 91 s;full 1/1 90 s;"
bind a "$mixed"; echo 2060 > "$FAKE/uptime"
t "R20: the traffic still has the old one: they do not" "$(plan 92) $(seen a)" "UNCERTAIN_ACTIVE "
bind; echo 2090 > "$FAKE/uptime"
t "R20: nor when the link has none now" "$(plan 93) $(seen a)" "UNCERTAIN_ACTIVE "
rm -f "$live"; echo 2120 > "$FAKE/uptime"; plan 94 > /dev/null; echo 2150 > "$FAKE/uptime"
t "R20: both without: they count again" "$(plan 95) $(seen a | cut -d';' -f1)" "COLD_START full 1/1 95 s"
t "R20: the options are in none of the files" "$(grep -rlE 'desync|multi' "$D" | wc -l | tr -d ' ')" 0
fake_uci watchdog_dpi_enabled=0; rm -f "$strategies"; echo 1000 > "$FAKE/uptime"

#--- which link is at work --------------------------------------------------------
# The last applied one is remembered in memory only. The files are made by the real converters.
work="$BASE/work"; share=/usr/share/tproxy-manager; mkdir -p "$work"
who() { "$WATCHDOG" quality-active "${1:-}" 2>/dev/null; }
named() { md5sum < "$work/link" | cut -d' ' -f1; }
template() { case "$1" in vless:*) echo /etc/tproxy-manager/watchdog-outbound.template.jsonc ;; *) echo "$share/watchdog-generic-outbound.template.jsonc" ;; esac; }
made() { # <engine> <link>: the file the engine takes its server from
  printf %s "$2" > "$work/link"
  case "$1" in
    xray) XRAY_VERSION="Xray 26.6.1" /usr/bin/vless2json.sh -r "$work/link" -t "$(template "$2")" > /etc/xray/04_outbounds.json ;;
    mihomo) lua /usr/bin/proxy2mihomo.lua -r "$work/link" --provider --vless-template "$share/watchdog-mihomo-vless-outbound.template.yaml" > "$work/managed" ;;
    singbox) { printf '{\n  "outbounds": '; lua /usr/bin/proxy2singbox.lua -r "$work/link" --outbounds --vless-template "$share/watchdog-singbox-vless-outbound.template.jsonc"; printf '\n}\n'; } > "$work/managed" ;;
  esac 2> "$work/err"
}
uuid=00000000-0000-4000-8000-00000000000
cat > "$work/list" <<L
vless://${uuid}1@one.test:443?encryption=none&security=tls&sni=one.test&type=ws&path=%2Fa#One
vless://${uuid}2@one.test:443?encryption=none&security=tls&sni=one.test&type=ws&path=%2Fa#Two
trojan://pass%2Fword@one.test:443?security=tls&sni=one.test#Three
ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@one.test:8388#Four
ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@one.test:8388#Five
ss://2022-blake3-aes-128-gcm:MDEyMzQ1Njc4OWFiY2RlZg%3D%3D@one.test:8389#Six
ss://YWVzLTI1Ni1nY206b3RoZXI=@one.test:8388#Seven
L
cp "$work/list" /etc/tproxy-manager/watchdog.links
settings; fake_forget
for engine in mihomo singbox xray; do
  fake_uci proxy_engine="$engine" mihomo_profile_managed_file="$work/managed" singbox_profile_managed_file="$work/managed"
  wrong=""; n=0
  while IFS= read -r link; do
    n=$((n + 1)); made "$engine" "$link"; [ -s "$work/err" ] && wrong="$wrong $n:not-made"
    [ "$(who)" = "$(named)" ] || wrong="$wrong $n:$(who)"
    [ "$(who "$(printf %s "$(head -n 1 "$work/list")" | md5sum | cut -d' ' -f1)")" = "$(named)" ] || wrong="$wrong $n:guess"
  done < "$work/list"
  # Two of them differ in the name only, and the file of sing-box has no name. The real one
  # has the hash of its link, which hot-switch reads first.
  t "Q08: $engine: the link at work is found by the file alone, and with a wrong guess" "$n$wrong" \
    "$([ "$engine" = singbox ] && echo "7 4: 4:guess 5: 5:guess" || echo 7)"
  made "$engine" "ss://YWVzLTI1Ni1nY206bm9ib2R5@one.test:8388#Four"
  t "Q08: $engine: a server that is not in the list is no link" "$(who)" ""
done
t "Q08: nothing is left of it" "$(ls -d /tmp/tproxy-manager-working.* 2>/dev/null)" ""
fake_uci proxy_engine=xray mihomo_profile_managed_file= singbox_profile_managed_file=
fake_links a b; fake_ticks 2; rm -f /tmp/tproxy-manager-watchdog.state; rm -rf "$D"; fake_ticks 3
# The first check only shows what the traffic goes through; the next ones count.
t "Q08: after a reboot the checks of the link at work go on" "$(state_of a QUALITY_SAMPLES) $(explain QUALITY_REASON)" "2 COLD_START"

# No room in the RAM disk. The programs that write there are replaced for a moment, the
# stand fills a real disk. "No way to find out" is not kept as "none of the list".
no_room() { # <name in /tmp> <command>: every file of that name fails
  for program in cat dd mktemp; do
    printf '#!/bin/sh\ncase "$(readlink /proc/$$/fd/1) $*" in *%s*) exit 1 ;; esac\nexec /usr/bin/env PATH=/bin:/usr/bin %s "$@"\n' "$1" "$program" > "/usr/sbin/$program"
    chmod +x "/usr/sbin/$program"
  done
  shift; "$@"; rm -f /usr/sbin/cat /usr/sbin/dd /usr/sbin/mktemp
}
fake_links a b; fake_ticks 3; rm -f "$D/state"; sed -i '/^LAST_APPLIED_HASH=/d' /tmp/tproxy-manager-watchdog.state
no_room tproxy-manager-working fake_ticks 1
t "Q07: no room to compare the configurations: it is not known who is at work" "$(explain QUALITY_REASON)" UNCERTAIN_ACTIVE
fake_ticks 3
t "Q07: and it is known as soon as there is room" "$(explain QUALITY_REASON | grep -c UNCERTAIN) $("$STORE" active)" "0 $(fake_hash a)"
fake_links a b; fake_ticks 2
no_room tproxy-manager-watchdog.state.tmp fake_ticks 2
t "Q07: no room for a second copy of the state: the state goes on" "$(fake_state LAST_APPLIED_HASH) $(fake_state LAST_STATUS) $(ls /tmp/tproxy-manager-watchdog.state.tmp.* 2>/dev/null)" "$(fake_hash a) OK "

#--- damaged files -----------------------------------------------------------------
order_after() { fake_answers a.live "000 0"; fake_answers a "000 0"; : > "$CALLS"; fake_ticks 3; grep -vE '^(live|tick|direct|ping)' "$CALLS" | head -n 1; }
damage() { # <what> <command>: the history is broken this way, the rotation works
  fake_links a b c; warm c 50; eval "$2"
  t "Q07: $1, a rotation" "$(order_after)" "${3:-b.test 1}"
  t "Q07: $1, its result" "$(fake_state LAST_STATUS) $(fake_active)" "ROTATED ${4:-b}"
}
damage "no damage" ":" "c.test 1" c
damage "half a line" "printf 'tpmq1 ' > $D/history"
damage "garbage" "head -c 5000 /dev/urandom > $D/history"
damage "a cut end" "head -c \$((\$(wc -c < $D/history) - 20)) $D/history > $D/h; mv $D/h $D/history" "c.test 1" c
damage "another version" "sed -i 1s/tpmq1/tpmq9/ $D/history"
damage "an empty file" ": > $D/history"
damage "a damaged state" "head -c 3000 /dev/urandom > $D/state" "c.test 1" c
damage "a damaged index" "head -c 3000 /dev/urandom > $D/index" "c.test 1" c
damage "a directory open for others" "chmod 755 $D"
damage "a link in place of the history" "mv $D/history $BASE/moved; ln -s $BASE/moved $D/history"
mkdir "$BASE/elsewhere"; echo mine > "$BASE/elsewhere/history"
damage "a link in place of the directory" "rm -rf $D; ln -s $BASE/elsewhere $D"
t "Q07: nothing is written through it" "$(cat "$BASE/elsewhere/history") $(ls "$BASE/elsewhere")" "mine history"
rm -f "$D"
mv "$STORE" "$BASE/store"; damage "no program" ":"; mv "$BASE/store" "$STORE"
fake_links a b c; warm b 90; warm c 50
for i in 1 2 3 4 5 6 7 8 9 10 11 12; do note 1000 "$( [ $((i % 2)) = 0 ] && echo b || echo c)" 200 $((i * 10)) 1/1 | "$STORE" record "$(echo abcdefghijkl | cut -c$i)" up & done; wait
t "Q07: twelve results at once, none is lost" "$(state_of b QUALITY_SAMPLES) $(state_of c QUALITY_SAMPLES)" "12 12"

#--- a long list -------------------------------------------------------------------
fake_links a
i=0; while [ $i -lt 1000 ]; do i=$((i + 1)); echo "trojan://password@n$i.test:443?security=tls&sni=n$i.test#Server%20$i"; done > "$BASE/many"
cat "$BASE/many" >> /etc/tproxy-manager/watchdog.links
"$STORE" order < /dev/null 2> /dev/null; "$STORE" explain > /dev/null
hashes="$(sed 1d "$D/index" | cut -d' ' -f1)"
now=50000; echo $now > "$FAKE/uptime"
echo "$hashes" | awk -v now=$now '{ for (i = 0; i < 30; i++) h[NR, i] = $1 } END { for (i = 0; i < 30; i++) for (n = 1; n <= NR; n++) printf "%d\t%s\t200\t%d\t2/3\t\n", now - (30 - i) * 60, h[n, i], 100 + (n * 7 + i * 13) % 900 }' > "$BASE/results"
i=0; while [ $i -lt 30 ]; do sed -n "$((i * 1001 + 1)),$(((i + 1) * 1001))p" "$BASE/results" | "$STORE" record c up prune; i=$((i + 1)); done
size="$(du -k "$D" | cut -f1)"; echo "size of the history of 1001 links with 30 checks: $size kB"
yes "Q08: 1000 links with 30 checks take less than 2 MB" [ "$size" -lt 2048 ]
yes "Q08: in a few files" [ "$(ls "$D" | wc -l)" -le 6 ]
one="$(echo "$hashes" | tail -n 1)"
samples() { "$WATCHDOG" quality-status "$one" | key QUALITY_SAMPLES; }
t "Q08: all of them kept" "$(samples)" 30
i=0; while [ $i -lt 100 ]; do i=$((i + 1)); head -n $((1001 - i % 7)) "$BASE/many" > /etc/tproxy-manager/watchdog.links; "$STORE" explain > /dev/null; done
"$STORE" record c up prune < /dev/null
t "Q08: a link that left the list is forgotten" "$(samples) $(grep -c . "$D/history")" "0 $((1001 - 100 % 7 + 1))"
yes "Q08: and the files stay as few" [ "$(ls "$D" | wc -l)" -le 6 ]
cat "$BASE/many" > /etc/tproxy-manager/watchdog.links; "$STORE" record c up prune < /dev/null
t "Q08: one that comes back starts anew" "$(samples)" 0
: > /etc/tproxy-manager/watchdog.links; rm /etc/tproxy-manager/watchdog.links; "$STORE" record c up prune < /dev/null
yes "Q08: a list that cannot be read deletes nothing" [ "$(grep -c . "$D/history")" -gt 900 ]
fake_links a b; fake_ticks 3; fake_ticks 3
t "Q08: a restart of the service keeps the history" "$(state_of a QUALITY_SAMPLES)" 7
fake_uci watchdog_selection_mode=random; fake_ticks 1
t "Q08: another mode gives the memory back" "$(ls -d "$D" 2>/dev/null)" ""
t "D: for one rotation the mode starts nothing" "$(WATCHDOG_SELECTION_MODE=stable "$WATCHDOG" test-rotate > /dev/null 2>&1; echo $?; ls -d "$D" 2>/dev/null; uci get tproxy-manager.main.watchdog_selection_mode; fake_active)" "0
random
b"
fake_uci watchdog_selection_mode=stable

#--- damaged settings ----------------------------------------------------------------
settings watchdog_quality_window=abc watchdog_quality_proactive=1 watchdog_quality_margin=99; fake_links a b; fake_ticks 2
t "a damaged setting switches off what depends on it" "$(explain BAD_SETTINGS) $(explain PROACTIVE) $(grep -c 'неверные настройки' /tmp/tproxy-manager-watchdog.log)" "window,margin 0 1"
settings
"$WATCHDOG" quality-clear > /dev/null 2>&1
t "the history is cleared by a command of its own" "$(state_of a) $(events)" "none "

echo "$passed passed, $failed failed"
[ "$failed" -eq 0 ]
