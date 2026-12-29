#!/bin/sh
#
# SYNC-01 ... SYNC-17: a synchronisation with the subscriptions keeps the lines of the user in
# the links file byte for byte. Every expected file is put together here with printf and
# compared with cmp; nothing of the code under test takes part in it.
#
# The real CLI against a local HTTP server with a request log. Both files of the script are
# redirected to a temporary directory, so it is safe on a live router.
set -u
BASE="${TPM_TEST_BASE:-/tmp/tpm-links-preserve}"; BIN="${TPM_STAGE_BIN:-/usr/bin}/tproxy-manager-subscriptions.lua"
[ -f "$BIN" ] || { echo "script under test not found: $BIN" >&2; exit 1; }
pass=0; fail=0
ok(){ if [ "$2" -eq 0 ]; then pass=$((pass+1)); echo "  PASS $1"; else fail=$((fail+1)); echo "  FAIL $1  <- ${3:-}"; fi; }
is(){ [ "$2" = "$3" ]; ok "$1" $? "got '$2', want '$3'"; }
group(){ printf '\n== %s ==\n' "$1"; }
printf 'under test: %s\n' "$BIN"

rm -rf "$BASE"; mkdir -p "$BASE/www/cgi-bin" "$BASE/d"; cd "$BASE" || exit 1
L="$BASE/d/links"; D="$BASE/d/db.json"; W="$BASE/want"
P='vless://11111111-1111-4111-8111-111111111111@'
A="${P}192.0.2.1:10101"; B="${P}192.0.2.1:10102#B"; C="${P}192.0.2.1:10103?type=tcp&sni=c.test#C%20c"; E="${P}192.0.2.1:10104"
X="${P}192.0.2.9:20001#mine"; Y="hy2://secret@192.0.2.9:20002?sni=y.test#y"

# The subscription server: /cgi-bin/s?<name> gives www/<name>.txt, or the status written in
# www/<name>.status, and every request is written down.
cat > www/cgi-bin/s <<S
#!/bin/sh
echo "\$QUERY_STRING" >> $BASE/requests
[ ! -f "$BASE/www/\$QUERY_STRING.status" ] || { printf 'Status: %s\r\n\r\n' "\$(cat "$BASE/www/\$QUERY_STRING.status")"; exit 0; }
printf 'Content-Type: text/plain\r\n\r\n'; cat "$BASE/www/\$QUERY_STRING.txt"
S
chmod +x www/cgi-bin/s; PORT=0
for c in 18741 18742 18743 18744 18745; do netstat -ln 2>/dev/null | grep -q ":$c " || { PORT=$c; break; }; done
uhttpd -f -p "127.0.0.1:$PORT" -h "$BASE/www" -x /cgi-bin >/dev/null 2>&1 & HTTPD=$!
trap 'kill $HTTPD 2>/dev/null; rm -rf "${SMALL:-/nonexistent}/tpm-sync"' EXIT INT TERM
U="http://127.0.0.1:$PORT/cgi-bin/s?"; : > www/up.txt; i=0
until curl -fsS --max-time 2 "${U}up" >/dev/null 2>&1; do i=$((i+1)); [ $i -lt 20 ] || { echo "no local HTTP server" >&2; exit 1; }; sleep 1; done

run(){ TPROXY_MANAGER_SUBSCRIPTIONS_FILE="$D" TPROXY_MANAGER_LINKS_FILE="$L" lua "$BIN" "$@" > "$BASE/out" 2>&1; }
does(){ _n="$1"; shift; run "$@"; ok "$_n: rc of $1" $? "$(cat "$BASE/out")"; }
fails(){ _n="$1"; shift; run "$@"; [ $? -ne 0 ] && [ -s "$BASE/out" ]; ok "$_n" $? "$(cat "$BASE/out")"; }
same(){ cmp -s "$W" "$L"; ok "$1" $? "$(wc -c < "$W")/$(wc -c < "$L") bytes; $(cmp "$W" "$L" 2>&1 | head -1); $(grep -vxFf "$W" "$L" | head -2 | tr '\n' ';') / $(grep -vxFf "$L" "$W" | head -2 | tr '\n' ';')"; }
hash(){ printf %s "$1" | md5sum | cut -c1-32; }
# In the order in which new links are added: by hash.
sorted(){ for l in "$@"; do echo "$(hash "$l") $l"; done | sort | cut -d' ' -f2-; }
give(){ _n="$1"; shift; rm -f "www/$_n.status"; printf '%s\n' "$@" > "www/$_n.txt"; }
sub(){ printf '{"id":%s,"type":"happ","enabled":true,"url":"%s%s","timeout":5,"refresh_interval":%s,"last_update":%s}' "$1" "$U" "$2" "${3:-3600}" "${4:-0}"; }
db(){ printf '{"version":1,"next_id":9,"subscriptions":[%s],"links":{%s},"excluded":{%s},"removed":{%s}}\n' "$1" "${2:-}" "${3:-}" "${4:-}" > "$D"; }
# A link as every older version has kept it.
item(){ printf '"%s":{"hash":"%s","raw_link":"%s","first_seen":1,"last_seen":1,"sources":{%s}}' "$(hash "$1")" "$(hash "$1")" "$1" "$2"; }
src(){ printf '"happ:%s":{"type":"happ","id":%s,"label":"happ %s","last_seen":1}' "$1" "$1" "$1"; }
q(){ DB="$D" lua -e 'local d=require"luci.jsonc".parse(io.open(os.getenv"DB"):read("*a")) or {}; local function n(t) local c=0 for _ in pairs(t or {}) do c=c+1 end return c end; '"$1"; }
file(){ rm -rf "$BASE/d"; mkdir "$BASE/d"; cat > "$L"; cp "$L" "$W"; }
stamp(){ ls -lin "$@" 2>/dev/null | awk '{ print $1, $6, $7, $8, $9, $NF }'; }

group "SYNC-01, SYNC-02, SYNC-03: a list without subscriptions"
{ echo '# header'; echo "$A # first"; i=0; while [ $i -lt 24 ]; do echo "${P}192.0.2.2:$((11000+i))"; i=$((i+1)); done; echo "$A # second"; } | file
is "SYNC-01 the list of the task" "$(grep -c '^vless' "$L") $(grep -cF "$A" "$L") $(grep -c ' # \|^# ' "$L")" "26 2 3"
at="$(stamp "$L")"; does "SYNC-01" sync-links; same "SYNC-01 not a byte has changed"; is "SYNC-01 the file was not written again" "$(stamp "$L")" "$at"
ls -A d | grep -qv '^links$'; [ $? -ne 0 ]; ok "SYNC-01 no other file appears" $? "$(ls -A d)"
odd(){ printf '\n\n# a comment, vless://not.a.link\n#%s\n  \n\t%s   \n%s # note # two\n%s  #  not ours\nunknown line\nhttp://192.0.2.7/\n%s\n%s\n%s # note # two\n;x\n\n' "$A" "$A" "$X" "$X" "$Y" "$X" "$X"; }
odd | file; does "SYNC-03" sync-links; same "SYNC-03 blank lines, comments, spaces, unknown lines, names of links"
give one "$A" "$B" "$C"; odd | file; db "$(sub 1 one)"; does "SYNC-02" fetch 1
{ odd; sorted "$B" "$C"; } > "$W"; same "SYNC-02 the same with a subscription: only its new links are added"
is "SYNC-05 the database knows all three" "$(q 'print(n(d.links))')" 3

group "SYNC-04: line ends"
for eol in '\n' '\r\n'; do for last in "$eol" ''; do n="SYNC-04 $eol, $([ -n "$last" ] && echo "an end" || echo "no end") after the last line"
  printf "# top$eol$X # x$eol$eol$X$eol$Y # y$last" | file; cp "$W" "$BASE/orig"; give one "$B"; db "$(sub 1 one)"
  does "$n" fetch 1; printf "# top$eol$X # x$eol$eol$X$eol$Y # y$eol%s$last" "$B" > "$W"; same "$n: a link is added"
  give one "$E"; does "$n" fetch 1; printf "# top$eol$X # x$eol$eol$X$eol$Y # y$eol%s$last" "$E" > "$W"; same "$n: another one instead"
  does "$n" exclude-link "$(hash "$E")"; cp "$BASE/orig" "$W"; same "$n: it is gone, all is as it was"; done; done
printf "$X\r\n# mixed\n$Y\r\n\n" | file; does "SYNC-04 mixed" sync-links; same "SYNC-04 mixed ends stay mixed"
: | file; give one "$B"; db "$(sub 1 one)"; does "SYNC-04 an empty file" fetch 1; printf '%s\n' "$B" > "$W"; same "SYNC-04 an empty file gets the link"
rm -f "$L"; db "$(sub 1 one)"; does "SYNC-04 no file" fetch 1; same "SYNC-04 no file: it is made"

group "SYNC-05, SYNC-09: a subscription changes"
mine(){ printf '# mine\n%s # one\n%s\n\n%s # two\n%s\n' "$X" "$Y" "$X" "$Y"; }
mine | file; give one "$A" "$B" "$C"; db "$(sub 1 one)"; does "SYNC-05" fetch 1; { mine; sorted "$A" "$B" "$C"; } > "$W"; same "SYNC-05 three links in the order of their hashes"
at="$(stamp "$L")"; does "SYNC-05 again" fetch 1; same "SYNC-05 the same answer changes nothing"; is "SYNC-05 and writes nothing" "$(stamp "$L")" "$at"
give one "$E" "$C"; does "SYNC-09" fetch 1; { mine; echo "$C"; echo "$E"; } > "$W"; same "SYNC-09 what the subscription does not bring any more is gone, the rest stays"
# The user rearranges the list: their order is kept, the lines of the subscription too.
printf '%s\n# mine\n%s\n%s # one\n%s\n' "$E" "$Y" "$X" "$C" > "$L"; cp "$L" "$W"; does "SYNC-05 moved" sync-links; same "SYNC-05 lines moved by the user stay where they are"
# Moved past the page: an equal address alone is not enough, so $E counts as a line of the user.
give one "$C"; does "SYNC-09 moved" fetch 1; same "SYNC-09 a line that somebody has moved past the page is kept"
printf '# mine\n' > "$L"; does "SYNC-05 deleted" sync-links; printf '# mine\n%s\n' "$C" > "$W"; same "SYNC-05 a deleted line of an active subscription comes back"

group "SYNC-06: one address in two subscriptions"
mine | file; give one "$A" "$B"; give two "$B" "$C"; db "$(sub 1 one),$(sub 2 two)"; does "SYNC-06" fetch-all; { mine; sorted "$A" "$B" "$C"; } > "$W"; same "SYNC-06 it is there once"
is "SYNC-06 with both sources" "$(q "print(n(d.links['$(hash "$B")'].sources))")" 2
all="$(sorted "$A" "$B" "$C")"; give one "$A"; does "SYNC-06" fetch 1; same "SYNC-06 the first gives it up: the line stays"
give two "$C"; does "SYNC-06" fetch 2; { mine; echo "$all" | grep -vxF "$B"; } > "$W"; same "SYNC-06 the second too: it goes"
give one "$C"; give two "$A"; does "SYNC-06" fetch-all; same "SYNC-06 they change places in one update: nothing moves"

group "SYNC-07: the user has the same link"
printf '%s\n%s\n%s\n' "$X" "$A" "$Y" | file; give one "$A" "$B"; db "$(sub 1 one)"; does "SYNC-07 was there first" fetch 1; printf '%s\n%s\n%s\n%s\n' "$X" "$A" "$Y" "$B" > "$W"; same "SYNC-07 was there first: it is not added once more"
does "SYNC-07 was there first" exclude-link "$(hash "$A")"; same "SYNC-07 was there first: an exclusion leaves it"
give one "$B"; does "SYNC-07 was there first" fetch 1; same "SYNC-07 was there first: so does the subscription without it"
for place in top "above it" "below it" bottom commented; do n="SYNC-07 added later, $place"
  printf '%s\n' "$X" | file; give one "$A" "$B" "$C"; db "$(sub 1 one)"; run fetch 1; set -- $(sorted "$A" "$B" "$C" | tr ' ' '+')
  # The middle one of the three is the one the user has too.
  case $place in top) printf '%s\n' "$2" "$X" "$1" "$2" "$3" > "$L"; printf '%s\n' "$2" "$X" "$1" "$3" > "$W" ;;
    "above it") printf '%s\n' "$X" "$2" "$1" "$2" "$3" > "$L"; printf '%s\n' "$X" "$2" "$1" "$3" > "$W" ;;
    "below it") printf '%s\n' "$X" "$1" "$2" "$2" "$3" > "$L"; printf '%s\n' "$X" "$1" "$2" "$3" > "$W" ;;
    bottom) printf '%s\n' "$X" "$1" "$2" "$3" "$2" > "$L"; printf '%s\n' "$X" "$1" "$3" "$2" > "$W" ;;
    commented) printf '%s\n' "$X" "$1" "$2 # my note" "$3" > "$L"; cp "$L" "$W" ;; esac
  cp "$L" "$BASE/both"; does "$n" sync-links; cmp -s "$L" "$BASE/both"; ok "$n: both stay" $?
  does "$n" exclude-link "$(hash "$2")"; same "$n: an exclusion takes only the line of the subscription"
  does "$n" sync-links; same "$n: and the next synchronisation nothing more"; done

group "SYNC-08: exclude and return"
mine | file; give one "$A" "$B"; db "$(sub 1 one)"; run fetch 1; does "SYNC-08" exclude-link "$(hash "$A")"; { mine; echo "$B"; } > "$W"; same "SYNC-08 excluded"
does "SYNC-08" fetch 1; same "SYNC-08 an update does not bring it back"; does "SYNC-08" include-link "$(hash "$A")"; { mine; printf '%s\n' "$B" "$A"; } > "$W"; same "SYNC-08 returned"
fails "SYNC-08 an unknown link is an error" exclude-link 0123456789abcdef0123456789abcdef; same "SYNC-08 and changes nothing"

group "SYNC-17: the user writes the same address again"
printf '%s\n' "$X" | file; give one "$A"; db "$(sub 1 one)"; run fetch 1; printf '%s\n%s\n%s\n' "$X" "$Y" "$A" > "$L"; give one "$B"; does "SYNC-17" fetch 1
printf '%s\n' "$X" "$Y" "$A" "$B" > "$W"; same "SYNC-17 deleted and written elsewhere: it is a line of the user"; is "SYNC-17 the update is ok" "$(q 'print(d.subscriptions[1].last_status, n(d.links))')" "$(printf 'ok\t1')"

group "SYNC-10: the timer"
mine | file; give one "$A" "$B"; now=$(date +%s); db "$(sub 1 one 60 $((now-61))),$(sub 2 two 3600 $((now-5)))"; : > requests
does "SYNC-10" fetch-due; is "SYNC-10 the server was asked, for the one that is due" "$(cat requests)" one; { mine; sorted "$A" "$B"; } > "$W"; same "SYNC-10 its links are added, the rest is whole"
does "SYNC-10 not due" fetch-due; is "SYNC-10 not asked before its time" "$(wc -l < requests | tr -d ' ')" 1; same "SYNC-10 nothing changes then"
is "SYNC-10 the time of the update is kept" "$(q "print(d.subscriptions[1].last_update >= $now and d.subscriptions[1].last_status)")" ok

group "SYNC-11: a subscription that cannot be fetched"
for bad in 404 empty rubbish refused; do n="SYNC-11 $bad"; mine | file; give one "$A" "$B"; db "$(sub 1 one)"; run fetch 1; cp "$L" "$W"; at="$(stamp "$L")"
  case $bad in 404) echo "404 Not Found" > www/one.status ;; empty) : > www/one.txt ;; rubbish) echo '<html>vless</html>' > www/one.txt ;; refused) sed -i "s#127.0.0.1:$PORT#127.0.0.1:1#; s#127.0.0.1:$PORT#127.0.0.1:1#" "$D"; sed -i "s#:$PORT\\\\/#:1\\\\/#" "$D" ;; esac
  fails "$n: is said" fetch 1; same "$n: the list stays"; is "$n: it was not written" "$(stamp "$L")" "$at"; is "$n: the links stay known" "$(q 'print(n(d.links), d.subscriptions[1].last_status)')" "$(printf '2\terror')"; done

group "SYNC-12: what cannot be read or written"
printf '%s\n' "$X" | file; db "$(sub 1 one)"; give one "$A"; run fetch 1; cp "$L" "$W"; head -c 100 "$D" > "$D.cut"; mv "$D.cut" "$D"; cp "$D" "$BASE/db.was"
for c in sync-links "fetch 1" fetch-all fetch-due "exclude-link $(hash "$A")" status; do fails "SYNC-12 a damaged database: ${c%% *} says so" $c; cmp -s "$D" "$BASE/db.was"; ok "SYNC-12 a damaged database: ${c%% *} does not write over it" $?; done; same "SYNC-12 a damaged database: the list stays"
printf '%s\n' "$X" | file; db "$(sub 1 one)"; run fetch 1; rm "$L"; mkdir "$L"; give one "$B"; cp "$D" "$BASE/db.was"; fails "SYNC-12 the list cannot be read: is said" fetch 1; cmp -s "$D" "$BASE/db.was" && [ -d "$L" ]; ok "SYNC-12 the list cannot be read: nothing is written" $?
SMALL="${TPM_SMALL_DIR:-}"
if [ -d "$SMALL" ]; then for what in links db; do n="SYNC-12 no space for the $what"
  mine | file; give one "$A"; db "$(sub 1 one)"; run fetch 1; cp "$L" "$W"; give one "$B" "$C"; mkdir -p "$SMALL/tpm-sync"
  keep="$(eval echo "\$$([ $what = links ] && echo L || echo D)")"; mv "$keep" "$SMALL/tpm-sync/f"; L0="$L"; D0="$D"; [ $what = links ] && L="$SMALL/tpm-sync/f" || D="$SMALL/tpm-sync/f"; cp "$D" "$BASE/db.was"
  dd if=/dev/zero of="$SMALL/tpm-sync/fill" bs=64k >/dev/null 2>&1; dd if=/dev/zero of="$SMALL/tpm-sync/fill2" bs=1 count=5000 >/dev/null 2>&1
  fails "$n: is said" fetch 1; same "$n: the list is whole"; cmp -s "$D" "$BASE/db.was"; ok "$n: so is the database" $? "$(cat "$BASE/out")"
  rm -f "$SMALL/tpm-sync/fill" "$SMALL/tpm-sync/fill2"; does "$n: and later" fetch 1; { mine; sorted "$B" "$C"; } > "$W"; same "$n: with space it works"; is "$n: no temporary files are left" "$(ls -A "$SMALL/tpm-sync" | tr '\n' ' ')" "f "
  rm -rf "$SMALL/tpm-sync"; L="$L0"; D="$D0"; done; else echo "  SKIP SYNC-12 no space: no small file system here (TPM_SMALL_DIR)"; fi
ro="$(ls -d /src/README.md 2>/dev/null)"
if [ -n "$ro" ] && ! touch "$ro" 2>/dev/null; then file < /dev/null; db "$(sub 1 one)"; cp "$D" "$BASE/db.was"; L0="$L"; L="$ro"; cp "$ro" "$W"; fails "SYNC-12 a read-only list: is said" fetch 1; same "SYNC-12 a read-only list: it stays"; cmp -s "$D" "$BASE/db.was"; ok "SYNC-12 a read-only list: the database is as before" $? "$(cat "$BASE/out")"; L="$L0"
else echo "  SKIP SYNC-12 read-only: no read-only file system here"; fi

group "SYNC-13: somebody else is writing"
mine | file; give one "$A"; db "$(sub 1 one)"; mkdir -p /var/lock/tproxy-manager; chmod 700 /var/lock/tproxy-manager; K=/var/lock/tproxy-manager/watchdog.lock
if mkdir "$K" 2>/dev/null; then sleep 60 & echo $! > "$K/pid"; for c in sync-links fetch-due "fetch 1"; do fails "SYNC-13 under the lock of the editor: ${c%% *} says that it is busy" $c; done; same "SYNC-13 and writes nothing"; kill $!; rm -rf "$K"; else echo "  SKIP SYNC-13 the Watchdog of this system holds the lock"; fi
( for i in 1 2 3 4 5 6; do run sync-links; done ) & ( for i in 1 2 3; do run fetch 1; done ) & for i in 1 2 3 4; do run fetch-all; done; wait %2 %3 2>/dev/null; wait $! 2>/dev/null; does "SYNC-13 after many at once" fetch 1; { mine; echo "$A"; } > "$W"; same "SYNC-13 many at once: the list is right"
is "SYNC-13 the database can be read" "$(q 'print(n(d.links))')" 1

group "SYNC-14: a hundred times"
{ odd; mine; } | file; give one "$B" "$C"; db "$(sub 1 one)"; run fetch 1; cp "$L" "$W"; at="$(stamp "$L" "$D")"; i=0; bad=0; while [ $i -lt 100 ]; do run sync-links || bad=$((bad+1)); i=$((i+1)); done
is "SYNC-14 all of them worked" $bad 0; same "SYNC-14 the list is the same"; is "SYNC-14 nothing was written" "$(stamp "$L" "$D")" "$at"; is "SYNC-14 nothing is left behind" "$(ls -A d | tr '\n' ' ')" "db.json links "

group "SYNC-15: long lists"
for n in 500 1000; do awk -v n=$n -v p="$P" 'BEGIN { for (i = 0; i < n; i++) print p "198.51.100." i % 250 ":" 20000 + i "#m" i (i % 7 ? "" : " # note " i) }' | file; cp "$L" "$BASE/list"; give one "$A" "$B" "$C"; db "$(sub 1 one)"; run fetch 1; { cat "$BASE/list"; sorted "$A" "$B" "$C"; } > "$W"; same "SYNC-15 $n: only three are added"
  t=$(cut -d' ' -f1 /proc/uptime); does "SYNC-15 $n" sync-links; echo "  (sync-links with $n links: $(awk -v a="$t" -v b="$(cut -d' ' -f1 /proc/uptime)" 'BEGIN { printf "%d", (b - a) * 1000 }') ms)"; same "SYNC-15 $n: the list is the same"; done

group "SYNC-16: the database of an older version"
older(){ db "$(sub 1 one)" "$(item "$A" "$(src 1)"),$(item "$B" "$(src 1)"),$(item "$C" "$(src 1)")" "\"happ:1|$(hash "$C")\":1" "\"$(hash "$E")\":1"; }
{ printf '%s\n' "$X" "$A" "$Y" "$B"; } | file; older; at="$(stamp "$L")"; does "SYNC-16" sync-links; same "SYNC-16 nothing changes at first"; is "SYNC-16 the file was not written" "$(stamp "$L")" "$at"
give one "$B" "$C"; does "SYNC-16" fetch 1; printf '%s\n' "$X" "$Y" "$B" > "$W"; same "SYNC-16 a link that is gone from the subscription goes, an excluded one stays out"
is "SYNC-16 the exclusion is kept" "$(q "print(d.excluded['happ:1|$(hash "$C")'] ~= nil)")" true
for how in "fetch 1" "exclude-link $(hash "$A")"; do n="SYNC-16 the user has added copies, ${how%% *}"; { printf '%s\n' "# top" "$X" "$A" "$Y" "$B" "$A" "$A # note" "$C" "$E"; } | file; older; give one "$B" "$C"
  does "$n" $how; printf '%s\n' "# top" "$X" "$Y" "$B" "$A" "$A # note" "$C" "$E" > "$W"; same "$n: only the first line of it goes; an excluded and a removed link the user has added stay"; done
{ printf '%s\n' "$X" "$A" "$B"; } | file; older; does "SYNC-16 returned" include-link "$(hash "$C")"; printf '%s\n' "$X" "$A" "$B" "$C" > "$W"; same "SYNC-16 an excluded link can be returned"

printf '\n%s passed, %s failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
