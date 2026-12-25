#!/bin/sh
#
# Regressions fixed by the stabilisation pass: sing-box 1.13+ inbounds and their
# migration, watchdog state locking, rotation backoff and WAN check, engine
# restart verification, GEO downloads, and the TPROXY "refresh" command.
#
# Everything writes under $BASE. The refresh cases use the script's functions with
# stubs, so no nft table or ip rule on the host is touched.

BIN="${TPM_STAGE_BIN:-/usr/bin}"
LIBEXEC="${TPM_STAGE_LIBEXEC:-/usr/libexec/tproxy-manager/watchdog}"
SHARE="${TPM_STAGE_SHARE:-/usr/share/tproxy-manager}"
DEFAULTS="${TPM_STAGE_DEFAULTS:-/etc/uci-defaults/90_tproxy_manager}"
GEO_FETCH="$LIBEXEC/geo-fetch"
[ -x "$GEO_FETCH" ] || GEO_FETCH=/usr/libexec/tproxy-manager/geo-fetch
BASE="${TPM_TEST_BASE:-/tmp/tpm-test-run}/stabilization"
rm -rf "$BASE"; mkdir -p "$BASE"

pass=0; fail=0; skipped=0
check() {
  if [ "$2" = "$3" ]; then pass=$((pass + 1)); printf '  PASS %s\n' "$1"
  else fail=$((fail + 1)); printf "  FAIL %s  <- got '%s', want '%s'\n" "$1" "$2" "$3"; fi
}
group() { printf '\n== %s ==\n' "$1"; }

##########################################################################
group "SING-BOX SNIFF MIGRATION: only an untouched seed is replaced"
##########################################################################
eval "$(awk '/^migrate_singbox_sniff\(\) \{/,/^}/' "$DEFAULTS")"
logger() { shift 2; printf '%s\n' "$*" >> "$BASE/syslog"; }
NEW="$SHARE/config-defaults/sing-box/02-inbounds.json"
OLD="$BASE/02-inbounds.json"
old_seed() {
  cat > "$OLD" <<EOF
{
  "inbounds": [
    {
      "type": "mixed",
      "tag": "mixed-in",
      "listen": "127.0.0.1",
      "listen_port": $1,
      "sniff": true,
      "sniff_override_destination": true
    },
    {
      "type": "tproxy",
      "tag": "tproxy-in",
      "listen": "::",
      "listen_port": $2,
      "sniff": true,
      "sniff_override_destination": true
    }
  ]
}
EOF
}
check "the shipped fragment has no inbound sniff field" \
  "$(grep -Ec '"sniff(_override_destination)?"[[:space:]]*:' "$NEW")" "0"
old_seed 10808 61219
migrate_singbox_sniff "$OLD" "$NEW"
check "an untouched seed becomes the shipped fragment" "$(cmp -s "$OLD" "$NEW"; echo $?)" "0"
check "  and the previous file is kept" "$(grep -c sniff_override "$OLD.pre-1.13")" "2"
old_seed 2080 7893
migrate_singbox_sniff "$OLD" "$NEW"
check "custom listener ports survive" \
  "$(sed -n 's/.*"listen_port": \([0-9]*\).*/\1/p' "$OLD" | tr '\n' ' ')" "2080 7893 "
old_seed 10808 61219
sed -i 's/"127.0.0.1"/"0.0.0.0"/' "$OLD"
cp "$OLD" "$BASE/edited"
migrate_singbox_sniff "$OLD" "$NEW"
check "an edited file is left byte for byte" "$(cmp -s "$OLD" "$BASE/edited"; echo $?)" "0"
check "  and the log says so" "$(grep -c 'edited file left as is' "$BASE/syslog")" "1"

##########################################################################
group "MIHOMO LISTENER: intercepted IPv6 has somewhere to go"
##########################################################################
eval "$(awk '/^migrate_mihomo_listener\(\) \{/,/^}/' "$DEFAULTS")"
eval "$(awk '/^mihomo_inbounds_is_seed\(\) \{/,/^}/' "$DEFAULTS")"
MNEW="$SHARE/config-defaults/mihomo/02-inbounds.yaml"
MOLD="$BASE/02-inbounds.yaml"
mihomo_seed() { # <mixed port> <tproxy port>
  cat > "$MOLD" <<EOF
allow-lan: false
bind-address: 127.0.0.1
mixed-port: $1
tproxy-port: $2
sniffer:
  enable: true
  sniff:
    HTTP: { ports: [80, 8080-8880] }
    TLS: { ports: [443, 8443] }
    QUIC: { ports: [443, 8443] }
EOF
}
mihomo_migrate() {
  _g=0; mihomo_inbounds_is_seed "$MOLD" "$MNEW" && _g=1
  migrate_mihomo_listener "$MOLD" "$_g"
}
mihomo_seed 10808 61219; mihomo_migrate
check "an untouched seed becomes the shipped fragment" \
  "$(grep -v '^#' "$MNEW" | cmp -s - "$MOLD"; echo $?)" "0"
check "  and the previous file is kept" "$(grep -c '^tproxy-port: 61219' "$MOLD.pre-ipv6")" "1"
mihomo_seed 2080 7893; mihomo_migrate
check "custom listener ports survive" \
  "$(awk '/port: / { printf "%s ", $2 }' "$MOLD")" "2080 7893 "
mihomo_seed 10808 61219; echo 'authentication: []' >> "$MOLD"; cp "$MOLD" "$BASE/edited"; mihomo_migrate
check "an edited file is left byte for byte" "$(cmp -s "$MOLD" "$BASE/edited"; echo $?)" "0"
if [ -x /engines/mihomo ]; then
  mkdir -p "$BASE/mh"; { cat "$MNEW"; echo 'rules: ["MATCH,DIRECT"]'; } > "$BASE/mh/c.yaml"
  /engines/mihomo -d "$BASE/mh" -f "$BASE/mh/c.yaml" >/dev/null 2>&1 & mpid=$!
  sleep 3
  check "Mihomo listens for TPROXY on every address, socks stays local" \
    "$(netstat -lnt | awk '$4 ~ /:(61219|10808)$/ { print $4 }' | sort | tr '\n' ' ')" "127.0.0.1:10808 :::61219 "
  kill "$mpid"
fi
unset -f logger

##########################################################################
group "WATCHDOG STATE: concurrent writers lose nothing"
##########################################################################
wd() { # wd <commands>: watchdog library with scratch paths
  (
    # shellcheck source=/dev/null
    . "$LIBEXEC/common.sh"
    . "$LIBEXEC/render_apply.sh"
    . "$LIBEXEC/loop_status.sh"
    set +e
    STATE_FILE="$BASE/state"; LOG_FILE="$BASE/wd.log"; LOG_TAG=tpm-test
    INTERVAL=60; FAIL_THRESHOLD=2; CONNECT_TIMEOUT=1; MAX_TIME=2
    PROXY_URL="http://127.0.0.1:10808"; CHECK_URL="http://check.invalid/"
    logger() { :; }
    eval "$1"
  )
}
rm -rf "$BASE/state" "$BASE/state.lock"
wd 'for i in 1 2 3 4 5 6 7 8; do set_failcount "$i"; done' &
wd 'for i in 1 2 3 4 5 6 7 8; do set_last_link_scan done "$i" 8; done' &
wait
check "the loop's counter survives a parallel link scan" "$(sed -n 's/^FAILCOUNT=//p' "$BASE/state")" "8"
check "  and so does the scan result" "$(sed -n 's/^LAST_LINK_SCAN_ALIVE=//p' "$BASE/state")" "8"
check "  with no lock or temporary file left" "$(find "$BASE" -name 'state.*' | wc -l | tr -d ' ')" "0"

##########################################################################
group "ROTATION: skipped without WAN, paused after a failed pass"
##########################################################################
SCENARIO='
probe_proxy_url() { echo 000; }
rotate_candidates() { echo rotate >> "$BASE/rotations"; return 1; }
apply_first_working() { rotate_candidates; }
wan_reachable() { [ -f "$BASE/wan" ]; }
'
rm -f "$BASE/state" "$BASE/rotations" "$BASE/wan"
wd "$SCENARIO"'for i in 1 2 3; do check_current_proxy; done' >/dev/null 2>&1
check "no rotation while the router itself is offline" "$(wc -l < "$BASE/rotations" 2>/dev/null || echo 0)" "0"
check "  and the status names the reason" "$(sed -n 's/^LAST_STATUS=//p' "$BASE/state")" "WAN_DOWN"
: > "$BASE/wan"
wd "$SCENARIO"'for i in 1 2 3 4; do check_current_proxy; done' >/dev/null 2>&1
check "one failed pass, then a pause" "$(wc -l < "$BASE/rotations" 2>/dev/null | tr -d ' ')" "1"
check "the pause doubles and stops at ten minutes" "$(wd '
  rm -f "$STATE_FILE"
  for i in 1 2 3 4 5 6; do
    note_rotate_failure >/dev/null
    left=$(rotate_backoff_left)
    # Rounded: a second may tick over between the two calls.
    printf "%s " $(((left + 5) / 10 * 10))
  done')" "60 120 240 480 600 600 "
check "a successful check clears it" "$(wd 'reset_failcount; rotate_backoff_left')" "0"
check "a clock set back does not freeze rotation" \
  "$(wd 'state_snapshot; OVERALL_NEXT_ROTATE_TS=$(($(now_ts) + 999999)); state_write; rotate_backoff_left')" "0"

##########################################################################
group "CHECK URL: several addresses, 200 or 204"
##########################################################################
mkdir -p "$BASE/bin"
cat > "$BASE/bin/curl" <<'E2'
#!/bin/sh
# One address prints "code time"; several come as --url groups: "number exit code time".
if [ "$1" != "--parallel" ]; then
  for last; do :; done
  case "$last" in *dead*) exit 7 ;; *nocontent*) printf '204\t0.010' ;; *) printf '200\t0.010' ;; esac
  exit 0
fi
n=0
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--url" ]; then
    n=$((n + 1))
    case "$2" in
      *dead*) printf '%s\t7\t000\t0\n' "$n" ;;
      *nocontent*) printf '%s\t0\t204\t0.010\n' "$n" ;;
      *forbidden*) printf '%s\t0\t403\t0.010\n' "$n" ;;
      *) printf '%s\t0\t200\t0.010\n' "$n" ;;
    esac
  fi
  shift
done
E2
chmod +x "$BASE/bin/curl"
url_code() { wd "PATH=$BASE/bin:\$PATH; CHECK_URL='$1'; CHECK_URL_STATE='$BASE/urls'; probe_proxy_url http://127.0.0.1:1"; }
check "a single address works as before" "$(url_code 'http://ok/')" "200"
check "a single failure is still a failure" "$(url_code 'http://dead/')" "000"
check "the second address covers a dead first" "$(url_code 'http://dead/ http://nocontent/')" "204"
check "all failing reports the last code" "$(url_code 'http://dead/ http://forbidden/')" "403"
check "204 counts as success, 403 does not" \
  "$(wd 'probe_code_ok 204 && echo y; probe_code_ok 403 || echo n' | tr -d '\n')" "yn"

##########################################################################
group "ENGINE RESTART: an engine that dies is a failed restart"
##########################################################################
PROC="$BASE/proc"; mkdir -p "$PROC"
up="  0: 0100007F:2A38 00000000:0000 0A 00000000:00000000"
restart_case() { # <port open before: 0|1> <opens after: 0|1>
  : > "$PROC/tcp6"
  if [ "$1" = 1 ]; then echo "$up" > "$PROC/tcp"; else : > "$PROC/tcp"; fi
  if [ "$2" = 1 ]; then printf '#!/bin/sh\necho "%s" > %s/tcp\n' "$up" "$PROC"
  else printf '#!/bin/sh\n: > %s/tcp\n' "$PROC"; fi > "$BASE/svc"
  chmod +x "$BASE/svc"
  wd "PROC_NET=$PROC; ENGINE_START_TIMEOUT=2; SERVICE_PATH=$BASE/svc; RESTART_CMD=restart; restart_engine_service >/dev/null 2>&1; echo \$?"
}
check "port back after restart is success" "$(restart_case 1 1)" "0"
check "port gone after restart is failure" "$(restart_case 1 0)" "1"
check "a port that was never open is not judged" "$(restart_case 0 0)" "0"

##########################################################################
group "WATCHDOG LOG: bounded, newest lines kept"
##########################################################################
i=0; : > "$BASE/wd.log"
while [ "$i" -lt 400 ]; do echo "line $i ........................................" >> "$BASE/wd.log"; i=$((i + 1)); done
wd 'LOG_MAX_BYTES=4096; log_msg "newest entry"'
check "the log is cut to about half the limit" "$([ "$(wc -c < "$BASE/wd.log")" -lt 2200 ] && echo yes)" "yes"
check "  the last old line is still there" "$(grep -c '^line 399 ' "$BASE/wd.log")" "1"
check "  followed by the new one" "$(tail -n 1 "$BASE/wd.log" | grep -c 'newest entry')" "1"
printf '%s\n' 'skipping link: VLESS transport mkcp is not supported by sing-box' 'no supported proxy links found' > "$BASE/converter.err"
wd ': > "$LOG_FILE"; converter_log "$BASE/converter.err"; converter_log "$BASE/none"'
check "the words of a converter are logged in Russian" "$(tr '\n' '|' < "$BASE/wd.log")" \
  "ссылка пропущена: VLESS с транспортом mkcp не поддерживается в sing-box|поддерживаемых ссылок нет|"

##########################################################################
group "GEO DOWNLOAD: a bad file never replaces a good one"
##########################################################################
cat > "$BASE/bin/curl" <<'E2'
#!/bin/sh
while [ "$#" -gt 1 ]; do [ "$1" = "-o" ] && out="$2"; shift; done
src="$SRV/${1##*/}"
[ -f "$src" ] || exit 22
cat "$src" > "$out"
E2
SRV="$BASE/srv"; export SRV; mkdir -p "$SRV" "$BASE/geo"
geo() { PATH="$BASE/bin:$PATH" "$GEO_FETCH" "http://geo.invalid/$1" "$BASE/geo/geo.dat" >"$BASE/geo.log" 2>&1; echo $?; }
if [ -x "$GEO_FETCH" ]; then
  head -c 4096 /dev/urandom > "$SRV/good.dat"
  head -c 4096 /dev/urandom > "$SRV/summed.dat"
  (cd "$SRV" && sha256sum summed.dat > summed.dat.sha256sum)
  head -c 4096 /dev/urandom > "$SRV/bad.dat"
  echo "$(printf '%064d' 0)  bad.dat" > "$SRV/bad.dat.sha256sum"
  head -c 4096 /dev/urandom > "$SRV/page.dat"
  echo "<html>not found</html>" > "$SRV/page.dat.sha256sum"
  echo tiny > "$SRV/tiny.dat"
  check "a file without a published digest is accepted" "$(geo good.dat)" "0"
  check "a matching digest is accepted" "$(geo summed.dat)" "0"
  check "a mismatch is refused" "$(geo bad.dat)" "1"
  check "  a truncated file too" "$(geo tiny.dat)" "1"
  check "  and a missing one" "$(geo missing.dat)" "1"
  check "  while the previous file stays" "$(cmp -s "$SRV/summed.dat" "$BASE/geo/geo.dat"; echo $?)" "0"
  check "an HTML page is not taken for a digest" "$(geo page.dat)" "0"
  check "no temporary files are left" "$(ls "$BASE/geo")" "geo.dat"
else
  skipped=$((skipped + 1)); printf '  SKIP geo-fetch is not installed\n'
fi

##########################################################################
group "TPROXY REFRESH: re-applies only what is already on"
##########################################################################
eval "$(awk '/^refresh\(\)\{/,/^}/' "$BIN/tproxy-manager.sh")"
PENDING_FILE="$BASE/pending"; LAN_SIG_FILE="$BASE/lan"; PORT_MODE_DEFAULT=bypass
log() { :; }
start() { printf 'start %s' "$1"; }
has_prerouting_chain() { [ "$ACTIVE" = 1 ]; }
validate_ifaces() { [ "$IFACES" = 1 ]; }
lan_signature() { echo "$SIG"; }
ACTIVE=0 IFACES=1 SIG=new
check "interception that is off stays off" "$(refresh)" ""
ACTIVE=1; echo "same only" > "$LAN_SIG_FILE"; SIG=same
check "nothing happens while addresses are the same" "$(refresh)" ""
SIG=new
check "a new prefix re-applies in the running mode" "$(refresh)" "start only"
IFACES=0
check "a vanished interface keeps the current rules" "$(refresh)" ""
ACTIVE=0; echo bypass > "$PENDING_FILE"
check "a postponed start keeps waiting" "$(refresh)" ""
IFACES=1
check "  and runs once the interface is there" "$(refresh)" "start bypass"

rm -rf "$BASE"
printf '\n%d passed, %d failed, %d skipped\n' "$pass" "$fail" "$skipped"
[ "$fail" -eq 0 ]
