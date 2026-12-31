# shellcheck shell=sh
#
# A router for the Watchdog suites: the installed Watchdog runs as it is, with its own UCI,
# locks and files, and only what leaves the router is replaced. The Watchdog looks for
# programs in /usr/sbin first, so the replacements live there and nothing is overwritten.
#
#   curl   answers by the server of the link that is asked: the working outbound for
#          PROXY_URL, the link of the test instance for the ports of checks. The answers are
#          lines of $FAKE/<server>, one per request, "<code> <seconds>" for every address,
#          separated by commas; the last line repeats. $FAKE/<server>.live is what the same
#          server says through the working proxy, when that differs.
#   ping   and requests past the proxy: $FAKE/wan says up or down, $FAKE/slow-ping how many
#          seconds a ping takes, $FAKE/slow-direct a request, $FAKE/one-ping what else the
#          next ping does
#   sleep  takes no time; the pause between two checks is a "tick" and moves $FAKE/uptime,
#          it is told from the others by its length, more than 30 or what $FAKE/short says
#   xray   accepts everything
#
# Every request is a line of $CALLS. Needs a disposable system (TPM_DISPOSABLE=1).

: "${BASE:?set BASE before sourcing this file}"
FAKE="$BASE/fake"; CALLS="$BASE/calls"; export FAKE CALLS
WATCHDOG=/usr/bin/tproxy-manager-watchdog.sh
FAKE_PROGRAMS="curl ping sleep xray"
TICK=61

fake_start() {
  for name in $FAKE_PROGRAMS; do
    [ ! -e "/usr/sbin/$name" ] || { echo "SKIP: /usr/sbin/$name exists"; exit 0; }
  done
  rm -rf "${BASE:?}"; mkdir -p "$FAKE"; : > "$CALLS"
  echo up > "$FAKE/wan"; echo 1000 > "$FAKE/uptime"
  trap fake_stop EXIT
  cat > /usr/sbin/curl <<'P'
#!/bin/sh
proxy=""; direct=""; urls=""; many=""; url=""; prev=""
for arg in "$@"; do
  case "$prev" in
    --proxy) proxy="$arg" ;;
    --noproxy) direct=1 ;;
    --url) url="$arg" ;;
  esac
  case "$arg" in
    --parallel) many=1 ;;
    http://*|https://*) [ -n "$url" ] || url="$arg" ;;
  esac
  prev="$arg"
  [ "$arg" = --next ] || continue
  urls="$urls $url"; url=""
done
urls="$urls $url"
if [ -n "$direct" ]; then echo "direct $url" >> "$CALLS"; [ ! -f "$FAKE/slow-direct" ] || /bin/sleep "$(cat "$FAKE/slow-direct")"; [ "$(cat "$FAKE/wan")" = up ]; exit; fi
port="${proxy##*:}"; server=""; live=""
if [ "$port" = 10808 ]; then
  server="$(grep -o '[a-z0-9]*\.test' /etc/xray/04_outbounds.json 2>/dev/null | head -n 1)"; live=1
else
  hash="$(cat /tmp/tproxy-manager-watchdog-batch.*/run-*/probe-map.tsv 2>/dev/null | awk -v p="$port" '$2 == p { print $1; exit }')"
  [ -z "$hash" ] || server="$(awk -v h="$hash" '$1 == h { print $2 }' "$FAKE/names")"
  # A single check: the instance whose config names this port.
  [ -n "$server" ] || server="$(for config in $(grep -l "[^0-9]$port[^0-9]" /tmp/tproxy-manager-watchdog-test.*/test-config.json 2>/dev/null); do
    grep -o '[a-z0-9]*\.test' "${config%/*}/one-link.txt" 2>/dev/null | head -n 1; done | head -n 1)"
fi
echo "${live:+live }${server:-none} $(echo $urls | wc -w)" >> "$CALLS"
file="$FAKE/$server"
[ -z "$live" ] || [ ! -f "$file.live" ] || file="$file.live"
[ -f "$file" ] || exit 7
n=$(($(cat "$file.n" 2>/dev/null || echo 0) + 1)); echo "$n" > "$file.n"
answer="$(sed -n "${n}p" "$file")"; [ -n "$answer" ] || answer="$(tail -n 1 "$file")"
[ ! -f "$FAKE/slow" ] || /bin/sleep "$(cat "$FAKE/slow")"
i=0; rc=0
for url in $urls; do
  i=$((i + 1))
  one="$(echo "$answer" | cut -d, -f"$i")"; [ -n "$one" ] || one="$(echo "$answer" | cut -d, -f1)"
  code="${one%% *}"; seconds="${one#* }"; exit_code=0
  [ "$code" != 000 ] || { exit_code=28; rc=28; }
  if [ -n "$many" ]; then printf '%s\t%s\t%s\t%s\n' "$i" "$exit_code" "$code" "$seconds"
  else printf '%s\t%s' "$code" "$seconds"; fi
done
[ -n "$many" ] || exit "$rc"
exit 0
P
  cat > /usr/sbin/ping <<'P'
#!/bin/sh
echo ping >> "$CALLS"
[ ! -f "$FAKE/slow-ping" ] || /bin/sleep "$(cat "$FAKE/slow-ping")"
[ ! -f "$FAKE/one-ping" ] || { mv "$FAKE/one-ping" "$FAKE/this-ping"; . "$FAKE/this-ping"; }
[ "$(cat "$FAKE/wan")" = up ]
P
  cat > /usr/sbin/sleep <<'P'
#!/bin/sh
# Pauses are named by their length: the one between two checks ends a tick.
[ "$1" -gt "$(cat "$FAKE/short" 2>/dev/null || echo 30)" ] 2>/dev/null || exec /bin/sleep 0.0"${1%%.*}"
echo tick >> "$CALLS"
echo $(($(cat "$FAKE/uptime") + $1)) > "$FAKE/uptime.new"; mv "$FAKE/uptime.new" "$FAKE/uptime"
[ ! -f "$FAKE/each-tick" ] || . "$FAKE/each-tick"
left=$(($(cat "$FAKE/ticks" 2>/dev/null || echo 1) - 1)); echo "$left" > "$FAKE/ticks"
# The shell runs its trap as soon as this program ends.
[ "$left" -gt 0 ] || kill -TERM "$PPID"
P
  cat > /usr/sbin/xray <<'P'
#!/bin/sh
case "$1" in version) echo "Xray 26.6.1 (stand)" ;; -test) [ ! -f "$FAKE/bad-config" ] ;; -c) exec /bin/sleep 100 ;; *) exit 1 ;; esac
P
  cat > "$BASE/service" <<'P'
#!/bin/sh
echo "service $1 $(grep -o '[a-z0-9]*\.test' /etc/xray/04_outbounds.json | head -n 1)" >> "$CALLS"
P
  # The change of a server in the running engine: the file is all there is of it here.
  # $FAKE/hot says otherwise: "refuse" (no API), "back" (refuses the second time),
  # "undone" and "broken": the engine took it and the file could not be written, and the
  # engine got the old server again, or did not and refuses from then on.
  cat > "$BASE/hot-switch" <<'P'
#!/bin/sh
[ "$1" = apply ] || exit 0
mode="$(cat "$FAKE/hot" 2>/dev/null)"
[ "$mode" != refuse ] || { echo "hot refused" >> "$CALLS"; exit 1; }
[ "$mode" != undone ] || { echo "hot undone" >> "$CALLS"; exit 3; }
[ "$mode" != broken ] || { echo refuse > "$FAKE/hot"; echo "hot broken" >> "$CALLS"; exit 4; }
[ "$mode" != back ] || echo refuse > "$FAKE/hot"
cp "$4" "$3" || exit 1
echo "hot $(grep -o '[a-z0-9]*\.test' "$3" | head -n 1)" >> "$CALLS"
P
  for name in $FAKE_PROGRAMS; do chmod +x "/usr/sbin/$name"; done; chmod +x "$BASE/service" "$BASE/hot-switch"
  cp /etc/config/tproxy-manager "$BASE/uci.before"
  [ ! -f /etc/tproxy-manager/watchdog.links ] || cp /etc/tproxy-manager/watchdog.links "$BASE/links.before"
  [ ! -d /etc/xray ] || cp -a /etc/xray "$BASE/xray.before"
  mkdir -p /etc/xray
  TPM_UPTIME_FILE="$FAKE/uptime"; export TPM_UPTIME_FILE
  fake_uci proxy_engine=xray watchdog_check_url=http://check.test/204 watchdog_proxy_url=socks5h://127.0.0.1:10808 \
    watchdog_interval="$TICK" watchdog_fail_threshold=3 watchdog_country_check=0 watchdog_hot_switch=0 watchdog_dpi_enabled=0 \
    watchdog_service_path="$BASE/service" "xray_profile_test_command=/usr/sbin/xray -c {config}" "watchdog_test_command=/usr/sbin/xray -c {config}"
}

fake_stop() {
  for name in $FAKE_PROGRAMS; do rm -f "/usr/sbin/${name:?}"; done
  [ ! -f "$BASE/uci.before" ] || cp "$BASE/uci.before" /etc/config/tproxy-manager
  if [ -f "$BASE/links.before" ]; then cp "$BASE/links.before" /etc/tproxy-manager/watchdog.links
  else rm -f /etc/tproxy-manager/watchdog.links; fi
  # Only the outbounds are written here; the directory goes when it was not there before.
  rm -f /etc/xray/04_outbounds.json
  if [ -d "$BASE/xray.before" ]; then cp -a "$BASE/xray.before/." /etc/xray/; else rmdir /etc/xray 2>/dev/null; fi
  fake_forget
  rm -rf "${BASE:?}"
}

fake_uci() { # <option=value>...; an empty value removes the option
  for pair in "$@"; do
    if [ -n "${pair#*=}" ]; then uci -q set "tproxy-manager.main.$pair"
    else uci -q delete "tproxy-manager.main.${pair%%=*}"; fi
  done
  uci commit tproxy-manager
}

# What the Watchdog keeps between two commands.
fake_forget() {
  rm -rf /tmp/tproxy-manager-watchdog* /tmp/tproxy-manager-xray.* /tmp/tproxy-manager-active-link
  rm -rf /var/run/tproxy-manager.quality
  rm -f /etc/tproxy-manager/watchdog.countries
}

fake_link() { echo "trojan://password@$1.test:443?security=tls&sni=$1.test#Server%20$1"; }
fake_hash() { fake_link "$1" | tr -d '\n' | md5sum | cut -d' ' -f1; }

# The list, the first of them at work, and an answer of 100 ms for each.
fake_links() { # <name>...
  fake_forget; rm -f "${FAKE:?}"/*.test* "${FAKE:?}/names"; : > /etc/tproxy-manager/watchdog.links
  for name in "$@"; do
    fake_link "$name" >> /etc/tproxy-manager/watchdog.links
    echo "$(fake_hash "$name") $name.test" >> "$FAKE/names"
    fake_answers "$name" "200 0.100"
  done
  "$WATCHDOG" apply-link "$(fake_hash "$1")" > "$BASE/out" 2>&1
  : > "$CALLS"; rm -f "${FAKE:?}"/*.n
}

fake_answers() { # <name>[.live] <line>...
  answers_file="$FAKE/${1%%.*}.test"; case "$1" in *.live) answers_file="$answers_file.live" ;; esac
  shift; rm -f "${answers_file:?}.n"; printf '%s\n' "$@" > "$answers_file"
}

fake_ticks() { # <count>: that many scheduled checks of the service
  echo "$1" > "$FAKE/ticks"; "$WATCHDOG" run > "$BASE/out" 2>&1
}

fake_active() { grep -o '[a-z0-9]*\.test' /etc/xray/04_outbounds.json 2>/dev/null | head -n 1 | cut -d. -f1; }
fake_state() { sed -n "s/^$1=//p" /tmp/tproxy-manager-watchdog.state 2>/dev/null; }
# The calls since the last question, in one line.
fake_calls() { tr '\n' ';' < "$CALLS"; : > "$CALLS"; }
