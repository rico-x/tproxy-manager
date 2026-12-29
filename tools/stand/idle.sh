#!/usr/bin/env bash
# idle.sh <image> <label> <out.jsonl> [seconds]: a guest with 500 links left alone.
# What it does by itself without and with an open page, and what 100 openings leave behind.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; s="$HERE/stand.sh"; img="$1"; label="$2"; out="$3"; sec="${4:-300}"; g="idle-$label"
touch "$out" # the measurement in the client's container runs as root
trap '"$s" down "$g" >/dev/null 2>&1 || true' EXIT
"$s" down "$g" >/dev/null 2>&1 || true
"$s" up "$g" "$img" 256 1; "$s" wand "$g" /engines/xray run -c /stand/proxy-exit.json
"$s" put "$g" "$HERE/seed.lua" /tmp/seed.lua; "$s" ssh "$g" "lua /tmp/seed.lua 500 >/dev/null; rm -f /tmp/seed.lua"
state() { "$s" ssh "$g" "awk '/^cpu /{print \"cpu_ticks\",\$2+\$3+\$4+\$6+\$7+\$8} /^processes/{print \"forks\",\$2}' /proc/stat; awk '\$3==\"vda\"{print \"sectors\",\$10}' /proc/diskstats; echo tmp \$(find /tmp /var/run -type f | wc -l); echo procs \$(ls -d /proc/[0-9]* | wc -l); awk '/MemAvailable/{print \"available_kib\",\$2}' /proc/meminfo; for p in \$(pidof uhttpd); do awk '/VmRSS/{print \"uhttpd_rss_kib\",\$2}' /proc/\$p/status; done | head -1"; }
diff2() { paste -d' ' <(echo "$1") <(echo "$2") | awk '{printf "%s\"%s\": [%s, %s]", (NR>1 ? ", " : ""), $1, $2, $4}'; }
sleep 20; a="$(state)"; sleep "$sec"; b="$(state)"
ui="$(docker run --rm --init --network "container:tpm-stand-lan-$g" -v "$HERE/ui:/ui:ro" -e PYTHONDONTWRITEBYTECODE=1 -e LABEL="$label" -e SECONDS="$((sec / 5))" "${BROWSER_IMAGE:?image with playwright}" python3 /ui/idle.py)"
sleep 5; c="$(state)"
"$s" inlan "$g" python3 -B "$HERE/load.py" "$label" "$out"
echo "{\"label\": \"$label\", \"idle_seconds\": $sec, \"alone\": {$(diff2 "$a" "$b")}, \"with_page\": {$(diff2 "$b" "$c")}, \"browser\": $ui}" | tee -a "$out"
