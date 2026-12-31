#!/usr/bin/env bash
# quality-idle.sh <tag> <base.qcow2> <candidate.qcow2> <seconds> <out.jsonl>
# Guests with LINKS links (1000) left alone with a running Watchdog: the version before, the
# candidate with the settings of that version, "the most stable" with a full history, and the
# same with extra checks. One JSON line each: processor, processes, sectors and files written
# to the flash, the RAM disk, memory, extra checks of the reserve and the last decision.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; s="$HERE/stand.sh"; tag="$1"; sec="$4"; out="$5"; n="${LINKS:-1000}"
all=(base old stable adaptive); name() { echo "i$tag-${1:0:3}"; }
trap 'for r in "${all[@]}"; do "$s" down "$(name $r)" >/dev/null 2>&1 || true; done' EXIT
state() { "$s" ssh "$1" "awk '/^cpu /{print \"cpu_ms\",(\$2+\$3+\$4+\$6+\$7+\$8)*10} /^processes/{print \"forks\",\$2}' /proc/stat; awk '\$3==\"vda\"{print \"sectors\",\$10}' /proc/diskstats
  echo ram_disk_kib \$(du -sk /tmp | cut -f1); echo files \$(find /tmp /var/run -type f | wc -l); echo procs \$(for p in /proc/[0-9]*/cmdline; do ! grep -q . \$p 2>/dev/null || echo; done | wc -l)
  awk '/MemAvailable/{print \"available_kib\",\$2}' /proc/meminfo; echo descriptors \$(ls /proc/\$(pgrep -of 'watchdog.sh ru[n]')/fd | wc -l)
  echo extra_checks \$(grep -c 'команда запуска проверочного ядра' /tmp/tproxy-manager-watchdog.log)
  echo watchdog_rss_kib \$(awk '/VmRSS/{print \$2}' /proc/\$(pgrep -of 'watchdog.sh ru[n]')/status); echo history_kib \$(du -sk /var/run/tproxy-manager.quality 2>/dev/null | cut -f1 | grep . || echo 0)"; }
for r in "${all[@]}"; do (
  g="$(name "$r")"; img="$3"; [ "$r" != base ] || img="$2"
  "$s" down "$g" >/dev/null 2>&1 || true; "$s" up "$g" "$img" 256 1; "$s" wand "$g" /engines/xray run -c /stand/proxy-exit.json
  for f in seed quality-fill; do "$s" put "$g" "$HERE/$f.lua" "/tmp/$f.lua"; done
  kv="uci set tproxy-manager.main.watchdog"
  "$s" ssh "$g" "lua /tmp/seed.lua $n >/dev/null; lua /usr/bin/tproxy-manager-subscriptions.lua sync-links >/dev/null; uci set firewall.@defaults[0].syn_flood=0; uci commit firewall; fw4 -q reload
    ${kv}_check_url=http://check.example:8070/204; ${kv}_interval=30; ${kv}_background_check_enabled=0; ${kv}_connect_timeout=2; ${kv}_max_time=3; ${kv}_country_check=0; ${kv}_selection_mode=fastest
    case $r in stable|adaptive) ${kv}_selection_mode=stable; ${kv}_quality_proactive=1; ${kv}_quality_failback=1 ;; esac; [ $r != adaptive ] || ${kv}_quality_adaptive=1; uci commit tproxy-manager
    case $r in stable|adaptive) lua /tmp/quality-fill.lua >/dev/null ;; esac; rm -f /tmp/seed.lua /tmp/quality-fill.lua; /etc/init.d/tproxy-manager-watchdog restart; sync"
  sleep 60; "$s" ssh "$g" "sync; touch /tmp/mark"; a="$(state "$g")"; sleep "$sec"; "$s" ssh "$g" sync; b="$(state "$g")"
  why="$("$s" ssh "$g" "/usr/bin/tproxy-manager-watchdog.sh status | sed -n 's/^QUALITY_REASON=//p'")"
  wrote="$("$s" ssh "$g" "find /overlay/upper -type f -newer /tmp/mark" | tr '\n' ' ')"
  echo "{\"label\": \"$r\", \"guest\": \"$tag\", \"links\": $n, \"seconds\": $sec, \"reason\": \"$why\", \"written files\": \"$wrote\", $(paste -d' ' <(echo "$a") <(echo "$b") | awk '{printf "%s\"%s\": [%s, %s]", (NR>1 ? ", " : ""), $1, $2, $4}')}" >> "$out"
) & done; wait
grep "\"seconds\": $sec" "$out" | tail -n 4
