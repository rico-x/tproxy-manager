#!/usr/bin/env bash
# series.sh <tag> <base.qcow2> <candidate.qcow2> <MiB> <out.jsonl>
# Server side of the comparison for one system and one size of memory (1 vCPU): both
# revisions run side by side in guests of their own and are asked in turn, three series.
# SETS="20 500" takes only these numbers of links, N=100 asks each page so many times (30).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; s="$HERE/stand.sh"
tag="$1"; mem="$4"; out="$5"
declare -A img=([base]="$2" [cand]="$3")
trap 'for r in base cand; do "$s" down "m$tag$r" >/dev/null 2>&1 || true; done' EXIT
for r in base cand; do
  "$s" down "m$tag$r" >/dev/null 2>&1 || true
  "$s" up "m$tag$r" "${img[$r]}" "$mem" 1
  "$s" wand "m$tag$r" /engines/xray run -c /stand/proxy-exit.json
  "$s" put "m$tag$r" "$HERE/seed.lua" /tmp/seed.lua
done
L=/cgi-bin/luci/admin/network/tproxy_manager_links
bench() { # <revision> <set> <series> <n> <name=query>...
  local r="$1" set="$2" i="$3" n="$4" u=(); shift 4
  for x in "$@"; do u+=(--url "$x"); done
  "$s" inlan "m$tag$r" python3 -B "$HERE/bench.py" "$r" "$out" --quiet --n "$n" --tags "guest=$tag,mib=$mem,set=$set,series=$i" "${u[@]}"
}
main=(tproxy=?tab=tproxy watchdog=?tab=watchdog)
for set in ${SETS:-0 20 100 500 1000 log list}; do
  for r in base cand; do
    case "$set" in
      log) "$s" ssh "m$tag$r" "lua /tmp/seed.lua 20 >/dev/null; i=0; while [ \$i -lt 1500 ]; do echo \"line \$i of a synthetic log, long enough to look like one from a router\"; i=\$((i+1)); done | logger -t stand" ;;
      list) "$s" ssh "m$tag$r" "lua /tmp/seed.lua 20 3000 >/dev/null" ;;
      *) "$s" ssh "m$tag$r" "lua /tmp/seed.lua $set >/dev/null" ;;
    esac
    "$s" ssh "m$tag$r" "rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache"
  done
  for i in 1 2 3; do
    order=(base cand); [ "$i" = 2 ] && order=(cand base)
    for r in "${order[@]}"; do
      case "$set" in
        20|500) bench "$r" "$set" "$i" "${N:-30}" "${main[@]}" engine=?tab=xray journal=?tab=journal updates=?tab=updates ;;
        log|list) bench "$r" "$set" "$i" "${N:-30}" tproxy=?tab=tproxy ;;
        *) bench "$r" "$set" "$i" "${N:-30}" "${main[@]}" ;;
      esac
    done
  done
  if [ "$set" = 500 ]; then
    for r in base cand; do
      "$s" inlan "m$tag$r" python3 -B "$HERE/bench.py" "$r" "$out" --quiet --rss --n 5 --tags "guest=$tag,mib=$mem,set=$set,series=rss" --url watchdog=?tab=watchdog --url tproxy=?tab=tproxy
    done
    bench cand "$set" 1 30 "page2=$L?wl_page=2" "sort=$L?wl_sort=country" "last=$L?wl_page=10" "editor=$L?editor=1" "log=/cgi-bin/luci/admin/network/tproxy_manager_syslog"
  fi
done
echo done
