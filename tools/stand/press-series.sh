#!/usr/bin/env bash
# press-series.sh <tag> <base.qcow2> <candidate.qcow2> <links> <out.jsonl>
# Adding and moving a link in the mode "the most stable", the operation apart from the page after
# it (ui/press_parts.py): two guests side by side, 1 vCPU and 256 MiB, asked in turn, three series
# of N presses (100). Needs BROWSER_IMAGE; the Watchdog runs, resource routing was never set up.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; s="$HERE/stand.sh"; tag="$1" links="$4"
out="$(readlink -f "$(dirname "$5")")/$(basename "$5")"; touch "$out"; declare -A img=([base]="$2" [new]="$3")
name() { echo "pp$tag-$links-$1"; }
trap 'for r in base new; do "$s" down "$(name $r)" >/dev/null 2>&1 || true; done' EXIT
for r in base new; do
  g="$(name $r)"; "$s" up "$g" "${img[$r]}" 256 1 >/dev/null; "$s" wand "$g" /engines/xray run -c /stand/proxy-exit.json
  for f in seed quality-fill; do "$s" put "$g" "$HERE/$f.lua" "/tmp/$f.lua"; done; kv="uci set tproxy-manager.main.watchdog"
  "$s" ssh "$g" "lua /tmp/seed.lua $links >/dev/null; lua /usr/bin/tproxy-manager-subscriptions.lua sync-links >/dev/null; uci set firewall.@defaults[0].syn_flood=0; uci commit firewall; fw4 -q reload
    ${kv}_check_url=http://check.example:8070/204; ${kv}_interval=30; ${kv}_background_check_enabled=0; ${kv}_connect_timeout=2; ${kv}_max_time=3; ${kv}_country_check=0
    ${kv}_selection_mode=stable; ${kv}_quality_proactive=1; ${kv}_quality_failback=1; uci commit tproxy-manager; lua /tmp/quality-fill.lua
    /etc/init.d/tproxy-manager-watchdog restart; rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache"
done
for i in 1 2 3; do
  order=(base new); [ $i != 2 ] || order=(new base)
  for r in "${order[@]}"; do
    docker run --rm --init --network "container:tpm-stand-lan-$(name $r)" -v "$HERE/ui:/ui:ro" -v "$out:/out.jsonl" -e PYTHONDONTWRITEBYTECODE=1 -e N="${N:-100}" \
      -e LABEL="$r" -e SERIES="$i" -e OUT=/out.jsonl -e GUEST="$tag" -e LINKS="$links" "${BROWSER_IMAGE:?image with playwright}" timeout 1200 python3 /ui/press_parts.py
  done
done
