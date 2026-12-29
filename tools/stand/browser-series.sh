#!/usr/bin/env bash
# browser-series.sh <tag> <base.qcow2> <candidate.qcow2> <MiB> <out.jsonl>
# What a user waits for, in a real browser outside the guest: three series in turn, LINKS links (500).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; s="$HERE/stand.sh"
tag="$1"; mem="$4"; out="$(readlink -f "$(dirname "$5")")/$(basename "$5")"
declare -A img=([base]="$2" [cand]="$3")
trap 'for r in base cand; do "$s" down "w$tag$r" >/dev/null 2>&1 || true; done' EXIT
for r in base cand; do
  "$s" down "w$tag$r" >/dev/null 2>&1 || true
  "$s" up "w$tag$r" "${img[$r]}" "$mem" 1
  "$s" wand "w$tag$r" /engines/xray run -c /stand/proxy-exit.json
  "$s" put "w$tag$r" "$HERE/seed.lua" /tmp/seed.lua
  "$s" ssh "w$tag$r" "lua /tmp/seed.lua ${LINKS:-500} >/dev/null; rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache"
done
touch "$out"
for i in 1 2 3 changes; do
  order=(base cand); [ "$i" = 2 ] && order=(cand base)
  for r in "${order[@]}"; do
    docker run --rm --init --network "container:tpm-stand-lan-w$tag$r" -v "$HERE/ui:/ui:ro" -v "$out:/out.jsonl" \
      -e PYTHONDONTWRITEBYTECODE=1 -e LABEL="$r" -e SERIES="$i" -e N="${N:-30}" -e OUT=/out.jsonl -e GUEST="$tag/$mem" -e LINKS="${LINKS:-500}" \
      "${BROWSER_IMAGE:?image with playwright}" python3 /ui/timing.py >/dev/null
  done
done
echo done
