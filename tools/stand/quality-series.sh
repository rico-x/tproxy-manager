#!/usr/bin/env bash
# quality-series.sh <tag> <base.qcow2> <candidate.qcow2> <links> <out.jsonl>
# What the history of the Watchdog costs, 1 vCPU and 256 MiB. Four guests side by side, asked
# in turn, three series of 30:
#   base      the version before
#   old       the candidate with the settings of that version
#   stable    the mode "the most stable" with a full window of checks for every link, allowed
#             to leave a server and to return to a preferred one, so it looks at the whole list
#   adaptive  the same with extra checks of the reserve
# The Watchdog runs in all of them. Then two series of 16 changes in a browser (press.py)
# with BROWSER_IMAGE, and three checks of all links with a list that answers.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; s="$HERE/stand.sh"
tag="$1"; links="$4"; out="$(readlink -f "$(dirname "$5")")/$(basename "$5")"; touch "$out"
all=(base old stable adaptive)
name() { echo "k$tag-$links-${1:0:3}"; }
trap 'for r in "${all[@]}"; do "$s" down "$(name $r)" >/dev/null 2>&1 || true; done' EXIT
WD=/usr/bin/tproxy-manager-watchdog.sh; Q=/usr/libexec/tproxy-manager/watchdog-quality
settings() { # <kind>
  local kv="uci set tproxy-manager.main.watchdog"
  echo "${kv}_check_url=http://check.example:8070/204; ${kv}_interval=30; ${kv}_background_check_enabled=0; ${kv}_connect_timeout=2; ${kv}_max_time=3; ${kv}_country_check=0; ${kv}_selection_mode=fastest"
  case "$1" in stable|adaptive) echo "${kv}_selection_mode=stable; ${kv}_quality_proactive=1; ${kv}_quality_failback=1; ${kv}_quality_preferred=\$(md5sum < /tmp/first | cut -c1-32)" ;; esac
  [ "$1" != adaptive ] || echo "${kv}_quality_adaptive=1"
  echo "uci commit tproxy-manager"
}
start() { # <kind>
  local g; g="$(name "$1")"
  "$s" down "$g" >/dev/null 2>&1 || true
  if [ "$1" = base ]; then "$s" up "$g" "$img_base" 256 1; else "$s" up "$g" "$img_cand" 256 1; fi
  "$s" wand "$g" /engines/xray run -c /stand/proxy-exit.json
  for f in seed commands quality-fill; do "$s" put "$g" "$HERE/$f.lua" "/tmp/$f.lua"; done
  "$s" ssh "$g" "lua /tmp/seed.lua $links >/dev/null; lua /usr/bin/tproxy-manager-subscriptions.lua sync-links >/dev/null; uci set firewall.@defaults[0].syn_flood=0; uci commit firewall; fw4 -q reload
    sed -n '1s/[[:space:]]*\$//p' /etc/tproxy-manager/watchdog.links | tr -d '\n' > /tmp/first; $(settings "$1")"
  case "$1" in stable|adaptive) "$s" ssh "$g" "lua /tmp/quality-fill.lua; du -k /var/run/tproxy-manager.quality | cut -f1" ;; esac
  "$s" ssh "$g" "/etc/init.d/tproxy-manager-watchdog restart; rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache"
}
img_base="$2" img_cand="$3"
for r in "${all[@]}"; do start "$r"; done
L=/cgi-bin/luci/admin/network
for i in 1 2 3; do
  case "$i" in 1) order=(base old stable adaptive) ;; 2) order=(adaptive stable old base) ;; 3) order=(old base adaptive stable) ;; esac
  for r in "${order[@]}"; do
    g="$(name "$r")"; t="guest=$tag,links=$links,series=$i"
    u=(--url "watchdog=?tab=watchdog" --url "tproxy=?tab=tproxy" --url "status=$L/tproxy_manager_scan" --url "table=$L/tproxy_manager_links?wl_page=1" --url "table by country=$L/tproxy_manager_links?wl_sort=country")
    c=("status command=$WD status" "one check=$WD once")
    case "$r" in stable|adaptive)
      u+=(--url "table by rating=$L/tproxy_manager_links?wl_sort=quality" --url "details=$L/tproxy_manager_quality?hash=$("$s" ssh "$g" "md5sum < /tmp/first | cut -c1-32")")
      c+=("decision=$Q tick \"\$(printf '200\\t60\\tok\\t1/1')\" '' ''" "order of a rotation=cut -d' ' -f1 /var/run/tproxy-manager.quality/history | sed 's/\$/\\tx/' | $Q order" "reading=$Q explain") ;; esac
    "$s" inlan "$g" python3 -B "$HERE/bench.py" "$r" "$out" --quiet --n 30 --tags "$t" "${u[@]}"
    printf 'lua /tmp/commands.lua %q %q 30 /tmp/rows' "$r" "$t" > "/tmp/$g.cmd"; printf ' %q' "${c[@]}" >> "/tmp/$g.cmd"
    "$s" put "$g" "/tmp/$g.cmd" /tmp/cmd.sh; rm -f "/tmp/$g.cmd"
    "$s" ssh "$g" "sh /tmp/cmd.sh; cat /tmp/rows; rm -f /tmp/rows" >> "$out"
  done
done
for r in "${all[@]}"; do
  "$s" inlan "$(name "$r")" python3 -B "$HERE/bench.py" "$r" "$out" --quiet --rss --n 5 --tags "guest=$tag,links=$links,series=rss" --url "watchdog=?tab=watchdog"
done
if [ -n "${BROWSER_IMAGE:-}" ]; then
  for i in 1 2; do for r in "${all[@]}"; do
    docker run --rm --init --network "container:tpm-stand-lan-$(name "$r")" -v "$HERE/ui:/ui:ro" -v "$out:/out.jsonl" -e PYTHONDONTWRITEBYTECODE=1 \
      -e LABEL="$r" -e SERIES="$i" -e OUT=/out.jsonl -e GUEST="$tag" -e LINKS="$links" "$BROWSER_IMAGE" timeout 280 python3 /ui/press.py >/dev/null || echo "browser $r $i: failed" >&2
  done; done
fi
# A list that answers: the same server under many names. The guests do not wait for each other.
for r in "${all[@]}"; do
  "$s" ssh "$(name "$r")" "/etc/init.d/tproxy-manager-watchdog stop; awk -v n=$links 'BEGIN { for (i = 1; i <= n; i++) print \"ss://YWVzLTI1Ni1nY206c3RhbmQtcGFzc3dvcmQ=@203.0.113.50:8443#Same%20\" i }' > /etc/tproxy-manager/watchdog.links
    lua /tmp/commands.lua $r guest=$tag,links=$links,series=all 3 /tmp/rows 'check of all links=$WD check-all'; cat /tmp/rows; rm -f /tmp/rows" > "$out.$r" &
done; wait
for r in "${all[@]}"; do cat "$out.$r" >> "$out"; rm -f "$out.$r"; done
echo done
