#!/usr/bin/env bash
# commands-series.sh <tag> <base.qcow2> <candidate.qcow2> <MiB> <out.jsonl>
# Commands on the router (1 vCPU): synchronisation and update of subscriptions with LINKS links
# (500), repeated start of the rules, trials of settings. Three series in turn, 30 runs each.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; s="$HERE/stand.sh"
tag="$1"; mem="$4"; out="$5"; n="${LINKS:-500}"
declare -A img=([base]="$2" [cand]="$3")
trap 'for r in base cand; do "$s" down "c$tag$r" >/dev/null 2>&1 || true; done' EXIT
C="lua /usr/bin/tproxy-manager-subscriptions.lua"; W=http://198.51.100.1:8090
for r in base cand; do
  "$s" down "c$tag$r" >/dev/null 2>&1 || true
  "$s" up "c$tag$r" "${img[$r]}" "$mem" 1
  "$s" wand "c$tag$r" /engines/xray run -c /stand/proxy-exit.json
  for f in seed commands trials; do "$s" put "c$tag$r" "$HERE/$f.lua" "/tmp/$f.lua"; done
  # A subscription of the same size as the list; its other half changes with every update.
  "$s" ssh "c$tag$r" "lua /tmp/seed.lua $n >/dev/null; for b in a b; do awk -v n=$n -v b=\$b 'BEGIN { for (i = 1; i <= n; i++) print \"trojan://\" (i % 2 ? \"same\" : b) i \"@198.19.\" int(i / 250) \".\" i % 250 + 1 \":443?sni=s.test#Sub%20\" i }' | curl -fsS -X PUT --data-binary @- $W/\$b; done
    lua -e 'local j = require \"luci.jsonc\"; local p = \"/etc/tproxy-manager/watchdog-subscriptions.json\"; local d = j.parse(io.open(p):read(\"*a\")); for i, u in ipairs({ \"a\", \"turn/a/b\" }) do d.subscriptions[#d.subscriptions + 1] = { id = 10 + i, name = u, type = \"happ\", url = \"$W/\" .. u, enabled = true, timeout = 30, refresh_interval = 86400, headers = {} } end; io.open(p, \"w\"):write(j.stringify(d))'"
done
for i in 1 2 3; do
  order=(base cand); [ "$i" = 2 ] && order=(cand base)
  for r in "${order[@]}"; do
    t="guest=$tag,mib=$mem,links=$n,series=$i"
    "$s" ssh "c$tag$r" "lua /tmp/commands.lua $r $t 30 /tmp/rows 'sync-links=$C sync-links' 'update, same answer=$C fetch 11' 'update, another answer=$C fetch 12'
      [ $i != 3 ] || lua /tmp/commands.lua $r $t 100 /tmp/rows '100 times sync-links=$C sync-links'
      [ $n != ${TRIALS:-500} ] || { lua /tmp/commands.lua $r $t 30 /tmp/rows 'start again=/usr/bin/tproxy-manager.sh start' 'restart=/usr/bin/tproxy-manager.sh restart'; lua /tmp/trials.lua $r $t 10 /tmp/rows; }
      cat /tmp/rows; rm -f /tmp/rows" >> "$out"
  done
done
echo done
