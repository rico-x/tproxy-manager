#!/usr/bin/env bash
# resource-matrix.sh <images> <old packages> <new packages> <out> [group...]
# Resource routing on both systems, every group in a fresh guest of its own, side by side.
#   <images>        base-24.qcow2, base-25.qcow2: resource-golden.sh, then make-image.sh with the old package
#   <old packages>, <new packages>   one .ipk and one .apk each
#   <out>           a new directory: a log and a table per guest, all.csv
# JOBS=20 guests at a time, 512 MiB each. SOAK=60 minutes of load are the groups "soak" and, with answers
# of the DNS, "load"; they run only by name.
# Guests are named PREFIX (r), the group and the system; a name somebody else uses ends the run.
# The result is good only when every group of both systems has the checks resource-matrix.ids
# names and none of them failed; otherwise the status is 1. RECORD=1 writes that list anew.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; s="$HERE/stand.sh"; export STAND_INTERNET=resource_net.py STAND_CACHE=writeback
images="$1"; old="$2"; new="$3"; out="$4"; shift 4; P="${PREFIX:-r}"
[ ! -e "$out/all.csv" ] || { echo "$out already has a run" >&2; exit 2; }; mkdir -p "$out"
declare -A cases=([ways]=SETUP,GEO,R02,DOWN,R05,R07,R09,R11,R12 [names]=R08,N1P,N1O,N2P,N2O [zones]=N3P,N3O,N4P,N4O,N5P,N5O [life]=N6P,N6O,N7P,N7O,N8P,N8O,N9O [trial]=R13,R13+,R14,R13b [count]=R15,R19,R32 [beside]=R10,R21,R18
  [accident]=R24 [mihomo]=ENGM [singbox]=ENGS [watchdog]=R24W [stable]=R24S [saving]=R30 [return]=R22 [restore]=F11 [off]=F12 [lost]=F14 [swap]=F21 [udp]=F25 [speed]=PERF [rest]=IDLE [small]=LOW [package]=PKG [packagem]=PKGM [packages]=PKGS [soak]=SOAK [load]=SOAKN [page]=UI)
groups=("$@"); [ $# -gt 0 ] || groups=(ways names zones life trial count beside accident mihomo singbox watchdog stable saving return restore off lost swap udp speed rest small package packagem packages page)
# Whether a guest runs exactly the files of a package, by their sums. Says the version and how many were compared.
genuine() { # <guest> <package>
  local d; d="$(mktemp -d)"
  if [ "${2##*.}" = ipk ]; then tar xzOf "$2" ./data.tar.gz | tar xz -C "$d"; else "${APK:-$HERE/../../.tools/apk.static}" extract --allow-untrusted --destination "$d" "$2" >/dev/null; fi
  (cd "$d" && find usr lib etc/init.d -type f | sort | xargs sha256sum) > "$d.sums"; rm -rf "$d"
  [ "$(wc -l < "$d.sums")" -gt 50 ] || { echo "cannot read $2" >&2; rm -f "$d.sums"; return 1; }
  "$s" put "$1" "$d.sums" /tmp/sums; rm -f "$d.sums"
  "$s" ssh "$1" "cd /; sha256sum -c /tmp/sums > /tmp/sums.out 2>&1; r=\$?; echo \"installed: \$(opkg status tproxy-manager 2>/dev/null | sed -n 's/^Version: //p')\$(apk list -I tproxy-manager 2>/dev/null | cut -d' ' -f1), \$(grep -c ': OK' /tmp/sums.out) files as in $(basename "$2")\"; grep -v ': OK' /tmp/sums.out; rm -f /tmp/sums*; exit \$r"
}
one() { # <group> <24|25>
  local g="$P$1$2" ext=ipk mem=512 cpu=2 pkg was; [ "$2" = 24 ] || ext=apk
  pkg="$(ls "$new"/*."$ext")"; was="$(ls "$old"/*."$ext")"
  case "$1" in speed|rest|soak|load) mem=256 cpu=1 ;; small) mem=128 cpu=1 ;; esac
  "$s" up "$g" "$images/base-$2.qcow2" "$mem" "$cpu" >/dev/null; "$s" wand "$g" /engines/xray run -c /stand/proxy-exit.json
  if [[ "$1" != package* ]]; then
    "$s" put "$g" "$pkg" "/tmp/p.$ext"
    "$s" ssh "$g" "if [ $ext = ipk ]; then opkg install /tmp/p.ipk; else apk add --allow-untrusted /tmp/p.apk; fi >/tmp/p.log 2>&1 || cat /tmp/p.log; rm -f /tmp/p.*; sleep 2"
    # Every file of the package under test, or no test: the version before must not be taken for it.
    genuine "$g" "$pkg" || { echo "the guest does not have $pkg" >&2; return 1; }
  fi
  if [ "$1" = page ]; then
    mkdir -p "$out/ui"; local tongue
    for tongue in en ru; do
    python3 -B "$HERE/resource-routing.py" "$g" --only SETUP
    docker run --rm --init --network "container:tpm-stand-lan-$g" -e TAG="$g" -e TONGUE=$tongue -e PYTHONDONTWRITEBYTECODE=1 -v "$HERE/../../po/tproxy-manager:/po:ro" -v "$HERE/ui:/ui:ro" -v "$HERE:/stand:ro" -v "$(readlink -f "$out/ui"):/out" "${BROWSER_IMAGE:?image with playwright}" python3 /ui/resource_routing.py || true
    done
  else
    PKG_OLD="$was" PKG_NEW="$pkg" python3 -B "$HERE/resource-routing.py" "$g" --only "${cases[$1]}" --csv "$out/$1-$2.csv"
  fi
}
if [[ " ${groups[*]} " == *" package"* ]] && tar xzOf "$(ls "$old"/*.ipk)" ./data.tar.gz | tar tz | grep 'libexec/tproxy-manager/resources$' >/dev/null; then
  echo "$old has resource routing already: the groups package… go back to a version without it" >&2; exit 2
fi
taken="$(docker ps -a --format '{{.Names}}')"
for x in "${groups[@]}"; do
  [ "$x" = page ] || [ -n "${cases[$x]:-}" ] || { echo "no group $x" >&2; exit 2; }
  for v in 24 25; do
    if grep -qx "tpm-stand-[a-z0-9]*-$P$x$v" <<<"$taken" || [ -e "${STAND_DIR:-$HOME/.cache/tpm-stand}/$P$x$v" ]; then echo "the guest $P$x$v exists already" >&2; exit 2; fi
  done
done
for x in "${groups[@]}"; do for v in 24 25; do
  while [ "$(jobs -rp | wc -l)" -ge "${JOBS:-20}" ]; do wait -n || true; done
  (one "$x" "$v" >"$out/$x-$v.log" 2>&1 || true; "$s" down "$P$x$v" >/dev/null 2>&1 || true) &
done; done; wait
python3 "$HERE/resource-matrix.py" "$out" "${groups[@]}"
