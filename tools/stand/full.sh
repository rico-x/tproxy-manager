#!/usr/bin/env bash
# full.sh <package dir> <next package dir> <out>
# Everything a release needs, in the shortest order that keeps the numbers honest: the functional groups of resource
# routing, the acceptance and the hour of load side by side, then the measurements with nothing beside them.
#   RES_IMAGES, RES_OLD   base-24|25.qcow2 of resource-golden.sh and the packages without resource routing inside them
#   OLD_IMAGES, OLD       final-24|25.qcow2 and the packages of the version before, for acceptance.sh
#   GOLDEN, ZAPRET, ORIGIN, REFERENCE, BROWSER_IMAGE, APK   as in acceptance.sh and resource-matrix.sh
# The images of the package under test are made here: one left from another build cannot be taken for them.
# <out> is a new directory. Exit 1 when any of the parts has failed.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; new="$(readlink -f "$1")"; next="$(readlink -f "$2")"; out="$(readlink -m "$3")"; P="${PREFIX:-f}"
: "${RES_IMAGES:?}" "${RES_OLD:?}" "${OLD_IMAGES:?}" "${OLD:?}" "${GOLDEN:?}" "${ZAPRET:?}" "${ORIGIN:?}" "${BROWSER_IMAGE:?}"
unset RECORD BASE STAND_INTERNET STAND_OUT
[ ! -e "$out" ] || { echo "$out exists" >&2; exit 2; }
mkdir -p "$out/images"; begin=$(date +%s); sha256sum "$new"/* "$next"/* > "$out/packages.sha256"
part() { # <name> <command...>
  local name=$1 rc t; shift; t=$(date +%s); "$@" > "$out/$name.txt" 2>&1; rc=$?
  echo "rc=$rc" >> "$out/$name.txt"; echo "$name rc=$rc $(($(date +%s) - t)) s: $(grep -E '^[0-9]+ (passed|jobs)' "$out/$name.txt" | tail -n 1)" | tee -a "$out/summary.txt"
}
for v in 24 25; do
  if [ $v = 24 ]; then g=24.10.8 e=ipk; else g=25.12.7 e=apk; fi
  part "image-$v" "$here/make-image.sh" "$GOLDEN/$g/golden.qcow2" "$(ls "$new"/*.$e)" "$out/images/cand-$v.qcow2" xray &
done; wait
[ -e "$out/images/cand-24.qcow2" ] && [ -e "$out/images/cand-25.qcow2" ] || { echo "no images of the package" >&2; exit 1; }
matrix() { local p=$1 j=$2 o=$3; shift 3; PREFIX="$P$p" JOBS=$j bash "$here/resource-matrix.sh" "$RES_IMAGES" "$RES_OLD" "$new" "$out/$o" "$@"; }
part functional matrix f 10 functional ways names zones life trial beside accident mihomo singbox watchdog stable return restore off lost swap udp package packagem packages page &
SOAK="${SOAK:-60}" part soak matrix s 4 soak soak load &
PREFIX="${P}a" part acceptance bash "$here/acceptance.sh" "$out/images" "$new" "$next" "$OLD_IMAGES" "$OLD" "$out/acceptance" &
wait
# Alone: beside anything else these numbers say nothing.
part measure matrix m 1 measure speed rest saving count small
echo "$(($(date +%s) - begin)) s"
! grep -q -v ' rc=0 ' "$out/summary.txt"
