#!/usr/bin/env bash
# acceptance.sh <images> <package dir> <next package dir> <old image dir> <old package dir> <out> [filter]
# The whole acceptance of the Watchdog, of the trial of TPROXY settings, of the pages, of updates and of the
# DPI bypass on one package, with resource routing never set up. Each job has a guest of its own.
#   images    cand-24.qcow2 and cand-25.qcow2 out of make-image.sh, the package under test is inside
#   next      the same sources with a higher version; old: final-24|25.qcow2 and the packages of the version before
# ORIGIN: cand-24|25.qcow2 with a version that does not mark its routes yet. GOLDEN, ZAPRET: for dpi.sh; without them no DPI.
# FILTER is a regular expression over the names, PREFIX of the guests (ac). JOBS run at once: by default as many as the
# processors and the free memory of the host allow. Each suite of tests/ is a job, on an image with the packages of OpenWrt
# that is made once and kept (tpm-suites); "docker rmi" it to have the packages anew.
# <out>/log/<name>.log is kept for each job, <out>/all.csv has a line for each. Exit 1 when anything failed or is missing.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../.." && pwd)"; s="$HERE/stand.sh"
export STAND_DIR="${STAND_DIR:?}" STAND_ENGINES="${STAND_ENGINES:?}" STAND_CACHE="${STAND_CACHE:-writeback}"; unset STAND_INTERNET STAND_OUT
images="$(readlink -f "$1")"; pkg="$(readlink -f "$2")"; next="$(readlink -f "$3")"; oldimg="$(readlink -f "$4")"; oldpkg="$(readlink -f "$5")"; out="$(readlink -m "$6")"; filter="${7:-.}"
P="${PREFIX:-ac}"; BROWSER="${BROWSER_IMAGE:-tpm-stage1-browser:latest}"
file() { [ "$2" = 24 ] && ls "$1"/*.ipk || ls "$1"/*.apk; }
rootfs() { echo "openwrt/rootfs:x86_64-$([ "$1" = 24 ] && echo 24.10.8 || echo 25.12.7)"; }
suites() { echo "tpm-suites:$1-$({ docker image inspect -f '{{.Id}}' "$(rootfs "$1")"; grep '^PKGS=' "$ROOT/scripts/test-in-container.sh"; } | sha256sum | cut -c1-12)"; }
one() {
  local id=$1 kind=$2 what=$3 v e; IFS=- read -r v e _ <<< "${id#c}"; shift 3; local g="$P-$id" engine img="$images/cand-$v.qcow2" mem=384 cpu=1 rc p n
  case $e in xr) engine=xray ;; mi) engine=mihomo ;; si) engine=singbox ;; esac
  case $kind in
    suite) ENGINES_DIR="$STAND_ENGINES" TESTS="$what" TPM_HOT_ENGINES="${1:-}" timeout 7200 bash "$ROOT/scripts/test-in-container.sh" "$(suites "$v")"; rc=$?; echo "rc=$rc"; return ;;
    dpi) PARTS="$what" PORT=$((${PORT0:-23700} + v)) timeout 3000 bash "$HERE/dpi.sh" "$GOLDEN/$([ "$v" = 24 ] && echo 24.10.8 || echo 25.12.7)/golden.qcow2" "$(file "$pkg" "$v")" "$ZAPRET"; rc=$?; echo "rc=$rc"; return ;;
  esac
  [ "$kind" = wd ] || { mem=512; cpu=2; }
  case "$kind $what" in
    "acc package" | "wd package") img="$oldimg/final-$v.qcow2" ;;
    "acc foreign-package") img="$ORIGIN/cand-$v.qcow2" ;;
  esac
  [ -z "${BASE:-}" ] || img="$oldimg/final-$v.qcow2"
  p="$(file "$pkg" "$v")"; n="$(file "$next" "$v")"
  if docker ps -a --format '{{.Names}}' | grep -q -- "-$g\$"; then echo "$g is taken"; return 3; fi
  $s up "$g" "$img" $mem $cpu > /dev/null || return 1
  if [ "$kind" != wd ]; then
    $s wand "$g" /engines/xray run -c /stand/proxy-exit.json
    [ $engine = xray ] || { $s put "$g" "$HERE/activate.lua" /tmp/a.lua; $s ssh "$g" "for i in 1 2 3 4 5 6 7 8 9 10; do pidof xray >/dev/null && break; sleep 1; done; sleep 2; lua /tmp/a.lua $engine; sleep 3"; }
    $s ssh "$g" "uci set firewall.@defaults[0].syn_flood=0; uci commit firewall; fw4 -q reload"
  fi
  local own=(env STAND_DIR="$STAND_DIR" STAND_ENGINES="$STAND_ENGINES" STAND_CACHE="$STAND_CACHE")
  case $kind in
    acc) local up=(STAND_PKG="$n"); case $what in package) up=(STAND_PKG="$p") ;; foreign-package) up=(STAND_PKG="$p" STAND_PKG2="$n") ;; esac
      $s inlan "$g" "${own[@]}" "${up[@]}" timeout 900 python3 -B "$HERE/accept.py" "$g" "$what" "$out/$id.json" ;;
    apply) $s inlan "$g" "${own[@]}" timeout 900 python3 -B "$HERE/engine_apply.py" "$g" $engine "$out/$id.json" ;;
    wd) local more=("$@"); [ "$what" != package ] || more+=(--new "$p" --old "$(file "$oldpkg" "$v")")
      $s inlan "$g" "${own[@]}" timeout 1500 python3 -B "$HERE/watchdog_quality.py" "$g" --engine $engine --group "$what" --out "$out/$id.json" "${more[@]}" ;;
    ports) $s put "$g" "$ROOT/tests/watchdog-ports.sh" /tmp/p.sh; $s ssh "$g" "TPM_DISPOSABLE=1 TPM_STAGE_LIBEXEC=/usr/libexec/tproxy-manager/watchdog sh /tmp/p.sh" ;;
    ui) $s put "$g" "$HERE/seed.lua" /tmp/seed.lua
      case $id in
        *-links | *-copies) $s ssh "$g" "lua /tmp/seed.lua 500 >/dev/null; rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache" ;;
        *-watchdog-quality | *-lists) $s ssh "$g" "lua /tmp/seed.lua 300 >/dev/null; rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache" ;;
        *-stable) $s ssh "$g" "uci set tproxy-manager.main.watchdog_selection_mode=stable; for k in proactive adaptive failback; do uci set tproxy-manager.main.watchdog_quality_\$k=1; done; uci commit tproxy-manager" ;;
      esac
      docker run --rm --init --network "container:tpm-stand-lan-$g" -v "$HERE/ui:/ui:ro" -e PYTHONDONTWRITEBYTECODE=1 "$BROWSER" timeout 900 python3 "/ui/$what.py" "$@" ;;
  esac
  rc=$?; echo "rc=$rc"; $s down "$g" > /dev/null
}
# The longest first, the short suites last: they fill what is left. hot-switch.sh has a job for each engine it names itself.
list() {
  local v e x
  for x in $(sed -n 's/.*TPM_HOT_ENGINES:-\([^}]*\)}.*/\1/p' "$ROOT/tests/hot-switch.sh"); do for v in 24 25; do echo "c$v-hot-switch.sh-$x suite hot-switch.sh $x"; done; done
  for v in 24 25; do [ -z "${GOLDEN:-}" ] || echo "$v-dpi dpi"; done
  for x in halfway limits trial race power return flap rules quiet quality swap; do for v in 24 25; do for e in xr mi si; do
    [ $x != race ] || [ $e = xr ] || continue; echo "$v-$e-$x wd $x"
    case "$e $x" in "xr quality" | "xr swap") echo "$v-$e-${x}alt wd $x --binary $STAND_ENGINES/xray-flat" ;; esac
  done; done; done
  for v in 24 25; do for x in record faults foreign foreign-back foreign-late foreign-owners foreign-faults foreign-package package; do echo "$v-xr-$x acc $x"; done; done
  for v in 24 25; do for e in xr mi si; do
    echo "$v-$e-links ui links"; echo "$v-$e-links-sync ui links_sync"; echo "$v-$e-safe-apply ui safe_apply"; echo "$v-$e-engine-apply ui engine_apply"; echo "$v-$e-watchdog-quality ui watchdog_quality"
    echo "$v-$e-core acc core"; echo "$v-$e-udp acc udp"; echo "$v-$e-apply apply"
    for x in failure killed full proof; do echo "$v-$e-$x wd $x"; done
  done; echo "$v-xr-stable ui links_sync"; echo "$v-xr-copies ui links copies"; echo "$v-xr-lists ui watchdog_quality lists"; echo "$v-xr-ports ports"
    echo "$v-xr-failurealt wd failure --binary $STAND_ENGINES/xray-flat"; echo "$v-xr-packagestd wd package"; done
  for x in $(cd "$ROOT/tests" && ls ./*.lua ./*.sh); do x=${x#./}; [ "$x" = hot-switch.sh ] || for v in 24 25; do echo "c$v-$x suite $x"; done; done
}
[ ! -e "$out/all.csv" ] || { echo "$out has the results of another run" >&2; exit 2; }
mkdir -p "$out/log"; list | grep -E -- "$filter" > "$out/plan"; begin=$(date +%s)
[ -n "${JOBS:-}" ] || JOBS=$(awk -v c="$(nproc)" '/MemAvailable/ { m = int($2 / 716800); c = int(c * 7 / 8); n = m < c ? m : c; print n > 1 ? n : 1 }' /proc/meminfo)
for v in 24 25; do
  grep -q "^c$v-" "$out/plan" || continue
  docker image inspect "$(rootfs $v)" > /dev/null 2>&1 || docker pull -q "$(rootfs $v)" > /dev/null; image="$(suites $v)"
  docker image inspect "$image" > /dev/null 2>&1 || bash "$ROOT/scripts/test-in-container.sh" --prepare "$(rootfs $v)" "$image" > "$out/log-image-$v" 2>&1 || { echo "no image for the suites on $v, see $out/log-image-$v" >&2; exit 2; }
done
while read -r id kind what more; do
  while [ "$(jobs -rp | wc -l)" -ge "$JOBS" ]; do wait -n; done
  one "$id" "$kind" "${what:-}" ${more:-} > "$out/log/$id.log" 2>&1 < /dev/null & sleep 0.3
done < "$out/plan"
wait
python3 -B "$HERE/acceptance.py" "$out" ${REFERENCE:+"$REFERENCE"}; rc=$?
echo "$(($(date +%s) - begin)) s"; exit $rc
