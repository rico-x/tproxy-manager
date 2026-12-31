#!/usr/bin/env bash
#
# Run every suite in tests/ against the working tree inside an OpenWrt rootfs
# container. No router is involved.
#
#   scripts/test-in-container.sh [openwrt/rootfs image]
#   scripts/test-in-container.sh --prepare <openwrt/rootfs image> <new image>
#
# --prepare makes an image that has the packages of OpenWrt the suites need: a run on it downloads
# nothing. It holds no file of this project.
# ENGINES_DIR may name a directory with linux/amd64 `xray`, `mihomo` and
# `sing-box` binaries; without an engine the cases that need it are skipped by
# the suites themselves. Its geo/ subdirectory may hold geoip.dat, geosite.dat and
# the *.srs rule sets the documentation examples refer to. TESTS limits the run to the named suites.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PKGS="luci-compat luci-lib-nixio luci-lib-jsonc luci-lib-ip libuci-lua lua curl nftables ip-full gzip python3-light"
if [ "${1:-}" = --prepare ]; then
  base="${2:?image}"; new="${3:?new image}"; id=""
  trap '[ -z "$id" ] || docker rm -f "$id" >/dev/null' EXIT
  # A download that broke off is tried again; every one of the packages has to be there.
  id="$(docker create -e "PKGS=$PKGS" "$base" /bin/sh -c 'mkdir -p /var/lock /var/run /tmp; n=0
    until if command -v apk; then apk update && apk add $PKGS; else opkg update && opkg install $PKGS; fi; do n=$((n+1)); [ $n -lt 8 ] || exit 1; sleep 5; done
    echo "$PKGS" > /etc/tpm-suites-packages')"
  docker start -a "$id" >&2; docker commit "$id" "$new" >/dev/null; echo "$new"; exit 0
fi
IMAGE="${1:-openwrt/rootfs:x86_64-24.10.8}"
MOUNTS=(-v "$ROOT:/src:ro")
[ -z "${ENGINES_DIR:-}" ] || MOUNTS+=(-v "$(cd "$ENGINES_DIR" && pwd):/engines:ro")

# --init reaps helpers the suites leave behind. NET_ADMIN is for the container's own network namespace: nft and ip rules.
# /tpm-small is the tight partition of engine-change.sh.
docker run --rm -i --init --cap-add NET_ADMIN --tmpfs /tpm-small:exec,size=80m -e TPM_SMALL_DIR=/tpm-small -e "PKGS=$PKGS" -e "TESTS=${TESTS:-}" -e "TPM_HOT_ENGINES=${TPM_HOT_ENGINES:-}" "${MOUNTS[@]}" "$IMAGE" /bin/sh -s <<'INNER'
set -eu
mkdir -p /var/lock /var/run /tmp
if [ "$(cat /etc/tpm-suites-packages 2>/dev/null)" = "$PKGS" ]; then :
elif command -v apk >/dev/null 2>&1; then
  apk update >/dev/null && apk add $PKGS >/tmp/pkg.log 2>&1 || { cat /tmp/pkg.log; exit 1; }
else
  opkg update >/dev/null && opkg install $PKGS >/tmp/pkg.log 2>&1 || { cat /tmp/pkg.log; exit 1; }
fi
for engine in xray mihomo sing-box; do
  if [ -f "/engines/$engine" ]; then
    cp "/engines/$engine" /usr/bin/ && chmod 0755 "/usr/bin/$engine"
  fi
done
# Optional geo data for the documentation examples.
if [ -d /engines/geo ]; then
  mkdir -p /usr/share/xray /etc/sing-box/rule-sets
  cp /engines/geo/*.dat /usr/share/xray/ 2>/dev/null || true
  cp /engines/geo/*.srs /etc/sing-box/rule-sets/ 2>/dev/null || true
  export XRAY_LOCATION_ASSET=/usr/share/xray
fi

P=/src/pkg/tproxy-manager
# The suites expect an installed package next to the staged one, as on a router.
cp -r $P/etc $P/usr $P/lib /
chmod 0755 /usr/bin/*.sh /usr/bin/*.lua /etc/init.d/tproxy-manager* /etc/uci-defaults/90_tproxy_manager 2>/dev/null || true
mkdir -p /tmp/lock /tmp/run /var/run/ubus
# LuCI's uci binding talks to rpcd over ubus; the lifecycle cases need a LAN.
# rpcd exits when the ubus socket is not there yet.
ubusd &
n=0
while [ ! -S /var/run/ubus/ubus.sock ] && [ "$n" -lt 10 ]; do sleep 1; n=$((n+1)); done
rpcd &
ip link add br-lan type bridge && ip addr add 192.168.1.1/24 dev br-lan && ip link set br-lan up
n=0
until ubus -S list uci >/dev/null 2>&1; do
  n=$((n+1)); [ "$n" -lt 15 ] || { echo "rpcd did not come up" >&2; exit 1; }
  sleep 1
done
/etc/uci-defaults/90_tproxy_manager >/dev/null 2>&1 || echo "uci-defaults exited with $?"

S=/tmp/tpm-test-stage
mkdir -p $S
cp -r $P/usr/lib/lua $S/lua
cp -r $P/usr/bin $S/bin
cp -r $P/usr/libexec/tproxy-manager/watchdog $S/libexec
for helper in assemble-config geo-fetch hot-switch safe-apply resources; do
  cp $P/usr/libexec/tproxy-manager/$helper $S/libexec/
done
cp $P/etc/uci-defaults/90_tproxy_manager $S/uci-defaults
cp -r $P/usr/share/tproxy-manager $S/share
cp -r /src/docs/config-examples $S/examples
mkdir -p $S/share/i18n/ru
python3 /src/scripts/compile-luci-i18n.py /src/po/tproxy-manager/ru.po $S/share/i18n/ru/tproxy-manager.tpm.lmo
export TPM_I18N_DIR=$S/share/i18n
cp -r /src/tests $S/tests
chmod +x $S/bin/* $S/libexec/assemble-config $S/libexec/geo-fetch $S/libexec/hot-switch $S/libexec/safe-apply $S/libexec/resources

# TPM_DISPOSABLE unlocks cases that replace binaries and restart services.
export TPM_ENGINES=/engines TPM_DISPOSABLE=1
export LUA_PATH="$S/lua/?.lua;;" TPM_STAGE_BIN=$S/bin TPM_STAGE_LIBEXEC=$S/libexec \
  TPM_ASSEMBLE_CONFIG=$S/libexec/assemble-config TPM_STAGE_DEFAULTS=$S/uci-defaults TPM_STAGE_PRERM=$P/CONTROL/prerm \
  TPM_STAGE_MODULES=$S/lua/luci/model/cbi/tproxy_manager/modules \
  TPM_STAGE_SHARE=$S/share TPM_ENGINES_CONF=$S/share/engines.conf TPM_STAGE_EXAMPLES=$S/examples TPM_TEST_BASE=/tmp/tpm-test-run

failed=""
for suite in ${TESTS:-$(cd $S/tests && ls ./*.lua ./*.sh)}; do
  suite="${suite#./}"
  echo; echo "== $suite =="
  case "$suite" in *.lua) run=lua ;; *) run=sh ;; esac
  $run "$S/tests/$suite" </dev/null || failed="$failed $suite"
done
echo
[ -z "$failed" ] || { echo "failed:$failed" >&2; exit 1; }
echo "all suites passed"
INNER
