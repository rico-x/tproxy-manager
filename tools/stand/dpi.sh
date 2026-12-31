#!/usr/bin/env bash
# dpi.sh <golden.qcow2> <package> <zapret2-openwrt-embedded.tar.gz> [log]
# tests/dpi-stand.sh in a disposable OpenWrt: the kernel queue it needs is not there in a container.
# The guest reaches the internet through QEMU itself to install packages, then the WAN goes down.
set -euo pipefail
img="$(readlink -f "$1")"; pkg="$2"; zapret="$3"; log="${4:-/dev/stdout}"; port="${PORT:-22710}"
root="$(cd "$(dirname "$0")/../.." && pwd)"; d="$(mktemp -d)"
trap 'kill "$(cat "$d/pid" 2>/dev/null)" 2>/dev/null || true; rm -rf "$d"' EXIT
qemu-img create -q -f qcow2 -b "$img" -F qcow2 "$d/disk.qcow2"
qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 768 -display none -serial "file:$d/serial" -pidfile "$d/pid" -daemonize \
  -drive "file=$d/disk.qcow2,if=virtio,format=qcow2,cache=unsafe" -device virtio-rng-pci \
  -netdev "user,id=lan,net=192.168.1.0/24,host=192.168.1.2,restrict=on,hostfwd=tcp:127.0.0.1:$port-192.168.1.1:22" -device virtio-net-pci,netdev=lan \
  -netdev user,id=wan -device virtio-net-pci,netdev=wan
r() { ssh -p "$port" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=3 -o BatchMode=yes root@127.0.0.1 "$@"; }
for _ in $(seq 1 100); do r true </dev/null 2>/dev/null && break; sleep 0.5; done
r "uci set network.wan.proto=dhcp; uci -q delete network.wan.dns; uci -q delete network.wan.gateway; uci set network.wan6.proto=none; uci commit network; /etc/init.d/network restart; sleep 6" </dev/null
need="ip-full kmod-veth kmod-nft-queue iptables-nft iptables-mod-filter openssl-util curl"
case "$pkg" in
  *.ipk) r "cat >/tmp/p.ipk" <"$pkg"; r "opkg update && opkg install $need && opkg install /tmp/p.ipk" </dev/null >"$d/install" 2>&1 ;;
  *) r "cat >/tmp/p.apk" <"$pkg"; r "apk update && apk add $need && apk add --allow-untrusted /tmp/p.apk" </dev/null >"$d/install" 2>&1 ;;
esac || { tail -5 "$d/install" >&2; exit 1; }
r "mkdir -p /tmp/z /opt/zapret2/nfq2; tar xz -C /tmp/z; cd /tmp/z/*/; cp binaries/linux-x86_64/nfqws2 /opt/zapret2/nfq2/; cp -r lua files /opt/zapret2/; gunzip /opt/zapret2/lua/*.gz; rm -rf /tmp/z" <"$zapret"
r "cat >/tmp/dpi-stand.sh" <"$root/tests/dpi-stand.sh"
r "ifdown wan; TPM_DISPOSABLE=1 ${PARTS:+PARTS='$PARTS'} sh /tmp/dpi-stand.sh" </dev/null >"$log"
