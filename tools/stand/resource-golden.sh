#!/usr/bin/env bash
# resource-golden.sh <golden.qcow2> <zapret2-openwrt-embedded.tar.gz> <out.qcow2>
# A clean OpenWrt plus what resource routing needs and does not install by itself: the kernel
# queue, zapret2, the socket module of ucode (answers of the DNS). The golden image is only read. The guest
# reaches the package feeds through QEMU itself, afterwards its network is put back.
set -euo pipefail
img="$(readlink -f "$1")"; zapret="$2"; out="$3"; port="${PORT:-22720}"
[ ! -e "$out" ] || { echo "$out exists" >&2; exit 2; }
d="$(mktemp -d)"
trap 'kill "$(cat "$d/pid" 2>/dev/null)" 2>/dev/null || true; rm -rf "${d:?}"' EXIT
qemu-img create -q -f qcow2 -b "$img" -F qcow2 "$d/disk.qcow2"
qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 512 -display none -serial "file:$d/serial" -pidfile "$d/pid" -daemonize \
  -drive "file=$d/disk.qcow2,if=virtio,format=qcow2" -device virtio-rng-pci \
  -netdev "user,id=lan,net=192.168.1.0/24,host=192.168.1.2,restrict=on,hostfwd=tcp:127.0.0.1:$port-192.168.1.1:22" -device virtio-net-pci,netdev=lan \
  -netdev user,id=wan -device virtio-net-pci,netdev=wan
r() { ssh -p "$port" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=3 -o BatchMode=yes root@127.0.0.1 "$@"; }
for _ in $(seq 1 100); do r true </dev/null 2>/dev/null && break; sleep 0.5; done
r "cp /etc/config/network /root/network.keep; uci set network.wan.proto=dhcp; uci -q delete network.wan.dns; uci -q delete network.wan.gateway
   uci set network.wan6.proto=none; uci commit network; /etc/init.d/network restart; sleep 8" </dev/null
r 'set -e; need="kmod-nft-queue conntrack curl ucode-mod-socket"
   if command -v apk >/dev/null; then apk update; apk add $need
   else opkg update; opkg install $need; fi' </dev/null >"$d/install" 2>&1 || { tail -20 "$d/install" >&2; exit 1; }
tail -1 "$d/install"
r "mkdir -p /tmp/z /opt/zapret2/nfq2; tar xz -C /tmp/z; cd /tmp/z/*/; cp binaries/linux-x86_64/nfqws2 /opt/zapret2/nfq2/; cp -r lua files /opt/zapret2/; gunzip /opt/zapret2/lua/*.gz; cd /; rm -rf /tmp/z
   /opt/zapret2/nfq2/nfqws2 --version" <"$zapret"
r "mv /root/network.keep /etc/config/network; rm -f /var/opkg-lists/*; sync; poweroff" </dev/null || true
p="$(cat "$d/pid")"; while kill -0 "$p" 2>/dev/null; do sleep 0.3; done
mv "$d/disk.qcow2" "$out"
