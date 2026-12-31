#!/usr/bin/env bash
# One disposable OpenWrt router between two isolated networks:
#
#   LAN client  ==  guest (br-lan 192.168.1.1)  ==  "internet" 198.51.100.1
#
# The LAN client and the internet are containers without a network of their own
# (--network none); the guest's two cards are plugged into them. Nothing is added
# to the host: no interface, route, firewall rule or Docker network.
#
#   stand.sh up <name> <base.qcow2> [MiB] [vCPU]   start on an overlay of the image
#   stand.sh ssh <name> [command]                  root shell on the guest
#   stand.sh put <name> <file> <path in guest>
#   stand.sh lan <name> <command...>               run in the LAN client container
#   stand.sh wan <name> <command...>
#   stand.sh inlan <name> <command...>             host program inside the client's network
#   stand.sh cable <name> off|on                   pull the router's WAN cable | plug it in
#   stand.sh down <name>                           remove everything, the overlay too
#   stand.sh crash <name> | boot <name>            power cut | power on again
#   stand.sh lan2 <name> <command...>              the second client, 192.168.1.101
#
# STAND_INTERNET=resource_net.py gives the internet of the resource routing scenarios: more
# addresses, TLS, a second LAN client.
#
# Needs: docker, /dev/kvm, qemu-system-x86, passwordless sudo.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
RUN="${STAND_DIR:-$HOME/.cache/tpm-stand}"
IMAGE="${STAND_IMAGE:-mcr.microsoft.com/playwright:v1.56.0-noble}"
cmd="${1:?see the header}"; name="${2:?name}"; shift 2
case "$name" in *[!a-z0-9-]*) echo "bad name" >&2; exit 2 ;; esac
D="$RUN/$name"
LAN="tpm-stand-lan-$name"; LAN2="tpm-stand-lan2-$name"; WAN="tpm-stand-wan-$name"
SSH=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=3 -o BatchMode=yes)

pid() { docker inspect -f '{{.State.Pid}}' "$1"; }
inns() { local p; p="$(pid "$1")"; shift; sudo nsenter -t "$p" -n "$@"; }
gssh() { inns "$LAN" ssh "${SSH[@]}" root@192.168.1.1 "$@"; }

wait_ssh() {
  local i
  for i in $(seq 1 120); do gssh true </dev/null 2>/dev/null && return 0; sleep 0.5; done
  echo "$name: the guest did not answer" >&2; return 1
}

boot() {
  read -r mem cpus < "$D/shape"
  inns "$WAN" qemu-system-x86_64 -enable-kvm -cpu host -smp "$cpus" -m "$mem" -display none \
    -serial "file:$D/serial.log" -monitor "unix:$D/mon.sock,server,nowait" -pidfile "$D/qemu.pid" \
    -drive "file=$D/disk.qcow2,if=virtio,format=qcow2,cache=${STAND_CACHE:-unsafe}" \
    -netdev tap,id=lan,ifname=tlan,script=no,downscript=no -device virtio-net-pci,netdev=lan,mac=52:54:00:00:01:01 \
    -netdev tap,id=wan,ifname=twan,script=no,downscript=no -device virtio-net-pci,netdev=wan,mac=52:54:00:00:01:02 \
    -device virtio-rng-pci -daemonize
  wait_ssh
}

stop_vm() {
  local p; p="$(sudo cat "$D/qemu.pid" 2>/dev/null || true)"
  [ -n "$p" ] || return 0
  sudo grep -q "$D/disk.qcow2" "/proc/$p/cmdline" 2>/dev/null || return 0
  sudo kill -9 "$p"; while sudo kill -0 "$p" 2>/dev/null; do sleep 0.1; done
  sudo rm -f "$D/qemu.pid"
}

case "$cmd" in
  up)
    base="$(readlink -f "$1")"; mkdir -p "$D"; echo "${2:-256} ${3:-1}" > "$D/shape"
    rm -f "$D/disk.qcow2"
    qemu-img create -q -f qcow2 -b "$base" -F qcow2 "$D/disk.qcow2"
    docker run -d --rm --name "$LAN" --network none -v "$HERE:/stand:ro" ${STAND_OUT:+-v "$STAND_OUT:/out"} --ipc=private --shm-size=512m "$IMAGE" sleep infinity >/dev/null
    docker run -d --rm --name "$WAN" --network none -v "$HERE:/stand:ro" ${STAND_ENGINES:+-v "$STAND_ENGINES:/engines:ro"} "$IMAGE" sleep infinity >/dev/null
    lp="$(pid "$LAN")"
    inns "$WAN" sh -ec "
      ip link set lo up
      ip link add brlan type bridge; ip link add brwan type bridge
      ip tuntap add tlan mode tap; ip tuntap add twan mode tap
      ip link add vlan0 type veth peer name eth0 netns $lp
      for i in tlan vlan0; do ip link set \$i master brlan; done
      ip link set twan master brwan
      for i in tlan vlan0 twan brlan brwan; do ip link set \$i up; done
      echo 1 > /proc/sys/net/ipv6/conf/brlan/disable_ipv6
      ip addr add 198.51.100.1/24 dev brwan
      ip -6 addr add 2001:db8:100::1/64 dev brwan nodad
      for a in 10 20 50 51 52; do ip addr add 203.0.113.\$a/32 dev lo; ip -6 addr add 2001:db8:f::\$a/128 dev lo nodad; done
      ip -6 route add 2001:db8:1::/64 via 2001:db8:100::2"
    inns "$LAN" sh -ec "
      # One address of its own: with an announced prefix it would take a random one too.
      echo 0 > /proc/sys/net/ipv6/conf/eth0/accept_ra
      ip link set lo up; ip link set eth0 up
      ip addr add 192.168.1.100/24 dev eth0
      ip -6 addr add 2001:db8:1::100/64 dev eth0 nodad
      ip route add default via 192.168.1.1; ip -6 route add default via 2001:db8:1::1"
    if [ -n "${STAND_INTERNET:-}" ]; then
      docker run -d --rm --name "$LAN2" --network none -v "$HERE:/stand:ro" "$IMAGE" sleep infinity >/dev/null
      lp="$(pid "$LAN2")"
      inns "$WAN" sh -ec "
        ip link add vlan1 type veth peer name eth0 netns $lp; ip link set vlan1 master brlan; ip link set vlan1 up
        for a in \$(seq 60 99); do ip addr add 203.0.113.\$a/32 dev lo; ip -6 addr add 2001:db8:f:1::\$(printf %x \$a)/128 dev lo nodad; done"
      inns "$LAN2" sh -ec "
        echo 0 > /proc/sys/net/ipv6/conf/eth0/accept_ra
        ip link set lo up; ip link set eth0 up
        ip addr add 192.168.1.101/24 dev eth0; ip -6 addr add 2001:db8:1::101/64 dev eth0 nodad
        ip route add default via 192.168.1.1; ip -6 route add default via 2001:db8:1::1"
    fi
    docker exec -d "$WAN" python3 -I "/stand/${STAND_INTERNET:-internet.py}"
    boot ;;
  boot)  boot ;;
  crash) stop_vm ;;
  ssh)   gssh "$@" ;;
  put)   gssh "cat > '$2'" < "$1" ;;
  lan)   docker exec "$LAN" "$@" ;;
  lan2)  docker exec "$LAN2" "$@" ;;
  wan)   docker exec "$WAN" "$@" ;;
  wand)  docker exec -d "$WAN" "$@" ;;
  inlan) inns "$LAN" "$@" ;;
  cable) case "$1" in off) inns "$WAN" ip link set twan nomaster ;; on) inns "$WAN" ip link set twan master brwan ;; esac ;;
  down)
    stop_vm
    docker rm -f "$LAN" "$LAN2" "$WAN" >/dev/null 2>&1 || true
    sudo rm -rf "$D" ;;
  *) echo "unknown command: $cmd" >&2; exit 2 ;;
esac
