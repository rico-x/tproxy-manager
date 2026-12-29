#!/usr/bin/env bash
# make-image.sh <golden.qcow2> <package> <out.qcow2> [engine] [links] [list lines]
# A guest image with the package installed and configured, ready for "stand.sh up".
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
golden="$1"; pkg="$2"; out="$3"; shift 3
n="img-$(basename "$out" .qcow2 | tr -c 'a-z0-9\n' -)"
s() { "$HERE/stand.sh" "$@"; }
trap 's down "$n" >/dev/null 2>&1 || true' EXIT
s down "$n" >/dev/null 2>&1 || true
s up "$n" "$golden" 512 2
s wand "$n" /engines/xray run -c /stand/proxy-exit.json
for f in seed.lua activate.lua guest-setup.sh; do s put "$n" "$HERE/$f" "/tmp/$f"; done
s put "$n" "$pkg" "/tmp/pkg.${pkg##*.}"
s ssh "$n" "sh /tmp/guest-setup.sh $*"
s lan "$n" python3 -I /stand/probe.py
s ssh "$n" "rm -f /tmp/pkg.*; sync; poweroff" || true
D="${STAND_DIR:-$HOME/.cache/tpm-stand}/$n"
p="$(sudo cat "$D/qemu.pid" 2>/dev/null || true)"
while [ -n "$p" ] && sudo kill -0 "$p" 2>/dev/null; do sleep 0.3; done
sudo chown "$(id -u)" "$D/disk.qcow2"
mv "$D/disk.qcow2" "$out"
