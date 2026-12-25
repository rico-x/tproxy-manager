#!/usr/bin/env bash
#
# Download the pinned engines and geo data that scripts/test-in-container.sh uses.
#
#   scripts/fetch-test-engines.sh <dir>
#
# Everything is pinned: archives by sha256, rule sets by commit.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:?usage: fetch-test-engines.sh <dir>}"
RULES="https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/202612232203"
GEOIP_COMMIT="c948ee42f8a031c96bda72b172dc97a9906083d5"
GEOSITE_COMMIT="ed62e028649df8e8120d5b304e268417768c1089"

mkdir -p "$OUT/geo"
OUT="$(cd "$OUT" && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fetch() { # <url> <sha256> <dest>
  curl -fsSL --retry 3 "$1" -o "$3"
  echo "$2  $3" | sha256sum -c - >/dev/null
}

# 26.11.9 is the version in the OpenWrt 25.12 feed.
fetch https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip \
  b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82 "$TMP/xray.zip"
# The two ends of the VLESS shape change: 25.1.30 (OpenWrt 24.10 feed) reads only
# the nested form, 26.12.22 only the flat one.
fetch https://github.com/XTLS/Xray-core/releases/download/v25.1.30/Xray-linux-64.zip \
  20db837e3c33cce9a804c7d991b722a7cbd37bad4b7fc6200457f0b1c63084f2 "$TMP/xray-nested.zip"
fetch https://github.com/XTLS/Xray-core/releases/download/v26.12.22/Xray-linux-64.zip \
  70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e "$TMP/xray-flat.zip"
fetch https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/mihomo-linux-amd64-compatible-v1.19.35.gz \
  798912cbd19709af3851cfa774870c60750f6475d78dbf3379b56c68cd81ed6f "$TMP/mihomo.gz"
fetch https://github.com/SagerNet/sing-box/releases/download/v1.14.11/sing-box-1.14.11-linux-amd64-musl.tar.gz \
  95f82cd869cb8589c8f76964bfb9d6ec9eb60cfc16bcaf6ba9c16cba5378036e "$TMP/sing-box.tgz"
for name in xray-nested xray-flat xray; do
  python3 -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extract("xray", sys.argv[2])' "$TMP/$name.zip" "$TMP"
  mv "$TMP/xray" "$OUT/$name"
done
gzip -dc "$TMP/mihomo.gz" > "$OUT/mihomo"
tar -xzf "$TMP/sing-box.tgz" -C "$OUT" --strip-components=1 --wildcards '*/sing-box'
chmod 0755 "$OUT/xray" "$OUT/xray-nested" "$OUT/xray-flat" "$OUT/mihomo" "$OUT/sing-box"

fetch "$RULES/geoip.dat" ccffaf79d3d76e0474ebdf5c9abc33cd6912f68a22898abddf32c8c063f0eeef "$OUT/geo/geoip.dat"
fetch "$RULES/geosite.dat" 8cd40042c258df361c026216ec8a953ac06f6f01be1adcf433f2100882828886 "$OUT/geo/geosite.dat"
# The rule sets the sing-box example refers to.
for name in $(grep -hoE '[a-z0-9_-]+\.srs' "$ROOT"/docs/config-examples/sing-box/*.json | sort -u); do
  case "$name" in
    geoip-*) base="sing-geoip/$GEOIP_COMMIT" ;;
    *)       base="sing-geosite/$GEOSITE_COMMIT" ;;
  esac
  curl -fsSL --retry 3 "https://raw.githubusercontent.com/SagerNet/$base/$name" -o "$OUT/geo/$name"
done
