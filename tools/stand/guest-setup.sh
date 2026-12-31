#!/bin/sh
# Runs in the guest once: installs /tmp/pkg.ipk or /tmp/pkg.apk and brings up a
# working configuration of every engine, with interception on.
#   guest-setup.sh <engine> [links] [list lines]
engine="${1:-xray}"
if [ -f /tmp/pkg.ipk ]; then opkg install --force-depends /tmp/pkg.ipk; else apk add --allow-untrusted --no-network /tmp/pkg.apk; fi >/tmp/install.log 2>&1 \
  || { cat /tmp/install.log; exit 1; }
mkdir -p /etc/xray; rm -f /etc/xray/config.json*
cat > /etc/xray/01_log.json <<'J'
{ "log": { "loglevel": "error" } }
J
cat > /etc/xray/02_inbounds.json <<'J'
{ "inbounds": [
  { "tag": "socks", "listen": "127.0.0.1", "port": 10808, "protocol": "socks", "settings": { "auth": "noauth", "udp": true } },
  { "tag": "tproxy", "listen": "::", "port": 61219, "protocol": "dokodemo-door", "settings": { "network": "tcp,udp", "followRedirect": true },
    "streamSettings": { "sockopt": { "tproxy": "tproxy" } } }
] }
J
uci set xray.enabled.enabled=1; uci -q delete xray.config.conffiles; uci commit xray
# The stand's internet lives in documentation ranges, which dnsmasq takes for private.
uci set dhcp.@dnsmasq[0].rebind_protection=0; uci commit dhcp; /etc/init.d/dnsmasq restart
uci set tproxy-manager.main.watchdog_check_url=http://check.example/204
uci set tproxy-manager.main.watchdog_country_check=0
uci commit tproxy-manager
lua /tmp/seed.lua "${2:-1}" "${3:-6}" || exit 1
hash="$(printf %s 'ss://YWVzLTI1Ni1nY206c3RhbmQtcGFzc3dvcmQ=@203.0.113.50:8443#Stand%20proxy' | md5sum | cut -d' ' -f1)"
for e in mihomo singbox xray; do
  lua /tmp/activate.lua "$e" || exit 1
  # Activation starts the Watchdog, and its first check may be running yet.
  for i in 1 2 3 4 5 6; do
    tproxy-manager-watchdog.sh apply-link "$hash" >/tmp/apply-$e.log 2>&1 && break
    [ "$i" -lt 6 ] && grep -q 'занят другой операцией' /tmp/apply-$e.log || { cat /tmp/apply-$e.log; exit 1; }
    sleep 2
  done
done
[ "$engine" = xray ] || lua /tmp/activate.lua "$engine" || exit 1
/etc/init.d/tproxy-manager enable
/etc/init.d/tproxy-manager restart
sync
