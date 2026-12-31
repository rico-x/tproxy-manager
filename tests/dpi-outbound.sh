#!/bin/sh
#
# DPI diagnostics: what the test makes of a link and of the firewall it finds. Each real
# Xray in $TPM_ENGINES (xray, xray-nested, xray-flat) has to accept the test config.

BIN="${TPM_STAGE_BIN:-/usr/bin}"
SHARE="${TPM_STAGE_SHARE:-/usr/share/tproxy-manager}"
ENGINES="${TPM_ENGINES:-/nonexistent}"
BASE="${TPM_TEST_BASE:-/tmp/tpm-test-run}/dpi-outbound"
rm -rf "$BASE"; mkdir -p "$BASE"

pass=0; fail=0
check() {
  if [ "$2" = "$3" ]; then pass=$((pass + 1)); printf '  PASS %s\n' "$1"
  else fail=$((fail + 1)); printf "  FAIL %s  <- got '%s', want '%s'\n" "$1" "$2" "$3"; fi
}
group() { printf '\n== %s ==\n' "$1"; }
dpi() { printf 'os.exit(require("tproxy_manager.dpi").main(arg))\n' | lua - "$@"; }

U=11111111-1111-4111-8111-111111111111; P=wG1OT4XfBgJcZLBjytw0DCvdPvhzVuuaxOikTcJj7AI
REALITY="vless://$U@srv.example:443?type=tcp&security=reality&pbk=$P&sid=ab12&sni=site.example&fp=chrome&flow=xtls-rprx-vision"
VERSION="Xray 26.11.9"
render() { # <link>
  template="$SHARE/watchdog-outbound.template.jsonc"
  case "$1" in vless://*) ;; *) template="$SHARE/watchdog-generic-outbound.template.jsonc" ;; esac
  echo "$1" > "$BASE/link"
  XRAY_VERSION="$VERSION" "$BIN/vless2json.sh" -r "$BASE/link" -t "$template" > "$BASE/rendered.json" 2>/dev/null || echo "no config "
}
inspect() { render "$1"; dpi inspect "$BASE/rendered.json"; }

group "WHICH LINKS"
check "VLESS REALITY"      "$(inspect "$REALITY")" "srv.example 443 reality"
check "VLESS TLS, raw"     "$(inspect "vless://$U@192.0.2.1:8443?type=raw&security=tls&sni=a.example")" "192.0.2.1 8443 tls"
check "VLESS, no type"     "$(inspect "vless://$U@192.0.2.1:8443?security=tls&sni=a.example")" "192.0.2.1 8443 tls"
check "Trojan TLS"         "$(inspect "trojan://pw@192.0.2.1:9443?type=tcp&security=tls&sni=a.example")" "192.0.2.1 9443 tls"
check "WebSocket"          "$(inspect "vless://$U@192.0.2.1:443?type=ws&path=/&security=tls&sni=a.example")" transport
check "gRPC"               "$(inspect "vless://$U@192.0.2.1:443?type=grpc&serviceName=x&security=tls&sni=a.example")" transport
check "XHTTP"              "$(inspect "vless://$U@192.0.2.1:443?type=xhttp&path=/&security=tls&sni=a.example")" transport
check "HTTP header"        "$(inspect "vless://$U@192.0.2.1:443?type=tcp&headerType=http&security=tls&sni=a.example" | tail -1)" transport
check "no TLS"             "$(inspect "vless://$U@192.0.2.1:443?type=tcp&security=none")" security
check "Trojan WebSocket"   "$(inspect "trojan://pw@192.0.2.1:9443?type=ws&path=/&security=tls&sni=a.example")" transport
check "Shadowsocks"        "$(inspect "ss://YWVzLTEyOC1nY206cHc=@192.0.2.1:8388")" protocol
check "IPv6 server"        "$(inspect "vless://$U@[2001:db8::1]:443?type=tcp&security=tls&sni=a.example")" ipv6_server

group "TEMPLATES OF THE USER"
render "$REALITY"; cp "$BASE/rendered.json" "$BASE/good.json"
edited() { # <Lua over o, the first outbound, and c, the config>
  printf 'local j=require "luci.jsonc"; local c=j.parse(io.open(arg[1]):read("*a")); local o=c.outbounds[1]; local s=o.streamSettings; %s; io.open(arg[2],"w"):write(j.stringify(c))' "$1" \
    | lua - "$BASE/good.json" "$BASE/edited.json"
  dpi inspect "$BASE/edited.json"
}
check "a mark of its own"      "$(edited 's.sockopt={mark=255}')" mark_in_use
check "through another"        "$(edited 's.sockopt={dialerProxy="x"}')" chained
check "proxySettings"          "$(edited 'o.proxySettings={tag="x"}')" chained
check "bound to an interface"  "$(edited 's.sockopt={interface="wan"}')" sockopt
check "TCP Fast Open"          "$(edited 's.sockopt={tcpFastOpen=true}')" sockopt
check "two proxies"            "$(edited 'c.outbounds[#c.outbounds+1]={protocol="trojan",settings={}}')" template_ambiguous
check "direct first"           "$(edited 'table.insert(c.outbounds,1,{protocol="freedom"})')" template_ambiguous
check "two servers"            "$(edited 'local v=o.settings.vnext; v[2]={address="b",port=1,users={{id="u"}}}')" template_ambiguous
check "harmless options"       "$(edited 's.sockopt={tcpKeepAliveInterval=30,domainStrategy="UseIP"}')" "srv.example 443 reality"
check "mux is only dropped"    "$(edited 'o.mux={enabled=true,concurrency=8}')" "srv.example 443 reality"

group "THE TEST CONFIG"
compare() { # what differs between the working outbound and the test one
  cat <<'L' | lua - "$1" "$2"
local j = require "luci.jsonc"
local function load(p) return j.parse(io.open(p):read("*a")) end
local a, b = load(arg[1]).outbounds[1], load(arg[2])
local out = {}
local function walk(x, y, path)
  if type(x) == "table" and type(y) == "table" then
    local keys = {}
    for k in pairs(x) do keys[k] = 1 end
    for k in pairs(y) do keys[k] = 1 end
    for k in pairs(keys) do walk(x[k], y[k], path .. "." .. k) end
  elseif x ~= y or math.type and math.type(x) ~= math.type(y) then out[#out + 1] = path:sub(2) end
end
walk(a, b.outbounds[1], "")
table.sort(out)
print(table.concat(out, " ") .. " | " .. #b.outbounds .. " " .. b.inbounds[1].listen .. ":" .. b.inbounds[1].port .. " "
  .. (b.dns and b.dns.hosts["srv.example"] or "-"))
L
}
render "$REALITY"
dpi build "$BASE/rendered.json" "$BASE/test.json" 20001 134217728 192.0.2.9
check "only tag and sockopt differ" "$(compare "$BASE/rendered.json" "$BASE/test.json")" \
  "streamSettings.sockopt tag | 1 127.0.0.1:20001 192.0.2.9"
check "the file is private to root" "$(umask 077; rm "$BASE/test.json"; dpi build "$BASE/rendered.json" "$BASE/test.json" 20001 1 192.0.2.9; ls -l "$BASE/test.json" | cut -c1-10)" "-rw-------"
found=0
for name in xray xray-nested xray-flat; do
  [ -x "$ENGINES/$name" ] || continue
  found=1; VERSION="$("$ENGINES/$name" version | head -1)"
  for link in "$REALITY" "vless://$U@192.0.2.1:8443?type=raw&security=tls&sni=a.example&fp=chrome" "trojan://pw@192.0.2.1:9443?type=tcp&security=tls&sni=a.example"; do
    render "$link"; dpi build "$BASE/rendered.json" "$BASE/test.json" 20001 134217728 192.0.2.9
    "$ENGINES/$name" run -test -c "$BASE/test.json" >/dev/null 2>&1
    check "$(echo "$VERSION" | cut -d' ' -f1-2) takes ${link%%:*} $(echo "$link" | sed 's/.*security=\([a-z]*\).*/\1/')" "$?" 0
  done
done
[ "$found" = 1 ] || echo "  SKIP no Xray in $ENGINES"

group "MARKS AND QUEUES"
network() { # <ruleset> [ip rules] [queues] [reserved]
  printf '%s\n' "$1" > "$BASE/r"; printf '%s\n' "${2:-}" > "$BASE/i"; printf '%s\n' "${3:-}" > "$BASE/q"
  dpi network "$BASE/r" "$BASE/i" "$BASE/q" 443 "${4:-}"
}
FREE="134217728 67108864 33554432 61000 1073741824"
check "nothing taken"                "$(network '')" "$FREE"
check "marks of TPROXY"              "$(network 'meta l4proto tcp meta mark set 0x00000001 tproxy to :61219' '32765: from all fwmark 0x1 lookup 100' '' '1 2')" "$FREE"
check "a bit in ip rule"             "$(network '' '100: from all fwmark 0x8000000/0x8000000 lookup 5')" "67108864 33554432 16777216 61000 1073741824"
check "a bit in a rule"              "$(network 'meta mark & 0x04000000 != 0x00000000 accept')" "134217728 33554432 16777216 61000 1073741824"
check "the first queue is busy"      "$(network '' '' '61000 77 0 2 65531 0 0 1 1')" "134217728 67108864 33554432 61001 1073741824"
check "all bits taken"               "$(network 'meta mark & 0xffffffff == 0x00000005 accept')" mark_conflict
check "bits a rule keeps are free"   "$(network 'ct mark set ct mark & 0xf2ffffff | 0x02800000 accept')" "$(network 'ct mark set ct mark | 0x0f800000 accept' | sed 's/^mark_conflict$/none/')"
check "rules for unmarked packets"   "$(network 'meta mark != 0x00000000 return')" mark_conflict
check "iptables MARK"                "$(network 'xt target "MARK"')" mark_conflict
check "zapret2 on our port"          "$(network 'tcp dport { 80, 443 } meta mark & 0x40000000 == 0x00000000 ct original packets 1-6 queue flags bypass to 300')" "$FREE"
check "zapret2, routing by its mark"  "$(network 'tcp dport 443 meta mark & 0x40000000 == 0x00000000 queue to 300' '100: from all fwmark 0x40000000/0x40000000 lookup 5')" foreign_queue
check "a strategy in use"            "$(network 'meta mark & 0x000c0000 == 0x00080000 ct original packets 1-20 queue flags bypass to 61063')" "$FREE"
check "a lane takes the last ones"   "$(network '' >/dev/null; dpi lane "$BASE/r" "$BASE/i" "$BASE/q" "443 8443" '')" "268435456 262144 61063 1073741824"
check "and leaves other lanes alone" "$(network 'meta mark & 0x10040000 == 0x10000000 queue flags bypass to 61063' '' '61063 7 0 2 65531 0 0 1 1' >/dev/null; dpi lane "$BASE/r" "$BASE/i" "$BASE/q" "443" '')" "524288 1048576 61062 1073741824"
check "one of its ports is taken"    "$(network 'tcp dport 8443 queue to 300' >/dev/null; dpi lane "$BASE/r" "$BASE/i" "$BASE/q" "443 8443" '')" foreign_queue
check "on a range with our port"     "$(network 'tcp dport 400-500 queue to 300')" foreign_queue
check "on a set by name"             "$(network 'tcp dport @ports queue to 300')" foreign_queue
check "on every port"                "$(network 'queue flags bypass to 300')" foreign_queue
check "iptables NFQUEUE"             "$(network 'tcp dport 80 xt target "NFQUEUE"')" foreign_queue
check "zapret2 on another port"      "$(network 'tcp dport 80 queue flags bypass to 300')" "$FREE"
check "zapret2 on QUIC"              "$(network 'udp dport 443 queue flags bypass to 300')" "$FREE"
check "zapret2 on IPv6"              "$(network 'ip6 daddr != @nozapret6 tcp dport 443 queue flags bypass to 300')" "$FREE"

group "OBSERVATION"
listing() { # <opened> <sent> <handled> [stray] [seen]
  printf 'table inet t {\n'
  for one in "opened:$1" "sent:$2" "handled:$3" "seen:${5:-192.0.2.1 . 443 . 192.0.2.7 . \"wan\"}"; do
    printf '\tset %s {\n\t\ttype inet_service\n' "${one%%:*}"
    [ -z "${one#*:}" ] || printf '\t\telements = { %s }\n' "${one#*:}"
    printf '\t}\n'
  done
  printf '\tcounter stray {\n\t\tpackets %s bytes 0\n\t}\n}\n' "${4:-0}"
}
observe() { listing "$@" > "$BASE/list"; echo "${LOG:-}" > "$BASE/log"; dpi observe "$BASE/list" "$BASE/log"; }
check "handled"                          "$(observe '40001, 40002' '40001, 40002' '40002, 40001')" "2 2 1 0 192.0.2.1/443/192.0.2.7/wan unknown"
check "one of two was missed"            "$(observe '40001, 40002' '40001, 40002' '40001')" "2 2 0 0 192.0.2.1/443/192.0.2.7/wan unknown"
check "leftovers of the last attempt"    "$(observe '40001' '40001, 39000' '39000')" "1 1 0 0 192.0.2.1/443/192.0.2.7/wan unknown"
check "never opened"                     "$(observe '40001' '' '')" "1 0 0 0 192.0.2.1/443/192.0.2.7/wan unknown"
check "two ways"                         "$(observe 40001 40001 40001 2 '192.0.2.1 . 443 . 192.0.2.7 . "wan", 192.0.2.1 . 443 . 192.0.2.8 . "wan2"')" "1 1 1 2 many unknown"
check "a reset is not a cause"           "$(LOG='read tcp 1.2.3.4: connection reset by peer' observe 1 1 '' | cut -d' ' -f6)" unknown
check "a refusal"                        "$(LOG='dial tcp: connect: connection refused' observe 1 '' '' | cut -d' ' -f6)" refused
check "REALITY met the real site"        "$(LOG='REALITY: received real certificate' observe 1 1 '' | cut -d' ' -f6)" server_identity

printf '\n%s passed, %s failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
