#!/bin/sh
#
# VLESS links that are not REALITY over TCP, on Xray, and VLESS encryption on every
# engine. The stock outbound template
# has no block for WebSocket, HTTPUpgrade, gRPC, XHTTP or plain TLS, and installed
# routers keep their own copy of it, so the converter has to add what is missing.
#
# The last part starts servers on the loopback and changes the package's UCI
# config, so it runs only with TPM_DISPOSABLE=1.

BIN="${TPM_STAGE_BIN:-/usr/bin}"
SHARE="${TPM_STAGE_SHARE:-/usr/share/tproxy-manager}"
ENGINES="${TPM_ENGINES:-/nonexistent}"
BASE="${TPM_TEST_BASE:-/tmp/tpm-test-run}/vless-transports"
rm -rf "$BASE"; mkdir -p "$BASE"

pass=0; fail=0; skipped=0
check() {
  if [ "$2" = "$3" ]; then pass=$((pass + 1)); printf '  PASS %s\n' "$1"
  else fail=$((fail + 1)); printf "  FAIL %s  <- got '%s', want '%s'\n" "$1" "$2" "$3"; fi
}
skip() { skipped=$((skipped + 1)); printf '  SKIP %s\n' "$1"; }
group() { printf '\n== %s ==\n' "$1"; }

ID=11111111-2222-3333-4444-555555555555
AT="vless://$ID@192.0.2.1:443"
REALITY="security=reality&pbk=gkxLlrezdTjW03joL4PVcYM2GSNLrafqUiyyYTPmszU&sid=01ab&sni=example.com&fp=chrome"
STOCK="$SHARE/watchdog-outbound.template.jsonc"
TEMPLATE="$STOCK"
render() { # <link> [version]
  printf '%s\n' "$1" > "$BASE/one"
  XRAY_VERSION="Xray ${2:-26.11.9}" "$BIN/vless2json.sh" -r "$BASE/one" -t "$TEMPLATE" --one-outbound
}
# Sorted "a.b=value" lines of streamSettings, REALITY and the plain TCP header left out.
cat > "$BASE/stream.lua" <<'LUA'
local s, out = require("luci.jsonc").parse(io.read("*a")).streamSettings, {}
if arg[1] ~= "all" then s.realitySettings = nil; if s.tcpSettings.header.type == "none" then s.tcpSettings = nil end end
local function walk(t, at)
  for k, v in pairs(t) do
    if type(v) == "table" then walk(v, at .. k .. ".") else out[#out + 1] = at .. k .. "=" .. tostring(v) end
  end
end
walk(s, ""); table.sort(out); print(table.concat(out, " "))
LUA
stream() { render "$1" "${2:-}" | lua "$BASE/stream.lua"; }

##########################################################################
group "GENERATE"
##########################################################################
check "WebSocket over TLS keeps path, Host and SNI" \
  "$(stream "$AT?type=ws&security=tls&sni=a.b&path=%2Fx%3Fed%3D1&host=h.b&fp=chrome&alpn=h2")" \
  "network=ws security=tls tlsSettings.alpn.1=http/1.1 tlsSettings.fingerprint=chrome tlsSettings.serverName=a.b wsSettings.host=h.b wsSettings.path=/x?ed=1"
check "WebSocket without TLS" "$(stream "$AT?type=ws&path=/x&host=h.b")" "network=ws security=none wsSettings.host=h.b wsSettings.path=/x"
check "HTTPUpgrade" "$(stream "$AT?type=httpupgrade&security=tls&sni=a.b&path=/x&host=h.b")" \
  "httpupgradeSettings.host=h.b httpupgradeSettings.path=/x network=httpupgrade security=tls tlsSettings.serverName=a.b"
check "gRPC over REALITY" "$(stream "$AT?type=grpc&$REALITY&serviceName=svc&mode=multi&authority=au.b")" \
  "grpcSettings.authority=au.b grpcSettings.multiMode=true grpcSettings.serviceName=svc network=grpc security=reality"
check "XHTTP over REALITY with extra" \
  "$(stream "$AT?type=xhttp&$REALITY&path=/x&host=h.b&mode=packet-up&extra=%7B%22headers%22%3A%7B%7D%2C%22xPaddingBytes%22%3A%22100-200%22%7D")" \
  "network=xhttp security=reality xhttpSettings.extra.xPaddingBytes=100-200 xhttpSettings.host=h.b xhttpSettings.mode=packet-up xhttpSettings.path=/x"
check "the old name of XHTTP" "$(stream "$AT?type=splithttp&path=/x")" \
  "network=splithttp security=none xhttpSettings.mode=auto xhttpSettings.path=/x"
check "TLS over TCP" "$(stream "$AT?security=tls&sni=a.b&alpn=h2,http/1.1&flow=xtls-rprx-vision")" \
  "network=tcp security=tls tlsSettings.alpn.1=h2 tlsSettings.alpn.2=http/1.1 tlsSettings.serverName=a.b"
check "TCP with an HTTP header" "$(stream "$AT?type=tcp&headerType=http&host=h.b&path=/x")" \
  "network=tcp security=none tcpSettings.header.request.headers.Host.1=h.b tcpSettings.header.request.path.1=/x tcpSettings.header.type=http"
check "allowInsecure only where Xray still reads it" \
  "$(for v in 25.1.30 26.11.9; do stream "$AT?security=tls&allowInsecure=1" $v | grep -c allowInsecure; done | tr '\n' ' ')" "1 0 "
check "REALITY over TCP has only what the template gives" "$(render "$AT?type=tcp&$REALITY&flow=xtls-rprx-vision" | lua "$BASE/stream.lua" all)" \
  "network=tcp realitySettings.fingerprint=chrome realitySettings.publicKey=gkxLlrezdTjW03joL4PVcYM2GSNLrafqUiyyYTPmszU realitySettings.serverName=example.com realitySettings.shortId=01ab realitySettings.spiderX=/ security=reality tcpSettings.header.type=none"

sed 's|"tcpSettings": {|"wsSettings": { "path": "/mine" }, "tlsSettings": { "serverName": "mine" }, "tcpSettings": {|' "$STOCK" > "$BASE/own.jsonc"
TEMPLATE="$BASE/own.jsonc"
check "blocks of a user's template are not touched" "$(stream "$AT?type=ws&security=tls&sni=a.b&path=/x&host=h.b")" \
  "network=ws security=tls tlsSettings.serverName=mine wsSettings.path=/mine"
sed 's|"__NETWORK__"|"grpc"|' "$STOCK" > "$BASE/own.jsonc"
check "nothing is added to a transport the template fixes" "$(stream "$AT?type=ws&path=/x")" "network=grpc security=none"
TEMPLATE="$STOCK"

##########################################################################
group "ENCRYPTION"
##########################################################################
KEY=8a6PgjL3TV9OykLXm3Rmf37V131XmTItXCuzTyKdKhk
E=mlkem768x25519plus.native.0rtt
enc() { render "$1" "$2" 2>&1 | sed -n 's/.*"encryption": "\([^"]*\)".*/\1/p; s/^skipping link: //p'; }
check "the value reaches Xray that knows it" \
  "$(for v in 25.8.29 25.9.11 26.11.9 26.12.22; do [ "$(enc "$AT?encryption=$E.$KEY" $v)" = "$E.$KEY" ] && printf 'y '; done)" "y y y y "
check "an older one gets a reason" "$(enc "$AT?encryption=$E.$KEY" 25.1.30)" "VLESS encryption needs Xray 25.8.29 or newer"
check "none, nothing and unknown words stay none" \
  "$(for q in encryption=none encryption= x=1 encryption=auto; do enc "$AT?$q" 25.1.30; done | tr '\n' ' ')" "none none none none "
sed 's|"encryption": "none"|"encryption": "mine"|' "$STOCK" > "$BASE/own.jsonc"; TEMPLATE="$BASE/own.jsonc"
check "a value of the user's template is not touched" "$(enc "$AT?encryption=$E.$KEY" 26.11.9)" "mine"
TEMPLATE="$STOCK"
# The converter must refuse exactly what the engines refuse.
i=0; differ=""
for e in $E.$KEY $E.$KEY.$KEY $E.100-111-1111.75-0-111.50-0-3333.$KEY $E.100-35-35.$KEY $E.100-34-40.$KEY \
  $E.50-111-1111.$KEY $E.100-111.$KEY $E.100-50-40.$KEY $E.101-50-60.$KEY $E.$KEY.100-111-1111 $E.x.$KEY $E.${KEY}A $E.$KEY= $E $E. $E.bad \
  mlkem768x25519plus.xorpub.1rtt.$KEY mlkem768x25519plus.random.0rtt.$KEY mlkem768x25519plus.native.600s.$KEY \
  mlkem768x25519plus.foo.0rtt.$KEY mlkem768.native.0rtt.$KEY; do
  i=$((i + 1)); [ -x "$ENGINES/xray" ] || break
  ours=yes; render "$AT?encryption=$e" 26.11.9 > /dev/null 2>&1 || ours=no
  echo '{"outbounds":[{"protocol":"vless","settings":{"address":"192.0.2.1","port":1,"id":"'$ID'","encryption":"'$e'"}}]}' > "$BASE/e.json"
  for x in xray xray-flat; do
    theirs=yes; "$ENGINES/$x" run -test -c "$BASE/e.json" > /dev/null 2>&1 || theirs=no
    [ "$ours" = "$theirs" ] || differ="$differ$i:$x:$ours/$theirs "
  done
  # Mihomo may take more than Xray does, but nothing passed on may break its config.
  [ "$ours" = yes ] && [ -x "$ENGINES/mihomo" ] || continue
  printf 'proxies:\n- {name: a, type: vless, server: 192.0.2.1, port: 1, uuid: %s, encryption: "%s"}\n' "$ID" "$e" > "$BASE/e.yaml"
  "$ENGINES/mihomo" -d "$BASE" -t -f "$BASE/e.yaml" > /dev/null 2>&1 || differ="$differ$i:mihomo "
done
if [ -x "$ENGINES/xray" ]; then check "valid and broken values are told apart as Xray does" "$differ" ""
else skip "xray is not available"; fi

printf '%s\n' "$AT?encryption=$E.$KEY#e" "$AT?encryption=none#n" "$AT?encryption=$E.bad#b" > "$BASE/three"
awk '{ printf "%d\t%s\n", 20000 + NR, $0 }' "$BASE/three" > "$BASE/ports"
"$BIN/proxy2mihomo.lua" --batch --ports "$BASE/ports" --vless-template "$SHARE/watchdog-mihomo-vless-outbound.template.yaml" > "$BASE/m.yaml" 2> "$BASE/m.err"
check "Mihomo gets it only where it is set" "$(grep -c "^    encryption: .*$KEY" "$BASE/m.yaml") $(grep -c 'encryption:' "$BASE/m.yaml")" "1 1"
check "  a broken value is named" "$(cat "$BASE/m.err")" "unsupported-port: 20003 VLESS: invalid encryption value"
"$BIN/proxy2singbox.lua" --batch --ports "$BASE/ports" 2>&1 > /dev/null | sed 's/^unsupported-port: //' > "$BASE/s.err"
check "sing-box has none of it" "$(cut -d' ' -f1 "$BASE/s.err" | tr '\n' ' ')$(sed -n '1s/^[0-9]* //p' "$BASE/s.err")" \
  "20001 20003 VLESS encryption is not supported by sing-box"

##########################################################################
group "WATCHDOG: real traffic, and the link applied to 03_outbounds.json"
##########################################################################
if [ "${TPM_DISPOSABLE:-0}" = 1 ] && [ -x "$ENGINES/xray-nested" ] && [ -x "$ENGINES/xray-flat" ] && [ -x "$ENGINES/sing-box" ]; then
  cp /etc/config/tproxy-manager "$BASE/uci.saved"; cp /usr/bin/xray "$BASE/xray.saved"
  pids=""
  cleanup() {
    for p in $pids; do kill "$p" 2>/dev/null; done
    cp "$BASE/uci.saved" /etc/config/tproxy-manager; cp "$BASE/xray.saved" /usr/bin/xray
  }
  trap cleanup EXIT

  "$ENGINES/sing-box" generate tls-keypair example.com > "$BASE/pair"
  sed -n '/BEGIN PRIVATE/,/END PRIVATE/p' "$BASE/pair" > "$BASE/key.pem"
  sed -n '/BEGIN CERT/,/END CERT/p' "$BASE/pair" > "$BASE/cert.pem"
  "$ENGINES/sing-box" generate reality-keypair > "$BASE/reality"
  PRIV="$(sed -n 's/^PrivateKey: //p' "$BASE/reality")"; PUB="$(sed -n 's/^PublicKey: //p' "$BASE/reality")"
  PIN="$(python3 -c 'import base64,hashlib,sys; print(hashlib.sha256(base64.b64decode("".join(l for l in open(sys.argv[1]) if "--" not in l))).hexdigest())' "$BASE/cert.pem")"

  # The server turns away a wrong path, Host or SNI, so a lost one is a dead link.
  U='"protocol":"vless","settings":{"decryption":"none","clients":[{"id":"'$ID'"}]}'
  V='"protocol":"vless","settings":{"decryption":"none","clients":[{"id":"'$ID'","flow":"xtls-rprx-vision"}]}'
  T='"security":"tls","tlsSettings":{"rejectUnknownSni":true,"certificates":[{"certificateFile":"'$BASE/cert.pem'","keyFile":"'$BASE/key.pem'"}]}'
  R='"security":"reality","realitySettings":{"dest":"127.0.0.1:22007","serverNames":["example.com"],"privateKey":"'$PRIV'","shortIds":["01ab"]}'
  I='"listen":"127.0.0.1","port"'
  cat > "$BASE/server.json" <<JSON
{"log":{"loglevel":"error"},"inbounds":[
{$I:22001,$U,"streamSettings":{"network":"ws",$T,"wsSettings":{"path":"/ws","host":"h.example"}}},
{$I:22002,$U,"streamSettings":{"network":"ws","wsSettings":{"path":"/ws","host":"h.example"}}},
{$I:22003,$U,"streamSettings":{"network":"httpupgrade",$T,"httpupgradeSettings":{"path":"/hu","host":"h.example"}}},
{$I:22004,$U,"streamSettings":{"network":"grpc",$T,"grpcSettings":{"serviceName":"svc"}}},
{$I:22005,$U,"streamSettings":{"network":"grpc",$R,"grpcSettings":{"serviceName":"svc"}}},
{$I:22006,$U,"streamSettings":{"network":"xhttp",$T,"xhttpSettings":{"path":"/xh","host":"h.example"}}},
{$I:22007,$V,"streamSettings":{"network":"tcp",$T}},
{$I:22008,$V,"streamSettings":{"network":"tcp",$R}},
{$I:22009,$U,"streamSettings":{"network":"tcp"}},
{$I:22010,$U,"streamSettings":{"network":"tcp","tcpSettings":{"header":{"type":"http"}}}},
{$I:22011,$U,"streamSettings":{"network":"xhttp",$R,"xhttpSettings":{"path":"/xh"}}}
],"outbounds":[{"protocol":"freedom"}]}
JSON
  cat > "$BASE/http.py" <<'PY'
import socket, threading
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 22000)); s.listen(64)
def serve(c):
    c.recv(4096); c.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
    # The client closes first: a sing-box server may lose an answer that is
    # followed by an immediate close, over WebSocket and gRPC to Xray 25.1.30.
    c.settimeout(5)
    try: c.recv(1)
    except OSError: pass
    c.close()
while True:
    threading.Thread(target=serve, args=(s.accept()[0],), daemon=True).start()
PY
  python3 "$BASE/http.py" & pids="$pids $!"
  "$ENGINES/xray-nested" run -c "$BASE/server.json" > "$BASE/server.log" 2>&1 & pids="$pids $!"
  # Encryption needs a newer server; since 26 it reaches the loopback only by rule.
  "$ENGINES/xray" vlessenc > "$BASE/enc"
  pair() { sed -n "s/^\"$1\": \"\(.*\)\"/\1/p" "$BASE/enc" | sed -n "$2p"; }
  cat > "$BASE/eserver.json" <<JSON
{"log":{"loglevel":"error"},"inbounds":[
{$I:22021,"protocol":"vless","settings":{"decryption":"$(pair decryption 1)","clients":[{"id":"$ID"}]}},
{$I:22022,"protocol":"vless","settings":{"decryption":"$(pair decryption 2)","clients":[{"id":"$ID","flow":"xtls-rprx-vision"}]}},
{$I:22023,"protocol":"vless","settings":{"decryption":"$(pair decryption 1)","clients":[{"id":"$ID"}]},"streamSettings":{"network":"ws",$T,"wsSettings":{"path":"/ws"}}}
],"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow"}]}}]}
JSON
  "$ENGINES/xray" run -c "$BASE/eserver.json" > "$BASE/eserver.log" 2>&1 & pids="$pids $!"
  sleep 2
  grep -i "failed" "$BASE/server.log" "$BASE/eserver.log"

  AT="vless://$ID@127.0.0.1"
  Q="security=tls&sni=example.com&fp=chrome&allowInsecure=1&pcs=$PIN"
  R="security=reality&sni=example.com&pbk=$PUB&sid=01ab&fp=chrome"
  cat > "$BASE/links" <<LIST
$AT:22001?type=ws&path=%2Fws&host=h.example&$Q#ws-tls
$AT:22002?type=ws&path=%2Fws&host=h.example&security=none#ws
$AT:22003?type=httpupgrade&path=%2Fhu&host=h.example&$Q#httpupgrade-tls
$AT:22004?type=grpc&serviceName=svc&$Q#grpc-tls
$AT:22005?type=grpc&serviceName=svc&$R#grpc-reality
$AT:22006?type=xhttp&path=%2Fxh&host=h.example&mode=auto&$Q#xhttp-tls
$AT:22007?type=tcp&flow=xtls-rprx-vision&$Q#tcp-tls
$AT:22008?type=tcp&flow=xtls-rprx-vision&$R#tcp-reality
$AT:22009?type=tcp&security=none#tcp
$AT:22010?type=tcp&headerType=http&host=h.example&path=%2F&security=none#tcp-http
$AT:22011?type=xhttp&path=%2Fxh&$R#xhttp-reality
$AT:22021?type=tcp&security=none&encryption=$(pair encryption 1)#enc-x25519
$AT:22022?type=tcp&security=none&flow=xtls-rprx-vision&encryption=$(pair encryption 2)#enc-mlkem
$AT:22023?type=ws&path=%2Fws&encryption=$(pair encryption 1)&$Q#enc-ws-tls
$AT:22009?type=tcp&security=none&encryption=$E.bad#enc-broken
$AT:22001?type=ws&path=%2Fwrong&host=h.example&$Q#ws-wrong-path
LIST
  # The layout of an older install: the link lives in 03_outbounds.json.
  CONF="$BASE/conf"; mkdir -p "$CONF"
  echo '{"log":{"loglevel":"error"}}' > "$CONF/01_log.json"
  echo '{"inbounds":[{"listen":"127.0.0.1","port":22100,"protocol":"socks","settings":{"udp":false}}]}' > "$CONF/02_inbounds.json"
  printf '#!/bin/sh\nexit 0\n' > "$BASE/service"; chmod +x "$BASE/service"
  uci -q batch <<UCI
set tproxy-manager.main.proxy_engine='xray'
set tproxy-manager.main.watchdog_links_file='$BASE/links'
set tproxy-manager.main.watchdog_check_url='http://127.0.0.1:22000/'
set tproxy-manager.main.watchdog_batch_check_enabled='1'
set tproxy-manager.main.watchdog_batch_check_fallback='0'
set tproxy-manager.main.watchdog_outbound_file='$CONF/03_outbounds.json'
set tproxy-manager.main.watchdog_service_path='$BASE/service'
commit tproxy-manager
UCI
  STATES="$(/usr/bin/tproxy-manager-watchdog.sh status | sed -n 's/^LINK_STATE_DIR=//p')"
  hash_of() { printf '%s' "$(sed -n "/#$1\$/p" "$BASE/links")" | md5sum | cut -d' ' -f1; }
  names() { # <status>
    sed 's/.*#//' "$BASE/links" | while read -r n; do
      grep -qx "LAST_STATUS=['\"]*$1['\"]*" "$STATES/$(hash_of "$n").state" 2>/dev/null && printf '%s ' "$n"
    done
  }
  for x in xray-nested xray xray-flat; do
    cp "$ENGINES/$x" /usr/bin/xray
    rm -f "${STATES:?}"/*.state "$CONF/03_outbounds.json"
    /usr/bin/tproxy-manager-watchdog.sh check-all > "$BASE/scan.log" 2>&1 || tail -5 "$BASE/scan.log"
    enc="enc-x25519 enc-mlkem enc-ws-tls "; no=""
    [ "$x" != xray-nested ] || { no="$enc"; enc=""; }
    check "$(xray version | sed -n '1s/^\(Xray [0-9.]*\).*/\1/p'): alive" "$(names alive)" \
      "ws-tls ws httpupgrade-tls grpc-tls grpc-reality xhttp-tls tcp-tls tcp-reality tcp tcp-http xhttp-reality $enc"
    check "  unsupported" "$(names unsupported)" "${no}enc-broken "
    check "  dead" "$(names dead)" "ws-wrong-path "
    for n in ws-tls grpc-reality tcp-reality ${enc:+enc-mlkem}; do
      /usr/bin/tproxy-manager-watchdog.sh apply-link "$(hash_of $n)" > "$BASE/apply.log" 2>&1 || tail -5 "$BASE/apply.log"
      xray run -confdir "$CONF" > "$BASE/client.log" 2>&1 & client=$!
      sleep 1
      check "  $n applied to 03_outbounds.json carries traffic" \
        "$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 --proxy socks5h://127.0.0.1:22100 http://127.0.0.1:22000/)" "204"
      kill "$client"; wait "$client" 2>/dev/null
    done
  done
  cp "$ENGINES/xray-nested" /usr/bin/xray
  /usr/bin/tproxy-manager-watchdog.sh test-link "$(hash_of enc-mlkem)" > /dev/null 2>&1
  check "a single check tells which Xray is needed" \
    "$(sed -n 's/^LAST_REQUEST_TIME_TEXT=//p' "$STATES/$(hash_of enc-mlkem).state")" "VLESS encryption needs Xray 25.8.29 or newer"

  for engine in mihomo singbox; do
    [ -x "$ENGINES/mihomo" ] || { skip "mihomo is not available"; continue; }
    uci set "tproxy-manager.main.proxy_engine=$engine"; uci commit tproxy-manager
    rm -f "${STATES:?}"/*.state
    /usr/bin/tproxy-manager-watchdog.sh check-all > "$BASE/scan.log" 2>&1 || tail -5 "$BASE/scan.log"
    if [ "$engine" = mihomo ]; then yes="enc-x25519 enc-mlkem enc-ws-tls "; no="enc-broken "
    else yes=""; no="enc-x25519 enc-mlkem enc-ws-tls enc-broken "; fi
    check "$engine: encrypted links alive" "$(names alive | tr ' ' '\n' | grep '^enc' | tr '\n' ' ')" "$yes"
    check "  unsupported" "$(names unsupported | tr ' ' '\n' | grep '^enc' | tr '\n' ' ')" "$no"
    check "  a link without encryption works as before" "$(names alive | tr ' ' '\n' | grep -cx 'tcp-reality')" "1"
  done
  rm -f "${STATES:?}"/*.state
  cleanup; trap - EXIT
else
  skip "real traffic needs a disposable system with the pinned engines"
fi

rm -rf "$BASE"
printf '\n%d passed, %d failed, %d skipped\n' "$pass" "$fail" "$skipped"
[ "$fail" -eq 0 ]
