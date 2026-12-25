#!/bin/sh
#
# VMess, Trojan, Shadowsocks, TUIC and AnyTLS links: parsing, the outbound of each
# engine, and the whole Watchdog check against real servers.
#
# The last part starts sing-box and Xray servers on the loopback and points the
# package's own UCI config at them, so it runs only with TPM_DISPOSABLE=1.

BIN="${TPM_STAGE_BIN:-/usr/bin}"
SHARE="${TPM_STAGE_SHARE:-/usr/share/tproxy-manager}"
ENGINES="${TPM_ENGINES:-/nonexistent}"
BASE="${TPM_TEST_BASE:-/tmp/tpm-test-run}/protocols"
rm -rf "$BASE"; mkdir -p "$BASE"

pass=0; fail=0; skipped=0
check() {
  if [ "$2" = "$3" ]; then pass=$((pass + 1)); printf '  PASS %s\n' "$1"
  else fail=$((fail + 1)); printf "  FAIL %s  <- got '%s', want '%s'\n" "$1" "$2" "$3"; fi
}
skip() { skipped=$((skipped + 1)); printf '  SKIP %s\n' "$1"; }
group() { printf '\n== %s ==\n' "$1"; }
b64() { python3 -c 'import base64,sys; sys.stdout.write(base64.b64encode(sys.argv[1].encode()).decode())' "$1"; }

ID=11111111-2222-3333-4444-555555555555
KEY16='MDEyMzQ1Njc4OWFiY2RlZg=='

##########################################################################
group "PARSE"
##########################################################################
cat > "$BASE/show.lua" <<'LUA'
local parse = require "tproxy_manager.proxy_parse"
local link, err = parse.parse(arg[1])
if not link then print("! " .. tostring(err)); os.exit() end
local out = {}
for key in arg[2]:gmatch("[^,]+") do
  local v = link[key]
  out[#out + 1] = type(v) == "table" and table.concat(v, "+") or tostring(v)
end
print(table.concat(out, "|"))
LUA
show() { lua "$BASE/show.lua" "$1" "$2"; }

VJ='{"v":"2","ps":"Узел 1","add":"h.example","port":"443","id":"'$ID'","aid":"0","scy":"auto","net":"ws","type":"none","host":"cdn.example","path":"/ws?ed=2048","tls":"tls","sni":"","alpn":"h2,http/1.1","fp":"chrome"}'
check "vmess JSON" "$(show "vmess://$(b64 "$VJ")" remarks,address,port,uuid,network,host,path,security,sni,alpn,fp)" \
  "Узел 1|h.example|443|$ID|ws|cdn.example|/ws?ed=2048|tls|cdn.example|http/1.1|chrome"
check "vmess JSON with numeric port and an unknown cipher" \
  "$(show "vmess://$(b64 '{"ps":"n","add":"1.2.3.4","port":80,"id":"'$ID'","aid":64,"scy":"weird"}')" address,port,alter_id,cipher,network,security)" \
  "1.2.3.4|80|64|auto|tcp|none"
check "vmess://uuid@host" "$(show "vmess://$ID@[2001:db8::1]:443?type=grpc&serviceName=s&security=tls&sni=a.b#x%20y" remarks,address,network,service_name,sni)" \
  "x y|2001:db8::1|grpc|s|a.b"
check "vmess with a broken UUID" "$(show "vmess://$(b64 '{"add":"1.2.3.4","port":80,"id":"nope"}')" port)" "! VMess: invalid UUID"
check "vmess with garbage" "$(show 'vmess://%%%' port | cut -c1-8)" "! VMess:"
check "trojan defaults to TLS and keeps a plus" "$(show 'trojan://p%40ss+w@h.example:443?allowInsecure=1#t' password,security,network,allow_insecure)" \
  "p@ss+w|tls|tcp|true"
check "trojan with a wrong REALITY key" "$(show 'trojan://p@h.example:443?security=reality&pbk=AAAA' port)" "! Trojan: invalid REALITY public key"
check "ss, base64 user part" "$(show "ss://$(b64 'chacha20-poly1305:a:b/c')@h.example:8388#s" method,password,plugin)" \
  "chacha20-ietf-poly1305|a:b/c|"
check "ss, whole link in base64" "$(show "ss://$(b64 'aes-256-gcm:p@s/s@1.2.3.4:8388')#old" remarks,address,port,password)" "old|1.2.3.4|8388|p@s/s"
check "ss 2022, plain user part" "$(show 'ss://2022-blake3-aes-128-gcm:MDEyMzQ1Njc4OWFiY2RlZg%3D%3D@h.example:1' password)" "$KEY16"
check "ss 2022, key of a wrong size" "$(show 'ss://2022-blake3-aes-256-gcm:MDEyMzQ1Njc4OWFiY2RlZg%3D%3D@h.example:1' port)" \
  "! Shadowsocks: invalid key for 2022-blake3-aes-256-gcm"
check "ss with a stream cipher" "$(show "ss://$(b64 'rc4-md5:x')@h.example:1" port)" "! Shadowsocks: unsupported cipher rc4-md5"
check "ss plugin" "$(show "ss://$(b64 'aes-128-gcm:x')@h.example:1/?plugin=simple-obfs%3Bobfs%3Dhttp%3Bobfs-host%3Da.b" plugin,plugin_opts)" \
  "obfs-local|obfs=http;obfs-host=a.b"
check "tuic" "$(show "tuic://$ID:p%3Aw@h.example:443?congestion_control=bbr&udp_relay_mode=quic&allow_insecure=1&sni=a.b" uuid,password,congestion,udp_relay_mode,alpn,allow_insecure)" \
  "$ID|p:w|bbr|quic|h3|true"
check "tuic v4" "$(show 'tuic://token@h.example:443' port)" "! TUIC: missing password (TUIC v4 is not supported)"
check "anytls" "$(show 'anytls://pw@h.example:443/?sni=a.b&insecure=1' password,sni,allow_insecure)" "pw|a.b|true"
check "a port out of range" "$(show 'anytls://pw@h.example:70000' port)" "! AnyTLS: invalid port"
check "a line break in a value stays out of the reason" "$(show 'trojan://p@h.example:443?security=a%0Ab' port)" "! Trojan: unknown security a?b"
check "VLESS and HY2 are parsed as before" \
  "$(show "vless://$ID@h.example:443?type=ws" uuid,network) $(show 'hy2://p@h.example:1' auth)" "$ID|ws p"

cat > "$BASE/ui.lua" <<'LUA'
local links = require "tproxy_manager.proxy_links"
for line in io.lines(arg[1]) do
  local e = links.parse_link_line(line)
  print(e and (e.protocol_label .. "|" .. e.comment) or "-")
end
LUA
{ echo "vmess://$(b64 "$VJ")"; echo "ss://x@h:1#%D0%90"; echo "tuic://x@h:1 # note"; echo "ssr://abc"; echo "wss://x"; } > "$BASE/ui.txt"
check "the list shows protocol and name" "$(lua "$BASE/ui.lua" "$BASE/ui.txt" | tr '\n' ' ')" "VMess|Узел 1 SS|А TUIC|note - - "

##########################################################################
group "GENERATE: what each engine cannot run is named, the rest is accepted"
##########################################################################
REALITY="security=reality&pbk=gkxLlrezdTjW03joL4PVcYM2GSNLrafqUiyyYTPmszU&sid=01ab&sni=example.com"
SS="ss://$(b64 'aes-256-gcm:pw')@192.0.2.1:8388"
cat > "$BASE/matrix" <<LIST
vmess://$ID@192.0.2.1:443#1
vmess://$ID@192.0.2.1:443?type=ws&security=tls&host=a.b&path=/x&fp=bogus&alpn=h2#2
vmess://$ID@192.0.2.1:443?type=httpupgrade&security=tls&host=a.b&path=/x#3
vmess://$ID@192.0.2.1:443?type=grpc&$REALITY&serviceName=s#4
vmess://$ID@192.0.2.1:443?type=http&security=tls&host=a.b,c.d&path=/x#5
vmess://$ID@192.0.2.1:443?type=tcp&headerType=http&host=a.b,c.d&path=/x#6
vmess://$ID@192.0.2.1:443?type=xhttp&security=tls&path=/x&mode=auto#7
vmess://$ID@192.0.2.1:443?type=kcp#8
trojan://p%27%22%5C%25@192.0.2.1:443?allowInsecure=1&fp=firefox&alpn=h2,http/1.1#it's "9" %25
trojan://p@192.0.2.1:443?type=ws&path=/x&host=a.b#10
trojan://p@192.0.2.1:443?type=grpc&serviceName=s&mode=multi#11
trojan://p@192.0.2.1:443?$REALITY#12
trojan://p@192.0.2.1:443?security=none#13
$SS#14
ss://$(b64 "2022-blake3-aes-128-gcm:$KEY16:$KEY16")@192.0.2.1:8388#15
$SS?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Da.b#16
$SS?plugin=v2ray-plugin%3Btls%3Bhost%3Da.b%3Bpath%3D%2Fx#17
$SS?plugin=shadow-tls%3Bx#18
$SS?type=ws&security=tls&path=/x&sni=a.b#19
tuic://$ID:p@192.0.2.1:443?congestion_control=new_reno&sni=a.b&fp=chrome#20
anytls://p@192.0.2.1:443?sni=a.b&fp=chrome#21
LIST
awk '{ printf "%d\t%s\n", 20000 + NR, $0 }' "$BASE/matrix" > "$BASE/ports"
refused() { sed -n 's/^unsupported-port: 200\([0-9]*\) .*/\1/p' "$1" | sed 's/^0//' | tr '\n' ' '; }

"$BIN/proxy2mihomo.lua" --batch --ports "$BASE/ports" > "$BASE/m.yaml" 2> "$BASE/m.err"
check "Mihomo refuses by name" "$(refused "$BASE/m.err")" "7 8 13 18 19 "
"$BIN/proxy2singbox.lua" --batch --ports "$BASE/ports" > "$BASE/s.json" 2> "$BASE/s.err"
check "sing-box refuses by name" "$(refused "$BASE/s.err")" "7 8 18 19 "
if [ -x "$ENGINES/mihomo" ]; then
  "$ENGINES/mihomo" -d "$BASE" -t -f "$BASE/m.yaml" > "$BASE/log" 2>&1
  check "Mihomo accepts the rest" "$?" "0"; grep -i error "$BASE/log"
else skip "mihomo is not available"; fi
if [ -x "$ENGINES/sing-box" ]; then
  "$ENGINES/sing-box" check -c "$BASE/s.json" > "$BASE/log" 2>&1
  check "sing-box accepts the rest" "$?" "0"; cat "$BASE/log"
else skip "sing-box is not available"; fi

xray_render() { # <link> <version> [args]
  printf '%s\n' "$1" > "$BASE/one"; _v="$2"; shift 2
  XRAY_VERSION="$_v" "$BIN/vless2json.sh" -r "$BASE/one" -t "$SHARE/watchdog-generic-outbound.template.jsonc" "$@"
}
for name in xray-nested xray xray-flat; do
  x="$ENGINES/$name"
  if [ ! -x "$x" ]; then skip "$name is not available"; continue; fi
  ver="$("$x" version | sed -n 1p)"; bad=""; no=""
  while IFS="$(printf '\t')" read -r n link; do
    n=$((n - 20000)); xray_render "$link" "$ver" > "$BASE/x.json" 2> "$BASE/x.err"
    case $? in
      0) "$x" -test -format json -c "$BASE/x.json" > "$BASE/log" 2>&1 || { bad="$bad$n "; tail -1 "$BASE/log"; } ;;
      3) no="$no$n " ;;
      *) bad="$bad$n " ;;
    esac
  done < "$BASE/ports"
  check "$(echo "$ver" | cut -d' ' -f1,2) refuses by name" "$no" "5 8 13 16 17 18 20 21 "
  check "  and accepts the rest" "$bad" ""
done
check "the reason reaches the caller" "$(xray_render "tuic://$ID:p@h.example:443" 'Xray 26.12.22' 2>&1; echo $?)" \
  "$(printf 'skipping link: TUIC is not supported by Xray\n3')"
check "allowInsecure only where Xray still reads it" \
  "$(for v in 25.1.30 25.12.8 26.2.6 ''; do xray_render 'trojan://p@h.example:443?allowInsecure=1' "Xray $v" | grep -c allowInsecure; done | tr '\n' ' ')" "1 1 0 0 "

cat > "$BASE/shape.lua" <<'LUA'
local x = require "tproxy_manager.xray_outbound"
local function ob(p) return p == "vmess"
  and { protocol = p, settings = { vnext = { { address = "a", port = 1, users = { { id = "u", security = "auto" } } } } } }
  or { protocol = p, settings = { servers = { { address = "a", port = 1, password = "w", method = "m" } } } } end
for _, p in ipairs({ "vmess", "trojan", "shadowsocks" }) do
  local o = ob(p)
  io.write(tostring(x.adapt(o, "26.11.9")), " ", tostring(x.adapt(o, "26.12.22")), " ", o.settings.address, " ",
    tostring(o.settings.encryption), " ", tostring(x.adapt(o, "25.12.8")), " ", tostring(x.adapt(o, "25.9.11")), " ",
    tostring((o.settings.vnext or o.settings.servers)[1].port), "|")
end
LUA
check "the installed version decides the shape, both ways" "$(lua "$BASE/shape.lua")" \
  "false true a nil false true 1|false true a nil false true 1|false true a nil false true 1|"

printf 'ss://bad\n# c\nssr://x\n' > "$BASE/none"
"$BIN/proxy2singbox.lua" -r "$BASE/none" --outbounds > /dev/null 2>&1; a=$?
"$BIN/proxy2mihomo.lua" -r "$BASE/none" --provider > /dev/null 2>&1; b=$?
check "nothing but an unusable link is code 3, not a failure" "$a $b" "3 3"

##########################################################################
group "WATCHDOG: every protocol through real engines and servers"
##########################################################################
if [ "${TPM_DISPOSABLE:-0}" = 1 ] && [ -x "$ENGINES/sing-box" ] && [ -x "$ENGINES/xray-nested" ] && [ -x "$ENGINES/mihomo" ]; then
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
  T='"tls":{"enabled":true,"server_name":"example.com","certificate_path":"'$BASE/cert.pem'","key_path":"'$BASE/key.pem'"'
  L='"listen":"127.0.0.1","listen_port"'
  VU='"users":[{"uuid":"'$ID'"}]'; TU='"users":[{"password":"pw"}]'
  cat > "$BASE/server.json" <<JSON
{"log":{"level":"error"},"inbounds":[
{"type":"vmess",$L:21001,$VU},
{"type":"vmess",$L:21002,$VU,$T},"transport":{"type":"ws","path":"/ws"}},
{"type":"vmess",$L:21004,$VU,$T},"transport":{"type":"grpc","service_name":"svc"}},
{"type":"vmess",$L:21005,$VU,$T},"transport":{"type":"http","path":"/h2"}},
{"type":"trojan",$L:21011,$TU,$T}},
{"type":"trojan",$L:21012,$TU,$T},"transport":{"type":"ws","path":"/ws"}},
{"type":"trojan",$L:21013,$TU,$T},"transport":{"type":"grpc","service_name":"svc"}},
{"type":"trojan",$L:21014,$TU,"tls":{"enabled":true,"server_name":"example.com","reality":{"enabled":true,"handshake":{"server":"127.0.0.1","server_port":21011},"private_key":"$PRIV","short_id":["01ab"]}}},
{"type":"shadowsocks",$L:21021,"method":"aes-256-gcm","password":"pw"},
{"type":"shadowsocks",$L:21022,"method":"chacha20-ietf-poly1305","password":"pw"},
{"type":"shadowsocks",$L:21023,"method":"2022-blake3-aes-128-gcm","password":"$KEY16"},
{"type":"tuic",$L:21031,"users":[{"uuid":"$ID","password":"pw"}],"congestion_control":"bbr",$T,"alpn":["h3"]}},
{"type":"anytls",$L:21041,$TU,$T}}
],"outbounds":[{"type":"direct"}]}
JSON
  XT='"security":"tls","tlsSettings":{"certificates":[{"certificateFile":"'$BASE/cert.pem'","keyFile":"'$BASE/key.pem'"}]}'
  XV='"protocol":"vmess","settings":{"clients":[{"id":"'$ID'"}]}'
  # HTTPUpgrade is served by Xray: a sing-box server refuses the headers of Xray 26.
  cat > "$BASE/xserver.json" <<JSON
{"log":{"loglevel":"error"},"inbounds":[
{"listen":"127.0.0.1","port":21051,$XV,"streamSettings":{"network":"tcp","tcpSettings":{"header":{"type":"http"}}}},
{"listen":"127.0.0.1","port":21003,$XV,"streamSettings":{"network":"httpupgrade",$XT,"httpupgradeSettings":{"path":"/hu"}}},
{"listen":"127.0.0.1","port":21052,$XV,"streamSettings":{"network":"xhttp",$XT,"xhttpSettings":{"path":"/xh"}}}
],"outbounds":[{"protocol":"freedom"}]}
JSON
  cat > "$BASE/http.py" <<'PY'
import socket, threading
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 21000)); s.listen(64)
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
  "$ENGINES/sing-box" run -c "$BASE/server.json" > "$BASE/server.log" 2>&1 & pids="$pids $!"
  "$ENGINES/xray-nested" run -c "$BASE/xserver.json" > "$BASE/xserver.log" 2>&1 & pids="$pids $!"
  sleep 2
  cat "$BASE/server.log"

  H=127.0.0.1; PIN="$(python3 -c 'import base64,hashlib,sys; print(hashlib.sha256(base64.b64decode("".join(l for l in open(sys.argv[1]) if "--" not in l))).hexdigest())' "$BASE/cert.pem")"
  # Xray 26 has no allowInsecure and does not read the system roots: it needs the pin.
  Q="security=tls&sni=example.com&allowInsecure=1&pcs=$PIN"
  cat > "$BASE/links" <<LIST
vmess://$(b64 '{"ps":"vmess-tcp","add":"127.0.0.1","port":"21001","id":"'$ID'","aid":"0","net":"tcp","type":"none","tls":""}')
vmess://$(b64 '{"ps":"vmess-ws","add":"127.0.0.1","port":21002,"id":"'$ID'","net":"ws","path":"/ws","host":"example.com","tls":"tls","alpn":"h2,http/1.1","insecure":"1","pcs":"'$PIN'"}')
vmess://$ID@$H:21003?type=httpupgrade&path=/hu&$Q#vmess-httpupgrade
vmess://$ID@$H:21004?type=grpc&serviceName=svc&$Q#vmess-grpc
vmess://$ID@$H:21005?type=http&path=/h2&host=example.com&$Q#vmess-h2
vmess://$ID@$H:21051?type=tcp&headerType=http&host=example.com&path=/#vmess-http-header
vmess://$ID@$H:21052?type=xhttp&path=/xh&$Q#vmess-xhttp
trojan://pw@$H:21011?$Q&fp=chrome#trojan-tls
trojan://pw@$H:21012?type=ws&path=/ws&$Q#trojan-ws
trojan://pw@$H:21013?type=grpc&serviceName=svc&$Q#trojan-grpc
trojan://pw@$H:21014?security=reality&sni=example.com&pbk=$PUB&sid=01ab&fp=chrome#trojan-reality
ss://$(b64 'aes-256-gcm:pw')@$H:21021#ss-aes
ss://$(b64 'chacha20-ietf-poly1305:pw@127.0.0.1:21022')#ss-legacy
ss://2022-blake3-aes-128-gcm:MDEyMzQ1Njc4OWFiY2RlZg%3D%3D@$H:21023#ss-2022
tuic://$ID:pw@$H:21031?sni=example.com&alpn=h3&congestion_control=bbr&allow_insecure=1#tuic
anytls://pw@$H:21041?sni=example.com&insecure=1#anytls
ss://$(b64 'aes-256-gcm:wrong')@$H:21021#ss-wrong-password
vmess://$(b64 '{"ps":"broken","add":"127.0.0.1","port":1,"id":"x"}')
LIST
  uci -q batch <<UCI
set tproxy-manager.main.watchdog_links_file='$BASE/links'
set tproxy-manager.main.watchdog_check_url='http://127.0.0.1:21000/'
set tproxy-manager.main.watchdog_batch_check_enabled='1'
set tproxy-manager.main.watchdog_batch_check_fallback='0'
commit tproxy-manager
UCI
  STATES="$(/usr/bin/tproxy-manager-watchdog.sh status | sed -n 's/^LINK_STATE_DIR=//p')"
  cat > "$BASE/names.lua" <<'LUA'
local links = require "tproxy_manager.proxy_links"
for line in io.lines(arg[1]) do
  local e = links.parse_link_line(line)
  local f = io.open(arg[2] .. "/" .. e.hash .. ".state")
  local s = f and f:read("*a") or ""; if f then f:close() end
  if s:match("LAST_STATUS=(%a+)") == arg[3] then io.write(e.comment, " ") end
end
LUA
  names() { lua "$BASE/names.lua" "$BASE/links" "$STATES" "$1"; } # <status>
  scan() { # <engine> [xray binary]
    [ -z "${2:-}" ] || cp "$ENGINES/$2" /usr/bin/xray
    uci set "tproxy-manager.main.proxy_engine=$1"; uci commit tproxy-manager
    rm -f "${STATES:?}"/*.state
    /usr/bin/tproxy-manager-watchdog.sh check-all > "$BASE/scan.log" 2>&1 || tail -5 "$BASE/scan.log"
  }
  COMMON="trojan-tls trojan-ws trojan-grpc trojan-reality ss-aes ss-legacy ss-2022"
  for engine in mihomo singbox; do
    scan "$engine"
    check "$engine: alive" "$(names alive)" \
      "vmess-tcp vmess-ws vmess-httpupgrade vmess-grpc vmess-h2 vmess-http-header $COMMON tuic anytls "
    check "  unsupported" "$(names unsupported)" "vmess-xhttp broken "
    check "  dead" "$(names dead)" "ss-wrong-password "
  done
  for x in xray-nested xray xray-flat; do
    scan xray "$x"
    check "$x: alive" "$(names alive)" \
      "vmess-tcp vmess-ws vmess-httpupgrade vmess-grpc vmess-http-header vmess-xhttp $COMMON "
    check "  unsupported" "$(names unsupported)" "vmess-h2 tuic anytls broken "
    check "  dead" "$(names dead)" "ss-wrong-password "
  done

  reason_of() { # <name in the list> -> state text after a single check
    _h="$(printf '%s' "$(sed -n "/#$1\$/p" "$BASE/links")" | md5sum | cut -d' ' -f1)"
    /usr/bin/tproxy-manager-watchdog.sh test-link "$_h" > /dev/null 2>&1
    sed -n 's/^LAST_REQUEST_TIME_TEXT=//p' "$STATES/$_h.state"
  }
  check "a single check names the engine that cannot run a link" "$(reason_of tuic)" "tuic не поддерживается ядром Xray"
  check "  or its transport" "$(reason_of vmess-h2)" "VMess transport http is not supported by Xray"
  rm -f "${STATES:?}"/*.state
  cleanup; trap - EXIT
else
  skip "the end-to-end part needs a disposable system with the pinned engines"
fi

rm -rf "$BASE"
printf '\n%d passed, %d failed, %d skipped\n' "$pass" "$fail" "$skipped"
[ "$fail" -eq 0 ]
