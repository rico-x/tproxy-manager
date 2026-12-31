#!/bin/sh
#
# Changing the server inside a running engine (hot-switch), with the real engines
# and local proxy servers that differ by the address they go out from. "@03" is the
# old layout, where the managed Xray file is 03_outbounds.json.
#
# Replaces the engine binaries and the package configuration, so it runs only with
# TPM_DISPOSABLE=1, never on a router. TPM_HOT_ENGINES limits the engines.

[ "${TPM_DISPOSABLE:-}" = "1" ] || { echo "  SKIP needs TPM_DISPOSABLE=1"; exit 0; }
command -v python3 >/dev/null 2>&1 || { echo "  SKIP needs python3"; exit 0; }
ENGINES="${TPM_ENGINES:-/engines}"
[ -x "$ENGINES/xray" ] && [ -x "$ENGINES/sing-box" ] || { echo "  SKIP needs the pinned engines"; exit 0; }

HERE="$(cd "$(dirname "$0")" && pwd)"
BASE="${TPM_TEST_BASE:-/tmp/tpm-test-run}/hot-switch"
rm -rf "$BASE"; mkdir -p "$BASE/bin"
# The settings, the list and the files of the engines are replaced below; the next suite needs them back.
tar -cf "$BASE/before.tar" -C / $(cd / && ls -d etc/config/tproxy-manager etc/tproxy-manager etc/xray etc/mihomo etc/sing-box 2>/dev/null)
WD=/usr/bin/tproxy-manager-watchdog.sh
LOG=/tmp/tproxy-manager-watchdog.log
ip link set lo up

pass=0; fail=0; skipped=0
check() {
  if [ "$2" = "$3" ]; then pass=$((pass + 1)); printf '  PASS %s\n' "$1"
  else fail=$((fail + 1)); printf "  FAIL %s  <- got '%s', want '%s'\n" "$1" "$2" "$3"; tail -15 "$LOG" | sed 's/^/       /'; fi
}
group() { printf '\n== %s ==\n' "$1"; }

cat > "$BASE/net.py" <<'EOF'
import os, socket, struct, sys, threading, time
def serve(port, handler):
    s = socket.create_server(("0.0.0.0", port), backlog=64)
    def loop():
        while True:
            c, a = s.accept()
            threading.Thread(target=handler, args=(c, a), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
def echo(c, a):   # names the address the connection came from, then echoes
    try:
        c.recv(3); c.sendall((a[0] + "\n").encode())
        while True:
            d = c.recv(4096)
            if not d: break
            c.sendall(d)
    except OSError: pass
    c.close()
def http(c, a):
    try: c.recv(4096); c.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
    except OSError: pass
    c.close()
def trace(c, a):  # A and C are in one country
    where = {"127.0.1.1": "DE", "127.0.1.2": "NL", "127.0.1.3": "DE"}.get(a[0], "XX")
    try: c.recv(4096); c.sendall(("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nip=%s\nloc=%s\n" % (a[0], where)).encode())
    except OSError: pass
    c.close()
def dial(dst):
    # Bytes: python3-light has no idna codec, which a text host needs.
    s = socket.create_connection((b"127.0.0.1", 10808), 5); s.sendall(b"\5\1\0"); s.recv(2)
    s.sendall(b"\5\1\0\1" + socket.inet_aton(dst) + struct.pack(">H", 9000)); s.recv(10); s.sendall(b"hi\n")
    b = b""
    while not b.endswith(b"\n"):
        d = s.recv(64)
        if not d: raise OSError("closed")
        b += d
    return s, b.decode().strip()
def state(s):
    s.settimeout(3)
    try:
        s.sendall(b"ping"); return "alive" if s.recv(8) == b"ping" else "closed"
    except socket.timeout: return "hanging"
    except OSError: return "closed"
mode = sys.argv[1]
if mode == "origin":
    serve(9000, echo); serve(9001, http); serve(9002, http); serve(9003, trace); time.sleep(3600)
elif mode == "exit":      # which server is in use
    try: a = dial("127.0.3.1")[1]; print({"127.0.1.1": "A", "127.0.1.2": "B", "127.0.1.3": "C", "127.0.1.4": "D", "127.0.1.5": "E"}.get(a, a))
    except OSError: print("none")
elif mode == "count":     # count <flag> <out>: new connections until then, all and refused
    n = bad = 0; s = None
    open(sys.argv[2] + ".ready", "w").close()
    while not os.path.exists(sys.argv[2]):
        n += 1
        try: s = dial("127.0.3.1")[0]; s.close()
        except OSError: bad += 1
        time.sleep(.01)
    with open(sys.argv[3] + ".tmp", "w") as f: f.write("%d %d" % (n, bad))
    os.rename(sys.argv[3] + ".tmp", sys.argv[3])
else:                     # hold <flag> <out>: what became of open connections
    p, d = dial("127.0.3.1")[0], dial("127.0.2.1")[0]
    open(sys.argv[2] + ".ready", "w").close()
    while not os.path.exists(sys.argv[2]): time.sleep(.05)
    with open(sys.argv[3] + ".tmp", "w") as f: f.write("proxied %s, direct %s" % (state(p), state(d)))
    os.rename(sys.argv[3] + ".tmp", sys.argv[3])
EOF
python3 "$BASE/net.py" origin & ORIGIN=$!

U=11111111-2222-3333-4444-55555555555
for n in 1 2; do
  # B does not reach the second check address.
  blocked=1; [ $n = 1 ] || blocked=9002
  cat > "$BASE/server$n.json" <<EOF
{ "log": { "loglevel": "none" }, "inbounds": [ { "listen": "127.0.0.1", "port": 700$n, "protocol": "vless",
  "settings": { "clients": [ { "id": "$U$n" } ], "decryption": "none" } } ],
  "outbounds": [ { "protocol": "freedom", "sendThrough": "127.0.1.$n", "settings": { "finalRules": [ { "action": "allow" } ] } },
  { "protocol": "blackhole", "tag": "none" } ],
  "routing": { "rules": [ { "type": "field", "port": "$blocked", "outboundTag": "none" } ] } }
EOF
  "$ENGINES/xray" run -format json -c "$BASE/server$n.json" >/dev/null 2>&1 &
  eval "SERVER$n=$!"
done
LINK_A="vless://${U}1@127.0.0.1:7001?type=tcp&security=none&encryption=none#A"
LINK_B="vless://${U}2@127.0.0.1:7002?type=tcp&security=none&encryption=none#B"
HASH_A="$(printf %s "$LINK_A" | md5sum | cut -d' ' -f1)"
HASH_B="$(printf %s "$LINK_B" | md5sum | cut -d' ' -f1)"
# The other protocols: Shadowsocks C, VMess D, and E, which is Trojan for Xray and
# AnyTLS for the engines that have it.
"$ENGINES/sing-box" generate tls-keypair example.com > "$BASE/pair"
sed -n '/BEGIN PRIVATE/,/END PRIVATE/p' "$BASE/pair" > "$BASE/key.pem"
sed -n '/BEGIN CERT/,/END CERT/p' "$BASE/pair" > "$BASE/cert.pem"
cat > "$BASE/others.json" <<EOF
{ "log": { "loglevel": "none" }, "inbounds": [
  { "tag": "C", "listen": "127.0.0.1", "port": 7003, "protocol": "shadowsocks", "settings": { "method": "aes-256-gcm", "password": "pw", "network": "tcp" } },
  { "tag": "D", "listen": "127.0.0.1", "port": 7004, "protocol": "vmess", "settings": { "clients": [ { "id": "${U}4" } ] } },
  { "tag": "E", "listen": "127.0.0.1", "port": 7005, "protocol": "trojan", "settings": { "clients": [ { "password": "pw" } ] },
    "streamSettings": { "security": "tls", "tlsSettings": { "certificates": [ { "certificateFile": "$BASE/cert.pem", "keyFile": "$BASE/key.pem" } ] } } } ],
  "outbounds": [
    { "tag": "oC", "protocol": "freedom", "sendThrough": "127.0.1.3", "settings": { "finalRules": [ { "action": "allow" } ] } },
    { "tag": "oD", "protocol": "freedom", "sendThrough": "127.0.1.4", "settings": { "finalRules": [ { "action": "allow" } ] } },
    { "tag": "oE", "protocol": "freedom", "sendThrough": "127.0.1.5", "settings": { "finalRules": [ { "action": "allow" } ] } } ],
  "routing": { "rules": [
    { "type": "field", "inboundTag": ["C"], "outboundTag": "oC" }, { "type": "field", "inboundTag": ["D"], "outboundTag": "oD" },
    { "type": "field", "inboundTag": ["E"], "outboundTag": "oE" } ] } }
EOF
"$ENGINES/xray" run -format json -c "$BASE/others.json" >/dev/null 2>&1 & OTHERS=$!
cat > "$BASE/anytls.json" <<EOF
{ "log": { "disabled": true }, "inbounds": [ { "type": "anytls", "listen": "127.0.0.1", "listen_port": 7006, "users": [ { "password": "pw" } ],
  "tls": { "enabled": true, "server_name": "example.com", "certificate_path": "$BASE/cert.pem", "key_path": "$BASE/key.pem" } } ],
  "outbounds": [ { "type": "direct", "inet4_bind_address": "127.0.1.5" } ] }
EOF
"$ENGINES/sing-box" run -c "$BASE/anytls.json" >/dev/null 2>&1 & ANYTLS=$!
PIN="$(python3 -c 'import base64,hashlib,sys; print(hashlib.sha256(base64.b64decode("".join(l for l in open(sys.argv[1]) if "--" not in l))).hexdigest())' "$BASE/cert.pem")"
LINK_C="ss://$(python3 -c 'import base64; print(base64.b64encode(b"aes-256-gcm:pw").decode())')@127.0.0.1:7003#C"
LINK_D="vmess://${U}4@127.0.0.1:7004?type=tcp#D"
LINK_T="trojan://pw@127.0.0.1:7005?security=tls&sni=example.com&allowInsecure=1&pcs=$PIN#E"
LINK_Y="anytls://pw@127.0.0.1:7006?sni=example.com&insecure=1#E"
HASH_C="$(printf %s "$LINK_C" | md5sum | cut -d' ' -f1)"
HASH_D="$(printf %s "$LINK_D" | md5sum | cut -d' ' -f1)"
HASH_T="$(printf %s "$LINK_T" | md5sum | cut -d' ' -f1)"
HASH_Y="$(printf %s "$LINK_Y" | md5sum | cut -d' ' -f1)"
mkdir -p /etc/tproxy-manager
two_links() { printf '%s\n%s\n' "$LINK_A" "$LINK_B" > /etc/tproxy-manager/watchdog.links; }
all_links() { printf '%s\n' "$LINK_A" "$LINK_B" "$LINK_C" "$LINK_D" "$LINK_T" "$LINK_Y" > /etc/tproxy-manager/watchdog.links; }
two_links

# There is no procd here: a stand-in init script, and the answer ubus would give.
cat > "$BASE/engine" <<EOF
#!/bin/sh
P=$BASE/engine.pid
[ ! -f \$P ] || { kill \$(cat \$P) 2>/dev/null; while kill -0 \$(cat \$P) 2>/dev/null; do :; done; }
[ "\$1" != stop ] || { rm -f \$P; exit 0; }
[ ! -f $BASE/assemble ] || /usr/libexec/tproxy-manager/assemble-config mihomo || exit 1
\$(cat $BASE/command) >$BASE/engine.log 2>&1 &
echo \$! > \$P
EOF
cat > "$BASE/bin/ubus" <<EOF
#!/bin/sh
[ "\$1 \$2 \$3" = "call service list" ] || exec /bin/ubus "\$@"
echo "{\"engine\":{\"instances\":{\"i\":{\"running\":true,\"pid\":\$(cat $BASE/engine.pid)}}}}"
EOF
chmod +x "$BASE/engine" "$BASE/bin/ubus"
# The watchdog resets PATH, so the stand-in replaces the real program's name there.
mkdir -p /usr/sbin; cp "$BASE/bin/ubus" /usr/sbin/ubus

set_opt() { uci set "tproxy-manager.main.$1=$2"; uci commit tproxy-manager; }
pid() { cat "$BASE/engine.pid"; }
exit_of() { python3 "$BASE/net.py" exit; }
apply() { $WD apply-link "$1" >/dev/null 2>&1; echo $?; }
wait_up() { n=0; while [ "$(exit_of)" = none ] && [ $n -lt 10 ]; do sleep 1; n=$((n + 1)); done; }
hold() { # [count]
  rm -f "$BASE"/flag* "$BASE/held"
  python3 "$BASE/net.py" "${1:-hold}" "$BASE/flag" "$BASE/held" 2>/dev/null &
  n=0; while [ ! -e "$BASE/flag.ready" ] && [ $n -lt 5 ]; do sleep 1; n=$((n + 1)); done
}
held() { # runs in a subshell, where `wait` does not know the process
  : > "$BASE/flag"; n=0
  while [ ! -e "$BASE/held" ] && [ $n -lt 8 ]; do sleep 1; n=$((n + 1)); done
  cat "$BASE/held"
}
restarted() { if [ "$(pid)" = "$1" ]; then echo no; else echo yes; fi; }

for opt in "check_url http://127.0.3.1:9001/" "country_url http://127.0.3.1:9003/" "connect_timeout 2" "max_time 3" "fail_threshold 1" "selection_mode ordered"; do
  set_opt "watchdog_${opt%% *}" "${opt#* }"
done
set_opt watchdog_service_path "$BASE/engine"

setup() { # <variant>: engine, config directory, start command, file it is applied to
  rm -f "$BASE/assemble"; "$BASE/engine" stop; rm -f /tmp/tproxy-manager-watchdog.state
  case "$1" in
    xray*)
      ENGINE=xray; DIR=/etc/xray; LIVE=$DIR/04_outbounds.json
      case "$1" in *@03) LIVE=$DIR/03_outbounds.json ;; esac
      cp "$ENGINES/${1%@*}" /usr/bin/xray; rm -rf $DIR; mkdir -p $DIR
      echo '{ "inbounds": [ { "tag": "socks", "listen": "127.0.0.1", "port": 10808, "protocol": "socks" } ] }' > $DIR/02_inbounds.json
      echo '{ "routing": { "rules": [ { "type": "field", "ip": ["127.0.2.0/24"], "outboundTag": "direct" }, { "type": "field", "inboundTag": ["socks"], "outboundTag": "proxy" } ] } }' > $DIR/05_routing.json
      echo "/usr/bin/xray run -format json -confdir $DIR" > "$BASE/command"
      set_opt watchdog_outbound_file $LIVE ;;
    mihomo)
      ENGINE=mihomo; DIR=/etc/mihomo/tproxy-manager.d; LIVE=/etc/mihomo/tproxy-manager-proxies.yaml
      rm -rf /etc/mihomo; mkdir -p $DIR; cp /usr/share/tproxy-manager/config-defaults/mihomo/*.yaml $DIR/
      printf 'mixed-port: 10808\nbind-address: 127.0.0.1\n' > $DIR/02-inbounds.yaml
      printf 'rules:\n  - IP-CIDR,127.0.2.0/24,DIRECT,no-resolve\n  - MATCH,proxy\n' > $DIR/05-routing.yaml
      : > "$BASE/assemble"
      echo "/usr/bin/mihomo -d /etc/mihomo -f /etc/mihomo/tproxy-manager.yaml" > "$BASE/command" ;;
    sing-box)
      ENGINE=singbox; DIR=/etc/sing-box/tproxy-manager.d; LIVE=$DIR/04-outbounds-managed.json
      rm -rf /etc/sing-box; mkdir -p $DIR; cp /usr/share/tproxy-manager/config-defaults/sing-box/*.json $DIR/
      echo '{ "inbounds": [ { "type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 10808 } ] }' > $DIR/02-inbounds.json
      echo '{ "route": { "rules": [ { "ip_cidr": ["127.0.2.0/24"], "outbound": "direct" } ], "final": "proxy" } }' > $DIR/05-routing.json
      echo "/usr/bin/sing-box run -C $DIR" > "$BASE/command" ;;
  esac
  set_opt proxy_engine $ENGINE
  # An Xray fragment written after the start would look like a later edit.
  sleep 2
}

# Every step changes the protocol. With the API nothing restarts; without it the
# same command has to end in the same place.
protocols() { # <variant>
  hot=no; [ "${1%@*}" != xray-nested ] || hot=yes
  last="$HASH_T"; case "$1" in mihomo|sing-box) last="$HASH_Y" ;; esac
  all_links
  # sing-box loads the list when it starts, and only a link it does not know yet
  # makes it read the new one.
  apply "$HASH_C" >/dev/null; wait_up; apply "$HASH_A" >/dev/null; wait_up
  p="$(pid)"; path="$(exit_of)"
  for h in "$HASH_C" "$HASH_D" "$last" "$HASH_B"; do
    [ "$(apply "$h")" = 0 ] || path="$path!"
    wait_up; path="$path$(exit_of)"
  done
  check "VLESS, SS, VMess, another one and back to VLESS" "$path" ACDEB
  check "engine restarted" "$(restarted "$p")" "$hot"
  "$BASE/engine" restart; wait_up
  check "the last one survives an engine restart" "$(exit_of)" B
  set_opt watchdog_hot_switch 0; p="$(pid)"; path=""
  for h in "$HASH_C" "$last"; do apply "$h" >/dev/null; wait_up; path="$path$(exit_of)"; done
  check "the same through restarts" "$(restarted "$p") $path" "yes CE"
  set_opt watchdog_hot_switch 1
  if [ "$hot" = no ]; then
    apply "$HASH_D" >/dev/null; wait_up
    case "$1" in
      mihomo) rm -f /var/run/tproxy-manager-mihomo/api.sock ;;
      sing-box) sed -i 's/"secret": *"[0-9a-f]*"/"secret": "ffffffffffffffffffffffffffffffffff"/' $LIVE ;;
      *) sed -i 's/HandlerService/StatsService/' $LIVE; "$BASE/engine" restart; wait_up ;;
    esac
    p="$(pid)"; apply "$HASH_C" >/dev/null; wait_up
    check "another protocol with a broken API" "$(restarted "$p") $(exit_of)" "yes C"
  fi
  two_links
}

for variant in ${TPM_HOT_ENGINES:-xray-nested xray xray-flat mihomo sing-box xray@03}; do
  group "$variant"
  [ -x "$ENGINES/${variant%@*}" ] || { echo "  SKIP no $variant"; skipped=$((skipped + 1)); continue; }
  setup "$variant"
  case "$variant" in *@03) protocols "$variant"
    check "nothing is written to the usual file" "$(ls $DIR | tr '\n' ' ')" "02_inbounds.json 03_outbounds.json 05_routing.json "
    continue ;;
  esac
  HOT=no; KEPT="proxied alive, direct alive"
  case "$variant" in
    xray-nested) HOT=yes; KEPT="proxied closed, direct closed" ;;  # no API: restarts
    xray-flat) KEPT="proxied closed, direct alive" ;;
  esac

  # The first link is applied by a start: nothing is running yet.
  check "first link applied" "$(apply "$HASH_A")" 0; wait_up
  check "goes through A" "$(exit_of)" A

  p="$(pid)"; hold
  check "second link applied" "$(apply "$HASH_B")" 0; wait_up
  check "goes through B" "$(exit_of)" B
  check "engine restarted" "$(restarted "$p")" "$HOT"
  check "open connections" "$(held)" "$KEPT"

  "$BASE/engine" restart; wait_up
  check "B survives an engine restart" "$(exit_of)" B
  if [ "$variant" = xray-nested ]; then
    check "no API section for an Xray that cannot use it" "$(grep -c '"api"' $LIVE)" 0
    protocols "$variant"
    continue
  fi

  # A failed server: its connections are closed, the direct ones are not. Xray that
  # keeps the connections of a removed outbound is restarted.
  p="$(pid)"; hold; kill -STOP "$SERVER2"
  $WD once >/dev/null 2>&1; wait_up
  check "a dead server is replaced" "$(exit_of)" A
  case "$variant" in
    xray) check "engine restarted after a failure" "$(restarted "$p")" yes
          check "nothing is left hanging" "$(held)" "proxied closed, direct closed" ;;
    *)    check "engine restarted after a failure" "$(restarted "$p")" no
          check "only the dead server's connections are closed" "$(held)" "proxied closed, direct alive" ;;
  esac
  kill -CONT "$SERVER2"

  # Several check addresses: B answers on one of two. It is good enough to stay and
  # to replace a dead server, but a rotation prefers A.
  set_opt watchdog_check_url "http://127.0.3.1:9001/ http://127.0.3.1:9002/"
  apply "$HASH_B" >/dev/null; wait_up; p="$(pid)"
  $WD once >/dev/null 2>&1
  check "a partly answering server is kept" "$(exit_of) $(restarted "$p")" "B no"
  $WD test-rotate >/dev/null 2>&1; wait_up
  check "a rotation prefers the server with every answer" "$(exit_of) $(restarted "$p")" "A no"
  kill -STOP "$SERVER1"; $WD once >/dev/null 2>&1; kill -CONT "$SERVER1"; wait_up
  check "the partly answering one replaces it when it is dead" "$(exit_of)" B
  check "  and is marked so" "$(sed -n 's/^LAST_URLS=//p' "/tmp/tproxy-manager-watchdog-links/$HASH_B.state")" "1/2"
  p="$(pid)"; set_opt watchdog_subscriptions_only 1
  kill -STOP "$SERVER2"; $WD once >/dev/null 2>&1; kill -CONT "$SERVER2"
  check "subscriptions-only mode does not switch" "$(exit_of) $(restarted "$p")" "B no"
  set_opt watchdog_subscriptions_only 0
  set_opt watchdog_check_url http://127.0.3.1:9001/
  apply "$HASH_A" >/dev/null; wait_up

  # The same country first: A and C are in DE, B between them in NL.
  printf '%s\n' "$LINK_A" "$LINK_B" "$LINK_C" > /etc/tproxy-manager/watchdog.links
  rm -f /etc/tproxy-manager/watchdog.countries
  set_opt watchdog_subscriptions_only 1
  p="$(pid)"; $WD check-all >/dev/null 2>&1
  check "a scan learns the countries, also in subscriptions-only mode" "$(tr '\n' ' ' < /etc/tproxy-manager/watchdog.countries)" \
    "$(printf '%s\n' "$HASH_A DE" "$HASH_B NL" "$HASH_C DE" | sort | tr '\n' ' ')"
  check "  and leaves the engine alone" "$(exit_of) $(restarted "$p")" "A no"
  set_opt watchdog_subscriptions_only 0
  apply "$HASH_C" >/dev/null; wait_up; apply "$HASH_A" >/dev/null; wait_up
  p="$(pid)"; $WD test-rotate >/dev/null 2>&1; wait_up
  check "off: a rotation takes the next link" "$(exit_of) $(restarted "$p")" "B no"
  set_opt watchdog_prefer_country 1
  apply "$HASH_A" >/dev/null; wait_up; p="$(pid)"; $WD test-rotate >/dev/null 2>&1; wait_up
  check "on: the next link of the same country" "$(exit_of) $(restarted "$p")" "C no"
  kill -STOP "$SERVER1" "$OTHERS"; $WD once >/dev/null 2>&1; wait_up
  check "another country when this one is dead" "$(exit_of)" B
  kill -CONT "$SERVER1" "$OTHERS"; $WD check-all >/dev/null 2>&1
  $WD test-rotate >/dev/null 2>&1; wait_up
  case "$(exit_of)" in A|C) back=yes ;; *) back=no ;; esac
  check "then back to the chosen country" "$back" yes
  set_opt watchdog_prefer_country 0; two_links
  apply "$HASH_A" >/dev/null; wait_up

  # The engine has the new server, and then the file cannot be written.
  apply "$HASH_B" >/dev/null; wait_up; cp -p $LIVE "$BASE/b"; apply "$HASH_A" >/dev/null; wait_up; cp -p $LIVE "$BASE/a"
  half() { # <fault> <command>...
    fault="$1"; shift
    LUA_INIT="@$HERE/lib/hot-switch-fault.lua" TPM_FAULT_LIVE="$LIVE" TPM_FAULT="$fault" "$@" >>"$LOG" 2>&1; echo $?; }
  state_now() { echo "$(exit_of) $(cmp -s $LIVE "$BASE/a" && echo old) $(restarted "$p") $(ls -d "$LIVE".hot* /tmp/tproxy-manager-hot.* 2>/dev/null | wc -l | tr -d ' ')"; }
  SWITCH=/usr/libexec/tproxy-manager/hot-switch
  p="$(pid)"
  check "the file is not written after the API: undone" "$(half write $SWITCH apply $ENGINE $LIVE "$BASE/b" $DIR "$BASE/engine")" 3
  check "  the engine and the file have the old server, no restart" "$(state_now)" "A old no 0"
  check "  and the next change works" "$(apply "$HASH_B") $(exit_of) $(restarted "$p")" "0 B no"
  apply "$HASH_A" >/dev/null; p="$(pid)"
  check "and the way back fails too: it says so" "$(half both $SWITCH apply $ENGINE $LIVE "$BASE/b" $DIR "$BASE/engine")" 4
  check "  the file has the old server" "$(cmp -s $LIVE "$BASE/a" && echo old)" old
  "$BASE/engine" restart; wait_up
  for fault in write both; do
    apply "$HASH_A" >/dev/null; wait_up; p="$(pid)"
    check "a change by hand ends with a restart ($fault)" "$(half $fault $WD apply-link "$HASH_B")" 0; wait_up
    check "  and the new server" "$(exit_of) $(restarted "$p")" "B yes"
  done
  if [ $ENGINE = xray ]; then
    # What the API of Xray may do between the removal and the adding. "nofile": after a
    # removal the working directory takes no file of the name that used to tell of it.
    # "noadd": Xray gets a call that it refuses instead of the adding, about an inbound that
    # is not there. A refused outbound would not do: in 26.11.9 it can become the default one.
    cat > /usr/sbin/xray <<EOF
#!/bin/sh
mode="\$(cat $BASE/mode)"; first() { [ ! -e "$BASE/did-\$1" ] && : > "$BASE/did-\$1"; }
real() { /usr/bin/xray "\$@"; }
case "\$1 \$2 \$mode" in
  "api "*" dead") exit 1 ;;
  "api rmo nofile"|"api rmo noadd") ln -s /nonexistent/x "\$(ls -d /tmp/tproxy-manager-hot.*)/removed"; real "\$@"; exit ;;
  "api rmo late") real "\$@"; exit 1 ;;
  "api rmo refused") if first rmo; then exit 1; fi ;;
  "api rmo gone") if first rmo; then real "\$@"; else exit 1; fi; exit 0 ;;
  "api ado noadd") if first ado; then real api rmi "\$3" nobody; exit; fi ;;
  "api ado gone") real api rmi "\$3" nobody; exit ;;
  "api ado unready") echo adding; exit 1 ;;
  "api "*" slow") sleep 1; real "\$@"; rc=\$?; sleep 1; exit \$rc ;;
esac
exec /usr/bin/xray "\$@"
EOF
    chmod +x /usr/sbin/xray
    half_api() { # <mode> <what> <wanted code> <wanted state>
      echo none > "$BASE/mode"; rm -f "$BASE"/did-*; apply "$HASH_A" >/dev/null; wait_up; cp -p $LIVE "$BASE/a"; p="$(pid)"; echo "$1" > "$BASE/mode"
      check "$2" "$($SWITCH apply $ENGINE $LIVE "$BASE/b" $DIR "$BASE/engine" 2>>"${ERRORS:-$LOG}"; echo $?) $(state_now) $(cmp -s $LIVE "$BASE/b" && echo new)" "$3"
    }
    half_api nofile "no file can be made after the removal: changed" "0 B  no 0 new"
    half_api noadd "nor then, and the new server is not added: undone" "3 A old no 0 "
    half_api late "removed, but the API says it failed: changed" "0 B  no 0 new"
    half_api refused "not removed: the old server stays" "3 A old no 0 "
    half_api unready "the new server cannot be prepared: Xray is not asked" "3 A old no 0 "
    half_api dead "the API does not answer: nothing was changed" "1 A old no 0 "
    half_api gone "the API is gone after the removal: it says so" "4 none old no 0 "
    ERRORS=/dev/full half_api none "the log cannot be written: changed" "0 B  no 0 new"
    ERRORS=/dev/full half_api noadd "nor then, and the new server is not added: undone" "3 A old no 0 "
    echo none > "$BASE/mode"; rm -f "$BASE"/did-*; apply "$HASH_A" >/dev/null; p="$(pid)"; echo gone > "$BASE/mode"
    check "gone during a change by hand: a restart with the new server" "$(apply "$HASH_B") $(wait_up; exit_of) $(restarted "$p")" "0 B yes"
    # The removal alone would close the connections of the server in this Xray.
    echo none > "$BASE/mode"; rm -f "$BASE"/did-*; apply "$HASH_A" >/dev/null; wait_up; p="$(pid)"; hold; echo unready > "$BASE/mode"
    $SWITCH apply $ENGINE $LIVE "$BASE/b" $DIR "$BASE/engine" 2>>"$LOG"
    check "  and the open connections stay" "$(held)" "proxied alive, direct alive"
    # Commands that take a second to start and another one to end: none of it is time without
    # a server. One connection in the instant itself is not a failure.
    hold count; echo slow > "$BASE/mode"
    check "slow commands of Xray: changed" "$($SWITCH apply $ENGINE $LIVE "$BASE/b" $DIR "$BASE/engine" 2>>"$LOG"; echo $?) $(exit_of) $(restarted "$p")" "0 B no"
    got="$(held)"; check "  and new connections were served all along" "$([ "${got% *}" -gt 50 ] && [ "${got#* }" -le 1 ] && echo yes || echo "all and refused: $got")" yes
    # With a name that nobody has, a server added before the removal has come would be lost.
    # That is a matter of microseconds, hence forty times.
    echo none > "$BASE/mode"; echo '{"outbounds":[{"tag":"proxy","protocol":"freedom"}]}' > "$BASE/one.json"; n=0; lost=0
    while [ $n -lt 40 ]; do
      n=$((n + 1)); /usr/bin/xray api rmo --server=unix-abstract:tproxy-manager-xray proxy >/dev/null 2>&1
      lua -e "require('tproxy_manager.xray_replace').replace('@tproxy-manager-xray', 'proxy', '$BASE/one.json')" >/dev/null 2>&1
      /usr/bin/xray api lso --server=unix-abstract:tproxy-manager-xray | grep -q '"tag": "proxy"' || lost=$((lost + 1))
    done
    check "a server given back to an Xray without one is always there" "$lost" 0
    "$BASE/engine" restart; wait_up
    rm -f /usr/sbin/xray
  fi

  # Fallbacks: the same command has to work without the API.
  case "$variant" in
    mihomo) rm -f /var/run/tproxy-manager-mihomo/api.sock ;;
    sing-box) sed -i 's/"secret": *"[0-9a-f]*"/"secret": "ffffffffffffffffffffffffffffffffff"/' $LIVE ;;
    *) sed -i 's/HandlerService/StatsService/' $LIVE; "$BASE/engine" restart; wait_up ;;
  esac
  p="$(pid)"
  check "applied with a broken API" "$(apply "$HASH_B")" 0; wait_up
  check "through a restart" "$(restarted "$p") $(exit_of)" "yes B"

  p="$(pid)"; sleep 2; touch $DIR/02*
  check "applied after another fragment was edited" "$(apply "$HASH_A")" 0; wait_up
  check "through a restart" "$(restarted "$p") $(exit_of)" "yes A"

  p="$(pid)"; set_opt watchdog_hot_switch 0
  check "applied with the option off" "$(apply "$HASH_B")" 0; wait_up
  check "through a restart" "$(restarted "$p") $(exit_of)" "yes B"
  set_opt watchdog_hot_switch 1

  # Back to an API-capable config, then look at what listens.
  apply "$HASH_A" >/dev/null; wait_up
  if [ "$ENGINE" = xray ] && grep -q '"api"' $LIVE; then
    # Resource routing repeats the API in a file of its own.
    tail=$DIR/zy-tproxy-manager-resources_tail.json
    echo '{"api":{"services":["HandlerService","RoutingService"],"listen":"@tproxy-manager-xray","tag":"tproxy-manager-api"}}' > $tail
    sleep 1; "$BASE/engine" restart; wait_up; p="$(pid)"
    check "applied beside resource routing" "$(apply "$HASH_B")" 0; wait_up
    check "without a restart, the API stays" "$(restarted "$p") $(exit_of) $(grep -c '"api"' $LIVE)" "no B 1"
    rm -f $tail; sleep 1; "$BASE/engine" restart; wait_up; apply "$HASH_A" >/dev/null; wait_up
  fi
  listeners="$(awk -v ours=" $(ls -l "/proc/$(pid)/fd" | sed -n 's/.*socket:\[\([0-9]*\)\].*/\1/p' | tr '\n' ' ')" \
    '$4 == "0A" && index(ours, " " $10 " ") { print $2 }' /proc/net/tcp /proc/net/tcp6 | sort | tr '\n' ' ')"
  case "$variant" in
    sing-box)
      check "API listens on loopback only" "$listeners" "0100007F:2383 0100007F:2A38 "
      check "API needs the secret" "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:9091/proxies)" 401
      check "the fragment with the secret is private" "$(ls -l $LIVE | cut -c1-10)" "-rw-------" ;;
    *) check "API has no TCP listener" "$listeners" "0100007F:2A38 " ;;
  esac
  protocols "$variant"
  check "no temporary files are left" "$(find $DIR "${LIVE%/*}" /tmp -maxdepth 1 \( -name '*.[0-9]*' -o -name '*hot*' \) \( -name '*outbounds*' -o -name '*proxies*' -o -name 'tproxy-manager-hot*' \) | wc -l | tr -d ' ')" 0
done

"$BASE/engine" stop
kill -CONT "$SERVER2" 2>/dev/null; kill "$ORIGIN" "$SERVER1" "$SERVER2" "$OTHERS" "$ANYTLS" 2>/dev/null
rm -rf /etc/xray /etc/mihomo /etc/sing-box /etc/tproxy-manager; tar -xf "$BASE/before.tar" -C /
[ ! -f "$ENGINES/xray" ] || cp "$ENGINES/xray" /usr/bin/xray
rm -f /tmp/tproxy-manager-watchdog.state /usr/sbin/ubus; rm -rf "$BASE"
printf '\n%d passed, %d failed, %d skipped\n' "$pass" "$fail" "$skipped"
[ "$fail" -eq 0 ]
