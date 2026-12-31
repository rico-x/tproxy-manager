#!/bin/sh
#
# DPI diagnostics with the real nfqws2, Xray and kernel queue, on a stand of network
# namespaces: this system -- a filter that drops what names the blocked site -- the
# proxy server and two check sites. Addresses are documentation ranges, nothing leaves
# the machine.
#
# A container shares the kernel of its host, usually without NFQUEUE, so this suite
# needs an OpenWrt VM with zapret2 in /opt/zapret2 and
#   ip-full kmod-veth kmod-nft-queue iptables-nft iptables-mod-filter openssl-util curl
# It is skipped elsewhere, and a skip proves nothing. PARTS limits the run.

pass=0; fail=0
check() {
  if [ "$2" = "$3" ]; then pass=$((pass + 1)); printf '  PASS %s\n' "$1"
  else fail=$((fail + 1)); printf "  FAIL %s  <- got '%s', want '%s'\n" "$1" "$2" "$3"; fi
}
group() { printf '\n== %s ==\n' "$1"; }
part() { case " ${PARTS:-verdicts search bound refusals faults crashes conflicts isolation repeat} " in *" $1 "*) return 0 ;; esac; return 1; }

NFQWS=/opt/zapret2/nfq2/nfqws2
if [ "${TPM_DISPOSABLE:-0}" != 1 ] || [ ! -x "$NFQWS" ] || [ ! -e /proc/net/netfilter/nfnetlink_queue ] \
  || ! command -v xray >/dev/null || ! command -v openssl >/dev/null || ! command -v iptables >/dev/null; then
  echo "  SKIP needs a disposable OpenWrt VM with NFQUEUE, Xray and nfqws2"; exit 0
fi

BASE="${TPM_TEST_BASE:-/tmp/tpm-test-run}/dpi-stand"
WD="${TPM_STAGE_BIN:-/usr/bin}/tproxy-manager-watchdog.sh"
STATE=/tmp/tproxy-manager-dpi
rm -rf "$BASE"; mkdir -p "$BASE/www"
UUID=11111111-1111-4111-8111-111111111111; SRV=198.51.100.10

#--- the stand ---------------------------------------------------------------
cleanup() {
  sh "$WD" dpi-stop >/dev/null 2>&1
  [ -z "$SERVER" ] || kill "$SERVER" "$SITE1" "$SITE2" "$NEIGHBOUR" 2>/dev/null
  rm -f /tmp/tpm-fill "$BASE/hold"; [ -z "$HOG" ] || kill "$HOG" 2>/dev/null; [ -z "$WORKING" ] || kill "$WORKING" 2>/dev/null
  ip netns del tpmdpi 2>/dev/null; ip netns del tpmsrv 2>/dev/null; ip link del tpmwan 2>/dev/null
  nft delete table inet foreign 2>/dev/null
  if [ -e "$BASE/bound" ]; then
    /etc/init.d/tpmstand-xray stop; rm -rf /etc/init.d/tpmstand-xray /etc/tpmstand-xray
    /etc/init.d/tproxy-manager-dpi stop; /etc/init.d/tproxy-manager-dpi disable; rm -f /etc/tproxy-manager/dpi-live
  fi
  [ ! -f "$BASE/uci" ] || cp "$BASE/uci" /etc/config/tproxy-manager
}
# Fails when another copy is running, before anything of its is touched.
ip netns add tpmdpi || exit 1
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
ip netns add tpmsrv || exit 1
ip link add tpmwan type veth peer name d0; ip link add d1 type veth peer name s0
ip link set d0 netns tpmdpi; ip link set d1 netns tpmdpi; ip link set s0 netns tpmsrv
ip addr add 203.0.113.1/24 dev tpmwan; ip link set tpmwan up
ip netns exec tpmdpi sh -c 'ip link set lo up; ip addr add 203.0.113.2/24 dev d0; ip addr add 198.51.100.1/24 dev d1
  ip link set d0 up; ip link set d1 up; echo 1 > /proc/sys/net/ipv4/ip_forward'
ip netns exec tpmsrv sh -c 'ip link set lo up; for a in 10 20 21; do ip addr add 198.51.100.$a/24 dev s0; done
  ip link set s0 up; ip route add default via 198.51.100.1'
ip netns exec tpmdpi nft 'add table ip big; add chain ip big forward { type filter hook forward priority -10; }; add chain ip big last { type filter hook forward priority 10; }'
ip netns exec tpmdpi sh -c 'echo 1 > /proc/sys/net/netfilter/nf_conntrack_acct'
ip route add 198.51.100.0/24 via 203.0.113.2 dev tpmwan

filter() { # <off|name|smart|all|dead>: name drops packets with the name of the site, all any TLS hello, dead everything,
# smart looks at the first data packet only and ends the connection when it is no long TLS hello or has the name
  ip netns exec tpmdpi iptables -F FORWARD
  ip netns exec tpmdpi nft flush chain ip big forward; ip netns exec tpmdpi nft flush chain ip big last
  case "$1" in
    name) ip netns exec tpmdpi iptables -A FORWARD -s 203.0.113.1 -p tcp -m string --algo bm --string blocked.example -j DROP ;;
    smart)
      ip netns exec tpmdpi nft -f - <<'N'
add rule ip big forward ip saddr 203.0.113.1 meta l4proto tcp ct original packets 3 meta mark set 3
add rule ip big forward meta mark 3 ip length < 250 meta mark set 4
add rule ip big forward meta mark 3 @ih,0,16 != 0x1603 meta mark set 4
add rule ip big last meta mark 4 ct mark set 1
add rule ip big last ip saddr 203.0.113.1 ct mark 1 drop
N
      ip netns exec tpmdpi iptables -A FORWARD -m mark --mark 3 -m string --algo bm --string blocked.example -j MARK --set-mark 4 ;;
    dead) ip netns exec tpmdpi iptables -A FORWARD -s 203.0.113.1 -p tcp -j DROP ;;
    all) ip netns exec tpmdpi nft add rule ip big forward ip saddr 203.0.113.1 meta l4proto tcp ip length '> 120' drop ;;
  esac
}

cd "$BASE" || exit 1
echo ok > www/ok
mkdir www/cgi-bin
for code in 302 403 429 503; do
  printf '#!/bin/sh\nprintf "Status: %s Stand\\r\\nLocation: /ok\\r\\n\\r\\n"\n' "$code" > "www/cgi-bin/$code"
done
chmod +x www/cgi-bin/*
dd if=/dev/zero of=www/big bs=1024k count=4 2>/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout key.pem -out cert.pem -days 30 \
  -subj /CN=blocked.example -addext 'subjectAltName=DNS:blocked.example,DNS:allowed.example' 2>/dev/null
# Xray trusts the certificate by its checksum.
PIN="$(openssl x509 -in cert.pem -outform DER | sha256sum | cut -c1-64)"
xray x25519 > reality
PRIV="$(sed -n 's/^Private *[Kk]ey: *//p' reality)"; PUB="$(sed -n 's/^.*(PublicKey): *//p;s/^Public key: *//p' reality)"
CERT="{\"certificates\":[{\"certificateFile\":\"$BASE/cert.pem\",\"keyFile\":\"$BASE/key.pem\"}]}"
cat > server.json <<J
{"log":{"loglevel":"warning"},"inbounds":[
{"listen":"$SRV","port":443,"protocol":"vless","settings":{"clients":[{"id":"$UUID","flow":"xtls-rprx-vision"}],"decryption":"none"},
 "streamSettings":{"network":"tcp","security":"reality","realitySettings":{"dest":"$SRV:8443","serverNames":["blocked.example"],"privateKey":"$PRIV","shortIds":["ab12"]}}},
{"listen":"$SRV","port":8443,"protocol":"vless","settings":{"clients":[{"id":"$UUID"}],"decryption":"none"},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":$CERT}},
{"listen":"$SRV","port":7443,"protocol":"vless","settings":{"clients":[{"id":"$UUID"}],"decryption":"none"},"streamSettings":{"network":"ws","security":"tls","wsSettings":{"path":"/x"},"tlsSettings":$CERT}},
{"listen":"$SRV","port":9443,"protocol":"trojan","settings":{"clients":[{"password":"stand-password"}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":$CERT}}],
"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow"}]}}]}
J
ip netns exec tpmsrv xray run -c server.json > server.log 2>&1 & SERVER=$!
ip netns exec tpmsrv uhttpd -f -h "$BASE/www" -p 198.51.100.20:80 >/dev/null 2>&1 & SITE1=$!
ip netns exec tpmsrv uhttpd -f -h "$BASE/www" -p 198.51.100.21:80 >/dev/null 2>&1 & SITE2=$!

# A client of the same server and port that has nothing to do with the test.
cat > neighbour.json <<J
{"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":19009,"protocol":"socks","settings":{"udp":false}}],
"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"$SRV","port":443,"users":[{"id":"$UUID","flow":"xtls-rprx-vision","encryption":"none"}]}]},
"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverName":"blocked.example","fingerprint":"firefox","publicKey":"$PUB","shortId":"ab12"}}}]}
J
# The working proxy of the router: the same server by a name the filter lets through.
sed -e 's/19009/19010/' -e "s/\"port\":443,/\"port\":8443,/" -e 's/,"flow":"xtls-rprx-vision"//' \
  -e "s/\"security\":\"reality\".*/\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"allowed.example\",\"fingerprint\":\"firefox\",\"pinnedPeerCertSha256\":\"$PIN\"}}}]}/" \
  neighbour.json > working.json
xray run -c neighbour.json >/dev/null 2>&1 & NEIGHBOUR=$!
neighbour() { curl -s -o /dev/null -w '%{http_code}' --proxy socks5h://127.0.0.1:19009 -m 2 http://198.51.100.20/ok; }

# Firefox puts the name first. Chrome shuffles its long hello, and once in a while the
# border of two packets falls into the name, which the filter then does not see.
cat > links <<L
vless://$UUID@$SRV:443?type=tcp&security=reality&pbk=$PUB&sid=ab12&sni=blocked.example&fp=firefox&flow=xtls-rprx-vision # reality
vless://$UUID@$SRV:8443?type=raw&security=tls&sni=blocked.example&pcs=$PIN&fp=edge # twin
vless://$UUID@$SRV:8443?type=raw&security=tls&sni=blocked.example&pcs=$PIN&fp=firefox # tls
trojan://stand-password@$SRV:9443?type=tcp&security=tls&sni=blocked.example&pcs=$PIN&fp=firefox # trojan
vless://$UUID@$SRV:8443?type=tcp&security=tls&sni=other.example&fp=firefox # untrusted
vless://$UUID@$SRV:8443?type=ws&path=/x&security=tls&sni=blocked.example # ws
vless://$UUID@$SRV:444?type=tcp&security=tls&sni=blocked.example # closed
vless://$UUID@$SRV:7443?type=tcp&security=tls&sni=blocked.example&pcs=$PIN&fp=firefox # direct
vless://$UUID@$SRV:7443?type=ws&path=/x&security=tls&sni=blocked.example&pcs=$PIN&fp=firefox # socket
vless://$UUID@$SRV:443?type=tcp&security=none # plain
vless://$UUID@no-such-host.invalid:443?type=tcp&security=tls&sni=blocked.example # no-dns
L
cp /etc/config/tproxy-manager "$BASE/uci"
set_uci() { uci set "tproxy-manager.main.$1=$2" && uci commit tproxy-manager; }
set_uci proxy_engine xray; set_uci watchdog_dpi_enabled 1; set_uci watchdog_links_file "$BASE/links"
set_uci watchdog_check_url 'http://198.51.100.20/ok http://198.51.100.21/ok'
set_uci watchdog_connect_timeout 3; set_uci watchdog_max_time 3
export TPM_DPI_PING_HOSTS=203.0.113.2 TPM_DPI_STORE="$BASE/strategies"

#--- helpers -----------------------------------------------------------------
hash_of() { printf '%s' "$(sed -n "s/^\(.*\) # $1\$/\1/p" links)" | md5sum | cut -c1-32; }
start() { # <link> [profile]; sets JOB
  ANSWER="$(sh "$WD" dpi-start "$(hash_of "$1")" "${2:-tls_split_1}")"
  JOB="$(echo "$ANSWER" | jsonfilter -q -e '@.job_id')"
}
field() { jsonfilter -q -s "$(sh "$WD" dpi-status "$JOB" check)" -e "@.$1"; }
finish() { # [seconds]; waits for the end, sets RESULT
  left="${1:-60}"
  while [ "$left" -gt 0 ]; do
    case "$(cat "$STATE/jobs/$JOB.json" 2>/dev/null)" in *'"finished"'*) break ;; esac
    left=$((left - 1)); sleep 1
  done
  RESULT="$(field phase)/$(field verdict)/$(field reason)/$(field cleanup_ok)"
}
wait_phase() { # <phase>
  left=30; until grep -q "\"phase\":\"$1\"" "$STATE/jobs/$JOB.json" || [ "$left" -eq 0 ]; do left=$((left - 1)); sleep 1; done
}
# Without a pause, to act within the attempt that begins.
catch_phase() { left=500000; until grep -q "\"phase\":\"$1\"" "$STATE/jobs/$JOB.json" || [ "$left" -eq 0 ]; do left=$((left - 1)); done; }
wait_process() { left=500000; until pgrep -f "$1" >/dev/null || [ "$left" -eq 0 ]; do left=$((left - 1)); done; }
wait_mode_b() { left=30; until grep -q "^ *610" /proc/net/netfilter/nfnetlink_queue || [ "$left" -eq 0 ]; do left=$((left - 1)); sleep 1; done; }
modes() { grep -o '"mode":"[AB]","run":[0-9]' "$STATE/jobs/$JOB.json" | uniq | sed 's/.*mode":"\(.\).*/\1/' | tr -d '\n'; }
leftovers() {
  echo "$(nft list tables | grep -c tpm_dpi) $(pgrep -f "$STATE/run-" | wc -l) $(pgrep -f dpi_run.sh | wc -l) $(ls -d "$STATE"/run-* "$STATE/lock" 2>/dev/null | wc -l) $(grep -c '^ *610' /proc/net/netfilter/nfnetlink_queue)"
}
# What must be the same after everything: rules, routes, settings, Watchdog state.
surroundings() {
  { nft list ruleset; ip rule; ip -4 route show table all; cat /etc/config/tproxy-manager "$BASE/links"
    cat /etc/tproxy-manager/* /tmp/tproxy-manager-watchdog.state 2>/dev/null; ls /tmp | grep watchdog; } | sed 's/ packets [0-9]* bytes [0-9]*//'
}
filter off
# REALITY looks at its target first.
left=15; until [ "$(neighbour)" = 200 ] || [ "$left" -eq 0 ]; do left=$((left - 1)); sleep 1; done
surroundings > before
check "neighbour works without the filter" "$(neighbour)" 200

if part verdicts; then
  group "VERDICTS"
  start reality; finish
  check "nothing blocked: test ends after A1" "$RESULT $(modes)" "done/baseline_ok/full/true A"
  kill "$SITE2"; sleep 1
  start tls; finish
  check "one site down: partial, no profile" "$RESULT $(modes)" "done/baseline_ok/partial/true A"
  ip netns exec tpmsrv uhttpd -f -h "$BASE/www" -p 198.51.100.21:80 >/dev/null 2>&1 & SITE2=$!
  filter name
  start reality; wait_mode_b
  check "neighbour stays blocked while the profile works" "$(neighbour)" 000
  finish
  check "REALITY: the profile helps" "$RESULT $(modes)" "done/effect_observed/effect_observed/true ABAB"
  check "profile seen in B only" "$(grep -o '"mode":"[AB]"[^}]*"profile_hit":[a-z]*' "$STATE/jobs/$JOB.json" | sed 's/"mode":"\(.\)".*:/\1/' | sort -u | tr '\n' ' ')" "Afalse Btrue "
  check "no secrets in the results" "$(grep -rlE "$UUID|stand-password|blocked.example|$PUB|198\.51" "$STATE" | wc -l)" 0
  start tls tls_disorder_1; finish
  check "TLS, raw, other profile" "$RESULT $(modes)" "done/effect_observed/effect_observed/true ABAB"
  start trojan; finish
  check "Trojan" "$RESULT $(modes)" "done/effect_observed/effect_observed/true ABAB"
  filter all
  start tls; finish
  check "the profile works but does not help" "$RESULT $(modes)" "done/no_effect/no_effect/true ABA"
  filter name
  for code in 302 403 429 503; do
    set_uci watchdog_check_url "http://198.51.100.20/cgi-bin/$code"
    start tls; finish
    check "the site says $code, seen with the profile only" "$RESULT $(modes)" "done/inconclusive/check_site_http/true AB"
  done
  set_uci watchdog_check_url 'http://198.51.100.20/ok http://198.51.100.21/ok'
  start tls; catch_phase control; filter dead; finish
  check "no connection in the second A" "$RESULT $(modes)" "done/inconclusive/attempt_no_tcp/true ABA"
  filter name
  start tls; catch_phase control; wait_process "run-$JOB/curl.conf"; kill -9 "$(pgrep -f "run-$JOB/curl.conf")"; finish
  check "curl killed in the second A" "$RESULT $(modes)" "done/inconclusive/incomplete_results/true ABA"
  start tls; wait_mode_b; filter off; finish
  check "works without the profile too" "$RESULT $(modes)" "done/inconclusive/baseline_recovered/true ABA"
  check "nothing left" "$(leftovers)" "0 0 0 0 0"
fi

if part search; then
  group "SEARCH"
  strategy() { field "strategies[@.result='works'].args"; }
  tried() { field 'strategies[*].result' | wc -l; }
  filter off
  start tls auto; finish 30
  check "nothing blocked: no search" "$RESULT $(tried)" "done/baseline_ok/full/true 0"
  filter name
  rm -f "$TPM_DPI_STORE"; start tls auto; finish 60
  echo "  $(tried): $(strategy)"
  check "a simple filter: a simple cut" "$RESULT $(modes) $(strategy | grep -c multisplit)" "done/effect_observed/effect_observed/true ABAB 1"
  for link in tls reality; do
    filter smart
    rm -f "$TPM_DPI_STORE"
    start "$link" auto; finish 600
    echo "  $(tried): $(strategy)"
    check "$link, a filter that cuts do not fool: a fake is found" "$RESULT $(modes) $(strategy | grep -c fake)" "done/effect_observed/effect_observed/true ABAB 1"
  done
  check "no secrets in the results" "$(grep -rlE "$UUID|blocked.example|$PUB|198\.51" "$STATE" "$TPM_DPI_STORE" | wc -l)" 0
  start tls auto; finish 60
  check "what helped another link is tried first" "$RESULT $(tried)" "done/effect_observed/effect_observed/true 1"
  rm -f "$TPM_DPI_STORE"
  filter all
  export TPM_DPI_BUDGET=60; start tls auto; finish 90; unset TPM_DPI_BUDGET
  check "nothing helps: says so when the time is over" "$RESULT $(modes) $([ "$(tried)" -gt 2 ] && echo many)" "done/no_effect/search_budget/true A many"
  start tls auto; wait_mode_b; sleep 5; sh "$WD" dpi-cancel "$JOB" >/dev/null; finish 15
  check "cancelled in the middle" "$RESULT" "cancelled/inconclusive/cancelled/true"
  # Every technique once, so that a strategy nfqws2 does not accept is seen here.
  lua -e 'for _, s in ipairs(require("tproxy_manager.dpi_search").pool()) do print(s.args) end' > pool
  bad=0; seen=0
  libs="--lua-init=@$(ls /opt/zapret2/lua/zapret-lib.lua*) --lua-init=@$(ls /opt/zapret2/lua/zapret-antidpi.lua*)"
  while read -r args; do
    seen=$((seen + 1))
    # shellcheck disable=SC2086
    "$NFQWS" --dry-run --qnum=61050 $libs --filter-tcp=443 --filter-l7=tls $(echo "$args" | sed 's/@HIT@/1/g') >/dev/null 2>&1 || { bad=$((bad + 1)); echo "  $args"; }
  done < pool
  check "nfqws2 accepts all $seen strategies" "$bad" 0
  check "nothing left" "$(leftovers)" "0 0 0 0 0"
fi

if part bound; then
  group "A STRATEGY FOR A LINK"
  CUT="--payload=tls_client_hello --lua-desync=multisplit:pos=1,midsld"
  MIX="--payload=tls_client_hello --lua-desync=multidisorder:pos=1,midsld"
  LOG=/tmp/tproxy-manager-watchdog.log
  ls /tmp > tmp.before; : > bound; rm -f "$TPM_DPI_STORE"
  mkdir -p /etc/tpmstand-xray
  echo '{"inbounds":[{"tag":"socks","listen":"127.0.0.1","port":19011,"protocol":"socks"}]}' > /etc/tpmstand-xray/02_inbounds.json
  echo '{"routing":{"rules":[{"type":"field","inboundTag":["socks"],"outboundTag":"proxy"}]}}' > /etc/tpmstand-xray/05_routing.json
  cat > /etc/init.d/tpmstand-xray <<'I'
#!/bin/sh /etc/rc.common
USE_PROCD=1
START=99
start_service() {
  procd_open_instance
  procd_set_param command /usr/bin/xray run -format json -confdir /etc/tpmstand-xray
  procd_close_instance
}
I
  chmod +x /etc/init.d/tpmstand-xray
  set_uci watchdog_service_path /etc/init.d/tpmstand-xray; set_uci watchdog_outbound_file /etc/tpmstand-xray/04_outbounds.json
  set_uci watchdog_proxy_url socks5h://127.0.0.1:19011; set_uci watchdog_country_check 0
  wd() { sh "$WD" "$@" > wd.out 2>&1 && echo yes || echo no; }
  works() { curl -s -o /dev/null -w '%{http_code}' --proxy socks5h://127.0.0.1:19011 -m 5 http://198.51.100.20/ok; }
  handlers() { echo "$(nft list tables | grep -c tpm_dpi_lane) $(pgrep -f 'comment=tpm-dpi-lan[e]' | wc -l) $(nft list tables | grep -c tpm_dpi_live) $(pgrep -f 'comment=tpm-dpi-liv[e]' | wc -l)"; }
  use() { sh "$WD" dpi-use "$(hash_of "$1")" "$2" | jsonfilter -q -e '@.saved'; }
  xray_pid() { pgrep -f 'confdir /etc/tpmstand-xra[y]'; }

  filter name
  check "without a strategy the check fails" "$(wd test-link "$(hash_of tls)")" no
  check "a strategy is given to it" "$(use tls "$CUT")" true
  check "and the check passes, nothing stays" "$(wd test-link "$(hash_of tls)") $(handlers)" "yes 0 0 0 0"
  check "applied: the traffic passes" "$(wd apply-link "$(hash_of tls)") $(works) $(handlers)" "yes 200 0 0 1 1"
  [ "$(works)" = 200 ] || tail -n 20 "$LOG"
  check "a client past the proxy stays blocked" "$(neighbour)" 000
  check "it starts with the system" "$(/etc/init.d/tproxy-manager-dpi enabled && echo yes)" yes

  check "all links at once, two strategies" "$(use reality "$MIX") $(wd check-all) $(handlers)" "true yes 0 0 1 1"
  for link in tls reality trojan; do echo "  $link: $(grep -h STATUS "/tmp/tproxy-manager-watchdog-links/$(hash_of "$link").state" 2>/dev/null | tr '\n' ' ')"; done
  check "the traffic was not disturbed" "$(works)" 200

  was="$(xray_pid)"
  check "another link with another strategy" "$(wd apply-link "$(hash_of reality)") $(works) $(handlers) $(grep -c multidisorder "/proc/$(pgrep -f 'comment=tpm-dpi-liv[e]')/cmdline")" "yes 200 0 0 1 1 1"
  check "without a restart of Xray" "$([ "$was" = "$(xray_pid)" ] && echo same)" same
  live="$(cat /etc/tproxy-manager/dpi-live)"
  check "a link that fails with its strategy" "$(use untrusted "$CUT") $(wd apply-link "$(hash_of untrusted)") $(works) $([ "$live" = "$(cat /etc/tproxy-manager/dpi-live)" ] && echo same)" "true no 200 same"

  kill -9 "$(pgrep -f 'comment=tpm-dpi-liv[e]')"; sleep 8
  check "a killed handler comes back" "$(works) $(handlers)" "200 0 0 1 1"

  nft -f - <<N
table inet foreign { chain post { type filter hook postrouting priority 101; policy accept
 meta mark & 0x40000000 == 0 tcp dport { 80, 443, 8443 } ct original packets 1-6 counter queue num 300 bypass
 }
}
N
  "$NFQWS" --qnum=300 --fwmark=0x40000000 --filter-tcp=1 >/dev/null 2>&1 & other=$!; sleep 1
  check "next to a running zapret2" "$(works) $(wd test-link "$(hash_of tls)") $(wd apply-link "$(hash_of tls)") $(works)" "200 yes yes 200"
  check "which gets none of these packets" "$(nft list table inet foreign | sed -n 's/.*counter packets \([0-9]*\).*/\1/p')" 0
  start reality; finish; check "a test at the same time" "$RESULT $(works)" "done/effect_observed/effect_observed/true 200"
  kill $other; nft delete table inet foreign

  set_uci watchdog_dpi_enabled 0; /etc/init.d/tproxy-manager-dpi start
  sleep 1; check "switched off: no process, no rule, no help" "$(handlers) $(works)" "0 0 0 0 000"
  check "and for the checks as well" "$(wd test-link "$(hash_of tls)")" no
  set_uci watchdog_dpi_enabled 1; /etc/init.d/tproxy-manager-dpi start; sleep 1
  check "switched on again" "$(handlers) $(works)" "0 0 1 1 200"

  conf=/etc/tpmstand-xray/04_outbounds.json; lock=/tmp/tproxy-manager-watchdog.lock
  settle() { left=60; while pgrep -f 'dpi-appl[y]' >/dev/null && [ "$left" -gt 0 ]; do left=$((left - 1)); sleep 1; done; }
  working() { # name of the link by the server, as the traffic goes, and by the state
    for link in tls reality; do [ "$(hash_of $link)" = "$(sed -n 's/^LAST_APPLIED_HASH=//p' /tmp/tproxy-manager-watchdog.state)" ] && echo "$link"; done
  }
  options() { tr '\0' ' ' < "/proc/$(pgrep -f 'comment=tpm-dpi-liv[e]')/cmdline" | grep -o "multi[a-z]*"; }
  check "a page opened before the link was changed" "$(wd apply-link "$(hash_of reality)") $(use tls "$CUT"; settle) $(working) $(works) $(options)" "yes true reality 200 multidisorder"
  wd apply-link "$(hash_of tls)" >/dev/null
  sleep 1000 & holder=$!; mkdir "$lock"; echo $holder > "$lock/pid"
  check "the link has the traffic, and the Watchdog is busy" "$(sh "$WD" dpi-use "$(hash_of tls)" "$MIX" | jsonfilter -q -e '@.applying')" true
  sleep 3; kill $holder; rm -rf "$lock"
  check "the Watchdog changes it meanwhile: the old one does not come back" "$(wd apply-link "$(hash_of reality)") $(settle) $(working) $(works)" "yes  reality 200"
  use tls "$CUT" >/dev/null; wd apply-link "$(hash_of tls)" >/dev/null
  sleep 1000 & holder=$!; mkdir "$lock"; echo $holder > "$lock/pid"; before="$(md5sum < $conf)"
  reload_config; use tls "$MIX" >/dev/null; set_uci proxy_engine singbox; sleep 1; kill $holder; rm -rf "$lock"; settle
  check "the engine is changed meanwhile: nothing is applied" "$([ "$before" = "$(md5sum < $conf)" ] && echo same) $(working)" "same tls"
  reload_config; sleep 3; check "another engine: no process, no rule" "$(handlers)" "0 0 0 0"
  /etc/init.d/tproxy-manager-dpi restart; sleep 1; check "nor after another start" "$(handlers)" "0 0 0 0"
  check "a switch of the engine restarts it" "$(lua -e 'for _, s in ipairs(require("tproxy_manager.engines").STACK_SERVICES) do if s.path == "/etc/init.d/tproxy-manager-dpi" then print("yes") end end')" yes
  set_uci proxy_engine xray; /etc/init.d/tproxy-manager-dpi restart; sleep 1
  check "back with Xray it works" "$(handlers) $(works)" "0 0 1 1 200"
  use tls "$CUT" >/dev/null; settle
  set_uci watchdog_dpi_enabled 0; /etc/init.d/tproxy-manager-dpi start; filter off
  check "applied while switched off" "$(wd apply-link "$(hash_of tls)") $(works) $(handlers)" "yes 200 0 0 0 0"
  filter name; set_uci watchdog_dpi_enabled 1; sh "$WD" dpi-apply >/dev/null 2>&1
  check "switched on: it gets its strategy" "$(works) $(handlers) $(options)" "200 0 0 1 1 multisplit"

  # A backup holds the outbound with its mark, but not the rules that go with it.
  # It takes the list of strategies from its usual place.
  stand_store="$TPM_DPI_STORE"; cp "$stand_store" /etc/tproxy-manager/dpi-strategies; TPM_DPI_STORE=/etc/tproxy-manager/dpi-strategies
  mkdir -p /etc/xray; cp /etc/xray/04_outbounds.json saved.outbounds 2>/dev/null
  cp $conf /etc/xray/04_outbounds.json; ln -sf /etc/xray/04_outbounds.json $conf; set_uci watchdog_outbound_file /etc/xray/04_outbounds.json
  mark() { jsonfilter -q -i /etc/xray/04_outbounds.json -e '@.outbounds[0].streamSettings.sockopt.mark'; }
  cp "$(lua -e 'print((require("tproxy_manager.backup").export()))')" kept.tar.gz
  # The stock script of Xray must not be touched while the settings name another one.
  [ ! -e /etc/init.d/xray ] || mv /etc/init.d/xray stock.init
  printf '#!/bin/sh\necho "$1" >> %s/stock.calls\n' "$PWD" > /etc/init.d/xray; chmod +x /etc/init.d/xray
  restore() { # what the page does; prints "<Xray changed> <reason> <restarted>/<not restarted>"
    lua - "$PWD/kept.tar.gz" <<'L'
local b = require "tproxy_manager.backup"
local token, why = b.extract_pending(arg[1])
local known = b.engine_services()
local ok, err, _, record = b.apply(token or "")
if not ok then print("not restored: " .. tostring(why or err)) os.exit(1) end
local changed, reason = b.restore_dpi(record)
if changed then err.xray = true end
local good, bad = b.restart_services({ xray = err.xray }, known)
print(tostring(changed) .. " " .. tostring(reason) .. " " .. table.concat(good, "+") .. "/" .. table.concat(bad, "+"))
L
    sleep 3
  }
  check "another link and no bindings before the restore" "$(wd apply-link "$(hash_of reality)") $(rm -f "$TPM_DPI_STORE"; works)" "yes 200"
  /etc/init.d/tproxy-manager-watchdog start; sleep 2
  check "restored under a running Watchdog: the traffic passes again" "$(restore) $(works) $(handlers) $(options) $(/etc/init.d/tproxy-manager-watchdog running && echo runs)" "true nil Xray/ 200 0 0 1 1 multisplit runs"
  # It finishes the check it is at.
  /etc/init.d/tproxy-manager-watchdog stop; left=30
  while pgrep -f 'watchdog.sh ru[n]' >/dev/null && [ "$left" -gt 0 ]; do left=$((left - 1)); sleep 1; done
  old="$(mark)"; rm -f /etc/tproxy-manager/dpi-live; /etc/init.d/tproxy-manager-dpi stop
  nft -f - <<N
table inet foreign { chain post { type filter hook postrouting priority 0; policy accept
 meta mark & $((old - 1073741824)) != 0 counter
 }
}
N
  check "a router where the mark is taken: another one" "$(restore) $(works) $(handlers) $([ "$(mark)" != "$old" ] && echo new)" "true nil Xray/ 200 0 0 1 1 new"
  nft delete table inet foreign
  mv /opt/zapret2 /opt/zapret2.off
  check "a router without zapret2: said, and no mark is left" "$(restore) $(handlers) $(mark)" "true nfqws2_missing Xray/ 0 0 0 0 0"
  mv /opt/zapret2.off /opt/zapret2
  mv kept.tar.gz xray.tar.gz; set_uci proxy_engine singbox
  cp "$(lua -e 'print((require("tproxy_manager.backup").export()))')" kept.tar.gz
  restore >/dev/null; check "another engine: no handler" "$(handlers)" "0 0 0 0"
  mv xray.tar.gz kept.tar.gz; restore >/dev/null
  check "and the first backup still works after it" "$(works) $(handlers)" "200 0 0 1 1"
  # The restored file differs, but its mark is right for this router: Xray needs a restart all the same.
  was="$(xray_pid)"; sed -i 's/^{/{ /' /etc/xray/04_outbounds.json
  check "the mark stays as it is: the script of the settings is run" "$(restore | sed 's/^[a-z]* //') $([ "$was" != "$(xray_pid)" ] && echo new) $(works)" "nil Xray/ new 200"
  check "never the stock one" "$(cat stock.calls 2>/dev/null)" ""

  # Links to one server and account; the state in /tmp is gone, as after a reboot.
  forget() { rm -f /tmp/tproxy-manager-watchdog.state /etc/tproxy-manager/dpi-live; }
  applying() { sh "$WD" dpi-use "$(hash_of "$1")" "$2" | jsonfilter -q -e '@.applying'; settle; }
  cp /tmp/tproxy-manager-watchdog.state state.kept; filter off
  check "the link over WebSocket is applied" "$(wd apply-link "$(hash_of socket)") $(works)" "yes 200"
  forget; before="$(md5sum < $conf)"
  check "the one over TCP is not taken for it" "$(applying direct "$MIX") $(wd apply-link "$(hash_of direct)" if-active) $([ "$before" = "$(md5sum < $conf)" ] && echo same) $(works)" "false yes same 200"
  filter name; use tls "$CUT" >/dev/null; use twin "$MIX" >/dev/null
  check "one of two that differ in the fingerprint" "$(wd apply-link "$(hash_of tls)") $(works) $(options)" "yes 200 multisplit"
  forget; check "the other is not taken for it" "$(applying twin "$MIX")" false
  check "but the right one is found" "$(applying tls "$CUT") $(works) $(options)" "true 200 multisplit"
  cp "$(lua -e 'print((require("tproxy_manager.backup").export()))')" kept.tar.gz
  forget; /etc/init.d/tproxy-manager-dpi stop
  check "restored: the strategy of the right one" "$(restore | sed 's/^[a-z]* //') $(works) $(options)" "nil Xray/ 200 multisplit"
  # The same link once more, written another way.
  cp links links.kept; sed -n 's/type=raw&security=tls\(.*\) # tls$/security=tls\&type=raw\1 # again/p' links >> links; use again "$MIX" >/dev/null
  cp "$(lua -e 'print((require("tproxy_manager.backup").export()))')" kept.tar.gz
  check "not clear which link it is: none is chosen, and it is said" "$(restore) $(handlers) $(mark)" "true link_ambiguous Xray/ 0 0 0 0 0"
  # The mark without the bit for zapret2: a router where that bit was taken.
  wd apply-link "$(hash_of again)" >/dev/null; both="$(mark)"; single=$((both - 1073741824))
  sed -i "s/\"mark\": *$both/\"mark\": $single/" /etc/xray/04_outbounds.json
  sed -i 's/^\([0-9a-f]* [0-9]* [0-9]* [0-9]*\) [0-9]*/\1 0/' /etc/tproxy-manager/dpi-live
  cp "$(lua -e 'print((require("tproxy_manager.backup").export()))')" kept.tar.gz
  check "a single mark, and not clear which link: taken off and said" "$(mark) $(restore) $(handlers) $(mark)" "$single true link_ambiguous Xray/ 0 0 0 0 0"
  # An archive of an older version says nothing about the mark; links have strategies.
  for old in $single $both; do
    sed -i "s/\"mark\": *0/\"mark\": $old/" /etc/xray/04_outbounds.json
    cp "$(lua -e 'print((require("tproxy_manager.backup").export()))')" kept.tar.gz
    rm -rf old; mkdir old; tar xzf kept.tar.gz -C old; sed -i '/"dpi_mark"/d' old/manifest.json; tar czf kept.tar.gz -C old manifest.json uci.json files
    sed -i "s/\"mark\": *$old/\"mark\": 0/" /etc/xray/04_outbounds.json
    check "an older archive, mark $([ "$old" = "$both" ] && echo "with the bit for zapret2" || echo single): it stays, and it is said" "$(restore) $(handlers) $(mark)" "false mark_unclear Xray/ 0 0 0 0 $old"
    sed -i "s/\"mark\": *$old/\"mark\": 0/" /etc/xray/04_outbounds.json
  done
  # The same number, set by the user while no strategy was in use.
  sed -i "s/\"mark\": *0/\"mark\": $single/" /etc/xray/04_outbounds.json
  cp "$(lua -e 'print((require("tproxy_manager.backup").export()))')" kept.tar.gz; sed -i "s/\"mark\": *$single/\"mark\": 0/" /etc/xray/04_outbounds.json
  check "the same mark of the user: it stays" "$(restore) $(handlers) $(mark)" "false nil Xray/ 0 0 0 0 $single"
  cp links.kept links; cp state.kept /tmp/tproxy-manager-watchdog.state
  rm -f /etc/init.d/xray; [ ! -e stock.init ] || mv stock.init /etc/init.d/xray
  wd apply-link "$(hash_of tls)" >/dev/null
  cp /etc/xray/04_outbounds.json marked; rm -f $conf; cp marked $conf; set_uci watchdog_outbound_file $conf
  if [ -e saved.outbounds ]; then cp saved.outbounds /etc/xray/04_outbounds.json; else rm -f /etc/xray/04_outbounds.json; fi
  mv "$TPM_DPI_STORE" "$stand_store"; TPM_DPI_STORE="$stand_store"; rm -rf /tmp/tproxy-manager-backup-out.*

  sh "$WD" dpi-unuse "$(hash_of tls)" > /dev/null; settle
  check "taken away, but nothing passes without it: the traffic stays" "$(works) $(handlers)" "200 0 0 1 1"
  filter off
  check "a link without a strategy: the handler is gone" "$(wd apply-link "$(hash_of tls)") $(works) $(handlers) $(ls /etc/tproxy-manager/dpi-live 2>/dev/null)$(/etc/init.d/tproxy-manager-dpi enabled && echo enabled)" "yes 200 0 0 0 0 "
  if [ -f "${TPM_STAGE_LIB:-/usr/libexec/tproxy-manager}/watchdog-quality" ]; then
    group "THE STABLE MODE WITH STRATEGIES"
    history=/var/run/tproxy-manager.quality/history; uci show tproxy-manager.main | grep -E 'selection_mode|_interval|quality_' > stable.uci
    line() { sed -n "s/^$(hash_of "$1") //p" $history 2>/dev/null; } # <strategy> <summary> <checks>
    seen() { line "$1" | cut -d' ' -f1; }
    checks() { line "$1" | cut -d' ' -f3- | wc -w; }
    scheduled() { line "$1" | tr ' ' '\n' | grep -c ',s$'; }
    reason() { sh "$WD" quality-explain | sed -n 's/^QUALITY_REASON=//p'; }
    last() { sh "$WD" quality-explain | sed -n 's/^EVENT=[0-9]* \([A-Z_]*\).*/\1/p' | grep -E 'ROTATED|RECOVERED|MANUAL' | head -n 1; }
    # The loop itself, for so many seconds or until the condition comes true.
    watching() { # <seconds> [condition]
      sh "$WD" run >/dev/null 2>&1 & loop=$!; left="$1"
      while [ "$left" -gt 0 ] && ! { [ -n "${2:-}" ] && eval "$2"; }; do left=$((left - 1)); sleep 1; done
      kill "$loop"; wait "$loop" 2>/dev/null
    }
    set_uci watchdog_selection_mode stable; set_uci watchdog_interval 5; set_uci watchdog_quality_hold 60
    set_uci watchdog_quality_failback 1; set_uci watchdog_quality_preferred "$(hash_of reality)"
    filter name; use tls "$CUT" >/dev/null; sleep 1; settle; use reality "$MIX" >/dev/null
    check "the preferred one is applied, then another by hand" "$(wd apply-link "$(hash_of reality)") $(wd apply-link "$(hash_of tls)") $(works) $(options)" "yes yes 200 multisplit"
    for n in 1 2 3 4; do wd check-all >/dev/null; done; watching 30 '[ "$(scheduled tls)" -ge 2 ]'
    check "each has its checks, with its own strategy" "$([ "$(checks tls)" -ge 7 ] && [ "$(checks reality)" -ge 5 ] && echo enough) $([ -n "$(seen tls)" ] && [ "$(seen tls)" != "$(seen reality)" ] && echo apart)" "enough apart"
    check "the text of a strategy is in none of the files" "$(grep -rlE 'desync|split|disorder' /var/run/tproxy-manager.quality | wc -l | tr -d ' ')" 0
    was="$(xray_pid)"; watching 100 '[ "$(last)" = PREFERRED_RECOVERED ]'
    check "back to the preferred one: the traffic has its strategy" "$(last) $(working) $(works) $(options) $(handlers)" "PREFERRED_RECOVERED reality 200 multidisorder 0 0 1 1"
    check "without a restart of Xray, and the record is of it" "$([ "$was" = "$(xray_pid)" ] && echo same) $(grep -c "$(hash_of reality)" /etc/tproxy-manager/dpi-live)" "same 1"
    watching 30 '[ "$(scheduled reality)" -ge 2 ]'; check "its history goes on under the same strategy" "$([ "$(checks reality)" -ge 7 ] && [ "$(scheduled reality)" -ge 2 ] && echo more)" more

    # What was measured with the strategy before says nothing about the new one.
    old="$(seen tls)"; use tls "$MIX" >/dev/null; wd test-link "$(hash_of tls)" >/dev/null
    check "another strategy of a reserve: its history begins anew" "$(checks tls) $([ "$(seen tls)" != "$old" ] && echo new)" "1 new"
    check "and the traffic is not touched" "$(working) $(works) $(options)" "reality 200 multidisorder"
    old="$(seen reality)"; use reality "$CUT" >/dev/null; settle; watching 30 '[ "$(seen reality)" != "$old" ] && [ "$(scheduled reality)" -ge 1 ]'
    check "of the working one: applied at once, and a history of its own" "$(working) $(works) $(options) $([ "$(checks reality)" -le 3 ] && [ "$(seen reality)" != "$old" ] && echo new) $(reason)" "reality 200 multisplit new COLD_START"

    # Taken from the working link, but nothing passes without it: the traffic keeps it. The
    # scheduled checks and those of the link by itself go different ways then.
    sh "$WD" dpi-unuse "$(hash_of reality)" >/dev/null; settle; watching 20
    check "the traffic keeps a strategy the link has no more: its checks are not counted" "$(working) $(works) $(options) $(scheduled reality) $(reason)" "reality 200 multisplit 0 UNCERTAIN_ACTIVE"
    use reality "$MIX" >/dev/null; settle; watching 30 '[ "$(scheduled reality)" -ge 1 ]'
    check "with a new one they are again" "$(works) $(options) $([ "$(scheduled reality)" -ge 1 ] && echo counted) $(reason)" "200 multidisorder counted COLD_START"

    # The working one dies, the threshold decides, the reserve comes with its own strategy.
    use tls "$CUT" >/dev/null; for n in 1 2; do wd check-all >/dev/null; done
    ip netns exec tpmdpi iptables -I FORWARD -s 203.0.113.1 -p tcp --dport 443 -j DROP; watching 90 '[ "$(last)" = ROTATED ]'
    # Other links of the list work too: whichever was taken, the traffic has the strategy of it.
    taken="$(sed -n 's/^LAST_APPLIED_HASH=//p' /tmp/tproxy-manager-watchdog.state)"
    own="$(sed -n "s/^link	$taken	//p" "$TPM_DPI_STORE" | grep -o 'multi[a-z]*')"
    check "after a failure: a reserve and its own strategy" "$(last) $([ "$taken" != "$(hash_of reality)" ] && echo another) $(works) $(options) $(handlers)" \
      "ROTATED another 200 $own 0 0 $([ -n "$own" ] && echo "1 1" || echo "0 0")"
    filter off; set_uci watchdog_dpi_enabled 0; /etc/init.d/tproxy-manager-dpi start; sleep 1; wd check-all >/dev/null
    check "switched off: the checks are without strategies" "$(seen tls) $(seen reality)" "- -"
    filter name; set_uci watchdog_dpi_enabled 1; /etc/init.d/tproxy-manager-dpi start; sleep 1; check "switched on again" "$(works) $(handlers)" "200 0 0 1 1"

    for one in selection_mode interval quality_hold quality_failback quality_preferred; do
      old="$(sed -n "s/^tproxy-manager.main.watchdog_$one='\(.*\)'/\1/p" stable.uci)"
      if [ -n "$old" ]; then set_uci "watchdog_$one" "$old"; else uci -q delete "tproxy-manager.main.watchdog_$one"; uci commit tproxy-manager; fi
    done
    watching 7; check "the mode is off: no history is left" "$(ls -d /var/run/tproxy-manager.quality 2>/dev/null)" ""
    sh "$WD" dpi-unuse "$(hash_of tls)" >/dev/null; sh "$WD" dpi-unuse "$(hash_of reality)" >/dev/null; settle; filter off
    check "back to where it was" "$(wd apply-link "$(hash_of tls)") $(works) $(handlers)" "yes 200 0 0 0 0"
  fi
  ( sh "$WD" check-all >/dev/null 2>&1 ) & sleep 3; pgrep -f 'watchdog.sh check-al[l]' | xargs kill -9; sleep 1
  sh "$WD" dpi-stop; check "a killed check leaves nothing for long" "$(handlers)" "0 0 0 0"
  pgrep -f tproxy-manager-watchdog-tes[t] | xargs -r kill
  wait $!
  /etc/init.d/tpmstand-xray stop; rm -rf /etc/init.d/tpmstand-xray /etc/tpmstand-xray bound "$TPM_DPI_STORE"
  for one in $(ls /tmp | grep watchdog); do grep -qx "$one" tmp.before || rm -rf "/tmp/${one:?}"; done
  set_uci watchdog_proxy_url "$(sed -n "s/.*option watchdog_proxy_url '\(.*\)'/\1/p" uci)"
  for one in service_path outbound_file country_check; do
    old="$(sed -n "s/.*option watchdog_$one '\(.*\)'/\1/p" uci)"
    if [ -n "$old" ]; then set_uci "watchdog_$one" "$old"; else uci -q delete "tproxy-manager.main.watchdog_$one"; uci commit tproxy-manager; fi
  done
fi

if part refusals; then
  group "REFUSALS"
  filter name
  start untrusted; finish
  check "certificate nobody trusts" "$RESULT $(modes)" "error/failed/server_identity/true A"
  start ws; finish; check "WebSocket" "$RESULT" "done/unsupported/transport/true"
  start plain; finish; check "no TLS" "$RESULT" "done/unsupported/security/true"
  start no-dns; finish; check "server name does not resolve" "$RESULT" "error/failed/server_dns/true"
  start closed; finish; check "closed port: no profile" "$RESULT $(modes)" "done/inconclusive/no_tcp/true A"
  export TPM_DPI_PING_HOSTS=203.0.113.99
  start closed; finish 40; check "and no ping: maybe no internet" "$RESULT" "done/inconclusive/wan_unconfirmed/true"
  export TPM_DPI_PING_HOSTS=203.0.113.2
  ip route add blackhole 198.51.100.10
  start tls; finish; check "no route" "$RESULT" "error/failed/wan_down/true"
  ip route del blackhole 198.51.100.10
  check "nothing left" "$(leftovers)" "0 0 0 0 0"
fi

if part faults; then
  group "FAULTS"
  filter name
  start tls; first="$JOB"; start tls
  check "second start" "$(echo "$ANSWER" | jsonfilter -e '@.verdict') $JOB" "busy $first"
  JOB="$first"; wait_mode_b; sh "$WD" dpi-cancel "$JOB" >/dev/null; finish 15
  check "cancel with the profile on" "$RESULT" "cancelled/inconclusive/cancelled/true"
  check "nothing left" "$(leftovers)" "0 0 0 0 0"
  check "cancel again changes nothing" "$(sh "$WD" dpi-cancel "$JOB" | jsonfilter -e '@.phase')" cancelled
  old="$JOB"; start tls; sh "$WD" dpi-cancel "$old" >/dev/null; sh "$WD" dpi-clear "$old" >/dev/null; sleep 2
  check "requests for the old job leave the new one" "$(field phase)" baseline
  sh "$WD" dpi-cancel "$JOB" >/dev/null; finish 15
  check "cancel during the first attempt" "$RESULT" "cancelled/inconclusive/cancelled/true"

  start tls; wait_mode_b; kill -9 "$(pgrep -f "comment=$STATE/run-$JOB")"; finish
  check "nfqws2 killed" "$RESULT" "done/inconclusive/handler_failed/true"
  start tls; wait_phase baseline; sleep 1; kill -9 "$(pgrep -f "run-$JOB/xray.json")"; finish
  check "test Xray killed" "$(echo "$RESULT" | sed 's/xray_start/xray_died/')" "done/inconclusive/xray_died/true"
  start tls; wait_mode_b; guard="$(pgrep -o -f "dpi_run.sh $JOB")"; kill -TERM "$guard"; finish 15
  check "TERM" "$RESULT" "cancelled/inconclusive/terminated/true"
  start tls; wait_mode_b; kill -9 "$(pgrep -o -f "dpi_run.sh $JOB")"; finish 20
  check "guard killed: the worker cleans" "$RESULT" "error/failed/runner_killed/true"
  check "nothing left" "$(leftovers)" "0 0 0 0 0"
  start tls; wait_mode_b; kill -9 "$(pgrep -o -P "$(pgrep -o -f "dpi_run.sh $JOB")")"; finish 15
  check "worker killed: the guard cleans" "$RESULT" "error/failed/worker_died/true"
  start tls; wait_mode_b; pgrep -f "dpi_run.sh $JOB" | xargs kill -9; sleep 1
  check "both killed: seen at once" "$(field phase)/$(field reason)/$(field cleanup_ok)" "error/runner_lost/false"
  filter off
  check "abandoned rules do not hold the neighbour" "$(neighbour)" 200
  start reality; lost="$JOB"; finish
  check "the next start cleans and runs" "$RESULT" "done/baseline_ok/full/true"
  check "nothing left" "$(leftovers)" "0 0 0 0 0"
  filter name
  start tls; wait_mode_b; pgrep -f "dpi_run.sh $JOB" | xargs kill -9; sh "$WD" dpi-cancel "$JOB" >/dev/null
  check "cancel cleans after a crash as well" "$(leftovers)" "0 0 0 0 0"
  mkdir -p /var/lock/tproxy-manager
  start tls; wait_mode_b; mkdir /var/lock/tproxy-manager/engine-change.lock; echo $$ > /var/lock/tproxy-manager/engine-change.lock/pid
  finish 15; rm -r /var/lock/tproxy-manager/engine-change.lock
  check "gives way to a version change" "$RESULT" "done/inconclusive/engine_changing/true"
  export TPM_DPI_BUDGET=12; start tls; finish 25; unset TPM_DPI_BUDGET
  check "time limit" "$(echo "$RESULT" | cut -d/ -f2-)" "inconclusive/budget/true"
  start tls; wait_mode_b; sed -i 's/fp=firefox # tls/fp=chrome # tls/' links; finish
  check "link edited meanwhile" "$RESULT" "done/inconclusive/config_changed/true"
  check "and its result is outdated" "$(field outdated)" true
  sed -i 's/fp=chrome # tls/fp=firefox # tls/' links
  check "nothing left" "$(leftovers)" "0 0 0 0 0"
fi

# Programs that fail in a chosen moment; everything else about them is real.
mkdir faulty
cat > faulty/nft <<N
#!/bin/sh
[ "\$1" != delete ] || [ ! -e "$BASE/hold" ] || exit 1
/usr/sbin/nft "\$@"; rc=\$?
[ "\$1" != -f ] || [ ! -e "$BASE/die" ] || { rm "$BASE/die"; pgrep -f 'dpi_run.s[h] ' | xargs kill -9; }
exit \$rc
N
chmod +x faulty/nft

if part crashes; then
  group "CRASHES"
  # Whatever happened, the next test has to run to its end and leave nothing.
  next_runs() { filter off; start tls; finish; check "  the next test runs" "$RESULT $(leftovers)" "done/baseline_ok/full/true 0 0 0 0 0"; filter name; }
  filter name
  h="$(hash_of tls)"
  sh "$WD" dpi-start "$h" tls_split_1 > two.1 & one=$!; sh "$WD" dpi-start "$h" tls_split_1 > two.2; wait $one
  check "two starts at once: one runs, one is told so" "$(grep -l '"phase":"queued"' two.? | wc -l) $(grep -l '"verdict":"busy"' two.? | wc -l) $(pgrep -f 'dpi_run.s[h] ' | wc -l)" "1 1 2"
  JOB="$(grep -ho '"job_id":"[0-9a-f]*","phase"' two.? | cut -d'"' -f4)"; sh "$WD" dpi-cancel "$JOB" >/dev/null; finish 15
  next_runs

  export TPM_DPI_PATH="$BASE/faulty"
  : > die; start tls; left=20; while [ -e die ] && [ "$left" -gt 0 ]; do left=$((left - 1)); sleep 1; done; sleep 1
  check "all killed right after the rules were loaded" "$(leftovers | cut -d' ' -f1,3) $(field reason)" "1 0 runner_lost"
  next_runs

  start tls; wait_mode_b; : > hold; finish 30
  check "the table cannot be deleted" "$RESULT" "error/failed/cleanup_failed/false"
  check "a new test is refused" "$(sh "$WD" dpi-start "$h" tls_split_1 | jsonfilter -e '@.reason') $(leftovers | cut -d' ' -f1)" "cleanup_failed 1"
  sh "$WD" dpi-stop > stop.out; check "dpi-stop says it failed" "$? $(jsonfilter -i stop.out -e '@.reason') $(leftovers | cut -d' ' -f1,5)" "1 cleanup_failed 1 0"
  ( sleep 4; rm hold ) & sh "$WD" dpi-stop; check "dpi-stop goes on until it works" "$? $(leftovers)" "0 0 0 0 0 0"
  unset TPM_DPI_PATH
  next_runs

  dd if=/dev/zero of=/tmp/tpm-fill bs=64k 2>/dev/null
  start tls; check "/tmp is full" "$(echo "$ANSWER" | jsonfilter -e '@.reason')" "no_space"
  rm -f /tmp/tpm-fill; next_runs
  start tls; wait_mode_b; dd if=/dev/zero of=/tmp/tpm-fill bs=64k 2>/dev/null; finish 60; rm -f /tmp/tpm-fill
  check "/tmp filled during a test: nothing confirmed, all removed" "$(echo "$RESULT" | grep -c effect) $(leftovers)" "0 0 0 0 0 0"
  next_runs

  # Really little memory: a process that takes it until less than 38 MB are left.
  cat > hog.lua <<'L'
local held = {}
local function free() return tonumber(io.open("/proc/meminfo"):read("*a"):match("MemAvailable: *(%d+)")) end
-- The kernel gives some of it back later, so this goes on.
for round = 1, 60 do
  while free() > 38000 do held[#held + 1] = ("x"):rep(2000000) .. #held end
  if round == 3 then io.open(arg[1], "w"):close() end
  os.execute("sleep 1")
end
L
  lua hog.lua "$BASE/hungry" & HOG=$!
  left=30; until [ -e hungry ] || [ "$left" -eq 0 ]; do left=$((left - 1)); sleep 1; done
  available() { sed -n 's/^MemAvailable: *\([0-9]*\).*/\1/p' /proc/meminfo; }
  echo "  available before: $(available) KB, $(ls hungry 2>&1)"
  start tls; echo "  at the start: $(available) KB"; finish 20; echo "  after: $(available) KB, $(kill -0 "$HOG" && echo held)"; check "little memory: refused, no Xray, no nfqws2" "$RESULT $(modes)" "done/unavailable/low_memory/true "
  pgrep -P "$HOG" | xargs kill; kill "$HOG"; HOG=""; sleep 1; next_runs

  start tls; wait_mode_b; cp links links.all; sed -i '/# tls$/d' links; finish; cp links.all links
  check "link deleted meanwhile" "$RESULT" "done/inconclusive/config_changed/true"
  next_runs
fi

if part isolation; then
  group "ISOLATION"
  filter name
  xray run -c working.json >/dev/null 2>&1 & WORKING=$!
  through() { curl -s -o /dev/null -w "$2" --proxy socks5h://127.0.0.1:19010 -m 20 "http://198.51.100.20/$1"; }
  left=10; until [ "$(through ok '%{http_code}')" = 200 ] || [ "$left" -eq 0 ]; do left=$((left - 1)); sleep 1; done
  # One request after another; prints how many, how many failed, the median and the worst in ms.
  load() { # <until this file exists> <file>
    while [ ! -e "$1" ]; do through ok '%{http_code} %{time_total}\n'; done > "$2.raw"
    awk '{ if ($1 != 200) bad++; print $2 * 1000 > "'"$2.ms"'" } END { printf "%d requests, %d failed, ", NR, bad }' "$2.raw"
    sort -n "$2.ms" | awk '{ a[NR] = $1 } END { printf "median %.1f ms, 95%% %.1f ms, worst %.1f ms\n", a[int((NR + 1) / 2)], a[int(NR * 0.95)], a[NR] }'
  }
  # A download outside of the proxy that lasts all the time, over one connection.
  ( while [ ! -e stop.all ]; do curl -s -o /dev/null -w '%{http_code} %{size_download} %{errormsg}\n' --limit-rate 2M http://198.51.100.21/big; done > direct ) & DIRECT=$!
  # One connection to the server that stays open: a slow download through the working proxy.
  ( curl -s -o /dev/null -w '%{http_code} %{size_download} %{num_connects}' --limit-rate 80k --proxy socks5h://127.0.0.1:19010 http://198.51.100.20/big > slow ) & SLOW=$!
  sums="$(md5sum working.json /etc/config/* /etc/tproxy-manager/* 2>/dev/null)"; ticks="$(cut -d' ' -f22 "/proc/$WORKING/stat")"
  nft -f - <<N
table inet foreign { chain post { type filter hook postrouting priority 50
 ip daddr $SRV tcp dport 8443 counter comment "working"
 }
}
N
  foreign="$(nft list table inet foreign | sed 's/packets [0-9]* bytes [0-9]*//')"
  ( sleep 15; : > stop.1 ) & echo "  before: $(load stop.1 load.1)"
  start tls; job="$JOB"
  ( finish; : > stop.2 ) & load stop.2 load.2 > load.2.txt & wait_mode_b
  # The table comes right after the handler, and both may be gone again in two seconds.
  left=300; until during="$(leftovers)"; [ "$(echo "$during" | cut -d' ' -f1,5)" = "1 1" ] || [ "$left" -eq 0 ]; do left=$((left - 1)); done; wait $!; finish
  echo "  during: $(cat load.2.txt)"
  ( sleep 15; : > stop.3 ) & echo "  after:  $(load stop.3 load.3)"
  check "the test itself: blocked, the profile helps" "$RESULT $(modes)" "done/effect_observed/effect_observed/true ABAB"
  check "the test was running" "$(echo "$during" | cut -d' ' -f1,5)" "1 1"
  check "no request of the working proxy failed" "$(cat load.?.raw | grep -vc '^200')" 0
  : > stop.all; wait $DIRECT; wait $SLOW
  echo "  downloads outside of the proxy: $(wc -l < direct); one connection through the proxy: $(cat slow)"
  check "no download outside of the proxy failed" "$(grep -vc '^200 4194304 $' direct)" 0
  check "one connection lived through the test" "$(cat slow)" "200 4194304 1"
  check "the working Xray was not restarted" "$(cut -d' ' -f22 "/proc/$WORKING/stat")" "$ticks"
  check "its config and all settings are the same" "$(md5sum working.json /etc/config/* /etc/tproxy-manager/* 2>/dev/null)" "$sums"
  check "foreign rules are the same" "$(nft list table inet foreign | sed 's/packets [0-9]* bytes [0-9]*//')" "$foreign"
  nft delete table inet foreign; kill "$WORKING"; WORKING=""; sleep 1
  check "nothing left" "$(leftovers)" "0 0 0 0 0"
fi

if part conflicts; then
  group "CONFLICTS"
  filter name
  nft -f - <<N
table inet foreign { chain post { type filter hook postrouting priority 100; policy accept
 meta mark & 0x40000000 == 0 tcp dport { 80, 443 } ct original packets 1-6 counter queue num 300 bypass
 }
}
N
  foreign="$(nft list table inet foreign | sed 's/packets [0-9]* bytes [0-9]*//')"
  start reality; finish; check "zapret2 on the same port" "$RESULT" "done/effect_observed/effect_observed/true"
  start tls; finish; check "zapret2 on other ports" "$RESULT" "done/effect_observed/effect_observed/true"
  check "its rules are untouched" "$(nft list table inet foreign | sed 's/packets [0-9]* bytes [0-9]*//')" "$foreign"
  nft delete table inet foreign
  ip rule add fwmark 0x0ff80000/0x0ff80000 lookup main pref 5000
  ip rule add fwmark 0x30000000/0x30000000 lookup main pref 5001
  start tls; finish; check "no free marks" "$RESULT" "done/unavailable/mark_conflict/true"
  ip rule del pref 5000; ip rule del pref 5001
  ip rule add fwmark 0x08000000/0x08000000 lookup main pref 5000
  "$NFQWS" --qnum=61000 --filter-tcp=1 >/dev/null 2>&1 & other=$!; sleep 1
  start tls; finish; check "first mark and first queue taken: others are used" "$RESULT" "done/effect_observed/effect_observed/true"
  check "the foreign handler lives" "$(kill -0 $other 2>/dev/null && echo yes)" yes
  kill $other; sleep 1
  start tls; wait_mode_b; ip rule add from all lookup 77 pref 4000; ip route add 198.51.100.10 via 203.0.113.77 dev tpmwan table 77; finish
  check "route changed meanwhile" "$RESULT" "done/inconclusive/route_changed/true"
  ip rule del pref 4000; ip route flush table 77; ip rule del pref 5000
  check "nothing left" "$(leftovers)" "0 0 0 0 0"
fi

if part repeat; then
  group "TEN RUNS"
  filter off
  start tls; finish
  # Without the threads of the kernel, which come and go by themselves: they have no
  # command line. The list is taken at once, before the loop starts anything.
  processes() { number=0; for p in /proc/[0-9]*/cmdline; do ! grep -q . "$p" 2>/dev/null || number=$((number + 1)); done; echo "$number"; }
  count() { echo "$(processes) $(ls /tmp | wc -l) $(nft list ruleset | wc -l) $(grep -c ' 0A ' /proc/net/tcp)"; }
  # Scripts of a system that has just started would be counted too.
  left=30; while pgrep -f hotplug-call >/dev/null && [ "$left" -gt 0 ]; do left=$((left - 1)); sleep 1; done
  sleep 2; first="$(count)"
  n=0; while [ "$n" -lt 10 ]; do n=$((n + 1)); start tls; finish 20; check "run $n" "$RESULT" "done/baseline_ok/full/true"; done
  sleep 2
  check "processes, files, rules, sockets" "$(count)" "$first"
  n=0; while [ "$n" -lt 25 ]; do n=$((n + 1)); cp "$STATE/jobs/$JOB.json" "$STATE/jobs/$(printf '%016x' "$n").json"; done
  start tls; finish 20
  check "at most twenty results" "$(ls "$STATE"/jobs/*.json | wc -l)" 20
fi

filter off
surroundings > after
check "surroundings are as before" "$(cat after)" "$(cat before)"
check "neighbour works" "$(neighbour)" 200
printf '\nPASS %s  FAIL %s\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
