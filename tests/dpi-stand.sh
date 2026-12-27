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
part() { case " ${PARTS:-verdicts refusals faults crashes conflicts isolation repeat} " in *" $1 "*) return 0 ;; esac; return 1; }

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
ip netns exec tpmdpi nft 'add table ip big; add chain ip big forward { type filter hook forward priority 0; }'
ip route add 198.51.100.0/24 via 203.0.113.2 dev tpmwan

filter() { # <off|name|all|dead>: name drops packets with the name of the site, all any TLS hello, dead everything
  ip netns exec tpmdpi iptables -F FORWARD
  ip netns exec tpmdpi nft flush chain ip big forward
  case "$1" in
    name) ip netns exec tpmdpi iptables -A FORWARD -s 203.0.113.1 -p tcp -m string --algo bm --string blocked.example -j DROP ;;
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
vless://$UUID@$SRV:8443?type=raw&security=tls&sni=blocked.example&pcs=$PIN&fp=firefox # tls
trojan://stand-password@$SRV:9443?type=tcp&security=tls&sni=blocked.example&pcs=$PIN&fp=firefox # trojan
vless://$UUID@$SRV:8443?type=tcp&security=tls&sni=other.example&fp=firefox # untrusted
vless://$UUID@$SRV:8443?type=ws&path=/x&security=tls&sni=blocked.example # ws
vless://$UUID@$SRV:444?type=tcp&security=tls&sni=blocked.example # closed
vless://$UUID@$SRV:443?type=tcp&security=none # plain
vless://$UUID@no-such-host.invalid:443?type=tcp&security=tls&sni=blocked.example # no-dns
L
cp /etc/config/tproxy-manager "$BASE/uci"
set_uci() { uci set "tproxy-manager.main.$1=$2" && uci commit tproxy-manager; }
set_uci proxy_engine xray; set_uci watchdog_dpi_enabled 1; set_uci watchdog_links_file "$BASE/links"
set_uci watchdog_check_url 'http://198.51.100.20/ok http://198.51.100.21/ok'
set_uci watchdog_connect_timeout 3; set_uci watchdog_max_time 3
export TPM_DPI_PING_HOSTS=203.0.113.2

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

  # Really little memory: a process that takes it until less than 44 MB are left.
  cat > hog.lua <<'L'
local held = {}
local function free() return tonumber(io.open("/proc/meminfo"):read("*a"):match("MemAvailable: *(%d+)")) end
while free() > 45000 do held[#held + 1] = ("x"):rep(2000000) .. #held end
io.open(arg[1], "w"):close()
os.execute("sleep 60")
L
  lua hog.lua "$BASE/hungry" & HOG=$!
  left=30; until [ -e hungry ] || [ "$left" -eq 0 ]; do left=$((left - 1)); sleep 1; done
  start tls; finish 20; check "little memory: refused, no Xray, no nfqws2" "$RESULT $(modes)" "done/unavailable/low_memory/true "
  pkill -P "$HOG"; kill "$HOG"; HOG=""; sleep 1; next_runs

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
  ( finish; : > stop.2 ) & load stop.2 load.2 > load.2.txt & wait_mode_b; sleep 2; during="$(leftovers)"; wait $!; finish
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
  start reality; finish; check "zapret2 on the same port" "$RESULT" "done/unavailable/foreign_queue/true"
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
