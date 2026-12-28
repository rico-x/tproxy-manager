#!/bin/sh
#
# DPI diagnostics without a network: the decisions of the comparison, refusals, the life
# of a job and its cleaning. nft, ip, curl, ping, uci, Xray and nfqws2 are stand-ins, so
# this proves the logic only; dpi-stand.sh works with the real ones. Every case has a
# directory of its own and they run side by side.

BASE="${TPM_TEST_BASE:-/tmp/tpm-test-run}/dpi-job"
export WATCHDOG_LIB_DIR="${TPM_STAGE_LIBEXEC:-/usr/libexec/tproxy-manager/watchdog}"
SHARE="${TPM_STAGE_SHARE:-/usr/share/tproxy-manager}"
rm -rf "$BASE"; mkdir -p "$BASE/bin" "$BASE/zapret/nfq2" "$BASE/zapret/lua"

pass=0; fail=0
check() {
  if [ "$2" = "$3" ]; then pass=$((pass + 1)); printf '  PASS %s\n' "$1"
  else fail=$((fail + 1)); printf "  FAIL %s  <- got '%s', want '%s'\n" "$1" "$2" "$3"; fi
}
group() { printf '\n== %s ==\n' "$1"; }

#--- stand-ins, $CASE is the directory of the case ---------------------------
cat > "$BASE/bin/uci" <<'S'
#!/bin/sh
[ "$1" = -q ] && shift
case "$1" in
  show) sed "s/^\([^=]*\)=\(.*\)/tproxy-manager.main.\1='\2'/" "$CASE/uci" ;;
  get) grep -q "^${2##*.}=" "$CASE/uci" && sed -n "s/^${2##*.}=//p" "$CASE/uci" ;;
esac
S
cat > "$BASE/bin/ip" <<'S'
#!/bin/sh
case "$*" in
  *"route get"*) [ ! -e "$CASE/no-route" ] && echo "198.51.100.10 via 203.0.113.2 dev wan src 203.0.113.1" ;;
  *rule*) echo "0: from all lookup local"; cat "$CASE/rules" 2>/dev/null ;;
esac
S
cat > "$BASE/bin/iptables-legacy-save" <<'S'
#!/bin/sh
cat "$CASE/legacy" 2>/dev/null
S
# The cases share one loopback, so each gets a port of its own.
cat > "$BASE/bin/hexdump" <<'S'
#!/bin/sh
[ "$2" != 2 ] || { echo $(($$ % 10000)); exit 0; }
exec /usr/bin/hexdump "$@"
S
cat > "$BASE/bin/ping" <<'S'
#!/bin/sh
[ ! -e "$CASE/no-ping" ]
S
# no-tcp, one-tcp, no-way: numbers of the attempts without connections, with one instead
# of two, without a known way. An empty file is for all of them.
cat > "$BASE/bin/nft" <<'S'
#!/bin/sh
T="$CASE/table"
now="$(wc -l 2>/dev/null < "$CASE/attempts")"
is() { [ -e "$CASE/$1" ] && { [ ! -s "$CASE/$1" ] || grep -qw "$now" "$CASE/$1"; }; }
case "$*" in
  "-t list ruleset") cat "$CASE/ruleset" 2>/dev/null; exit 0 ;;
  "-c -f "*) grep -q "^table inet tpm_dpi_" "$3" && [ ! -e "$CASE/nft-fails" ] ;;
  "-f "*) cp "$2" "$T"; : >> "$CASE/loads"; echo x >> "$CASE/loads" ;;
  "list tables") [ ! -f "$T" ] || sed -n 's/ {$//;1p' "$T"; exit 0 ;;
  "list table "*)
    [ -f "$T" ] || exit 1
    ports="40001, 40002"; ! is one-tcp || ports=40001; ! is no-tcp || ports=""
    set_of() { printf '\tset %s {\n\t\ttype inet_service\n%s\t}\n' "$1" "${2:+		elements = { $2 }
}"; }
    set_of opened "40001, 40002"; set_of sent "${ports:+$ports, }39999"
    if grep -q "queue num" "$T" && [ ! -e "$CASE/no-hit" ]; then set_of handled "$ports"; fi
    is no-way || set_of seen "198.51.100.10 . 443 . 203.0.113.1 . \"$(is other-way && echo wan2 || echo wan)\""
    printf '\tcounter stray {\n\t\tpackets %s bytes 0\n\t}\n' "$(cat "$CASE/stray" 2>/dev/null || echo 0)" ;;
  "delete table "*) # stuck: how many times it fails, empty for ever
    if [ -e "$CASE/stuck" ]; then
      n="$(cat "$CASE/stuck")"; [ -n "$n" ] || exit 1
      if [ "$n" -gt 0 ]; then echo $((n - 1)) > "$CASE/stuck"; exit 1; fi
    fi
    rm -f "$T" ;;
esac
S
# answers: one line per attempt, "<curl code>:<http>" for every address, "-" for one that
# curl says nothing about, "/text/" for a line as it is ("_" is a space)
cat > "$BASE/bin/curl" <<'S'
#!/bin/sh
echo x >> "$CASE/attempts"
grep -q '^proxy = "socks5h://127.0.0.1:' "$4" || exit 1
[ ! -e "$CASE/slow" ] || sleep 5
n=0
for a in $(sed -n "$(wc -l < "$CASE/attempts")p" "$CASE/answers"); do
  n=$((n + 1))
  case "$a" in
    -) ;;
    /*/) a="${a#/}"; echo "${a%/}" | tr _ ' ' ;;
    *) echo "$n ${a%:*} ${a#*:} 0.250" ;;
  esac
done
[ ! -e "$CASE/cut" ] || printf '2 28 000 5.0'
S
cat > "$BASE/bin/xray" <<'S'
#!/usr/bin/lua
if arg[1] == "version" then print("Xray 26.11.9 (test)") os.exit(0) end
local case = os.getenv("CASE")
if arg[2] == "-test" then os.exit(io.open(case .. "/bad-config") and 1 or 0) end
if io.open(case .. "/no-xray") then os.exit(1) end
local text = io.open(arg[3]):read("*a")
local copy = io.open(case .. "/config", "w") copy:write(text) copy:close()
local s = require("nixio").bind("127.0.0.1", text:match('"port": (2%d%d%d%d)'))
s:listen(5)
io.write((io.open(case .. "/log") and io.open(case .. "/log"):read("*a")) or "") io.flush()
require("nixio").nanosleep(60, 0)
S
cat > "$BASE/zapret/nfq2/nfqws2" <<'S'
#!/bin/sh
[ "$1" = --version ] && { echo "github version v9.9.9 (test) lua_compat_ver 6"; exit 0; }
[ "$1" != --dry-run ] || { echo "$*" >> "$CASE/dry"; case "$*" in *refused*) exit 1 ;; esac; exit 0; }
[ ! -e "$CASE/no-handler" ] || exit 1
echo "$*" > "$CASE/handler"
q="${2#--qnum=}"
echo "$q $$ 0 2 65531 0 0 1 1" > "$CASE/queues"
trap ': > "$CASE/queues"; exit 0' TERM
while :; do sleep 1; done
S
cat > "$BASE/bin/service" <<'S'
#!/bin/sh
echo "service $1" >> "$CASE/calls"
S
cat > "$BASE/bin/watchdog" <<'S'
#!/bin/sh
echo "watchdog $*" >> "$CASE/calls"
S
chmod +x "$BASE"/bin/* "$BASE/zapret/nfq2/nfqws2"
echo lib > "$BASE/zapret/lua/zapret-lib.lua"; echo anti | gzip > "$BASE/zapret/lua/zapret-antidpi.lua.gz"
sum() { echo "$1" | sha256sum | cut -c1-64; }
sed "s/^1\.0\.9:.*/9.9.9:$(sum lib):$(sum anti)/" "$SHARE/dpi-profiles.conf" > "$BASE/profiles"

export TPM_DPI_PATH="$BASE/bin" TPM_DPI_PROFILES="$BASE/profiles" TPM_DPI_ZAPRET_DIR="$BASE/zapret"
UUID=11111111-1111-4111-8111-111111111111
LINK="vless://$UUID@198.51.100.10:443?type=tcp&security=reality&pbk=wG1OT4XfBgJcZLBjytw0DCvdPvhzVuuaxOikTcJj7AI&sid=ab12&sni=secret.example&fp=chrome"
HASH="$(printf '%s' "$LINK" | md5sum | cut -c1-32)"

wd() { ( export CASE="$BASE/$C" TPM_DPI_BASE="$BASE/$C/dpi" TPM_DPI_QUEUES="$BASE/$C/queues" TPM_DPI_ENGINE_LOCK="$BASE/$C/engine.lock" \
  TPM_DPI_STORE="$BASE/$C/strategies" TPM_DPI_LIVE="$BASE/$C/live" TPM_DPI_LANE_LOCK="$BASE/$C/lane.lck" TPM_DPI_SERVICE="$BASE/bin/service" TPM_DPI_WATCHDOG="$BASE/bin/watchdog"
  sh -c '. "$WATCHDOG_LIB_DIR/dpi.sh"; dpi_main "$@"' watchdog "$@" ); }
new_case() { # <name> <answers of the attempts, one word each, urls joined by ,>
  C="$1"; shift
  mkdir -p "$BASE/$C"; : > "$BASE/$C/queues"
  cat > "$BASE/$C/uci" <<U
watchdog_dpi_enabled=1
proxy_engine=xray
watchdog_links_file=$BASE/$C/links
watchdog_check_url=http://a.example/?key=topsecret http://b.example/
watchdog_template_file=/etc/tproxy-manager/watchdog-outbound.template.jsonc
U
  printf '%s # name\n' "$LINK" > "$BASE/$C/links"
  for one in "$@"; do echo "$one" | tr ',' ' '; done > "$BASE/$C/answers"
}
job_of() { sed -n 's/.*"job_id":"\([0-9a-f]*\)".*/\1/p'; }
run_case() { # waits for the end, leaves "phase/verdict/reason/cleanup attempts" in result
  wd dpi-start "$HASH" "${1:-tls_split_1}" > "$BASE/$C/start"
  J="$(job_of < "$BASE/$C/start")"; [ -n "$J" ] || { cat "$BASE/$C/start" > "$BASE/$C/result"; return; }
  n=0; until grep -q '"finished"' "$BASE/$C/dpi/jobs/$J.json" || [ "$n" -gt 60 ]; do n=$((n + 1)); sleep 1; done
  short "$J" > "$BASE/$C/result"
}
short() { wd dpi-status "$1" | sed 's/.*"phase":"\([a-z_]*\)","verdict":"\([a-z_]*\)","reason":"\([a-z0-9_]*\)","cleanup_ok":\([a-z]*\).*/\1 \2 \3 \4/' | tr '\n' ' '
  [ ! -f "$BASE/$C/attempts" ] || printf '%s' "$(wc -l < "$BASE/$C/attempts")"; }
result() { cat "$BASE/$1/result"; }
# Waits for a file to have something in it, however busy the machine is.
filled() { n=0; until [ -s "$1" ] || [ "$n" -gt 60 ]; do n=$((n + 1)); sleep 1; done; }
F=28:000

#--- all at once -------------------------------------------------------------
new_case full 0:200,0:204; run_case &
new_case partial $F,0:200; run_case &
new_case effect $F,$F 0:200,$F $F,$F 0:204,0:200; run_case &
new_case recovered $F,$F 0:200,0:200 $F,0:200; run_case &
new_case different $F,$F 0:200,$F $F,$F $F,0:200; run_case &
new_case unstable $F,$F 0:200,0:200 $F,$F $F,$F; run_case &
new_case noeffect $F,$F $F,$F $F,$F; run_case &
new_case nohit $F,$F $F,$F $F,$F; : > "$BASE/$C/no-hit"; run_case &
new_case nohit-ok $F,$F 0:200,$F $F,$F 0:200,$F; : > "$BASE/$C/no-hit"; run_case &
new_case site 0:403,$F; run_case &
# An answer with another code in each attempt, no request that merely fails.
new_case site-b $F,$F 0:403,$F $F,$F; run_case &
new_case site-b-redirect $F,$F 0:302,0:302 $F,$F; run_case &
new_case site-b-limit $F,$F 0:429,$F $F,$F; run_case &
new_case site-a2 $F,$F 0:200,$F 0:503,$F 0:200,$F; run_case &
new_case site-b2 $F,$F 0:200,$F $F,$F 0:401,$F; run_case &
# The second attempt without the profile has to stand on its own.
new_case a2-notcp $F,$F 0:204,0:204 $F,$F 0:204,0:204; echo 3 > "$BASE/$C/no-tcp"; echo 3 > "$BASE/$C/no-way"; run_case &
new_case a2-onetcp $F,$F 0:204,0:204 $F,$F 0:204,0:204; echo 3 > "$BASE/$C/one-tcp"; run_case &
new_case a2-noway $F,$F 0:204,0:204 $F,$F 0:204,0:204; echo 3 > "$BASE/$C/no-way"; run_case &
new_case a2-other $F,$F 0:204,0:204 $F,$F 0:204,0:204; echo 3 > "$BASE/$C/other-way"; run_case &
new_case a1-onetcp $F,$F 0:204,0:204 $F,$F 0:204,0:204; echo 1 > "$BASE/$C/one-tcp"; run_case &
new_case b1-notcp $F,$F $F,$F $F,$F; echo 2 > "$BASE/$C/no-tcp"; echo 2 > "$BASE/$C/no-way"; run_case &
new_case b2-noway $F,$F 0:204,0:204 $F,$F 0:204,0:204; echo 4 > "$BASE/$C/no-way"; run_case &
# What curl says has to be complete.
new_case miss-2 $F,- $F,0:204 $F,- $F,0:204; run_case &
new_case miss-1 -,$F 0:204,$F -,$F 0:204,$F; run_case &
new_case miss-a2 $F,$F $F,0:204 $F,- $F,0:204; run_case &
new_case miss-b2 $F,$F $F,0:204 $F,$F -,0:204; run_case &
new_case twice $F,/1_28_000_5.000/; run_case &
new_case unknown $F,$F,/3_0_204_0.100/; run_case &
new_case empty -; run_case &
new_case broken $F,/2_0_2/; run_case &
new_case letters $F,'/2_x_$(id)_0.1/'; run_case &
new_case cut $F,-; : > "$BASE/$C/cut"; run_case &
new_case timeouts $F,$F $F,$F $F,$F; run_case &
new_case notcp 97:000,97:000; : > "$BASE/$C/no-tcp"; run_case &
new_case nowan 97:000,97:000; : > "$BASE/$C/no-tcp"; : > "$BASE/$C/no-ping"; run_case &
new_case identity $F,$F; echo "tls: failed to verify certificate: x509: certificate signed by unknown authority" > "$BASE/$C/log"; run_case &
new_case stray $F,$F; echo 3 > "$BASE/$C/stray"; run_case &
new_case noroute; : > "$BASE/$C/no-route"; run_case &
new_case badconfig; : > "$BASE/$C/bad-config"; run_case &
new_case noxray; : > "$BASE/$C/no-xray"; run_case &
new_case nftfails; : > "$BASE/$C/nft-fails"; run_case &
new_case nohandler $F,$F; : > "$BASE/$C/no-handler"; run_case &
new_case foreign $F,$F $F,$F $F,$F; printf 'table inet zapret2 {\n\tchain post {\n\t\ttcp dport { 80, 443 } meta mark & 0x40000000 == 0x00000000 queue flags bypass to 300\n\t}\n}\n' > "$BASE/$C/ruleset"; run_case &
new_case others; printf 'table inet x {\n\tchain post {\n\t\ttcp dport { 80, 443 } queue flags bypass to 300\n\t}\n}\n' > "$BASE/$C/ruleset"; run_case &
new_case unmarked; printf 'table inet x {\n\tchain c {\n\t\tmeta mark 0x00000000 drop\n\t}\n}\n' > "$BASE/$C/ruleset"; run_case &
new_case version; sed 's/^9\.9\.9:/9.9.8:/' "$BASE/profiles" > "$BASE/$C/profiles"; (export TPM_DPI_PROFILES="$BASE/$C/profiles"; run_case) &
new_case ws; LINK_WS="vless://$UUID@198.51.100.10:443?type=ws&path=/x&security=tls&sni=secret.example"
printf '%s\n' "$LINK_WS" > "$BASE/$C/links"; (HASH="$(printf '%s' "$LINK_WS" | md5sum | cut -c1-32)"; run_case) &
new_case edited $F,$F $F,$F $F,$F; : > "$BASE/$C/slow"; (run_case) & filled "$BASE/edited/attempts"; echo > "$BASE/edited/links"
wait

# The search: A, then strategies until one works, then A and the strategy again.
OK2=0:204,0:204
new_case s-first $F,$F $OK2 $F,$F $OK2; run_case auto &
new_case s-third $F,$F $F,$F 35:000,$F $OK2 $F,$F $OK2; run_case auto &
new_case s-once $F,$F $OK2 $F,$F $F,$F $OK2 $F,$F $OK2; run_case auto &
new_case s-works $OK2; run_case auto &
new_case s-recovered $F,$F $F,$F $OK2 $OK2; run_case auto &
new_case s-site $F,$F $F,$F 0:403,$F; run_case auto &
new_case s-notcp $F,$F $F,$F $F,$F $F,$F $F,$F $F,$F; echo "3 4 5 6" > "$BASE/$C/no-tcp"; run_case auto &
new_case s-nohit $F,$F $OK2 $F,$F $F,$F $F,$F $F,$F $F,$F $F,$F $F,$F $F,$F; : > "$BASE/$C/no-hit"; (export TPM_DPI_BUDGET=50; run_case auto) &
new_case s-time $F,$F $F,$F $F,$F $F,$F $F,$F $F,$F $F,$F $F,$F $F,$F $F,$F; (export TPM_DPI_BUDGET=50; run_case auto) &
# Tables of the old iptables, with and without a program to read them.
new_case old; echo filter > "$BASE/$C/old"; echo "-A POSTROUTING -p tcp -j NFQUEUE --queue-num 200" > "$BASE/$C/legacy"
(export TPM_DPI_OLD_TABLES="$BASE/$C/old"; run_case) &
new_case old-unknown; echo filter > "$BASE/$C/old"; (export TPM_DPI_OLD_TABLES="$BASE/$C/old"; run_case) &
wait

group "SEARCH"
strategies() { grep -o '"n":[0-9]*,"args":"[^"]*","result":"[a-z]*"' "$BASE/$1"/dpi/jobs/*.json | sed 's/.*"result":"\([a-z]*\)"/\1/' | tr '\n' ' '; }
check "the first strategy works"            "$(result s-first) $(strategies s-first)" "done effect_observed effect_observed true 4 works "
check "the third works"                     "$(result s-third) $(strategies s-third)" "done effect_observed effect_observed true 6 same changed works "
check "worked once: the search goes on"     "$(result s-once) $(strategies s-once)" "done effect_observed effect_observed true 7 once works "
check "the link works: no search"           "$(result s-works) $(strategies s-works)" "done baseline_ok full true 1 "
check "the link recovers"                   "$(result s-recovered)" "done inconclusive baseline_recovered true 4"
check "the site answers with an error"      "$(result s-site)" "done inconclusive check_site_http true 3"
check "the server stops accepting"          "$(result s-notcp) $(strategies s-notcp)" "done inconclusive attempt_no_tcp true 6 same unclear unclear unclear unclear "
check "not handled: never called working"   "$(result s-nohit | cut -d' ' -f1-4) $(strategies s-nohit | tr ' ' '\n' | sort -u | tr '\n' ' ')" "done no_effect search_budget true unclear "
check "the time is over"                    "$(result s-time | cut -d' ' -f1-4)" "done no_effect search_budget true"
check "the handler gets the strategy"       "$(grep -c 'multisplit:pos=1,midsld:fwmark=1107296256' "$BASE/s-first/handler")" 1
check "the page gets it without the mark"   "$(grep -c '"args":"[^"]*multisplit:pos=1,midsld","result":"works"' "$BASE"/s-first/dpi/jobs/*.json)" 1
check "attempts: only of the strategy that worked"           "$(grep -o '"mode":"[AB]","run":[0-9]*' "$BASE"/s-third/dpi/jobs/*.json | uniq | sed 's/.*mode":"\(.\)","run":/\1/' | tr '\n' ' ')" "A1 B2 A3 B4 "
check "the order of the search" "$(lua - <<'L'
local search = require "tproxy_manager.dpi_search"
local pool, all, seen, tried = search.pool(), {}, {}, {}
for _, s in ipairs(pool) do
  if seen[s.args] then print("twice in the pool: " .. s.args) end
  seen[s.args] = true; all[#all + 1] = { args = s.args, result = "same" }
  if s.args:find("[^%w_=:,+#@%.%- ]") then print("not for the shell: " .. s.args) end
  local marks = select(2, s.args:gsub("fwmark=@HIT@", ""))
  if marks ~= select(2, s.args:gsub("%-%-lua%-desync=", "")) then print("no mark: " .. s.args) end
end
if search.next(all) then print("does not end") end
seen = {}
local kinds = {}
for i = 1, 12 do
  local args = search.next(tried)
  if seen[args] then print("twice: " .. args) end
  seen[args] = true; tried[i] = { args = args, result = "same" }
  kinds[args:match("desync=(%w+)")] = true
end
for _, kind in ipairs({ "multisplit", "multidisorder", "fake" }) do if not kinds[kind] then print("late: " .. kind) end end
-- The filter reacted to a fake of one kind: the next ones are like it.
for _, t in ipairs(tried) do if t.args:find("fake:blob=fake_default_tls", 1, true) then t.result = "changed" break end end
if not search.next(tried):find("fake:blob=fake_default_tls", 1, true) then print("does not follow a change") end
L
)" ""

group "KNOWN STRATEGIES"
CUT="--payload=tls_client_hello --lua-desync=multisplit:pos=5"
new_case known $F,$F $OK2 $F,$F $OK2
printf 'strategy\t5\t%032d\t--payload=tls_client_hello --lua-desync=fake:blob=0x00\nstrategy\t9\t%032d,%032d\t%s\n' 1 1 2 "$CUT" > "$BASE/known/strategies"
run_case auto
check "a search begins with what helped more links" "$(result known) $(grep -c 'multisplit:pos=5:fwmark=1107296256' "$BASE/known/handler")" "done effect_observed effect_observed true 4 1"
check "and counts this link too" "$(wd dpi-list | head -n 1)" "$(printf '3\t%s' "$CUT")"
use() { wd "$@" | sed 's/.*"reason":"\([a-z_0-9]*\)".*/\1/'; }
check "a strategy for the link" "$(use dpi-use "$HASH" "--filter-tcp=443 --filter-l7=tls $CUT") $(grep -c "^link	$HASH	$CUT\$" "$BASE/known/strategies")" '{"saved":true,"applying":false} 1'
converter="${TPM_STAGE_BIN:-/usr/bin}/vless2json.sh"
printf 'watchdog_outbound_file=%s\nwatchdog_vless2json=%s\n' "$BASE/known/outbounds.json" "$converter" >> "$BASE/known/uci"
config_of() { # <link> <file> [template]: what an apply writes
  printf '%s\n' "$1" > "$BASE/link.one"
  XRAY_VERSION="Xray 26.11.9" "$converter" -r "$BASE/link.one" -t "${3:-$SHARE/watchdog-outbound.template.jsonc}" > "$2" 2>/dev/null
}
carry() { # <address>: the working configuration goes there
  config_of "$(printf '%s' "$LINK" | sed "s/198.51.100.10/$1/")" "$BASE/known/outbounds.json"
}
check "the working link is applied again" "$(carry 198.51.100.10; use dpi-use "$HASH" "$CUT"; filled "$BASE/known/calls"; cat "$BASE/known/calls")" "$(printf '{"saved":true,"applying":true}\nwatchdog dpi-apply %s' "$HASH")"
carry 198.51.100.77; : > "$BASE/known/calls"
check "another link has the traffic by now: it stays" "$(use dpi-use "$HASH" "$CUT"; sleep 1; cat "$BASE/known/calls")" '{"saved":true,"applying":false}'
carry 198.51.100.10; sed -i s/^proxy_engine=.*/proxy_engine=singbox/ "$BASE/known/uci"
check "another engine: nothing is applied" "$(use dpi-unuse "$HASH"; sleep 1; cat "$BASE/known/calls")" '{"saved":true,"applying":false}'
sed -i s/^proxy_engine=.*/proxy_engine=xray/ "$BASE/known/uci"; rm -f "$BASE/known/outbounds.json"
check "taken away" "$(use dpi-unuse "$HASH") $(grep -c ^link "$BASE/known/strategies")" '{"saved":true,"applying":false} 0'
new_case edits; : > "$BASE/edits/links"; printf '%s\n' "$LINK" > "$BASE/edits/links"
wd dpi-use "$HASH" "$CUT" >/dev/null; wd dpi-move "$HASH" "$(printf %032d 7)"
check "an edited link keeps it" "$(cut -f2 "$BASE/edits/strategies")" "$(printf %032d 7)"
wd dpi-forget-link "$(printf %032d 7)"; check "a deleted link does not" "$(cat "$BASE/edits/strategies")" ""
check "a link of another kind" "$(printf 'hysteria2://p@198.51.100.10:443\n' >> "$BASE/edits/links"; use dpi-use "$(printf 'hysteria2://p@198.51.100.10:443' | md5sum | cut -c1-32)" "$CUT")" link
wd dpi-start "$HASH" custom "$CUT" >/dev/null; wd dpi-stop
check "typed in: refused without a trace" "$(for one in "" "--lua-desync=fake --lua-init=@/tmp/x" "--lua-desync=luaexec:code=os.exit" '--lua-desync=fake:blob=$(id)' \
  "--lua-desync=fake;id" "--lua-desync=fake --new" "--lua-desync=fake:fwmark=1" "--lua-desync=fake --blob=a:@/etc/shadow" "--lua-desync=fake --blob=a:@/opt/zapret2/files/../../../etc/shadow" \
  "--payload=all" "--lua-desync=fake:refused" "--lua-desync=fake:ip_autottl=1"; do use dpi-use "$HASH" "$one x" >/dev/null; wd dpi-start "$HASH" custom "$one" | sed 's/.*"reason":"\([a-z_0-9]*\)".*/\1/'; done | tr '\n' ' ')$(cat "$BASE/edits/strategies")" \
  "strategy_empty strategy_option strategy_function strategy_text strategy_text strategy_text strategy_option strategy_option strategy_option strategy_empty strategy_refused strategy_function "
sed -i s/enabled=1/enabled=0/ "$BASE/edits/uci"
check "switched off" "$(use dpi-use "$HASH" "$CUT")" disabled
printf 'link\t%s\t--lua-init=@/tmp/x --lua-desync=fake\nstrategy\t1\t\t--lua-desync=luaexec:code=x\n' "$HASH" > "$BASE/edits/strategies"
check "a file from elsewhere is read with the same care" "$(wd dpi-list)$(WD_HASH=$HASH TPM_DPI_STORE="$BASE/edits/strategies" lua -e 'print(require("tproxy_manager.dpi_strategies").load().links[os.getenv("WD_HASH")])')" nil

group "ACTIVE LINK AND A MARK FROM A BACKUP"
check "found by what the outbound holds" "$(lua - <<'L'
local dpi, jsonc = require "tproxy_manager.dpi", require "luci.jsonc"
local hash = require("tproxy_manager.proxy_links").hash
local V = "vless://11111111-1111-1111-1111-111111111111@a.example:443?security=tls&sni="
local T = "trojan://p%40ss@b.example:8443?security=tls&sni=b.example"
local links = { V .. "one.example#first", V .. "two.example#second", V .. "two.example&fp=chrome#third", T, "trojan://incomplete", "vless://x@y" }
local list = "# comment\n" .. table.concat(links, " # name\n") .. "\n"
local function vless(sni, flat)
  local user = { id = "11111111-1111-1111-1111-111111111111" }
  local settings = flat and { address = "a.example", port = 443, id = user.id } or { vnext = { { address = "a.example", port = 443, users = { user } } } }
  return { outbounds = { { tag = "direct", protocol = "freedom" }, { tag = "proxy", protocol = "vless", settings = settings, streamSettings = { tlsSettings = { serverName = sni } } } } }
end
local function show(config)
  local out = {}
  for _, h in ipairs(dpi.carriers(list, config)) do for i, link in ipairs(links) do if hash(link) == h then out[#out + 1] = i end end end
  io.write(#out > 0 and table.concat(out, "+") or "none", " ")
end
show(vless("one.example")); show(vless("two.example", true)); show(vless("three.example"))
show({ outbounds = { { protocol = "trojan", settings = { servers = { { address = "B.example", port = 8443, password = "p@ss" } } } } } })
show({ outbounds = { { protocol = "trojan", settings = { address = "b.example", port = 8443, password = "P@ss" } } } })
show(nil); show({ outbounds = {} }); show({ outbounds = { { protocol = "freedom" } } })
L
)" "1 2+3 none 4 none none none none "
new_case alike; printf 'watchdog_outbound_file=%s\nwatchdog_vless2json=%s\n' "$BASE/alike/outbounds.json" "$converter" >> "$BASE/alike/uci"
S="vless://$UUID@198.51.100.10:443?security=tls&sni=a.example"; Q="trojan://pw@198.51.100.10:443?security=tls&sni=a.example"
cat > "$BASE/alike/all" <<L
$S&type=tcp
$S&type=ws&path=/a
$S&type=ws&path=/b
$S&type=ws&path=/a&host=b.example
$S&type=grpc&serviceName=x
$S&type=xhttp&path=/a
$S&type=tcp&fp=firefox
$S&type=tcp&alpn=h2
$S&type=tcp&flow=xtls-rprx-vision
$S&type=tcp&pcs=1111111111111111111111111111111111111111111111111111111111111111
vless://$UUID@198.51.100.10:443?security=reality&sni=a.example&type=tcp&pbk=wG1OT4XfBgJcZLBjytw0DCvdPvhzVuuaxOikTcJj7AI&sid=ab12
vless://$UUID@198.51.100.10:443?security=reality&sni=a.example&type=tcp&pbk=wG1OT4XfBgJcZLBjytw0DCvdPvhzVuuaxOikTcJj7AI&sid=ab13
$Q&type=tcp
$Q&type=ws&path=/a
L
cp "$BASE/alike/all" "$BASE/alike/links"
template_of() { case "$1" in trojan*) echo "$SHARE/watchdog-generic-outbound.template.jsonc" ;; *) echo "$SHARE/watchdog-outbound.template.jsonc" ;; esac; }
md5_of() { printf '%s' "$1" | md5sum | cut -c1-32; }
# Whose configuration it is, by the code that decides on applying.
active() { ( export CASE="$BASE/alike" TPM_DPI_BASE="$BASE/alike/dpi" TPM_DPI_LIVE="$BASE/alike/live"
  sh -c '. "$WATCHDOG_LIB_DIR/dpi.sh"; dpi_active_link; echo "rc=$?"' | tr '\n' ' ' ); }
wrong=""; n=0
while read -r one; do
  n=$((n + 1)); config_of "$one" "$BASE/alike/outbounds.json" "$(template_of "$one")"
  [ "$(active)" = "$(md5_of "$one") rc=0 " ] || wrong="$wrong $n"
done < "$BASE/alike/all"
check "links to one server and account: the right one of $n" "$wrong" ""
config_of "$S&type=ws&path=/a" "$BASE/alike/outbounds.json"
printf '%s 262144 2 300 1073741824 --lua-desync=fake\n' "$(md5_of "$S&type=tcp")" > "$BASE/alike/live"
check "an old record names another one: not believed" "$(active)" "$(md5_of "$S&type=ws&path=/a") rc=0 "
grep -v 'type=ws&path=/a$' "$BASE/alike/all" > "$BASE/alike/links"
check "the working one is not in the list: none" "$(active)" "rc=1 "
printf '%s\n' "$S&type=tcp&fp=firefox" "$S&fp=firefox&type=tcp" > "$BASE/alike/links"; config_of "$S&type=tcp&fp=firefox" "$BASE/alike/outbounds.json"
check "two links of one connection: not clear" "$(active)" "rc=2 "
check "nothing is applied then, and it is said" "$(C=alike; wd dpi-use "$(md5_of "$S&type=tcp&fp=firefox")" "$CUT"; sleep 1; cat "$BASE/alike/calls" 2>/dev/null)" '{"saved":true,"applying":false,"note":"link_ambiguous"}'
printf '%s\n' "$S&type=ws&path=/a#one" "$S&type=ws&path=/a#two" > "$BASE/alike/links"
config_of "$S&type=ws&path=/a#two" "$BASE/alike/outbounds.json"
check "the name in the configuration decides" "$(active)" "$(md5_of "$S&type=ws&path=/a#two") rc=0 "
check "no copy of a link is left" "$(ls -d /tmp/tproxy-manager-dpi-active.* 2>/dev/null)" ""
check "the form of another Xray and a mark make no difference" "$(lua - <<'L'
local dpi = require "tproxy_manager.dpi"
local function config(flat, port, extra)
  local s = flat and { address = "a", port = port, id = "u", encryption = "none" } or { vnext = { { address = "a", port = port, users = { { id = "u", encryption = "none" } } } } }
  return { outbounds = { { tag = "proxy", protocol = "vless", settings = s, streamSettings = { network = "tcp", sockopt = extra } } } }
end
local base = config(false, 443)
for _, other in ipairs({ config(true, "443"), config(false, 443, { mark = 1073741824 + 262144 }), config(false, 443, { mark = 0 }), config(false, 443, { mark = 255 }), config(true, 444), {} }) do io.write(tostring((dpi.same_connection(base, other))), " ") end
L
)" "true true true false false false "
check "the mark of the working outbound is changed, nothing else" "$(lua - <<'L'
local dpi, jsonc = require "tproxy_manager.dpi", require "luci.jsonc"
local function out(mark) return '{"outbounds":[{"tag":"proxy","protocol":"trojan","settings":{},"streamSettings":{"alpn":[],"sockopt":{"tcpKeepAliveIdle":5,"mark": ' .. mark .. '}}},{"tag":"x","streamSettings":{"sockopt":{"mark":255}}}]}' end
for _, case in ipairs({ { 1073741824 + 262144, 0 }, { 1073741824 + 262144, 1073741824 + 524288 }, { 268435456, 0 }, { 255, 0 }, { 0, 5 } }) do
  local text = dpi.remark(out(case[1]), case[2])
  io.write(text and (text == out(case[2]) and "yes" or "damaged") or "no", " ")
end
local two = '{"outbounds":[{"tag":"x","streamSettings":{"sockopt":{"mark":268435456}}},{"tag":"proxy","protocol":"trojan","settings":{},"streamSettings":{"sockopt":{"mark":268435456}}}]}'
io.write(dpi.remark(two, 0) == two:gsub("268435456(}}}]})", "0%1") and "right" or "wrong")
L
)" "yes yes yes yes no right"
check "whose mark it is" "$(lua - <<'L'
local dpi = require "tproxy_manager.dpi"
local function out(mark) return '{"outbounds":[{"tag":"proxy","protocol":"trojan","settings":{},"streamSettings":{"sockopt":{' .. (mark and '"mark":' .. mark or "") .. '}}}]}' end
local bit, both = 268435456, 268435456 + 1073741824
for _, case in ipairs({
  { nil }, { 0 }, { 255 }, { 255, 255 },          -- none, or a number we never give
  { bit, bit }, { both, both }, { bit, 0 }, { bit, both }, -- the record decides
  { bit }, { both },             -- without a record
  { bit, bit, bit }, { both, nil, both }, { bit, bit, 255 },           -- the template
}) do io.write(dpi.mark_owner(out(case[1]), case[2], case[3] and out(case[3])), " ") end
L
)" "none none user user ours ours user user unclear unclear user user ours "
check "which links get the button" "$(lua -e 'for _, l in ipairs({ "trojan://incomplete", "trojan://", "vless://a@?security=tls", "trojan://p@h:443", "vless://u@h:443?security=reality" }) do io.write(tostring(require("tproxy_manager.dpi_view").fits(l)), " ") end')" "false false false true true "

# back <mark of the outbound> <record> <links> [template]: what a restore answers and leaves
new_case back; printf 'watchdog_outbound_file=%s\nwatchdog_vless2json=%s\n' "$BASE/back/outbounds.json" "$converter" >> "$BASE/back/uci"
sed "s/\"streamSettings\" *: *{/&\"sockopt\":{\"mark\":268435456},/" "$SHARE/watchdog-outbound.template.jsonc" > "$BASE/back/template"
back() {
  config_of "$S&type=tcp" "$BASE/back/plain"; C=back
  sed "s/\"streamSettings\" *: *{/&\"sockopt\":{\"mark\":$1},/" "$BASE/back/plain" > "$BASE/back/outbounds.json"
  case "$3" in twice) printf '%s\n' "$S&type=tcp" "$S&type=tcp&" ;; none) echo "$S&type=ws&path=/a" ;; *) echo "$S&type=tcp" ;; esac > "$BASE/back/links"
  sed -i '/template_file/d' "$BASE/back/uci"; echo "watchdog_template_file=${4:-$SHARE/watchdog-outbound.template.jsonc}" >> "$BASE/back/uci"
  rm -f "$BASE/back/live" "$BASE/back/calls"
  echo "$(wd dpi-restore "$2" | sed 's/[^a-z_:,]//g;s/changed://;s/reason://') $(jsonfilter -i "$BASE/back/outbounds.json" -e '@.outbounds[0].streamSettings.sockopt.mark') $(ls "$BASE/back/live" 2>/dev/null)"
}
BIT=268435456
printf 'link\t%032d\t%s\n' 7 "$CUT" > "$BASE/back/strategies"
check "a single mark, two links it can be: taken off and said"   "$(back $BIT $BIT twice)" "true,link_ambiguous 0 "
check "a backup without a record, another link has a strategy: left and said" "$(back $BIT archive twice)" "false,mark_unclear $BIT "
check "the same with the command alone"                          "$(back $BIT "" twice)" "false,mark_unclear $BIT "
check "the same when it is clear which link it is"               "$(back $BIT archive one)" "false,mark_unclear $BIT "
check "no link it can be"                                        "$(back $BIT $BIT none)" "true,link_unknown 0 "
check "a link that has no strategy any more"                     "$(back $BIT $BIT one)" "true,link_unbound 0 "
BOTH=$((BIT + 1073741824))
check "with the bit for zapret2, the record says it is ours"     "$(back $BOTH $BOTH twice)" "true,link_ambiguous 0 "
check "the same without a record: left and said"                 "$(back $BOTH archive twice)" "false,mark_unclear $BOTH "
check "the same when no link fits"                               "$(back $BOTH archive none)" "false,mark_unclear $BOTH "
check "the user's own with that bit, the record says so"         "$(back $BOTH 0 twice)" "false, $BOTH "
check "the user's own: another number"                           "$(back 255 archive twice)" "false, 255 "
check "the user's own: the same number, the record says so"      "$(back $BIT 0 twice)" "false, $BIT "
check "the user's own: the same number in the template"          "$(back $BIT archive twice "$BASE/back/template")" "false, $BIT "
check "the outbound was not in the backup, no lane here"         "$(back $BIT kept twice)" "false, $BIT "
printf 'link\t%s\t%s\n' "$(md5_of "$S&type=tcp")" "$CUT" > "$BASE/back/strategies"
check "and even when that link has a strategy"                   "$(back $BIT archive one)$(back $BOTH archive one)" "false,mark_unclear $BIT false,mark_unclear $BOTH "
sed -i s/enabled=1/enabled=0/ "$BASE/back/uci"
check "said with the option off too"                             "$(back $BIT archive twice)" "false,mark_unclear $BIT "
sed -i s/enabled=0/enabled=1/ "$BASE/back/uci"; rm -f "$BASE/back/strategies"
check "no record and no strategies: left, but said"              "$(back $BIT archive twice)" "false,mark_unclear $BIT "

check "and only a link that failed or has a strategy" "$(lua - <<'L'
local offered = require("tproxy_manager.dpi_view").offered
local link = "trojan://p@h:443"
for _, case in ipairs({ { link, { LAST_STATUS = "dead" } }, { link, { LAST_STATUS = "alive" } }, { link, { LAST_STATUS = "unsupported" } }, { link, {} }, { link },
  { link, { LAST_STATUS = "alive" }, "--lua-desync=fake" }, { link, nil, "--lua-desync=fake" }, { "trojan://incomplete", { LAST_STATUS = "dead" } } }) do
  io.write(tostring(offered(case[1], case[2], case[3])), " ")
end
L
)" "true false false false false true true false "

group "MARK OF AN OUTBOUND"
check "every shape of an outbound" "$(lua - <<'L'
local dpi, jsonc = require "tproxy_manager.dpi", require "luci.jsonc"
local function out(stream) return '{"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"198.51.100.1","port":443,"users":[{"id":"x","encryption":"none"}]}]},"streamSettings":' .. stream .. '}]}' end
local tls = '"network":"tcp","security":"tls","tlsSettings":{"serverName":"a.example","alpn":[]}'
for _, stream in ipairs({ "{" .. tls .. "}", "{" .. tls .. ',"sockopt":{}}', "{" .. tls .. ',"sockopt":{"tcpFastOpen":true}}', '{"sockopt" : {\n "mark": 5},' .. tls .. "}", '{"network":"ws","security":"tls"}' }) do
  local text, why = dpi.mark(out(stream), 1073741825)
  local value = text and jsonc.parse(text)
  io.write(value and (value.outbounds[1].streamSettings.sockopt.mark .. (text:find('"alpn":[]', 1, true) and "+" or "-")) or tostring(why), " ")
end
L
)" "1073741825+ 1073741825+ sockopt mark_in_use transport "

group "COMPARISON"
check "both addresses answer: no profile"        "$(result full)"      "done baseline_ok full true 1"
check "one address answers: no profile"          "$(result partial)"   "done baseline_ok partial true 1"
check "A- B+ A- B+ on one address"               "$(result effect)"    "done effect_observed effect_observed true 4"
check "A- B+ A+"                                 "$(result recovered)" "done inconclusive baseline_recovered true 3"
check "B on different addresses"                 "$(result different)" "done inconclusive different_urls true 4"
check "A- B+ A- B-"                              "$(result unstable)"  "done inconclusive unstable true 4"
check "A- B- A-, handled"                        "$(result noeffect)"  "done no_effect no_effect true 3"
check "A- B- A-, not handled"                    "$(result nohit)"     "done inconclusive profile_not_confirmed true 3"
check "A- B+ A- B+, not handled"                 "$(result nohit-ok)"  "done inconclusive profile_not_confirmed true 4"
check "the site answers with an error"           "$(result site)"      "done inconclusive check_site_http true 1"
check "403 with the profile only"                "$(result site-b)"    "done inconclusive check_site_http true 2"
check "302 with the profile only"                "$(result site-b-redirect)" "done inconclusive check_site_http true 2"
check "429 with the profile only"                "$(result site-b-limit)" "done inconclusive check_site_http true 2"
check "503 in the second A"                      "$(result site-a2)"   "done inconclusive check_site_http true 3"
check "401 in the second B"                      "$(result site-b2)"   "done inconclusive check_site_http true 4"
check "no TCP and no way in the second A"        "$(result a2-notcp)"  "done inconclusive attempt_no_tcp true 3"
check "TCP for one of two in the second A"       "$(result a2-onetcp)" "done inconclusive attempt_no_tcp true 3"
check "unknown way of the second A"              "$(result a2-noway)"  "done inconclusive path_unknown true 3"
check "another interface in the second A"        "$(result a2-other)"  "done inconclusive route_changed true 3"
check "TCP for one of two in the first A"        "$(result a1-onetcp)" "done inconclusive attempt_no_tcp true 1"
check "no TCP in the first B"                    "$(result b1-notcp)"  "done inconclusive attempt_no_tcp true 2"
check "unknown way of the second B"              "$(result b2-noway)"  "done inconclusive path_unknown true 4"
check "nothing about address 2"                  "$(result miss-2)"    "done inconclusive incomplete_results true 1"
check "nothing about address 1"                  "$(result miss-1)"    "done inconclusive incomplete_results true 1"
check "nothing about address 2 in the second A"  "$(result miss-a2)"   "done inconclusive incomplete_results true 3"
check "nothing about address 1 in the second B"  "$(result miss-b2)"   "done inconclusive incomplete_results true 4"
check "address 1 twice"                          "$(result twice)"     "done inconclusive incomplete_results true 1"
check "an unknown address"                       "$(result unknown)"   "done inconclusive incomplete_results true 1"
check "nothing at all"                           "$(result empty)"     "done inconclusive incomplete_results true 1"
check "a line with a part missing"               "$(result broken)"    "done inconclusive incomplete_results true 1"
check "a line with something else"               "$(result letters)"   "done inconclusive incomplete_results true 1"
check "a line cut off"                           "$(result cut)"       "done inconclusive incomplete_results true 1"
check "all timed out: a full answer"             "$(result timeouts)"  "done no_effect no_effect true 3"
check "a missing answer is not a timeout"        "$(grep -o '"url":[0-9],"time":[0-9]*,"ms":[a-z0-9]*,"curl_rc":[a-z0-9]*,"http":[a-z0-9]*' "$BASE"/miss-2/dpi/jobs/*.json | sed 's/"time":[0-9]*,//' | tr '\n' ' ')" \
  '"url":1,"ms":250,"curl_rc":28,"http":0 "url":2,"ms":null,"curl_rc":null,"http":null '
check "the state is valid JSON in every case"    "$(for f in "$BASE"/*/dpi/jobs/*.json; do lua -e 'if type(require("luci.jsonc").parse(io.open(arg[1]):read("*a")))~="table" then print(arg[1]) end' "$f"; done)" ""
check "no TCP connection"                        "$(result notcp)"     "done inconclusive no_tcp true 1"
check "no TCP connection and no ping"            "$(result nowan)"     "done inconclusive wan_unconfirmed true 1"
check "wrong certificate"                        "$(result identity)"  "error failed server_identity true 1"
check "packets past IPv4 TCP"                    "$(result stray)"     "done inconclusive stray_traffic true 1"
check "the profile gets its mark"                "$(grep -c 'fwmark=1107296256' "$BASE/effect/handler")" 1
check "test outbound: mark, no direct"           "$(grep -c '"mark": 1207959552\|"freedom"' "$BASE/effect/config")" 1

group "REFUSALS"
check "no route"                       "$(result noroute)"   "error failed wan_down true "
check "Xray refuses the config"        "$(result badconfig)" "error failed config true "
check "Xray does not start"            "$(result noxray)"    "error failed xray_start true "
check "nft refuses the rules"          "$(result nftfails)"  "error failed nft_failed true "
check "nfqws2 does not start"          "$(result nohandler)" "done inconclusive handler_failed true 1"
check "a queue of the old iptables"    "$(result old)"       "done unavailable foreign_queue true "
check "old iptables, nothing to read them" "$(result old-unknown)" "error failed rules_unknown true "
check "a queue of zapret2 on the port" "$(result foreign)"   "done no_effect no_effect true 3"
check "a queue without an exception"   "$(result others)"    "done unavailable foreign_queue true "
check "rules for unmarked packets"     "$(result unmarked)"  "done unavailable mark_conflict true "
check "unknown zapret2"                "$(result version)"   "done unavailable nfqws2_version true "
check "WebSocket"                      "$(result ws)"        "done unsupported transport true "
check "link removed meanwhile"         "$(result edited)"    "done inconclusive config_changed true 3"
new_case input
bad() { wd dpi-start "$1" "$2" | sed 's/.*"reason":"\([a-z_0-9]*\)".*/\1/'; }
check "wrong hash"              "$(bad '../../etc/passwd' tls_split_1) $(bad "$HASH;id" tls_split_1)" "bad_link_id bad_link_id"
check "unknown profile"         "$(bad "$HASH" '--lua-init=x') $(bad "$HASH" ENGINES)" "bad_profile_id bad_profile_id"
check "a hash not in the list"  "$(bad 00000000000000000000000000000000 tls_split_1)" link_not_found
check "a path for a job id"     "$(wd dpi-status ../../../etc/shadow)$(wd dpi-clear '*')" '{"verdict":"failed","reason":"bad_job_id"}{"verdict":"failed","reason":"bad_job_id"}'
check "an unknown job"          "$(wd dpi-status 0123456789abcdef)" '{"verdict":"failed","reason":"job_not_found"}'
new_case off; sed -i s/enabled=1/enabled=0/ "$BASE/off/uci"
check "switched off"            "$(bad "$HASH" tls_split_1) $(wd dpi-capabilities | grep -c '"available":false,"reason":"disabled"')" "disabled 1"
check "and nothing is created"  "$(ls -d "$BASE/off/dpi" 2>/dev/null)" ""
sed -i 's/enabled=0/enabled=1/; s/=xray/=mihomo/' "$BASE/off/uci"
check "another engine"          "$(bad "$HASH" tls_split_1)" engine_not_xray

group "THE JOB"
new_case life $F,$F; : > "$BASE/life/slow"
wd dpi-start "$HASH" tls_split_1 > "$BASE/life/one" & wd dpi-start "$HASH" tls_split_1 > "$BASE/life/two" & wait
check "two starts at once: one job" "$(cat "$BASE/life/one" "$BASE/life/two" | grep -c queued) $(cat "$BASE/life/one" "$BASE/life/two" | grep -c '"verdict":"busy"')" "1 1"
J="$(grep -h queued "$BASE/life/one" "$BASE/life/two" | job_of)"; filled "$BASE/life/attempts"
check "private directory"           "$(ls -ld "$BASE/life/dpi" "$BASE/life/dpi/run-$J" | cut -c1-10 | sort -u)" "drwx------"
check "no clearing while it runs"   "$(wd dpi-clear "$J" | grep -c busy)" 1
wd dpi-cancel "$J" >/dev/null; n=0; until grep -q finished "$BASE/life/dpi/jobs/$J.json" || [ "$n" -gt 60 ]; do n=$((n + 1)); sleep 1; done
check "cancelled"                   "$(short "$J")" "cancelled inconclusive cancelled true 1"
check "only the result is left"     "$(ls -A "$BASE/life/dpi" | tr '\n' ' ')$(pgrep -f "$BASE/life/dpi/run-")" "jobs start.lck "
check "no secrets in it"            "$(grep -rlE "$UUID|secret|a\.example|198\.51" "$BASE"/*/dpi | wc -l)" 0
wd dpi-clear "$J" >/dev/null; check "cleared" "$(ls "$BASE/life/dpi/jobs")" ""
rm -f "$BASE/life/slow" "$BASE/life/attempts"; echo "0:200 0:200" > "$BASE/life/answers"
for n in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22; do echo '{}' > "$BASE/life/dpi/jobs/$(printf '%016x' "$n").json"; done
echo '{"phase":"done"}' > "$BASE/life/dpi/jobs/00000000000000ff.json"; touch -d "2020-01-01 00:00:00" "$BASE/life/dpi/jobs/00000000000000ff.json"
check "a day old is not shown"      "$(wd dpi-status 00000000000000ff | grep -c job_not_found)" 1
run_case
check "twenty results at most"      "$(ls "$BASE/life/dpi/jobs"/*.json | wc -l) $(ls "$BASE/life/dpi/jobs" | grep -c 00ff)" "20 0"
check "a fresh result"              "$(wd dpi-status "$J" check | grep -c '"outdated":false')" 1
echo "proxy_url=x" >> "$BASE/life/uci"; sed -i 's/b.example/c.example/' "$BASE/life/uci"
check "outdated after a new address" "$(wd dpi-status "$J" check | grep -c '"outdated":true')" 1

group "CLEANING"
new_case stuck $F,$F; : > "$BASE/stuck/stuck"; run_case
check "the table stays: not a success"  "$(result stuck)" "error failed cleanup_failed false 1"
check "credentials are gone anyway"     "$(ls -d "$BASE/stuck/dpi"/run-* 2>/dev/null)" ""
check "the next start is refused"       "$(bad "$HASH" tls_split_1)" cleanup_failed
stop() { wd dpi-stop > "$BASE/$C/stop"; echo "$?"; }
prerm() { ( export CASE="$BASE/$C" PATH="$BASE/bin:$PATH" PKG_UPGRADE="$1"
  sed -e "s|^DPI_DIR=.*|DPI_DIR=$BASE/$C/dpi|" -e "s|/usr/bin/tproxy-manager-watchdog.sh|$BASE/wd|" \
    -e '/^if \[ -x \/usr\/libexec/,$d' "$PRERM" | sh 2>&1 ); }
cat > "$BASE/wd" <<S
#!/bin/sh
export TPM_DPI_BASE="\$CASE/dpi" TPM_DPI_QUEUES="\$CASE/queues" TPM_DPI_ENGINE_LOCK="\$CASE/engine.lock"
. "$WATCHDOG_LIB_DIR/dpi.sh"; dpi_main "\$@"
S
printf '#!/bin/sh\necho "$*" >> "$CASE/syslog"\n' > "$BASE/bin/logger"; chmod +x "$BASE/wd" "$BASE/bin/logger"
check "dpi-stop says so, the state stays" "$(stop) $(ls -d "$BASE/stuck/dpi/lock" "$BASE/stuck/table" | wc -l)" "1 2"
PRERM="${TPM_STAGE_PRERM:-/src/pkg/tproxy-manager/CONTROL/prerm}"
if [ -f "$PRERM" ]; then
  check "removal of the package: a message, the state stays" \
    "$(prerm 0 | grep -c "tpm_dpi_$J") $(grep -c "daemon.err.*tpm_dpi_$J" "$BASE/stuck/syslog") $(ls -d "$BASE/stuck/dpi/lock/job" "$BASE/stuck/table" | wc -l)" "1 1 2"
  echo 2 > "$BASE/stuck/stuck"
  check "removal when the third try works" "$(prerm 0)$(ls -d "$BASE/stuck/dpi" "$BASE/stuck/table" 2>/dev/null)" ""
  new_case upgrade $F,$F; : > "$BASE/upgrade/slow"; wd dpi-start "$HASH" tls_split_1 > "$BASE/upgrade/one"; J="$(job_of < "$BASE/upgrade/one")"; filled "$BASE/upgrade/attempts"
  check "an upgrade stops the test and keeps results" "$(prerm 1)$(ls -d "$BASE/upgrade/dpi/lock" "$BASE/upgrade/table" 2>/dev/null)$(short "$J")" "cancelled inconclusive cancelled true 1"
else
  echo "  SKIP no prerm to test"
fi
new_case again $F,$F; echo 1 > "$BASE/again/stuck"; run_case
check "deleted at the second try"       "$(result again) $(ls -d "$BASE/again/dpi/lock" "$BASE/again/table" 2>/dev/null)" "done inconclusive nft_failed true 1 "
new_case dead $F,$F; : > "$BASE/dead/slow"; wd dpi-start "$HASH" tls_split_1 > "$BASE/dead/one"; J="$(job_of < "$BASE/dead/one")"; filled "$BASE/dead/attempts"
pgrep -f "dpi_run.sh $J" | xargs kill -9; echo 1 > "$BASE/dead/stuck"
check "dpi-stop after a crash"          "$(stop) $(ls -d "$BASE/dead/dpi/lock" "$BASE/dead/table" 2>/dev/null)$(pgrep -f "$BASE/dead/dpi/run-")" "0 "
mkdir -p "$BASE/dead/dpi/lock"; check "a lock without a job" "$(stop)$(ls -d "$BASE/dead/dpi/lock" 2>/dev/null)" "0"

group "THE WINDOW"
# answer <fields of the request>: what the window gets; commands go to calls
new_case window 0:200,0:200; run_case; old="$J"
rm -f "$BASE/window/attempts"; sleep 1; run_case; new="$J"
answer() { cat <<'L' | ( export CASE="$BASE/$C" WD="$BASE/wd"; lua - "$BASE/$C/dpi/jobs" "$HASH" "$LINK" "$@" )
local view, jsonc = require "tproxy_manager.dpi_view", require "luci.jsonc"
view.JOBS = arg[1]
local o = { hash = arg[2], job = arg[5] or "", action = arg[4] ~= "" and arg[4] or nil, profile = arg[6] }
local calls = {}
o.find_link = function() calls[#calls + 1] = "links"; return arg[3] end
if arg[7] then o.hash = arg[7] end
local reply = view.answer(o, function(args)
  calls[#calls + 1] = args[1]
  local p = io.popen(os.getenv("WD") .. " '" .. table.concat(args, "' '") .. "'"); local out = p:read("*a"); p:close()
  return true, out
end, function(text) return text end, function(text) return text end)
print(table.concat(calls, " ") .. " | " .. tostring(reply.job) .. " " .. tostring(reply.active) .. " " .. tostring(reply.note or "-") .. " "
  .. ((reply.html or ""):find("Saved result", 1, true) and "saved" or "fresh") .. " " .. tostring(reply.can_start))
L
}
check "opening: the newest result, marked as an old one" "$(answer "" "")" "dpi-status dpi-capabilities links | $new false  saved true"
check "a poll of a finished test"   "$(answer "" "$new")" "dpi-status dpi-capabilities | $new false - fresh nil"
check "a poll with a foreign link"  "$(answer "" "$new" "" 00000000000000000000000000000000)" " |  false - fresh nil"
check "a path instead of an id"     "$(answer clear "../$new")" " |  false  fresh nil"
check "clearing takes one result"   "$(answer clear "$old") $(ls "$BASE/window/dpi/jobs" | tr '\n' ' ')" "dpi-clear |  false  fresh nil $new.fp $new.json "
check "clearing it again"           "$(answer clear "$old") $(ls "$BASE/window/dpi/jobs" | tr '\n' ' ')" " |  false  fresh nil $new.fp $new.json "
check "clearing for another link"   "$(answer clear "$new" "" 00000000000000000000000000000000) $(ls "$BASE/window/dpi/jobs" | wc -l)" " |  false  fresh nil 2"
rm -f "$BASE/window/attempts"; : > "$BASE/window/slow"; wd dpi-start "$HASH" tls_split_1 > "$BASE/window/one"; J="$(job_of < "$BASE/window/one")"
check "a late request during a new test" "$(answer clear "$new") $(ls "$BASE/window/dpi/jobs"/*.json | grep -c "$J") $(short "$J" | cut -d' ' -f1 | grep -c 'done\|error')" "dpi-clear |  false  fresh nil 1 0"
check "a running test is not cleared" "$(answer clear "$J")" "dpi-clear dpi-status | $J true Another test is running. fresh nil"
check "cancelling"                  "$(answer cancel "$J" | cut -d' ' -f1-4)" "dpi-cancel dpi-status | $J"

pkill -f "$BASE/" 2>/dev/null
printf '\n%s passed, %s failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
