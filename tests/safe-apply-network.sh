#!/bin/sh
# Trial apply on real nft and ip: what the rules look like while they are replaced, after a
# rollback, and what the network script refuses meanwhile. Rewrites the rules and the
# settings of the system it runs on, so only with TPM_DISPOSABLE=1.
[ "${TPM_DISPOSABLE:-0}" = 1 ] || { echo "  SKIP needs a disposable system"; exit 0; }
S=/usr/bin/tproxy-manager.sh; A=/usr/libexec/tproxy-manager/safe-apply; C=/etc/config/tproxy-manager
RUN=/var/run/tproxy-manager; O=$RUN.owned; T=/tmp/tpm-safe-net; LOCK=/var/lock/tproxy-manager/safe-apply.lock
pass=0; fail=0
ok(){ if [ "$2" -eq 0 ]; then pass=$((pass+1)); echo "  PASS $1"; else fail=$((fail+1)); echo "  FAIL $1  <- ${3:-}"; fi; }
is(){ [ "$2" = "$3" ]; ok "$1" $? "got '$2', want '$3'"; }
group(){ printf '\n== %s ==\n' "$1"; }
u(){ uci set "tproxy-manager.main.$1=$2"; uci commit tproxy-manager; }
# All that TPROXY makes, without counters and handles.
net(){ nft list ruleset 2>/dev/null; ip rule; ip -6 rule; for t in 100 101 200 201; do ip route show table $t 2>/dev/null; ip -6 route show table $t 2>/dev/null; done; }
back(){ u nft_table tp_mgr; u fwmark_tcp 0x1; u fwmark_udp 0x2; u rttab_tcp 100; u rttab_udp 101; }
# do <lua>: M is the module; the executor is started without procd.
do_lua(){ lua -e 'M=require "tproxy_manager.safe_apply"; M.engine_running=function() return false end
  M.launch=function() return os.execute("setsid /usr/libexec/tproxy-manager/safe-apply run >/tmp/tpm-safe-net/run.log 2>&1 </dev/null &")==0 end
  function trial(set, list) local t,c,w=M.prepare{set=set,engine="xray",list=list}; if not t then print(c,w); os.exit(1) end
    local r,c,w=M.start(t.id); if not r then print(c,w); os.exit(1) end
    for i=1,600 do local s=M.status(); if s.stage~="prepared" and s.stage~="applying" and s.stage~="rolling_back" then print(s.stage, s.last and s.last.outcome or "", s.last and s.last.reason or "") break end require"nixio".nanosleep(0,100000000) end end
  '"$1"; }
changed(){ grep -vxFf $T/$1 $T/now | head -5; echo ---; grep -vxFf $T/now $T/$1 | head -5; }
undo(){ $A rollback >/dev/null 2>&1; }
# A repeated rollback needs a new executor, and there is no procd here to start it.
again(){ do_lua 'M.rollback(); for i=1,600 do if not M.active() then break end require"nixio".nanosleep(0,100000000) end os.exit(M.active() and 1 or 0)'; }

# TPM_PART: "first" is everything up to the objects of others that look like ours, the
# scenarios after that (P0-2f, P0-2h with i, P0-2j with k, P0-2l, m, n, p, r, s) are run by
# name; all of it by default.
part(){ case " ${TPM_PART:-$1} " in *" $1 "*) return 0 ;; esac; return 1; }

rm -rf $T; mkdir -p $T; cp $C $T/config; cp -a /etc/tproxy-manager $T/lists
$S -q stop >/dev/null 2>&1; undo
u tproxy_port 61219; u ifaces br-lan; u ipv6_enabled 1
printf '10.0.0.0/8\n' > /etc/tproxy-manager/tproxy-manager.v4

if part first; then
group "the running model"
$S -q start; ok "start" $?
grep -q '^TPORT_TCP=61219$' $RUN.applied/params && [ "$(cat $RUN.applied/BYPASS_V4_FILE)" = "10.0.0.0/8" ]; ok "is recorded with its lists" $?
net > $T/base; cp -r $RUN.applied $T/base.model
u tproxy_port 61333; printf '203.0.113.0/24\n' > /etc/tproxy-manager/tproxy-manager.v4
ip addr add 192.168.55.1/24 dev br-lan; $S -q refresh; ok "refresh after a new LAN address" $?
nft list ruleset | grep -q '192.168.55' ; ok "the address is taken" $?
[ -z "$(nft list ruleset | grep 61333)" ] && nft list ruleset | grep -q '10.0.0.0/8'; ok "saved settings that nobody applied stay unapplied" $?
ip addr del 192.168.55.1/24 dev br-lan; $S -q reapply; net > $T/now; cmp -s $T/base $T/now; ok "reapply gives the same rules" $? "$(changed base)"

group "settings are read under the lock"
D=/var/lock/tproxy-manager/tproxy-lifecycle.lock
sleep 3 & holder=$!
mkdir -p "$D" && echo $holder > "$D/pid"
( $S -q start ) & waiter=$!
sleep 1; u tproxy_port 61444; wait $holder; rm -rf "$D"; wait $waiter
nft list ruleset | grep -q 61444; ok "a start that waited applies what is saved now" $? "$D"
u tproxy_port 61219; printf '10.0.0.0/8\n' > /etc/tproxy-manager/tproxy-manager.v4; $S -q start

group "check changes nothing"
rm -rf $T/m $T/u; mkdir $T/u; cp $C $T/u/; uci -c $T/u set tproxy-manager.main.ifaces=nope0; uci -c $T/u commit tproxy-manager
TPM_UCI_DIR=$T/u $S model $T/m; out="$(TPM_MODEL=$T/m $S check 2>&1)"; [ $? -ne 0 ]; ok "a missing interface is refused" $? "$out"
[ ! -f $RUN.state.pending ]; ok "without a deferred start" $?
uci -c $T/u set tproxy-manager.main.ifaces=br-lan; uci -c $T/u set tproxy-manager.main.nft_table=strangers; uci -c $T/u commit tproxy-manager
nft add table inet strangers; TPM_UCI_DIR=$T/u $S model $T/m; out="$(TPM_MODEL=$T/m $S check 2>&1)"; [ $? -ne 0 ]; ok "a table of someone else is refused" $? "$out"
nft delete table inet strangers
TPM_MODEL=$T/m $S check >/dev/null 2>&1; ok "a free one is fine" $?
net > $T/now; cmp -s $T/base $T/now; ok "rules are as they were" $? "$(changed base)"

group "trial and rollback"
SET='{tproxy_port="61555",nft_table="tp_new",fwmark_tcp="0x10",fwmark_udp="0x20",rttab_tcp="200",rttab_udp="201",ipv6_enabled="0"}'
# Every moment some prerouting chain with an interception must exist.
( while [ ! -f $T/stop ]; do nft list ruleset | grep -q 'tproxy ip to' || echo gap; done > $T/gaps ) & watcher=$!
out="$(do_lua "trial($SET)")"; is "everything is replaced" "$out" "pending		"
nft list ruleset | grep -q 'table inet tp_new' && ! nft list ruleset | grep -q 'table inet tp_mgr' && ip rule | grep -q 'fwmark 0x10/0x10 lookup 200' && ! ip rule | grep -q 'lookup 100'; ok "new rules only" $? "$(ip rule)"
for c in start stop restart; do $S -q $c >/dev/null 2>&1; is "$c is refused during the trial" $? 3; done
$S -q refresh; ok "refresh is not" $?
nft list ruleset | grep -q 61555; ok "and keeps the trial" $?
$A status | grep -q '^left=[1-9]'; ok "the console shows the time left" $?
$A rollback; ok "rollback" $?
touch $T/stop; wait $watcher; is "interception never stopped" "$(wc -l < $T/gaps)" 0
net > $T/now; cmp -s $T/base $T/now; ok "the network is exactly as before" $? "$(changed base)"
cmp -s $T/base.model/params $RUN.applied/params; ok "so is the recorded model" $?
is "the settings too" "$(uci -q get tproxy-manager.main.tproxy_port).$(uci -q get tproxy-manager.main.nft_table)" 61219.tp_mgr

group "the state could not be written"
cp -r $T/base.model $T/c; sed -i 's/^NFT_TABLE=.*/NFT_TABLE=tp_lost/; s/^RTTAB_TCP=.*/RTTAB_TCP=200/; s/^FWMARK_TCP=.*/FWMARK_TCP=0x40/' $T/c/params
TPM_MODEL=$T/c $S -q start; rm -f $RUN.state $RUN.state.recovery
TPM_MODEL=$T/base.model TPM_RESTORE=1 $S -q start; ok "the previous model starts" $?
net > $T/now; cmp -s $T/base $T/now; ok "nothing of the candidate is left" $? "$(changed base)"
TPM_MODEL=$T/base.model TPM_RESTORE=1 $S verify; ok "verify agrees" $?
ip rule del fwmark 0x1/0x1 lookup 100; ! TPM_MODEL=$T/base.model $S verify >/dev/null 2>&1; ok "and notices a missing rule" $?
$S -q start

group "from off, and back to off"
$S -q stop; net > $T/off; [ ! -d $RUN.applied ]; ok "stop forgets the model" $?
echo bypass > $RUN.state.pending
out="$(do_lua 'trial{tproxy_port="61666"}')"; is "trial" "$out" "pending		"
$A rollback; ok "rollback" $?
net > $T/now; cmp -s $T/off $T/now; ok "no rules are left" $? "$(changed off)"
[ "$(cat $RUN.state.pending 2>/dev/null)" = bypass ]; ok "a start that waited for its interface still waits" $?
rm -f $RUN.state.pending

group "confirm"
$S -q start; cp /etc/tproxy-manager/tproxy-manager.v4 $T/v4
out="$(do_lua 'trial({tproxy_port="61777"},{key="bypass_v4_file",path="/etc/tproxy-manager/tproxy-manager.v4",text="198.51.100.0/24\n"})')"; is "trial" "$out" "pending		"
$A confirm "$($A status | sed -n 's/^id=//p')" >/dev/null; ok "confirm" $?
sleep 2; $S -q restart; ok "the rules can be restarted again" $?
nft list ruleset | grep -q 61777 && nft list ruleset | grep -q 198.51.100.0/24; ok "with the confirmed settings" $?

group "a trial cut by a reboot"
out="$(do_lua 'trial{tproxy_port="61888"}')"; is "trial" "$out" "pending		"
kill -9 "$(cut -d' ' -f1 /var/run/tproxy-manager.safe-apply/runner)"; $S -q status >/dev/null 2>&1
echo other > /etc/tproxy-manager/.safe-apply/txn/boot
$S -q start; ok "the first start" $?
is "undoes it before reading the settings" "$(uci -q get tproxy-manager.main.tproxy_port)" 61777
nft list ruleset | grep -q 61777 && ! nft list ruleset | grep -q 61888; ok "and never runs the unconfirmed ones" $?

group "TPROXY was refused in the start of the router"
L=/etc/tproxy-manager/tproxy-manager.v4; I=/etc/init.d/tproxy-manager; $I enabled; auto=$?; $I enable
[ ! -e $L ] || cp -p $L $T/v4; echo 192.0.2.0/24 > $L
# The list cannot be put back at first: a directory is in its place.
refused(){
  $S -q start; cp $L $T/list
  is "trial" "$(do_lua 'trial({},{key="bypass_v4_file",path="'$L'",text="203.0.113.0/24\n"})')" "pending		"
  kill -9 "$(cut -d' ' -f1 /var/run/tproxy-manager.safe-apply/runner)"; TPM_TXN="$(cat $X/id)" $S -q stop >/dev/null 2>&1; echo other > $X/boot
  rm -f $L; mkdir $L; $S -q start >/dev/null 2>&1; rc=$?; rmdir $L
  is "  TPROXY is refused" "$rc $(cat $X/stage) $(nft list table inet tp_mgr >/dev/null 2>&1 && echo rules)" "3 rollback_incomplete boot "
}
X=/etc/tproxy-manager/.safe-apply/txn
refused; again; ok "tried again: complete" $?; cmp -s $L $T/list; ok "  the list is back" $?
nft list table inet tp_mgr 2>/dev/null | grep -q 'tproxy ip to' && nft list ruleset | grep -q 192.0.2.0/24 && ! nft list ruleset | grep -q 203.0.113.0/24; ok "  and TPROXY works with it" $? "$(nft list tables)"
$S -q stop; refused; $I disable; again; ok "it is not in the autostart: complete" $?; ! nft list table inet tp_mgr >/dev/null 2>&1; ok "  and it stays off" $?
$I enable; refused; u ifaces "br-lan wg-late"; again; ok "its interface is not there yet: complete" $?
[ -f $RUN.state.pending ]; ok "  and it waits for it, as in the start of the system" $? "$(ls $RUN*)"
u ifaces br-lan; rm -f $RUN.state.pending $L; [ $auto = 0 ] || $I disable; [ ! -e $T/v4 ] || mv $T/v4 $L

group "only the service of resource routing is not back"
X=/etc/tproxy-manager/.safe-apply/txn; mkdir -p $X; echo 0123abcd > $X/id; cat /proc/sys/kernel/random/boot_id > $X/boot
eval "$(sed -n '/^settings_trial_active() {/,/^}/p' /usr/libexec/tproxy-manager/watchdog/common.sh)"
while read -r stage reason start watchdog; do
  echo "$stage $reason" > $X/stage; $S -q stop; $S -q start >/dev/null 2>&1; rc=$?; held=held; settings_trial_active || held=free
  is "$stage ($reason): TPROXY and the Watchdog" "$([ $rc = 0 ] && nft list table inet tp_mgr >/dev/null 2>&1 && echo starts || echo refused) $held" "$start $watchdog"
done <<X
rolling_back service starts held
rollback_incomplete service starts free
rolling_back user refused held
rollback_incomplete boot refused held
pending - refused held
X
rm -rf $X; $S -q start; ok "without a record it starts" $?

group "what the engine has to take"
needs(){ rm -rf $T/u $T/m; mkdir $T/u; cp $C $T/u/; for x in "$@"; do uci -c $T/u set "tproxy-manager.main.$x"; done; uci -c $T/u commit tproxy-manager
  TPM_UCI_DIR=$T/u $S -q model $T/m; TPM_MODEL=$T/m $S check >$T/out 2>&1 || cat $T/out; sed -n 's/^needs //p' $T/out | sort | tr '\n' ';'; }
cp /etc/tproxy-manager/tproxy-manager.ports $T/ports
printf 'tcp:22\nudp:123\n' > /etc/tproxy-manager/tproxy-manager.ports
is "one port for both" "$(needs tproxy_port=100 port_mode=bypass ipv6_enabled=1)" "tcp 4 100;tcp 6 100;udp 4 100;udp 6 100;"
is "a port of its own for UDP, without IPv6" "$(needs tproxy_port_tcp=100 tproxy_port_udp=200 port_mode=bypass ipv6_enabled=0)" "tcp 4 100;udp 4 200;"
printf 'tcp:443\n' > /etc/tproxy-manager/tproxy-manager.ports
is "only TCP ports are intercepted: UDP is not asked for" "$(needs tproxy_port=100 port_mode=only ipv6_enabled=1)" "tcp 4 100;tcp 6 100;"
printf 'udp:443\n' > /etc/tproxy-manager/tproxy-manager.ports
is "only UDP ports: neither is TCP" "$(needs tproxy_port=100 port_mode=only ipv6_enabled=0)" "udp 4 100;"
printf 'udp:1-65535\n' > /etc/tproxy-manager/tproxy-manager.ports
is "all of UDP goes past the engine" "$(needs tproxy_port=100 port_mode=bypass ipv6_enabled=0)" "tcp 4 100;"
printf 'udp:123\n' > /etc/tproxy-manager/tproxy-manager.ports; $S -q start; printf 'udp:100-200\n' > /etc/tproxy-manager/tproxy-manager.ports; $S -q start && nft list table inet tp_mgr | grep -q 100-200
ok "a set that gets its first range replaces the one without" $?
refused(){ u port_mode $1; u ipv6_enabled $2; $S -q start >/dev/null; nft list table inet tp_mgr | sed -n 's/.*nexthdr \([a-z]*\) meta mark 0x[0-9a-f]* reject.*/\1/p' | tr '\n' ' '; }
printf '443\n' > /etc/tproxy-manager/tproxy-manager.ports
is "IPv6 without an engine is refused and not left to the router" "$(refused bypass 1)" "tcp udp "
is "in the mode of listed ports as well" "$(refused only 1)" "tcp udp "
is "no such rule without IPv6" "$(refused only 0)" ""
u port_mode bypass; u ipv6_enabled 1
cp $T/ports /etc/tproxy-manager/tproxy-manager.ports; $S -q start; ok "and back" $?

group "tables, rules and routes of somebody else"
# A table with a set and a chain, an unrelated rule and unrelated routes of both families.
foreign_table(){ nft -f - <<N
table inet $1 {
  set keep { type ipv4_addr; elements = { 192.0.2.1, 192.0.2.2 }; }
  chain control { type filter hook input priority 5; policy accept; ip saddr @keep counter accept; }
}
N
}
theirs(){ nft -s list table inet strangers 2>&1; ip rule | grep 'lookup 300'; ip -6 rule | grep 'lookup 300'; ip route show table 300; ip -6 route show table 300; }
for f in -4 -6; do ip $f rule add fwmark 0x99/0xff lookup 300 priority 500; done
ip route add 192.0.2.0/24 dev lo table 300; ip -6 route add 2001:db8:99::/64 dev lo table 300; foreign_table strangers
theirs > $T/theirs; still(){ theirs > $T/now; cmp -s $T/theirs $T/now; ok "$1" $? "$(changed theirs)"; }
undo; u tproxy_port 61219; u nft_table tp_mgr; $S -q start; net > $T/a
refused(){ # <name> <option=value>...: neither a start nor a restart nor a trial touches anything
  n="$1"; shift; for x in "$@"; do uci set "tproxy-manager.main.$x"; done; uci commit tproxy-manager
  for c in start restart; do $S -q $c >$T/out 2>&1; [ $? -ne 0 ]; ok "$n: $c is refused" $? "$(tail -n1 $T/out)"
    net > $T/now; cmp -s $T/a $T/now; ok "$n: the old rules work on" $? "$(changed a)"; done
  still "$n: theirs is the same"; }
refused "the name of their table" nft_table=strangers; back
out="$(do_lua 'trial{nft_table="strangers"}')"; echo "$out" | grep -q '^invalid.*strangers'; ok "a trial says so before it begins" $? "$out"
out="$(do_lua 'local r,c,w=M.save{set={nft_table="strangers"},engine="xray"}; print(r and "saved" or c)')"; is "it is not saved either" "$out" invalid
refused "their routing table" rttab_tcp=300 rttab_udp=300; back
for f in -4 -6; do
  ip $f rule add fwmark 0x10/0x10 lookup 200 priority 10000; net > $T/a
  refused "their rule $f, the same as ours would be" fwmark_tcp=0x10 rttab_tcp=200; back
  ip $f rule del fwmark 0x10/0x10 lookup 200 priority 10000
  ip $f route add local default dev lo table 200; net > $T/a
  refused "their route $f, the same as ours would be" fwmark_tcp=0x10 rttab_tcp=200; back
  ip $f route del local default dev lo table 200
done
net > $T/a; refused "a system table" rttab_tcp=main; back

# With their settings saved by hand a stop must know what is ours.
u nft_table strangers; u rttab_tcp 300
for c in stop stop; do $S -q $c >/dev/null 2>&1; still "$c takes away only our own"; done
! nft list tables | grep -q tp_mgr && ! ip rule | grep -q 'lookup 101' && ! ip -6 rule | grep -q 'lookup 101'; ok "and all of it" $? "$(nft list tables; ip rule)"
$S -q start >/dev/null 2>&1; [ $? -ne 0 ]; ok "from off it does not start" $?; still "theirs is untouched"; ! ip rule | grep -q 'lookup 101'; ok "nothing of ours is made" $?
back; $S -q start; ok "with a free name it starts" $?; net > $T/now; cmp -s $T/a $T/now; ok "as before" $? "$(changed a)"
# It appears between the check and the replacement: created here right before nft is run.
printf '#!/bin/sh\ncase "$*" in "-f"*) if grep -q "table inet tp_new" "$2" && [ ! -f %s/raced ]; then : > %s/raced; %s -f %s/race.nft; fi ;; esac\nexec %s "$@"\n' $T $T "$(command -v nft)" $T "$(command -v nft)" > $T/nft
printf 'table inet tp_new {\n  chain control { type filter hook input priority 5; counter accept; }\n}\n' > $T/race.nft; chmod +x $T/nft
u nft_table tp_new; mkdir $T/bin; mv $T/nft $T/bin/nft; PATH=$T/bin:$PATH $S -q start >/dev/null 2>&1; [ $? -ne 0 ] && [ -f $T/raced ]; ok "a name taken in the last moment: refused" $?
nft list table inet tp_new | grep -q control && ! nft list table inet tp_new | grep -q tproxy; ok "their table is whole" $? "$(nft list table inet tp_new)"
nft delete table inet tp_new; net > $T/now; cmp -s $T/a $T/now; ok "the old rules work on" $? "$(changed a)"
u nft_table tp_mgr
# During a trial they take what the rollback removes: the same rule and route, without our mark.
out="$(do_lua "trial($SET)")"; is "trial" "$out" "pending		"
ip rule add fwmark 0x10/0x10 lookup 200 priority 10000; ip route add 192.0.2.0/24 dev lo table 200; $A rollback; ok "rollback" $?
ip rule | grep -q 'fwmark 0x10/0x10 lookup 200 *$' && ip route show table 200 | grep -q 192.0.2.0; ok "stay after the rollback" $? "$(ip rule; ip route show table 200)"
ip rule del fwmark 0x10/0x10 lookup 200 priority 10000; ip route del 192.0.2.0/24 dev lo table 200
net > $T/now; cmp -s $T/a $T/now; ok "all the rest is as before" $? "$(changed a)"; still "theirs too"

group "an update from a version without the mark"
older(){ # the same objects as that version made them
  $S -q stop; $S -q start; sed -i '/^MARKED=/d; /^OWN/d' $RUN.state; rm -f $O; nft list table inet tp_mgr | sed '/comment "TPROXY/d' > $T/older; nft delete table inet tp_mgr; nft -f $T/older
  for f in -4 -6; do for x in 1:100:10000 2:101:10001; do m=${x%%:*}; p=${x##*:}; t=${x#*:}; t=${t%:*}
    ip $f rule del priority $p; ip $f route flush table $t; ip $f rule add fwmark 0x$m/0x$m lookup $t priority $p; ip $f route add local default dev lo table $t; done; done; }
older; nft list table inet tp_mgr | grep -q comment; [ $? -ne 0 ]; ok "the old objects have no mark" $?
$S -q start; ok "a start takes them over" $?; net > $T/now; cmp -s $T/a $T/now; ok "nothing is there twice" $? "$(changed a)"
older; $S -q stop; ok "a stop removes them" $?; ! nft list tables | grep -q tp_mgr && ! ip rule | grep -q 'lookup 10[01]' && ! ip -6 rule | grep -q 'lookup 10[01]' && [ -z "$(ip route show table 100 2>/dev/null)" ]; ok "all" $? "$(ip rule)"
$S -q start; older; rm -f $RUN.state; $S -q start; ok "one that kept no record is taken over by its name" $?; net > $T/now; cmp -s $T/a $T/now; ok "and its rules" $? "$(changed a)"
$S -q start; net > $T/now; cmp -s $T/a $T/now; ok "a repeated start changes nothing" $? "$(changed a)"; still "theirs is the same after all that"
# The older version again after ours: our record is still there, the objects are its own.
$S -q start; cp $O $T/o; older; cp $T/o $O; $S -q start; ok "back from an older version" $?; net > $T/now; cmp -s $T/a $T/now; ok "its objects are taken over in spite of our old record" $? "$(changed a)"
$S -q start; cp $O $T/o; older; cp $T/o $O; $S -q stop; ! ip rule | grep -q 'lookup 10[01]' && [ -z "$(ip route show table 100; ip -6 route show table 101)" ]; ok "and a stop removes them" $? "$(ip rule)"
nft delete table inet strangers; for f in -4 -6; do ip $f rule del priority 500; ip $f route flush table 300; done
fi

group "somebody else has things that look like ours"
# Everything here is done for both families. T/x holds what the others have, line by line.
A6="::/0"; A4="0.0.0.0/0"; W="proto 221"
any(){ [ "$1" = -4 ] && echo $A4 || echo $A6; }
rt(){ ip -N $1 route show table $2 2>/dev/null; }
rl(){ ip -N $1 rule show; }
all(){ for _f in -4 -6; do { rl $_f; ip -N $_f route show table all | grep -E 'table [0-9]+ ' | grep -v 'table 255'; } | sed "s/^/$_f /"; done; }
# made <name> <command>: something of somebody else, which has to be there really
made(){ _n="$1"; shift; all > $T/was; "$@" 2>$T/err; _r=$?; all > $T/is; grep -vxFf $T/was $T/is > $T/x; [ "$_r" -eq 0 ] && [ -s $T/x ]; ok "$_n: is there" $? "$(cat $T/err)"; }
kept(){ [ -s $T/x ] && all > $T/is && [ "$(grep -cxFf $T/is $T/x)" -eq "$(wc -l < $T/x)" ]; ok "$1" $? "$(grep -vxFf $T/is $T/x | head -3); now $(rt -4 100; rt -6 100)"; }
none(){ all > $T/is; grep -vxFf $T/x $T/is | grep -E 'fwmark|dev lo proto 221' > $T/more; [ ! -s $T/more ] && ! nft list tables | grep -q ' tp_'; ok "$1" $? "$(head -3 $T/more)"; }
base(){ # a system where nobody but us has anything
  undo; $S -q stop >/dev/null 2>&1; for _f in -4 -6; do rl $_f | awk '$1+0 > 0 && $1+0 < 32766 { print $1+0 }' | while read -r _p; do ip $_f rule del priority $_p; done
    for _t in 100 101 200 201 1100 220 300 390; do ip $_f route flush table $_t 2>/dev/null; done; done
  rm -f $RUN.state $RUN.state.recovery $O; back; u ipv6_enabled 1; u tproxy_port 61219; $S -q start; all > $T/clean; }
SETB='{nft_table="tp_new",rttab_tcp="200",rttab_udp="201"}'
works(){ TPM_MODEL=$RUN.applied $S verify >$T/out 2>&1; ok "$1" $? "$(cat $T/out)"; }
PATH0=$PATH; mkdir -p $T/crash; I="$(command -v ip)"
base

if part P0-2f; then
for f in -4 -6; do
  out="$(do_lua "trial($SETB)")"; is "P0-2f $f: a trial with other tables" "$out" "pending		"; [ -z "$(rt $f 100)" ]; ok "P0-2f $f: ours has left table 100" $? "$(rt $f 100)"
  made "P0-2f $f: their route in it" ip $f route add local "$(any $f)" dev lo table 100
  $A rollback; ok "P0-2f $f: rollback" $?; kept "P0-2f $f: it is not changed"; works "P0-2f $f: and is used"
  for c in restart reapply restart; do $S -q $c >$T/out 2>&1; ok "P0-2f $f: $c" $? "$(tail -n1 $T/out)"; kept "P0-2f $f: $c leaves it"; done
  $S -q stop; kept "P0-2f $f: so does a stop"; none "P0-2f $f: which takes all of ours"; $S -q start; ok "P0-2f $f: a start uses it" $?; works "P0-2f $f: and works"; kept "P0-2f $f: it is the same"
  $S -q stop; $S -q stop; kept "P0-2f $f: and after two more stops"; base
done
fi

if part P0-2h; then
for f in -4 -6; do made "P0-2h $f: a route with protocol 221 in a table that was never ours" ip $f route add local "$(any $f)" dev lo table 390 $W; cp $T/x $T/x$f; done; cat $T/x-4 $T/x-6 > $T/x
for f in -4 -6; do cp $T/x $T/k; made "P0-2i $f: a rule with protocol 221" ip $f rule add fwmark 0x800/0x800 lookup 390 priority 509 protocol 221; cat $T/k >> $T/x; done
for c in restart refresh reapply stop stop start; do $S -q $c >/dev/null 2>&1; kept "P0-2h, P0-2i: $c leaves them"; done
out="$(do_lua "trial($SETB)")"; kept "P0-2h, P0-2i: a trial"; $A rollback; kept "P0-2h, P0-2i: a rollback"; works "P0-2h, P0-2i: it works"; base
fi

if part P0-2j; then
for f in -4 -6; do
  made "P0-2j $f: another mask" ip $f rule add fwmark 0x1/0xff lookup 100 priority 10000 protocol 221
  $S -q restart; kept "P0-2j $f: restart"; out="$(do_lua 'trial{nft_table="tp_new",fwmark_tcp="0x10",fwmark_udp="0x20",rttab_tcp="200",rttab_udp="201"}')"; is "P0-2j $f: trial" "$out" "pending		"; kept "P0-2j $f: it stays"; $A rollback; kept "P0-2j $f: rollback"; $S -q stop; kept "P0-2j $f: stop"; none "P0-2j $f: ours are gone"; base
  for w in "" "protocol 221"; do $S -q stop; made "P0-2k $f: one more condition, first in the list ${w:+(221)}" ip $f rule add iif lo fwmark 0x1/0x1 lookup 100 priority 10000 $w
    $S -q start; works "P0-2k $f: ours works next to it"; kept "P0-2k $f: start"; $S -q stop; kept "P0-2k $f: stop"; ip $f rule del iif lo priority 10000; $S -q stop; : > $T/x; none "P0-2k $f: ours go when it has gone"; base; done
done
fi

if part P0-2l; then
u rttab_tcp 220; u rttab_udp 220; $S -q start; is "P0-2l: one table for both, one route" "$(rt -4 220 | wc -l)$(rt -6 220 | wc -l)" 11
u rttab_udp 201; $S -q start; is "P0-2l: UDP moves, the route stays for TCP" "$(rt -4 220 | wc -l)$(rt -6 220 | wc -l)" 11; works "P0-2l: it works"
u rttab_tcp 100; $S -q start; is "P0-2l: nobody needs it any more" "$(rt -4 220)$(rt -6 220)" ""; base
fi

if part P0-2m; then
for w in "$RUN.state" "$RUN.state $RUN.state.recovery $O"; do for how in gone garbage; do n="P0-2m: $([ "$w" = "$RUN.state" ] && echo the state || echo every record) is $how"
  spoil(){ for x in $w; do [ $how = gone ] && rm -f $x || { [ ! -f $x ] || head -c 200 /dev/urandom > $x; }; done; }
  made "$n: theirs" ip -4 rule add fwmark 0x800/0x800 lookup 390 priority 509 protocol 221; spoil; $S -q start; ok "$n: a start" $?; works "$n: it works"; kept "$n: theirs stay"
  all | sort | uniq -d > $T/twice; [ ! -s $T/twice ]; ok "$n: nothing is there twice" $? "$(cat $T/twice)"; spoil; $S -q stop; kept "$n: a stop"; ! nft list tables | grep -q tp_mgr; ok "$n: our table is gone" $?
  [ "$w" != "$RUN.state" ] || none "$n: and our rules, they are in the other record"; base; done; done
fi

if part P0-2n; then
# Killed after a command that has worked, before it could be written down that it did.
for at in '"rule add"*0x10/' '"route add"*"table 200"' 'mv'; do for next in start stop; do n="P0-2n: killed at ${at#*add\"\*}, then $next"
  rm -f $T/hung $T/crash/*; if [ "$at" = mv ]; then printf '#!/bin/sh\ncase "$*" in *tproxy-manager.state*) : > %s/hung; sleep 30 ;; esac\nexec /bin/mv "$@"\n' $T > $T/crash/mv; else printf '#!/bin/sh\ncase "$*" in *%s*) %s "$@"; : > %s/hung; sleep 30 ;; esac\nexec %s "$@"\n' "$at" $I $T $I > $T/crash/ip; fi; chmod +x $T/crash/*
  u nft_table tp_new; u fwmark_tcp 0x10; u fwmark_udp 0x20; u rttab_tcp 200; u rttab_udp 201
  PATH=$T/crash:$PATH0 setsid sh -c "echo \$\$ > $T/pid; exec $S -q start" >/dev/null 2>&1 </dev/null & for i in $(seq 60); do [ -f $T/hung ] && break; sleep 0.1 2>/dev/null || sleep 1; done; kill -9 -$(cat $T/pid); wait 2>/dev/null
  [ -f $T/hung ] && all | grep -q 'lookup 200\|table 200'; ok "$n: something was made" $?; made "$n: their route meanwhile" ip -6 route add local $A6 dev lo table 390 $W; back
  $S -q $next; ok "$n: rc" $?; kept "$n: theirs stay"; if [ $next = start ]; then works "$n: it works"; ! all | grep -q 'lookup 20\|table 20'; ok "$n: nothing of the broken one" $? "$(all | grep 20)"; else none "$n: nothing is left"; fi; base; done; done
fi

if part P0-2p; then
made "P0-2p: theirs" ip -4 rule add fwmark 0x800/0x800 lookup 390 priority 509 protocol 221; all > $T/first
for i in 1 2 3 4 5; do do_lua "trial($SETB)" >/dev/null; $A rollback; $S -q restart; $S -q stop; $S -q start; done; all > $T/is; cmp -s $T/first $T/is; ok "P0-2p: five rounds leave the same objects" $? "$(grep -vxFf $T/first $T/is | head -4)"; is "P0-2p: and a short record" "$(grep -c . $O)" 9; base
fi

if part P0-2r; then
# It comes between the check and the command: made here right before ip is run.
for f in -4 -6; do for what in "route add local $(any $f) dev lo table 200" "route add local $(any $f) dev lo table 200 $W" "rule add fwmark 0x10/0x10 lookup 200 priority 10000 protocol 221"; do n="P0-2r $f: ${what%% dev*}${what##*200}"
  case "$what" in rule*) on='"rule add"*0x10/' ;; *) on='"route add"*"table 200"' ;; esac; rm -f $T/raced; printf '#!/bin/sh\ncase "$*" in *"%s "*%s*) [ -f %s/raced ] || { %s %s %s; : > %s/raced; } ;; esac\nexec %s "$@"\n' $f "$on" $T $I $f "$what" $T $I > $T/crash/ip; rm -f $T/crash/mv; chmod +x $T/crash/ip
  u nft_table tp_new; u fwmark_tcp 0x10; u fwmark_udp 0x20; u rttab_tcp 200; u rttab_udp 201; PATH=$T/crash:$PATH0 $S -q start >/dev/null 2>&1; rc=$?
  { rl $f | grep 'lookup 200'; rt $f 200; } | grep -F "$([ "${what%% *}" = rule ] && echo 'lookup 200 proto 221' || echo 'default dev lo')" > $T/x; [ -f $T/raced ] && [ $rc -eq 0 ] && [ -s $T/x ]; ok "$n: it came first" $? "rc $rc"; works "$n: it works with it"
  back; $S -q start; { rl $f | grep 'lookup 200'; rt $f 200; } > $T/is; cmp -s $T/x $T/is; ok "$n: it stays when we move away" $? "$(cat $T/is)"; base; done; done
fi

if part P0-2s; then
for f in -4 -6; do for what in "unreachable default" "$([ $f = -4 ] && echo 192.0.2.0/24 || echo 2001:db8:99::/64) dev lo"; do n="P0-2s $f: ${what% dev lo}"
  do_lua "trial($SETB)" >/dev/null; made "$n: in the previous table" ip $f route add $what table 100; $A rollback; ok "$n: rollback" $?; kept "$n: it stays"
  works "$n: the rules work"; rl $f | grep -q 'lookup 1100 '; ok "$n: with another table" $? "$(rl $f)"; $A status | grep -qi 'routing table 100 is used'; ok "$n: and it is said" $? "$($A status)"
  $S restart >$T/out 2>&1; [ $? -ne 0 ] && grep -q 'table 100 is already in use' $T/out; ok "$n: a restart says that the table is taken" $? "$(tail -n1 $T/out)"; works "$n: and the rules work on"; $S -q stop; kept "$n: a stop leaves it"; none "$n: and nothing of ours"; base; done
  do_lua 'trial{nft_table="tp_new",fwmark_tcp="0x10",fwmark_udp="0x20",rttab_tcp="200",rttab_udp="201"}' >/dev/null; ip $f route add unreachable default table 300; made "P0-2s $f: a rule that takes our packets" ip $f rule add fwmark 0x1/0xff lookup 300 priority 90
  ! $A rollback >/dev/null 2>&1; ok "P0-2s $f: the way back is not called complete" $? "$($A status)"; $A status | grep -q 'mark 0x1 first'; ok "P0-2s $f: and why" $? "$($A status)"; kept "P0-2s $f: the rule stays"
  ip $f rule del priority 90; ip $f route flush table 300; again; ok "P0-2s $f: without it a retry finishes" $? "$($A status)"; all > $T/is; cmp -s $T/clean $T/is; ok "P0-2s $f: as before" $? "$(grep -vxFf $T/clean $T/is | head -3)"; base
done
fi

$S -q stop; cp $T/config $C; cp -a $T/lists/. /etc/tproxy-manager/; rm -rf $T /etc/tproxy-manager/.safe-apply /var/run/tproxy-manager.safe-apply "$LOCK"
printf '\n%s passed, %s failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
