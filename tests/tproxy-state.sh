#!/bin/sh
#
# Unit suite for the TPROXY delta model in usr/bin/tproxy-manager.sh.
#
# The delta model is what decides which policy rules and route tables a run
# creates, which ones a previous run left behind, and which of those may be
# removed. Its identity keys are the whole point:
#
#   a rule  is (family, mark, table, priority)
#   a route is (family, table)
#
# Get any of that wrong and a start either duplicates rules it already owns or
# deletes rules that still serve the other protocol. None of it touches the
# network, so it is all exercised directly here: the functions are pulled out of
# the shipped script with sed and driven against temp files.
#
# Runs ON THE ROUTER (it needs the installed script and a real /etc/iproute2),
# but changes nothing: no ip, nft or service command is invoked.

set -u

BASE="${TPM_TEST_BASE:-/tmp/tpm-state-test}"
# Which copy is under test. scripts/test-on-device.sh sets TPM_STAGE_BIN to the
# staged working tree; without it this falls back to the installed package, which
# during release preparation can be an OLDER build than the tree being checked —
# so the resolved path is printed rather than assumed.
BIN_DIR="${TPM_STAGE_BIN:-/usr/bin}"
TPROXY="$BIN_DIR/tproxy-manager.sh"

[ -f "$TPROXY" ] || { echo "script under test not found: $TPROXY" >&2; exit 1; }
printf 'under test: %s\n' "$TPROXY"

pass=0
fail=0
ok() { pass=$((pass + 1)); printf '  PASS %s\n' "$1"; }
no() { fail=$((fail + 1)); printf '  FAIL %s  <- %s\n' "$1" "$2"; }
check() { if [ "$2" = "$3" ]; then ok "$1"; else no "$1" "got '$2', want '$3'"; fi; }
group() { printf '\n== %s ==\n' "$1"; }

rm -rf "$BASE"
mkdir -p "$BASE"
cd "$BASE" || exit 1

# say() is used by the extracted functions for diagnostics; keep it quiet.
say() { :; }

# Pull the pure parts of the delta model out of the shipped script. Extracting
# rather than reimplementing is the point: the assertions below run the same code
# the router runs.
# One-liners are taken as single lines. Using a `/^fn()/,/^}/` range for them
# would run to the closing brace of a LATER function and swallow everything in
# between - which is exactly how rt_alias ended up undefined the first time.
eval "$(sed -n \
  -e '/^ip_fam()/p' \
  -e '/^norm_mark()/p' \
  -e '/^table_ours()/p' \
  -e '/^route_default()/p' \
  -e '/^OWNER_NOTE=/p' \
  -e '/^OWNER_PROTO=/p' \
  "$TPROXY")"

# Multi-line functions: `(){` on its own line, closing `}` in column 0.
for _fn in rt_number table_still_used desired_rules state_rules \
           state_source state_get state_get_from nft_scan owner_init has_line own_tables \
           rule_seen rule_present rule_add_one rule_del_one route_seen route_use route_works route_add_one route_del_one \
           owned_list owned_lines owned_begin owned_note owned_add owned_drop spare_table \
           rule_taken foreign_objects tproxy_rules; do
  eval "$(sed -n "/^${_fn}()/,/^}/p" "$TPROXY")"
done

STATE_FILE="$BASE/state"
RECOVERY_FILE="$BASE/state.recovery"
RULESET_NEW="$BASE/ruleset.new"
OWNED_FILE="$BASE/state.owned"

##########################################################################
group "MARK NORMALISATION: ip(8) prints hex, UCI accepts either"
##########################################################################
# A config with fwmark_tcp='1' used to make every rule lookup miss, so each
# start added another copy of a rule it already owned.
check "decimal 1"    "$(norm_mark 1)"    "0x1"
check "hex 0x1"      "$(norm_mark 0x1)"  "0x1"
check "upper 0X1"    "$(norm_mark 0X1)"  "0x1"
check "decimal 255"  "$(norm_mark 255)"  "0xff"
check "hex 0xff"     "$(norm_mark 0xff)" "0xff"
check "decimal 2"    "$(norm_mark 2)"    "0x2"

check "ip_fam 4" "$(ip_fam 4)" "-4"
check "ip_fam 6" "$(ip_fam 6)" "-6"

##########################################################################
group "ROUTE TABLES: a name in the settings, a number in the kernel"
##########################################################################
# Everything is compared by number (ip -N): a name that ip prints made rule_present()
# always answer "absent" and duplicate the rule on every start.
check "a number stays" "$(rt_number 100)" "100"
check "main is 254"  "$(rt_number main)" "254"
check "local is 255" "$(rt_number local)" "255"
check "an unknown name stays as it is" "$(rt_number nosuchtable)" "nosuchtable"

##########################################################################
group "DESIRED RULES: what the current configuration must own"
##########################################################################
FWMARK_TCP=0x1; FWMARK_UDP=0x2
RTTAB_TCP=100;  RTTAB_UDP=101
RULE_PRIO_TCP=10000; RULE_PRIO_UDP=10001
IPV6_ENABLED=1
check "four rules with IPv6 on" "$(desired_rules | wc -l | tr -d ' ')" "4"
check "  v4 tcp line" "$(desired_rules | sed -n 1p)" "4 0x1 100 10000"
check "  v4 udp line" "$(desired_rules | sed -n 2p)" "4 0x2 101 10001"
check "  v6 tcp line" "$(desired_rules | sed -n 3p)" "6 0x1 100 10000"

IPV6_ENABLED=0
check "two rules with IPv6 off" "$(desired_rules | wc -l | tr -d ' ')" "2"
check "  and no v6 family at all" "$(desired_rules | grep -c '^6 ')" "0"

# A decimal mark in UCI must produce the same canonical identity as the hex one,
# or the delta comparison would see a change that is not one.
FWMARK_TCP=1; FWMARK_UDP=2; IPV6_ENABLED=1
check "a decimal mark yields the canonical identity" "$(desired_rules | sed -n 1p)" "4 0x1 100 10000"
FWMARK_TCP=0x1; FWMARK_UDP=0x2

##########################################################################
group "STATE RULES: what the PREVIOUS run actually created"
##########################################################################
# These come from the state file, not from current UCI - that difference is the
# whole reason orphaned objects can be removed after the identifiers change.
cat > "$STATE_FILE" <<'EOF'
NFT_TABLE=tp_mgr
FWMARK_TCP=0x4
FWMARK_UDP=0x8
RTTAB_TCP=200
RTTAB_UDP=201
RULE_PRIO_TCP=10000
RULE_PRIO_UDP=10001
IPV6_ENABLED=1
EOF
rm -f "$RECOVERY_FILE"
check "state_source picks the main file" "$(state_source)" "$STATE_FILE"
check "state_get reads a field" "$(state_get NFT_TABLE)" "tp_mgr"
check "four rules from the recorded state" "$(state_rules | wc -l | tr -d ' ')" "4"
check "  they use the RECORDED mark, not the current one" "$(state_rules | sed -n 1p)" "4 0x4 200 10000"

# Recovery takes precedence: it is written exactly when the main state could not
# be, so it is the newer record.
cat > "$RECOVERY_FILE" <<'EOF'
NFT_TABLE=tp_alt
FWMARK_TCP=0x10
FWMARK_UDP=0x20
RTTAB_TCP=300
RTTAB_UDP=301
RULE_PRIO_TCP=10000
RULE_PRIO_UDP=10001
IPV6_ENABLED=0
EOF
check "recovery wins over the main state" "$(state_source)" "$RECOVERY_FILE"
check "  and its values are used" "$(state_get NFT_TABLE)" "tp_alt"
check "  IPv6 off there means two rules" "$(state_rules | wc -l | tr -d ' ')" "2"
rm -f "$RECOVERY_FILE"

# A damaged state must not turn into a bogus identity: a mark that is not a
# number is skipped rather than normalised into 0x0, which would "match" nothing
# and quietly drop the object from cleanup.
cat > "$STATE_FILE" <<'EOF'
NFT_TABLE=tp_mgr
FWMARK_TCP=notanumber
FWMARK_UDP=0x8
RTTAB_TCP=200
RTTAB_UDP=201
RULE_PRIO_TCP=10000
RULE_PRIO_UDP=10001
IPV6_ENABLED=0
EOF
check "a non-numeric recorded mark is skipped" "$(state_rules | grep -c '0x0')" "0"
check "  and the valid pair still comes through" "$(state_rules | wc -l | tr -d ' ')" "1"
check "  which is the UDP one" "$(state_rules)" "4 0x8 201 10001"

# The charset filter in state_get is what keeps a tampered state file from
# reaching a shell command.
printf 'NFT_TABLE=tp_mgr\nEVIL=a;rm -rf /\n' > "$STATE_FILE"
check "state_get_from rejects an unsafe value" "$(state_get_from "$STATE_FILE" EVIL)" ""
check "  while a safe one passes" "$(state_get_from "$STATE_FILE" NFT_TABLE)" "tp_mgr"
check "  and a missing key is empty" "$(state_get_from "$STATE_FILE" NOPE)" ""
check "  a missing file is empty too" "$(state_get_from "$BASE/nofile" NFT_TABLE)" ""

##########################################################################
group "SHARED ROUTE TABLE: it may only be flushed once nobody needs it"
##########################################################################
# TCP and UDP can point at the same table. Removing one rule must not flush the
# table while the other still uses it - that is what table_still_used guards.
printf '4 0x1 300 10000\n4 0x2 300 10001\n' > "$RULESET_NEW"
if table_still_used 4 300; then ok "a table used by both protocols is still needed"; else no "a table used by both protocols is still needed" "said no"; fi
printf '4 0x1 300 10000\n' > "$RULESET_NEW"
if table_still_used 4 300; then ok "still needed while one rule remains"; else no "still needed while one rule remains" "said no"; fi
if table_still_used 4 301; then no "an unused table is reported as needed" "said yes"; else ok "an unused table is not needed"; fi
if table_still_used 6 300; then no "the family is ignored" "matched the wrong family"; else ok "the family is part of the key"; fi
: > "$RULESET_NEW"
if table_still_used 4 300; then no "an empty ruleset claims a table" "said yes"; else ok "an empty ruleset needs nothing"; fi

##########################################################################
group "DELTA: identity strings must compare exactly"
##########################################################################
# remove_iprules_delta() compares the four-field strings verbatim, so any
# difference in spacing or normalisation between the two producers would delete
# a live rule or keep a dead one. Same inputs must give byte-identical lines.
cat > "$STATE_FILE" <<'EOF'
NFT_TABLE=tp_mgr
FWMARK_TCP=1
FWMARK_UDP=2
RTTAB_TCP=100
RTTAB_UDP=101
RULE_PRIO_TCP=10000
RULE_PRIO_UDP=10001
IPV6_ENABLED=1
EOF
FWMARK_TCP=0x1; FWMARK_UDP=0x2; RTTAB_TCP=100; RTTAB_UDP=101; IPV6_ENABLED=1
desired_rules | sort > "$BASE/d.txt"
state_rules   | sort > "$BASE/s.txt"
if cmp -s "$BASE/d.txt" "$BASE/s.txt"; then
  ok "hex config and decimal state produce the same identities"
else
  no "hex config and decimal state produce the same identities" "$(diff "$BASE/d.txt" "$BASE/s.txt" | tr '\n' ' ')"
fi

# And a genuine change must show as one.
RTTAB_UDP=999
desired_rules | sort > "$BASE/d2.txt"
if cmp -s "$BASE/d2.txt" "$BASE/s.txt"; then
  no "a changed table shows up as a difference" "compared equal"
else
  ok "a changed table shows up as a difference"
fi

##########################################################################
group "OWNERSHIP: only what bears our mark or is recorded by an older version"
##########################################################################
# nft and ip are replaced by files with what they print; what is deleted is written down.
nft() { cat "$BASE/nft"; }
ip() {
  case "$*" in
    "-N -4 rule show") cat "$BASE/rules4" ;;
    "-N -6 rule show") cat "$BASE/rules6" ;;
    "-N -"[46]" route show table "*) shift 5; cat "$BASE/route$1" 2>/dev/null ;;
    "-"[46]" route show table "*) cat "$BASE/route$5" 2>/dev/null ;;
    *) echo "$*" >> "$BASE/done"; return "${IP_RC:-0}" ;;
  esac
}
rules() { printf '0:\tfrom all lookup 255 \n%s\n32766:\tfrom all lookup 254 \n' "$1" > "$BASE/rules4"; cp "$BASE/rules4" "$BASE/rules6"; }
OURS="$(printf 'table inet tp_mgr { # handle 7\n\tcomment "%s"\n\tset ports_tcp { # handle 1\n\t}\n}' "$OWNER_NOTE")"
OLDER='table inet tp_mgr { # handle 7
	set bypass_cidrs { # handle 1
	}
	set direct_cidrs { # handle 2
	}
	set ports_tcp { # handle 3
	}
	set ports_udp { # handle 4
	}
	set src_only4 { # handle 5
	}
	set src_bypass4 { # handle 6
	}
	chain prerouting { # handle 8
	}
}'
FOREIGN='table inet tp_mgr { # handle 9
	set bypass_cidrs { # handle 1
	}
	chain prerouting { # handle 2
	}
}'
NFT_TABLE=tp_mgr; FWMARK_TCP=0x1; FWMARK_UDP=0x2; RTTAB_TCP=100; RTTAB_UDP=101; IPV6_ENABLED=1; MARKED_STATE="$BASE/marked"
RULE_PRIO_TCP=10000; RULE_PRIO_UDP=10001
cat > "$BASE/unmarked" <<'EOF'
NFT_TABLE=tp_mgr
FWMARK_TCP=0x1
FWMARK_UDP=0x2
RTTAB_TCP=100
RTTAB_UDP=101
RULE_PRIO_TCP=10000
RULE_PRIO_UDP=10001
IPV6_ENABLED=1
EOF
{ cat "$BASE/unmarked"; echo MARKED=1; } > "$MARKED_STATE"
rules ""; rm -f "$STATE_FILE" "$RECOVERY_FILE"

own() { printf '%s\n' "$1" > "$BASE/nft"; owner_init; table_ours tp_mgr && echo ours || echo foreign; }
check "a table with our mark is ours, no record is needed" "$(own "$OURS")" "ours"
check "a table with our name and nothing else is not" "$(own "$FOREIGN")" "foreign"
check "the table of a version without a record is known by its parts" "$(own "$OLDER")" "ours"
cp "$MARKED_STATE" "$STATE_FILE"
check "a record of this version proves nothing for a table without the mark" "$(own "$FOREIGN")" "foreign"
check "even one built like ours" "$(own "$OLDER")" "foreign"
cp "$BASE/unmarked" "$STATE_FILE"
check "with a record of an older version it is ours" "$(own "$OLDER")" "ours"
check "a stranger that took its name meanwhile is not" "$(own "$FOREIGN")" "foreign"
sed -i 's/tp_mgr/tp_other/' "$STATE_FILE"
check "nor is a table that this record does not name" "$(own "$OLDER")" "foreign"

R="10000:	from all fwmark 0x1/0x1 lookup 100"
own_rule() { rules "$1"; owner_init; rule_present 4 0x1 100 10000 && echo ours || echo foreign; }
: > "$BASE/nft"; cp "$MARKED_STATE" "$STATE_FILE"
check "a rule with our protocol is ours" "$(own_rule "$R proto $OWNER_PROTO")" "ours"
check "the same rule without it is not" "$(own_rule "$R")" "foreign"
check "nor with the protocol of somebody else" "$(own_rule "$R proto 99")" "foreign"
check "nor one with a condition of its own" "$(own_rule "10000:	from all iif eth9 fwmark 0x1/0x1 lookup 100 proto $OWNER_PROTO")" "foreign"
cp "$BASE/unmarked" "$STATE_FILE"
check "an older version made it without the protocol" "$(own_rule "$R")" "ours"

deleted() { rm -f "$BASE/done"; rules "$1"; owner_init; rule_del_one 4 0x1 100 10000; cat "$BASE/done" 2>/dev/null | tr '\n' ';'; }
cp "$MARKED_STATE" "$STATE_FILE"
check "only the marked one of two equal rules is deleted" "$(deleted "$R
$R proto $OWNER_PROTO")" "-4 rule del fwmark 0x1/0x1 lookup 100 priority 10000 protocol $OWNER_PROTO;"
check "a foreign one is not" "$(deleted "$R")" ""
cp "$BASE/unmarked" "$STATE_FILE"
check "one of an older version is" "$(deleted "$R")" "-4 rule del fwmark 0x1/0x1 lookup 100 priority 10000;"
check "but not when the kernel would take a foreign one first" "$(deleted "10000:	from all iif eth9 fwmark 0x1/0x1 lookup 100
$R")" ""

route() { rm -f "$BASE"/route*  "$BASE/done"; [ -z "$1" ] || echo "$1" > "$BASE/route100"; rules ""; owner_init; route_del_one 4 100; cat "$BASE/done" 2>/dev/null; }
cp "$MARKED_STATE" "$STATE_FILE"
check "our route is deleted by its protocol" "$(route "2 default dev lo proto $OWNER_PROTO scope 254")" "-4 route del local 0.0.0.0/0 dev lo table 100 proto $OWNER_PROTO"
check "an equal foreign one is not" "$(route "2 default dev lo scope 254")" ""
check "other routes of the table are not ours" "$(route "192.0.2.0/24 dev lo scope 253")" ""
cp "$BASE/unmarked" "$STATE_FILE"
check "the number of a table in the record of an older version proves nothing" "$(route "2 default dev lo scope 254")" ""
route() { rm -f "$BASE"/route* "$BASE/done"; [ -z "$1" ] || echo "$1" > "$BASE/route100"; rules "${2:-}"; owner_init; route_del_one 4 100; cat "$BASE/done" 2>/dev/null; }
check "with the rule of that version its route is deleted" "$(route "2 default dev lo scope 254" "$R")" "-4 route del local 0.0.0.0/0 dev lo table 100"
check "but not one with other properties" "$(route "2 default dev lo scope 254 mtu 1400" "$R")" ""
rm -f "$BASE"/route*

##########################################################################
group "THE RECORD: what this script has created, and nothing else"
##########################################################################
W="$R proto $OWNER_PROTO"; V="2 default dev lo proto $OWNER_PROTO scope 254"; T="$BASE/done"
fresh() { rm -f "$BASE"/route* "$T" "$OWNED_FILE" "$STATE_FILE" "$RECOVERY_FILE"; : > "$BASE/nft"; rules "${1:-}"; IP_RC=0; }
did() { cat "$T" 2>/dev/null | tr '\n' ';'; }
fresh "$W"; echo "$V" > "$BASE/route100"; owner_init
rule_del_one 4 0x1 100 10000; route_del_one 4 100
check "without a record nothing is deleted, whatever its protocol" "$(did)" ""
check "but it is used as it is" "$(route_use 4 100)" "twin"
printf 'OWNED=1\nOWN_RULE=4,0x1,100,10000;\nOWN_ROUTE=4,100;\n' > "$OWNED_FILE"; owner_init
check "what is recorded is ours" "$(rule_present 4 0x1 100 10000 && route_use 4 100)" "own"
rule_del_one 4 0x1 100 10000; route_del_one 4 100
check "and is deleted" "$(did)" "-4 rule del fwmark 0x1/0x1 lookup 100 priority 10000 protocol $OWNER_PROTO;-4 route del local 0.0.0.0/0 dev lo table 100 proto $OWNER_PROTO;"
check "the record says so at once" "$(owned_list "$OWNED_FILE")" ""
fresh "$W"; printf 'OWNED=1\nOWN_RULE=4,0x1,100,10000;\n' > "$OWNED_FILE"; IP_RC=2; owner_init
check "a deletion that failed is reported" "$(rule_del_one 4 0x1 100 10000 || echo left)" "left"
check "  and it stays in the record" "$(owned_list "$OWNED_FILE")" "rule 4 0x1 100 10000"

for x in "10000:	from all fwmark 0x1/0xff lookup 100 proto $OWNER_PROTO" "10000:	from all fwmark 0x1 lookup 100 proto $OWNER_PROTO" \
         "10000:	from all fwmark 0x1/0x1 lookup 101 proto $OWNER_PROTO" "10001:	from all fwmark 0x1/0x1 lookup 100 proto $OWNER_PROTO" \
         "10000:	from all to 192.0.2.0/24 fwmark 0x1/0x1 lookup 100 proto $OWNER_PROTO" "10000:	not from all fwmark 0x1/0x1 lookup 100 proto $OWNER_PROTO"; do
  fresh "$x"; printf 'OWNED=1\nOWN_RULE=4,0x1,100,10000;\n' > "$OWNED_FILE"; owner_init; rule_del_one 4 0x1 100 10000
  check "not ours: $(echo "$x" | cut -f2)" "$(rule_present 4 0x1 100 10000 && echo ours) $(did)" " "
done
fresh "10000:	from all iif eth9 fwmark 0x1/0x1 lookup 100 proto $OWNER_PROTO
$W"; printf 'OWNED=1\nOWN_RULE=4,0x1,100,10000;\n' > "$OWNED_FILE"; owner_init
check "the kernel would take a neighbour first: ours waits" "$(rule_del_one 4 0x1 100 10000 || echo left; did)" "left"
fresh "10000:	from all iif eth9 fwmark 0x1/0x1 lookup 100
$W"; printf 'OWNED=1\nOWN_RULE=4,0x1,100,10000;\n' > "$OWNED_FILE"; owner_init; rule_del_one 4 0x1 100 10000
check "a neighbour with another protocol does not matter" "$(did)" "-4 rule del fwmark 0x1/0x1 lookup 100 priority 10000 protocol $OWNER_PROTO;"

use() { fresh; printf '%b' "$1" > "$BASE/route100"; owner_init; route_use "${2:-4}" 100; }
check "an empty table is free" "$(use "")" "free"
check "an equal route of somebody else does the same" "$(use "2 default dev lo scope 254 \n")" "same"
check "with another protocol too" "$(use "2 default dev lo proto 99 scope 254 \n")" "same"
check "IPv6 as well" "$(use "2 default dev lo metric 512 pref medium\n" 6)" "same"
check "a route to elsewhere is in the way" "$(use "7 default \n")" "busy"
check "so is one next to it" "$(use "2 default dev lo scope 254 \n192.0.2.0/24 dev lo scope 253 \n")" "busy"
fresh; printf 'default via 192.0.2.1 dev br-lan \n2 default dev lo proto 221 metric 7 scope 254 \n' > "$BASE/route100"
check "a route behind another one gets nothing" "$(route_works 4 100 && echo works)" ""

# The exit code of ip is the only proof that something was created.
made() { fresh "$1"; [ -z "$2" ] || echo "$2" > "$BASE/route100"; owner_init; owned_begin; IP_RC=$3; shift 3; rc=0; "$@" || rc=$?; echo "$rc $(owned_list "$OWNED_FILE" | tr '\n' ';')"; }
check "a rule that ip has added is ours" "$(made "" "" 0 rule_add_one 4 0x1 100 10000)" "0 rule 4 0x1 100 10000;"
check "one that was there first is not, though it looks the same" "$(made "$W" "" 2 rule_add_one 4 0x1 100 10000)" "2 "
check "a failure is a failure" "$(made "" "" 2 rule_add_one 4 0x1 100 10000)" "1 "
check "a route that ip has added is ours" "$(made "" "" 0 route_add_one 4 100)" "0 route 4 100;"
check "an equal one that was there first is not" "$(made "" "$V" 2 route_add_one 4 100)" "2 "
check "nor one without the protocol" "$(made "" "2 default dev lo scope 254" 2 route_add_one 4 100)" "2 "
check "one that leads elsewhere is a failure" "$(made "" "7 default" 2 route_add_one 4 100)" "1 "
check "nothing of others is ever replaced" "$(grep -c replace "$T")" "0"

# Files that are gone or damaged.
known() { owner_init; printf '%s' "$OWN_RULES|$OWN_ROUTES|${OWN_KNOWN:-none}"; }
fresh; printf 'MARKED=1\nOWNED=1\nNFT_TABLE=tp_mgr\nOWN_RULE=4,0x1,100,10000;\nOWN_ROUTE=4,100;\n' > "$STATE_FILE"
check "the copy in the state stands in for a lost record" "$(known)" "4 0x1 100 10000|4 100|1"
printf 'OWNED=1\nOWN_ROUTE=4,200;\n' > "$OWNED_FILE"; check "the record itself is newer" "$(known)" "|4 200|1"
rm -f "$STATE_FILE"; printf 'OWNED=1\nOWN_RULE=4,0x1,100,10000;\nOWN_RULE=4,0x2,10' > "$OWNED_FILE"
check "a line that was cut off means nothing" "$(known)" "4 0x1 100 10000||1"
printf 'OWN_RULE=4,0x1,100,10000;\n' > "$OWNED_FILE"; check "a record without its beginning too" "$(known)" "||none"
printf 'OWNED=1\nOWN_RULE=4,0x1;reboot,100,10000;\nOWN_ROUTE=4,1 0;\nOWN_ROUTE=5,100;\n\001\377\n' > "$OWNED_FILE"; check "nor is anything else read from it" "$(known)" "||1"
rm -f "$OWNED_FILE"; cp "$MARKED_STATE" "$STATE_FILE"
check "26.12.28 had marks but no record: its state names them" "$(known)" "4 0x1 100 10000
6 0x1 100 10000
4 0x2 101 10001
6 0x2 101 10001|4 100
6 100
4 101
6 101|1"
head -c 40 "$STATE_FILE" > "$BASE/cut"; cp "$BASE/cut" "$STATE_FILE"; check "a state that was cut off proves nothing" "$(known; echo "$OLD_ROUTES" | tr -d '\n')" "||none"
fresh; owner_init; OWN_RULES="4 0x1 100 10000"; OWN_ROUTES="6 100"; owned_begin; owned_add route "4 100"; owned_drop route "6 100"
check "every change is written at once" "$(owned_list "$OWNED_FILE" | tr '\n' ';')" "rule 4 0x1 100 10000;route 4 100;"
rm -f "$OWNED_FILE"; mkdir "$OWNED_FILE"; check "a record that cannot be written is said" "$(owned_begin && echo written || echo no)" "no"
check "then nothing is created" "$(rule_add_one 4 0x1 100 10000 || echo "$?"; did)" "1"
TPM_RESTORE=1; check "but the previous rules come back even so" "$(rule_add_one 4 0x1 100 10000 && did)" "-4 rule add fwmark 0x1/0x1 lookup 100 priority 10000 protocol $OWNER_PROTO;"; TPM_RESTORE=""; rm -rf "$OWNED_FILE"

##########################################################################
group "CONFLICTS: refused before anything is changed"
##########################################################################
cp "$MARKED_STATE" "$STATE_FILE"; TPM_RESTORE=""
say() { echo "$*"; }
conflict() { owner_init; foreign_objects | head -n1; }
: > "$BASE/nft"; rules ""
check "a free system" "$(conflict)" ""
echo "$FOREIGN" > "$BASE/nft"; check "the name of the table" "$(conflict)" "error: nft table inet tp_mgr already exists and does not belong to TPROXY"
echo "$OURS" > "$BASE/nft"; check "our own table is no conflict" "$(conflict)" ""
rules "$R"; check "an equal rule of somebody else" "$(conflict)" "error: a policy rule for mark 0x1 and routing table 100 already exists and does not belong to TPROXY (IPv4)"
rules "90:	from all fwmark 0x1/0xff lookup 300"; check "a rule that takes our mark first" "$(conflict)" "error: another policy rule takes the packets with mark 0x1 first (IPv4)"
rules "90:	from all fwmark 0x4/0xff lookup 300"; check "one with another mark does not" "$(conflict)" ""
rules "20000:	from all fwmark 0x1/0xff lookup 300"; check "nor does one behind ours" "$(conflict)" ""
rules ""; echo "192.0.2.0/24 dev lo scope 253" > "$BASE/route100"; check "a routing table in use" "$(conflict)" "error: routing table 100 is already in use (IPv4)"
TPM_RESTORE=1; check "the way back is not stopped by it" "$(conflict)" ""; TPM_RESTORE=""
rm -f "$BASE"/route*; rules "10000:	from all fwmark 0x1/0xff lookup 300 proto $OWNER_PROTO"; check "a rule with our protocol that is not ours is one too" "$(conflict)" "error: another policy rule takes the packets with mark 0x1 first (IPv4)"
echo "2 default dev lo scope 254" > "$BASE/route300"; check "but not when it leads to the same place" "$(conflict)" ""; rm -f "$BASE"/route*
rules ""; echo "2 default dev lo scope 254" > "$BASE/route100"; check "an equal route in the table that is in use already" "$(conflict)" ""
sed -i 's/=10[01]$/=55/' "$STATE_FILE"; check "in a table we would move to" "$(conflict)" "error: routing table 100 is already in use (IPv4)"
: > "$BASE/nft"; check "with nothing running it will do" "$(conflict)" ""; echo "$OURS" > "$BASE/nft"
TPM_RESTORE=1; check "and on the way back" "$(conflict)" ""; TPM_RESTORE=""; cp "$MARKED_STATE" "$STATE_FILE"
owner_init; check "a spare table is one that nobody has or names" "$(spare_table 1100 && echo free)" "free"
rules "5000:	from all lookup 1100"; check "  not a named one" "$(spare_table 1100 || echo taken)" "taken"
echo "192.0.2.0/24 dev lo scope 253" > "$BASE/route1101"; check "  nor one with entries" "$(spare_table 1101 || echo taken)" "taken"
rm -f "$BASE"/route*; rules ""; RTTAB_TCP=254; check "a system table" "$(conflict)" "error: routing table 254 is a system table"; RTTAB_TCP=100
say() { :; }

##########################################################################
group "WHAT THE RULES SEND: protocol, family, port"
##########################################################################
sent() { printf '%s\n' "$1" > "$BASE/r"; tproxy_rules "$BASE/r" need | sort -u | tr '\n' ';'; }
ALL='meta l4proto tcp meta mark set 0x00000001 tproxy ip to 127.0.0.1:100 accept
meta l4proto udp meta mark set 0x00000002 tproxy ip to 127.0.0.1:200 accept
ip6 nexthdr tcp meta mark set 0x00000001 tproxy ip6 to :100 accept
ip6 nexthdr udp meta mark set 0x00000002 tproxy ip6 to :200 accept'
check "both protocols and families" "$(sent "$ALL")" "tcp 4 100;tcp 6 100;udp 4 200;udp 6 200;"
check "ports of one protocol only" "$(sent "tcp dport @ports_tcp meta mark set 0x1 tproxy ip to 127.0.0.1:100 accept")" "tcp 4 100;"
check "a protocol whose ports all go directly" "$(sent "set ports_udp {
elements = { 1-1023, 1024-65535 }
}
udp dport @ports_udp return
$ALL")" "tcp 4 100;tcp 6 100;"
check "with one port left it is needed" "$(sent "set ports_udp {
elements = { 1-1023, 1025-65535 }
}
udp dport @ports_udp return
$ALL")" "tcp 4 100;tcp 6 100;udp 4 200;udp 6 200;"
check "a family that all goes directly" "$(sent "set bypass_cidrs6 {
elements = { ::/0 }
}
ip6 daddr @bypass_cidrs6 return
$ALL")" "tcp 4 100;udp 4 200;"

##########################################################################
cd /
rm -rf "$BASE"
printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ] || exit 1
exit 0
