# shellcheck shell=sh
#
# Strategies of nfqws2 at work: for the checks of links and for the working connection.
#
# A lane is an nfqws2 process, a queue and an nft table that sends to it the first packets
# of connections with one packet mark; the outbound of the link gets that mark. Nothing
# else on the router is touched. zapret2 leaves these packets alone, see dpi.lua.
#
#   tpm_dpi_lane_<pid>  the lane of a check, for as long as the check runs
#   tpm_dpi_live        the lane of the working connection, kept by the service
#                       tproxy-manager-dpi and described by $DPI_LIVE:
#                       "<link hash> <mark> <own mark> <queue> <extra bits> <options>"
#
# With the option of the Watchdog switched off there are no lanes at all.

DPI_ZAPRET_DIR="${TPM_DPI_ZAPRET_DIR:-/opt/zapret2}"
DPI_NFQWS="$DPI_ZAPRET_DIR/nfq2/nfqws2"
DPI_QUEUES="${TPM_DPI_QUEUES:-/proc/net/netfilter/nfnetlink_queue}"
DPI_STORE="${TPM_DPI_STORE:-/etc/tproxy-manager/dpi-strategies}"
DPI_LIVE="${TPM_DPI_LIVE:-/etc/tproxy-manager/dpi-live}"
DPI_SERVICE="${TPM_DPI_SERVICE:-/etc/init.d/tproxy-manager-dpi}"
DPI_LANE_LOCK="${TPM_DPI_LANE_LOCK:-/tmp/tproxy-manager-dpi-lane.lck}"
LANE_PID=""; LANE_MARK=""; LANE_WHY=""

lua_dpi() { printf 'os.exit(require("tproxy_manager.dpi").main(arg))\n' | lua - "$@"; }
lua_strategies() { printf 'os.exit(require("tproxy_manager.dpi_strategies").main(arg))\n' | lua - "$@"; }

dpi_enabled() { [ "$(uci -q get tproxy-manager.main.watchdog_dpi_enabled)" = "1" ]; }
engine_is_xray() { case "$(uci -q get tproxy-manager.main.proxy_engine)" in ''|xray) ;; *) return 1 ;; esac; }

# Changes of the list come from the page, the end of a test and the command line.
dpi_store() ( # <command> <arguments...>
    umask 077
    exec 6>"$DPI_LANE_LOCK.store"
    flock 6
    lua_strategies "$@"
)

# The options for a link, nothing when it works by itself.
strategy_of() { # <link hash>
    [ -s "$DPI_STORE" ] && dpi_enabled || return 0
    [ "$PROBE_KIND" = template ] && lua_strategies of "$1"
}

# What the choice of marks and of a queue looks at.
dpi_network_state() { # <directory>
    nft -t list ruleset > "$1/ruleset" 2>/dev/null || return 1
    # Files of /proc have no size, so only reading tells whether there are old tables.
    if grep -q . "${TPM_DPI_OLD_TABLES:-/proc/net/ip_tables_names}" 2>/dev/null; then
        iptables-legacy-save >> "$1/ruleset" 2>/dev/null || return 1
    fi
    { ip rule; ip -6 rule 2>/dev/null; } > "$1/rules"
    cat "$DPI_QUEUES" > "$1/queues"
    # shellcheck disable=SC2034
    RESERVED="$(uci -q get tproxy-manager.main.fwmark_tcp) $(uci -q get tproxy-manager.main.fwmark_udp)"
    return 0
}

dpi_library_args() { # sets LIBRARY_ARGS
    LIBRARY_ARGS=""
    for library in zapret-lib zapret-antidpi; do
        library_file="$DPI_ZAPRET_DIR/lua/$library.lua"
        [ -f "$library_file" ] || library_file="$library_file.gz"
        [ -f "$library_file" ] || return 1
        LIBRARY_ARGS="$LIBRARY_ARGS --lua-init=@$library_file"
    done
}

# Whether nfqws2 takes the options.
dpi_accepts() { # <options>
    dpi_library_args || return 1
    # shellcheck disable=SC2086
    "$DPI_NFQWS" --dry-run --qnum=1 $LIBRARY_ARGS --filter-l3=ipv4 --filter-l7=tls $1 >/dev/null 2>&1
}

# Marks and a queue nobody uses: sets LANE_M, LANE_G, LANE_QUEUE, LANE_ASIDE, or LANE_WHY.
lane_numbers() { # <file with links>
    LANE_WHY=strategy_start
    lane_dir="$(mktemp -d /tmp/tproxy-manager-lane.XXXXXX)" || return 1
    lane_ports="$(sed -n 's/^[^@]*@[^/?#]*:\([0-9][0-9]*\).*/\1/p' "$1" | sort -u | tr '\n' ' ')"
    if ! dpi_network_state "$lane_dir"; then LANE_WHY=rules_unknown; rm -rf "$lane_dir"; return 1; fi
    lane_found="$(lua_dpi lane "$lane_dir/ruleset" "$lane_dir/rules" "$lane_dir/queues" "$lane_ports" "$RESERVED")"
    lane_rc=$?
    rm -rf "$lane_dir"
    if [ "$lane_rc" -ne 0 ]; then LANE_WHY="${lane_found:-strategy_start}"; return 1; fi
    read -r LANE_M LANE_G LANE_QUEUE LANE_ASIDE <<END
$lane_found
END
}

lane_ready() { # <queue>
    awk -v q="$1" '$1 == q { found = 1 } END { exit !found }' "$DPI_QUEUES" 2>/dev/null
}

lane_wait() { # <queue>
    lane_waited=0
    until lane_ready "$1"; do
        lane_waited=$((lane_waited + 1))
        [ "$lane_waited" -le 5 ] || return 1
        sleep 1
    done
}

# Lanes of checks that were killed.
lane_sweep() {
    for lane_old in $(nft list tables 2>/dev/null | sed -n 's/^table inet tpm_dpi_lane_\([0-9]*\)$/\1/p'); do
        kill -0 "$lane_old" 2>/dev/null || nft delete table inet "tpm_dpi_lane_$lane_old" 2>/dev/null
    done
    for lane_old in $(pgrep -f 'comment=tpm-dpi-lan[e]-'); do
        lane_owner="$(tr '\0' '\n' 2>/dev/null < "/proc/$lane_old/cmdline" | sed -n 's/^--comment=tpm-dpi-lane-//p')"
        [ -z "$lane_owner" ] || kill -0 "$lane_owner" 2>/dev/null || kill "$lane_old" 2>/dev/null
    done
    return 0
}

# The lane of this process: LANE_MARK is what the outbound has to get.
lane_open() { # <options> <file with links>
    lane_close
    LANE_WHY=nfqws2_missing
    [ -x "$DPI_NFQWS" ] && dpi_library_args || return 1
    LANE_WHY=nfqueue_missing
    [ -e "$DPI_QUEUES" ] || return 1
    # Two checks at once must not choose the same numbers.
    exec 6>"$DPI_LANE_LOCK"
    flock 6
    lane_sweep
    if ! lane_numbers "$2"; then exec 6>&-; return 1; fi
    LANE_WHY=strategy_start
    # nfqws2 passes over packets that have any bit of its mark, and adds the mark to those
    # it makes from a packet, next to the mark that one had.
    # shellcheck disable=SC2086
    "$DPI_NFQWS" --comment="tpm-dpi-lane-$$" --qnum="$LANE_QUEUE" --fwmark="$LANE_G" \
        $LIBRARY_ARGS --filter-l3=ipv4 --filter-l7=tls $1 >/dev/null 2>&1 6>&- &
    LANE_PID="$!"
    lane_rc=1
    if lane_wait "$LANE_QUEUE" && kill -0 "$LANE_PID" 2>/dev/null \
        && lua_dpi lane-rules "tpm_dpi_lane_$$" "$LANE_M" "$LANE_G" "$LANE_QUEUE" | nft -f - 2>/dev/null; then
        LANE_MARK="$((LANE_M + LANE_ASIDE))"; LANE_WHY=""; lane_rc=0
    fi
    exec 6>&-
    [ "$lane_rc" -eq 0 ] || lane_close
    return "$lane_rc"
}

lane_close() {
    [ -n "$LANE_PID" ] || return 0
    nft delete table inet "tpm_dpi_lane_$$" 2>/dev/null
    kill "$LANE_PID" 2>/dev/null
    wait "$LANE_PID" 2>/dev/null
    LANE_PID=""; LANE_MARK=""
    return 0
}

# Gives the outbound of a file the mark of a lane. Sets LANE_WHY when it cannot.
lane_mark() { # <file> <mark>
    LANE_WHY="$(lua_dpi mark "$1" "$2")"
}

#------------------------------------------------------------------------------
# The working connection
#------------------------------------------------------------------------------

live_read() { # sets LIVE_HASH, LIVE_M, LIVE_G, LIVE_QUEUE, LIVE_ASIDE, LIVE_ARGS
    LIVE_HASH=""
    [ -s "$DPI_LIVE" ] || return 1
    read -r LIVE_HASH LIVE_M LIVE_G LIVE_QUEUE LIVE_ASIDE LIVE_ARGS < "$DPI_LIVE"
    case "$LIVE_M$LIVE_G$LIVE_QUEUE$LIVE_ASIDE" in ''|*[!0-9]*) return 1 ;; esac
    LIVE_ARGS="$(lua_strategies check "$LIVE_ARGS")"
}

# The link itself, nothing when it is not in the list. The page finds it the same way:
# one checksum run for the whole list, where the shell would need one for every line.
dpi_find_link() { # <link hash>
    lua - "$LINKS_FILE" "$1" <<'END'
local list = io.open(arg[1])
local link = list and require("tproxy_manager.proxy_links").find_by_hash(list:read("*a"), arg[2])
if link then print(link) end
END
}

# The one link of the list that a configuration of Xray was made from. Every link to the
# same server and account is turned into a configuration again, and all of the connection
# has to match; the name decides between links that differ in nothing else. 1: none,
# 2: several, and there is nothing to choose by.
carrier_of() { # <outbound file>
    carrier_list="$(lua_dpi carriers "$LINKS_FILE" "$1" | sort -u)"
    [ -n "$carrier_list" ] || return 1
    carrier_dir="$(mktemp -d /tmp/tproxy-manager-dpi-active.XXXXXX)" || return 1
    carrier_version="${XRAY_VERSION:-$(xray version 2>/dev/null | head -n 1)}"
    carrier_named=""; carrier_same=""
    for carrier_hash in $carrier_list; do
        carrier_link="$(dpi_find_link "$carrier_hash")"
        ( umask 077; printf '%s\n' "$carrier_link" > "$carrier_dir/link" )
        XRAY_VERSION="$carrier_version" "$VLESS2JSON" -r "$carrier_dir/link" \
            -t "$(outbound_template_for_link "$carrier_link")" > "$carrier_dir/config" 2>/dev/null || continue
        case "$(lua_dpi same "$carrier_dir/config" "$1")" in
            name) carrier_named="$carrier_named $carrier_hash"; carrier_same="$carrier_same $carrier_hash" ;;
            same) carrier_same="$carrier_same $carrier_hash" ;;
        esac
    done
    rm -rf "$carrier_dir"
    # shellcheck disable=SC2086
    set -- $carrier_same
    [ $# -gt 0 ] || return 1
    # shellcheck disable=SC2086
    [ $# -eq 1 ] || set -- $carrier_named
    [ $# -eq 1 ] || return 2
    echo "$1"
}

# The link that has the traffic, by the working configuration of Xray: the page and the
# state of the Watchdog may be older than that. Nothing with another engine or when it is
# not clear which one it is.
active_link() {
    engine_is_xray || return 1
    carrier_of "$OUTBOUND_FILE"
}

live_running() { live_read && lane_ready "$LIVE_QUEUE" && nft list table inet tpm_dpi_live >/dev/null 2>&1; }

live_remove_table() { nft delete table inet tpm_dpi_live 2>/dev/null; return 0; }

# In one step, so that a repeated start leaves no moment without the rules.
live_load_table() {
    { printf 'table inet tpm_dpi_live {}\ndelete table inet tpm_dpi_live\n'
      lua_dpi lane-rules tpm_dpi_live "$LIVE_M" "$LIVE_G" "$LIVE_QUEUE"; } | nft -f - 2>/dev/null
}

live_write() { ( umask 077; printf '%s\n' "$1" > "$DPI_LIVE.new" ) && mv -f "$DPI_LIVE.new" "$DPI_LIVE"; }

# Prepares the lane for a link that is about to get the traffic. The old one stops: the
# link it served is being replaced. LIVE_MARK is what the outbound has to get.
live_use() { # <link hash> <options> <file with the link>
    LIVE_OLD=""; LIVE_CHANGED=""
    [ ! -s "$DPI_LIVE" ] || LIVE_OLD="$(cat "$DPI_LIVE")"
    if live_running && [ "$LIVE_ARGS" = "$2" ]; then
        LIVE_MARK="$((LIVE_M + LIVE_ASIDE))"
        [ "$LIVE_HASH" = "$1" ] && return 0
        LIVE_CHANGED=1
        live_write "$1 $LIVE_M $LIVE_G $LIVE_QUEUE $LIVE_ASIDE $LIVE_ARGS"
        return
    fi
    LANE_WHY=nfqws2_missing
    [ -x "$DPI_NFQWS" ] && dpi_library_args || return 1
    exec 6>"$DPI_LANE_LOCK"
    flock 6
    live_rc=1
    if lane_numbers "$3"; then
        LANE_WHY=strategy_start
        LIVE_CHANGED=1
        LIVE_MARK="$((LANE_M + LANE_ASIDE))"
        live_write "$1 $LANE_M $LANE_G $LANE_QUEUE $LANE_ASIDE $2" \
            && "$DPI_SERVICE" enable >/dev/null 2>&1 6>&- && "$DPI_SERVICE" start >/dev/null 2>&1 6>&- \
            && lane_wait "$LANE_QUEUE" && live_running && { LANE_WHY=""; live_rc=0; }
    fi
    exec 6>&-
    return "$live_rc"
}

# The link did not get the traffic after all.
live_undo() {
    [ -n "$LIVE_CHANGED" ] || return 0
    LIVE_CHANGED=""
    if [ -z "$LIVE_OLD" ]; then live_drop; return; fi
    live_write "$LIVE_OLD" && "$DPI_SERVICE" start >/dev/null 2>&1
}

# The working link needs no strategy.
live_drop() {
    [ -e "$DPI_LIVE" ] || return 0
    rm -f "$DPI_LIVE"
    "$DPI_SERVICE" stop >/dev/null 2>&1
    "$DPI_SERVICE" disable >/dev/null 2>&1
    return 0
}

# Whose mark a configuration has, see mark_owner() in dpi.lua. The record is what the
# backup says, "archive" when it says nothing, "kept" when the configuration was not in the
# backup and still goes with the lane of this router. Without a record it is not known.
live_owner() { # <outbound file> <record>
    case "$2" in
        kept) owner_record=0; ! live_read || owner_record="$((LIVE_M + LIVE_ASIDE))" ;;
        archive) owner_record="" ;;
        *) owner_record="$2" ;;
    esac
    owner_dir="$(mktemp -d /tmp/tproxy-manager-dpi-active.XXXXXX)" || return 1
    # What the template itself gives, by a link of the same kind that leads nowhere.
    owner_link="vless://00000000-0000-4000-8000-000000000000@192.0.2.1:443?type=tcp&security=tls"
    [ "$(jsonfilter -q -i "$1" -e '@.outbounds[@.tag="proxy"].protocol')" != trojan ] \
        || owner_link="trojan://none@192.0.2.1:443?type=tcp&security=tls"
    printf '%s\n' "$owner_link" > "$owner_dir/link"
    "$VLESS2JSON" -r "$owner_dir/link" -t "$(outbound_template_for_link "$owner_link")" > "$owner_dir/config" 2>/dev/null
    lua_dpi owner "$1" "$owner_record" "$owner_dir/config"
    rm -rf "$owner_dir"
}

# Makes the lane anew for a configuration that came from a backup: its mark was chosen for
# the rules and the lane of another day or another router. Without a strategy for the link,
# or when it is not clear which link it is, the mark goes away; a mark of the user stays. Sets LIVE_CHANGED when the file was changed. False, with LANE_WHY,
# when the link was left without its strategy.
live_restore() { # <outbound file of Xray> <record of its mark, see live_owner>
    LIVE_CHANGED=""; LANE_WHY=""
    restore_owner=none
    [ ! -s "$1" ] || restore_owner="$(live_owner "$1" "$2")"
    live_drop
    [ -s "$1" ] || return 0
    live_new="$1.dpi.$$"
    ( umask 077; cp "$1" "$live_new" ) || { LANE_WHY=no_space; return 1; }
    restore_args=""; restore_why=""; restore_rc=0
    restore_hash="$(carrier_of "$1")" || { [ $? -eq 2 ] && restore_why=link_ambiguous || restore_why=link_unknown; }
    [ -z "$restore_hash" ] || restore_args="$(lua_strategies of "$restore_hash")" || restore_args=""
    if [ "$restore_owner" = none ]; then
        : # It went without a strategy.
    elif [ "$restore_owner" = user ]; then
        [ -z "$restore_args" ] || { LANE_WHY=mark_in_use; restore_rc=1; }
    elif [ "$restore_owner" != ours ] || ! lua_dpi remark "$live_new" 0; then
        LANE_WHY=mark_unclear; restore_rc=1
    elif [ -z "$restore_args" ]; then
        LIVE_CHANGED=1; LANE_WHY="${restore_why:-link_unbound}"; restore_rc=1
    else
        LIVE_CHANGED=1
        restore_rc=1
        LANE_WHY=nfqws2_missing
        exec 6>"$DPI_LANE_LOCK"
        flock 6
        # The port of the server is all that is read from the link.
        dpi_find_link "$restore_hash" > "$live_new.link"
        # Without the mark there is no place to write one, so start from the file again.
        if [ -x "$DPI_NFQWS" ] && dpi_library_args && lane_numbers "$live_new.link"; then
            LANE_WHY=no_space
            if ( umask 077; cp "$1" "$live_new.marked" ) \
                && lua_dpi remark "$live_new.marked" "$((LANE_M + LANE_ASIDE))" \
                && live_write "$restore_hash $LANE_M $LANE_G $LANE_QUEUE $LANE_ASIDE $restore_args"; then
                mv -f "$live_new.marked" "$live_new"; LANE_WHY=""; restore_rc=0
            fi
        fi
        rm -f "$live_new.link" "$live_new.marked"
        exec 6>&-
    fi
    # The same numbers as before: nothing to do for Xray.
    ! cmp -s "$live_new" "$1" || LIVE_CHANGED=""
    if [ -n "$LIVE_CHANGED" ] && ! mv -f "$live_new" "$1"; then
        LIVE_CHANGED=""; rm -f "$DPI_LIVE"; LANE_WHY=no_space; restore_rc=1
    fi
    rm -f "$live_new"
    if [ -s "$DPI_LIVE" ]; then
        "$DPI_SERVICE" enable >/dev/null 2>&1; "$DPI_SERVICE" start >/dev/null 2>&1
    fi
    # A mark nobody can explain is worth a word in any case.
    [ "$LANE_WHY" != mark_unclear ] || return 1
    # With the option off or another engine the lane waits for its time.
    dpi_enabled && engine_is_xray || return 0
    [ -s "$DPI_LIVE" ] || return "$restore_rc"
    live_read && lane_wait "$LIVE_QUEUE" && live_running || { LANE_WHY=strategy_start; return 1; }
}
