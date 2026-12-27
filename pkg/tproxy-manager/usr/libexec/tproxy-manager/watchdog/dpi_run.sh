# shellcheck shell=sh
#
# dpi_run.sh <job id> <link hash> <profile id|auto|custom>: the background half of dpi-start.
#
# Two processes watch each other. The guard waits for a cancel, the time limit or a
# version change of the engine, kills the worker, cleans up and publishes the result.
# The worker makes the attempts; should the guard be killed, the worker cleans up. When
# both are killed, the next command does it (dpi_recover).

PATH="/usr/sbin:/usr/bin:/sbin:/bin"
WATCHDOG_LIB_DIR="${0%/*}"
. "$WATCHDOG_LIB_DIR/dpi.sh"

ID="$1"; HASH="$2"; PROFILE="$3"
RUN="$DPI_BASE/run-$ID"
TABLE="tpm_dpi_$ID"
# A search tries dozens of strategies, a test makes four attempts.
[ "$PROFILE" = auto ] && BUDGET=900 || BUDGET=90
BUDGET="${TPM_DPI_BUDGET:-$BUDGET}"
GUARD="$$"
STARTED="$(dpi_now)"
umask 077
unset http_proxy https_proxy all_proxy no_proxy HTTPS_PROXY ALL_PROXY NO_PROXY

dpi_valid_hex "$ID" 16 && dpi_valid_hex "$HASH" 32 || exit 1
dpi_load_profiles
case "$PROFILE" in auto|custom) ;; *) dpi_known_profile "$PROFILE" || exit 1 ;; esac

engine_changing() {
    [ -d "$DPI_ENGINE_LOCK" ] || return 1
    engine_pid=""
    [ -f "$DPI_ENGINE_LOCK/pid" ] && read -r engine_pid < "$DPI_ENGINE_LOCK/pid"
    [ -z "$engine_pid" ] || kill -0 "$engine_pid" 2>/dev/null
}

#------------------------------------------------------------------------------
# Worker
#------------------------------------------------------------------------------

outcome() { # <verdict> <reason>: the end of the test
    echo "$1 $2" > "$DPI_LOCK/outcome.new" && mv "$DPI_LOCK/outcome.new" "$DPI_LOCK/outcome"
    guarded
    exit 0
}

# The parent of a process whose guard was killed is somebody else.
guarded() {
    read -r _ _ _ parent _ < /proc/self/stat
    [ "$parent" != "$GUARD" ] || return 0
    dpi_finish "$ID" error failed runner_killed
    exit 1
}

phase() {
    guarded
    dpi_write_state "$ID" "$1" "" "" true || outcome failed no_space
}

time_left() { echo $((STARTED + BUDGET - $(dpi_now))); }

free_port() {
    port_try=0
    while [ "$port_try" -lt 20 ]; do
        port_try=$((port_try + 1))
        SOCKS_PORT=$((20000 + $(hexdump -n 2 -e '1/2 "%u"' /dev/urandom) % 10000))
        # Ports of the Watchdog and of the working proxy, listening or not.
        [ "$SOCKS_PORT" -ne "$TEST_PORT" ] || continue
        [ "$SOCKS_PORT" -lt "$BATCH_CHECK_PORT_START" ] \
            || [ "$SOCKS_PORT" -ge $((BATCH_CHECK_PORT_START + BATCH_CHECK_BATCH_SIZE)) ] || continue
        case "$PROXY_URL" in *":$SOCKS_PORT"|*":$SOCKS_PORT/"*) continue ;; esac
        port_hex="$(printf '%04X' "$SOCKS_PORT")"
        awk -v p=":$port_hex" 'substr($2, length($2) - 4) == p { found = 1 } END { exit found }' \
            /proc/net/tcp /proc/net/tcp6 2>/dev/null && return 0
    done
    return 1
}

# Whether the process itself listens on our port: a foreign proxy there would answer
# instead of the one under test.
xray_listens() {
    port_inode="$(awk -v a="0100007F:$port_hex" '$2 == a && $4 == "0A" { print $10; exit }' /proc/net/tcp)"
    [ -n "$port_inode" ] && ls -l "/proc/$XRAY_PID/fd" 2>/dev/null | grep -q "socket:\[$port_inode\]"
}

handler_ready() {
    kill -0 "$NFQWS_PID" 2>/dev/null \
        && awk -v q="$QUEUE" -v p="$NFQWS_PID" '$1 == q && $2 == p { found = 1 } END { exit !found }' "$DPI_QUEUES"
}

network_state() { dpi_network_state "$RUN"; }

# The way to the server, the same for every mark a packet of the test can have.
same_route() {
    ROUTE=""
    for route_mark in 0 "$MARK" $((MARK + GMARK)) $((GMARK + HMARK + ASIDE)); do
        route_now="$(ip -4 route get "$SERVER_IP" mark "$route_mark" 2>/dev/null | sed -n '1{s/ mark [^ ]*//;s/ uid .*//;s/ *$//;p}')"
        [ -n "$route_now" ] || { ROUTE=""; return 1; }
        [ -z "$ROUTE" ] || [ "$route_now" = "$ROUTE" ] || return 1
        ROUTE="$route_now"
    done
}

network_unchanged() {
    network_state || return 1
    lua_dpi network "$RUN/ruleset" "$RUN/rules" "$RUN/queues" "$SERVER_PORT" "$RESERVED" \
        "$((MARK - ASIDE))" "$GMARK" "$HMARK" "$ASIDE" >/dev/null || return 1
    old_route="$ROUTE"
    same_route && [ "$ROUTE" = "$old_route" ]
}

wan_answers() {
    for wan_host in ${TPM_DPI_PING_HOSTS:-$WAN_PING_HOSTS}; do
        ping -c 1 -W 2 "$wan_host" >/dev/null 2>&1 && return 0
    done
    return 1
}

# Releases of zapret2 the profiles were checked with. A profile is made of functions
# of these two files, so another text is another profile.
handler_supported() {
    nfqws_version="$("$DPI_NFQWS" --version 2>/dev/null | sed -n 's/.*version v*\([0-9][0-9.]*\).*/\1/p' | head -n 1)"
    [ -n "$nfqws_version" ] || return 1
    library_sums=""; LIBRARY_ARGS=""
    for library in zapret-lib zapret-antidpi; do
        library_file="$DPI_ZAPRET_DIR/lua/$library.lua"
        if [ -f "$library_file" ]; then
            library_sum="$(sha256sum < "$library_file")"
        elif [ -f "$library_file.gz" ]; then
            library_file="$library_file.gz"
            library_sum="$(gzip -dc "$library_file" 2>/dev/null | sha256sum)"
        else
            return 1
        fi
        library_sums="$library_sums:${library_sum%% *}"
        LIBRARY_ARGS="$LIBRARY_ARGS --lua-init=@$library_file"
    done
    case "
$DPI_LIBRARIES
" in *"
$nfqws_version$library_sums
"*) return 0 ;; esac
    return 1
}

preflight() {
    phase preflight
    dpi_context
    engine_changing && outcome unavailable engine_changing
    XRAY="$(find_xray_bin)"
    [ -n "$XRAY" ] || outcome unavailable xray_missing
    handler_supported || outcome unavailable nfqws2_version
    # A second Xray next to the working one must not push it out of memory.
    free_kb="$(sed -n 's/^MemAvailable: *\([0-9]*\).*/\1/p' /proc/meminfo)"
    [ "${free_kb:-99999}" -ge "${TPM_DPI_MIN_KB:-49152}" ] || outcome unavailable low_memory
    free_kb="$(df -k "$DPI_BASE" | awk 'END { print $(NF - 2) }')"
    [ "${free_kb:-9999}" -ge 1024 ] || outcome failed no_space

    LINK="$(dpi_find_link "$HASH")"
    [ -n "$LINK" ] || outcome failed link_not_found
    SNAPSHOT="$(dpi_snapshot)"
    printf '%s\n' "$SNAPSHOT" > "$DPI_BASE/jobs/$ID.fp"
    xray_version="$("$XRAY" version 2>/dev/null | sed -n '1s/^Xray \([0-9.]*\).*/\1/p')"
    [ -n "$xray_version" ] || outcome failed xray_start
    read -r head_line < "$DPI_LOCK/head"
    printf '%s,"engine_version":"%s","nfqws2_version":"%s"\n' "$head_line" "$xray_version" "$nfqws_version" \
        > "$DPI_LOCK/head.new" && mv "$DPI_LOCK/head.new" "$DPI_LOCK/head"

    printf '%s\n' "$LINK" > "$RUN/link"
    render_rc=0
    generate_rendered_config "$RUN/link" "$RUN/rendered.json" "$LINK" || render_rc=$?
    [ "$render_rc" -ne 3 ] || outcome unsupported link
    [ "$render_rc" -eq 0 ] || outcome failed render
    server="$(lua_dpi inspect "$RUN/rendered.json")" || outcome unsupported "${server:-template_ambiguous}"
    read -r server_host SERVER_PORT _ <<END
$server
END
    SERVER_IP="$(lua_dpi resolve "$server_host")" || outcome failed server_dns
    # Addresses of a DNS that answers for the proxy, and dead ends.
    if [ "$SERVER_IP" != "$server_host" ]; then
        case "$SERVER_IP" in 198.18.*|198.19.*|127.*|0.*) outcome failed server_dns ;; esac
    fi

    network_state || outcome failed rules_unknown
    marks="$(lua_dpi network "$RUN/ruleset" "$RUN/rules" "$RUN/queues" "$SERVER_PORT" "$RESERVED")" \
        || outcome unavailable "${marks:-mark_conflict}"
    # Another handler leaves packets with ASIDE alone, so they all have it.
    read -r MARK GMARK HMARK QUEUE ASIDE <<END
$marks
END
    MARK=$((MARK + ASIDE))
    ip -4 route get "$SERVER_IP" >/dev/null 2>&1 || outcome failed wan_down
    same_route || outcome unavailable route_by_mark
    case "$ROUTE" in blackhole*|unreachable*|prohibit*) outcome failed wan_down ;; esac

    free_port || outcome failed port
    build_why="$(lua_dpi build "$RUN/rendered.json" "$RUN/xray.json" "$SOCKS_PORT" "$MARK" "$SERVER_IP")" \
        || outcome failed "${build_why:-render}"
    "$XRAY" run -test -c "$RUN/xray.json" >/dev/null 2>&1 || outcome failed config
    rm -f "$RUN/rendered.json" "$RUN/link" "$RUN/rendered.json.err"

    # One limit for all attempts, so that all four fit into the budget.
    if [ "$PROFILE" = auto ]; then LIMIT=8; else LIMIT=$((($(time_left) - 16) / 4)); fi
    [ "$LIMIT" -le "$MAX_TIME" ] || LIMIT="$MAX_TIME"
    [ "$LIMIT" -ge 5 ] || [ "$LIMIT" -eq "$MAX_TIME" ] || outcome inconclusive budget
    connect_limit="$CONNECT_TIMEOUT"
    [ "$connect_limit" -le "$LIMIT" ] || connect_limit="$LIMIT"
    url_no=0
    # shellcheck disable=SC2153
    for one_url in $DPI_URLS; do
        url_no=$((url_no + 1))
        [ "$url_no" -eq 1 ] || echo next
        printf 'silent\ngloboff\noutput = "/dev/null"\nproxy = "socks5h://127.0.0.1:%s"\nconnect-timeout = %s\nmax-time = %s\n' \
            "$SOCKS_PORT" "$connect_limit" "$LIMIT"
        printf 'write-out = "%s %%{exitcode} %%{http_code} %%{time_total}\\n"\nurl = "%s"\n' "$url_no" \
            "$(printf '%s' "$one_url" | sed 's/[\\"]/\\&/g')"
    done > "$RUN/curl.conf"
    URL_COUNT="$url_no"
}

# One line per address, in order: "<number> <curl code> <HTTP code> <seconds>", or
# "<number> -" when curl left no usable line about it. A request that timed out has a
# line of its own, so a missing one is never taken for a failure. False when anything is
# missing, repeated, cut off or unknown.
read_answers() { # <what curl wrote>
    awk -v count="$URL_COUNT" '
        NF == 4 && $1 ~ /^[1-9][0-9]*$/ && $1 + 0 <= count && !($1 in line) \
            && $2 ~ /^(0|[1-9][0-9]*)$/ && $3 ~ /^[0-9][0-9][0-9]$/ && $4 ~ /^[0-9]+\.[0-9]+$/ { line[$1] = $0; next }
        { bad = 1 }
        $1 in line { delete line[$1] }
        END {
            for (i = 1; i <= count; i++) {
                if (i in line) print line[i]; else { print i, "-"; bad = 1 }
            }
            exit bad
        }' "$1" || return 1
    # awk also accepts a last line that was cut off.
    [ "$(tail -c 1 "$1" | wc -l)" -eq 1 ]
}

stop_child() { # <pid>
    kill "$1" 2>/dev/null
    stop_wait=0
    while kill -0 "$1" 2>/dev/null && read -r _ _ stop_state _ < "/proc/$1/stat" 2>/dev/null && [ "$stop_state" != Z ]; do
        stop_wait=$((stop_wait + 1))
        [ "$stop_wait" -le 3 ] || kill -9 "$1" 2>/dev/null
        [ "$stop_wait" -le 6 ] || return 1
        sleep 1
    done
    wait "$1" 2>/dev/null
    return 0
}

# One request per address through a new Xray, so nothing is left of the previous
# connection. Sets OK (numbers of the addresses that answered as expected), HTTP (codes
# of all answers), SENT, HIT, WAY, EVENT.
attempt() { # <A|B> <number>
    guarded
    network_unchanged || outcome inconclusive route_changed
    queue_arg=""
    if [ "$1" = B ]; then
        queue_arg="$QUEUE"
        profile_args="$(printf '%s' "$STRATEGY" | sed "s/@HIT@/$((HMARK + ASIDE))/g")"
        # shellcheck disable=SC2086
        "$DPI_NFQWS" --comment="$RUN/" --qnum="$QUEUE" --fwmark="$GMARK" $LIBRARY_ARGS \
            --filter-l3=ipv4 --filter-tcp="$SERVER_PORT" --filter-l7=tls $profile_args >/dev/null 2>&1 &
        NFQWS_PID="$!"
        ready_wait=0
        until handler_ready; do
            ready_wait=$((ready_wait + 1))
            [ "$ready_wait" -le 5 ] || outcome inconclusive handler_failed
            sleep 1
        done
    fi
    # Selects traffic only now, with the handler in place.
    lua_dpi ruleset "$RUN/rules.nft" "$TABLE" "$SERVER_IP" "$SERVER_PORT" "$((MARK - ASIDE))" "$GMARK" "$HMARK" "$queue_arg" \
        >/dev/null || outcome failed no_space
    { nft -c -f "$RUN/rules.nft" && nft -f "$RUN/rules.nft"; } >/dev/null 2>&1 || outcome failed nft_failed

    engine_changing && outcome inconclusive engine_changing
    "$XRAY" run -c "$RUN/xray.json" > "$RUN/xray.log" 2>&1 &
    XRAY_PID="$!"
    ready_wait=0
    until xray_listens; do
        ready_wait=$((ready_wait + 1))
        kill -0 "$XRAY_PID" 2>/dev/null && [ "$ready_wait" -le 8 ] || outcome failed xray_start
        sleep 1
    done

    attempt_at="$(dpi_now)"
    curl -q --parallel -K "$RUN/curl.conf" 2>/dev/null > "$RUN/written"
    guarded
    attempt_dead=""
    xray_listens || attempt_dead=xray_died
    [ "$1" = A ] || handler_ready || attempt_dead=handler_failed
    stop_child "$XRAY_PID" || outcome failed xray_start
    nft list table inet "$TABLE" > "$RUN/table" 2>/dev/null || attempt_dead=nft_failed
    nft delete table inet "$TABLE" 2>/dev/null || attempt_dead=nft_failed
    [ "$1" = A ] || stop_child "$NFQWS_PID" || attempt_dead=handler_failed

    read -r OPENED SENT HIT STRAY WAY EVENT <<END
$(lua_dpi observe "$RUN/table" "$RUN/xray.log")
END
    rm -f "$RUN/xray.log" "$RUN/table"
    OK=""; HTTP=""; CODES=""
    hit_word=false; [ "$HIT" != 1 ] || hit_word=true
    complete=1; read_answers "$RUN/written" > "$RUN/answers" || complete=0
    # shellcheck disable=SC2034
    while read -r answer_no answer_rc answer_code answer_time; do
        answer_ms=null
        if [ "$answer_rc" = - ]; then
            answer_rc=null; answer_code=null
        else
            answer_code="$((1$answer_code - 1000))"
            answer_ms="$(echo "$answer_time" | awk '{ printf "%d", $1 * 1000 }')"
            if [ "$answer_rc" -eq 0 ] && probe_code_ok "$answer_code"; then OK="$OK $answer_no"; fi
            [ "$answer_code" = 0 ] || HTTP="$HTTP $answer_code"
        fi
        CODES="$CODES $answer_rc"
        printf '{"mode":"%s","run":%s,"url":%s,"time":%s,"ms":%s,"curl_rc":%s,"http":%s,"profile_hit":%s,"event":"%s"}\n' \
            "$1" "$2" "$answer_no" "$attempt_at" "$answer_ms" "$answer_rc" "$answer_code" "$hit_word" "$EVENT"
    done < "$RUN/answers" >> "$RECORD"

    [ -z "$attempt_dead" ] || outcome inconclusive "$attempt_dead"
    case "$SENT$STRAY" in ''|*[!0-9]*) outcome inconclusive path_unknown ;; esac
    [ "$STRAY" = 0 ] || outcome inconclusive stray_traffic
    [ "$complete" = 1 ] || outcome inconclusive incomplete_results
    # Another address, port, source or interface is another path.
    case "$WAY" in
        # Something was sent, or even answered, and it is not known where to. Without
        # any connection the caller decides what it means.
        none) [ "$SENT" = 0 ] && [ -z "$HTTP" ] || outcome inconclusive path_unknown ;;
        "$SERVER_IP/$SERVER_PORT/"*) [ "${FIRST_WAY:=$WAY}" = "$WAY" ] || outcome inconclusive route_changed ;;
        *) outcome inconclusive route_changed ;;
    esac
    network_unchanged || outcome inconclusive route_changed
}

still_current() {
    dpi_context
    [ "$(dpi_snapshot)" = "$SNAPSHOT" ] && return 0
    printf '%s\n' "$SNAPSHOT" > "$DPI_BASE/jobs/$ID.fp"
    ! dpi_outdated "$ID" "$HASH"
}

conclude() { # <verdict> <reason>
    still_current || outcome inconclusive config_changed
    outcome "$1" "$2"
}

common() { # <list> <list>: whether they share an address
    for common_one in $1; do case "$2 " in *" $common_one "*) return 0 ;; esac; done
    return 1
}

# Causes that have nothing to do with the way to the server. The profile can also
# reveal them: the first message arrives, and the answer is wrong.
plain_cause() {
    case "$EVENT" in server_identity|wan_down) conclude failed "$EVENT" ;; esac
}

# What every attempt after the first has to show by itself before it is compared. An
# answer proves the connection. A failure counts only when each address had an open
# connection that sent its first message: otherwise it is not the filter that stopped it.
comparable() {
    [ -z "$OK" ] || return 0
    # The answer of a site came through the link, only not the expected one.
    [ -z "$HTTP" ] || conclude inconclusive check_site_http
    plain_cause
    [ "$SENT" -ge "$URL_COUNT" ] || conclude inconclusive attempt_no_tcp
}

# What a strategy of the search showed, for the page and for the choice of the next one.
note() { # <result>
    echo "$1 $STRATEGY" >> "$RUN/tried" || outcome failed no_space
    printf '{"n":%s,"args":"%s","result":"%s"}\n' "$tested" \
        "$(printf '%s' "$STRATEGY" | sed 's/:fwmark=@HIT@//g')" "$1" >> "$DPI_LOCK/strategies"
}

# The next search for any link starts with it. The test counts without this as well.
remember() { dpi_store remember "$HASH" "$STRATEGY" || :; }

# Tries strategies made by dpi_search.lua until one works twice while the link does not
# work without it. Attempts are kept for a strategy that worked, the rest is one line for
# each strategy.
search() {
    plain="$CODES$EVENT"
    tested=0; run=1; unclear=0; wrong_server=0
    : > "$RUN/tried"
    while :; do
        # Enough for one strategy and its check.
        [ "$(time_left)" -ge $((LIMIT * 3 + 15)) ] || conclude no_effect search_budget
        STRATEGY="$(printf 'print(require("tproxy_manager.dpi_search").choose(arg[1]) or "")\n' | lua - "$RUN/tried")" \
            || outcome failed worker_died
        [ -n "$STRATEGY" ] || conclude no_effect search_exhausted
        tested=$((tested + 1))
        phase search
        RECORD="$RUN/last"; : > "$RECORD"
        attempt B $((run + 1))
        RECORD="$DPI_LOCK/attempts"
        if [ -z "$OK" ]; then
            [ -z "$HTTP" ] || conclude inconclusive check_site_http
            # The server that got a fake instead of the message may show a foreign
            # certificate as well, so one such answer proves nothing about the link.
            if [ "$EVENT" = server_identity ]; then
                wrong_server=$((wrong_server + 1))
                [ "$wrong_server" -lt 5 ] || conclude failed server_identity
            fi
            [ "$EVENT" != wan_down ] || conclude failed wan_down
            if [ "$SENT" -lt "$URL_COUNT" ]; then
                unclear=$((unclear + 1))
                note unclear
                [ "$unclear" -lt 4 ] || conclude inconclusive attempt_no_tcp
            else
                unclear=0
                if [ "$HIT" != 1 ]; then note unclear
                elif [ "$CODES$EVENT" = "$plain" ]; then note same
                else note changed; fi
            fi
            continue
        fi
        unclear=0
        if [ "$HIT" != 1 ]; then note unclear; continue; fi
        first_ok="$OK"
        cat "$RUN/last" >> "$RECORD" || outcome failed no_space
        run=$((run + 2)); phase control
        attempt A "$run"
        [ -z "$OK" ] || conclude inconclusive baseline_recovered
        [ -z "$HTTP" ] || conclude inconclusive check_site_http
        # Without connections it is not known that the link still fails by itself.
        if [ "$SENT" -lt "$URL_COUNT" ]; then note once; continue; fi
        run=$((run + 1)); phase profile_test
        attempt B "$run"
        [ -n "$OK" ] || [ -z "$HTTP" ] || conclude inconclusive check_site_http
        if [ "$HIT" = 1 ] && common "$first_ok" "$OK"; then
            note works
            remember
            conclude effect_observed effect_observed
        fi
        note once
    done
}

worker() {
    RECORD="$DPI_LOCK/attempts"; STRATEGY=""
    mkdir "$RUN" || outcome failed no_space
    preflight

    phase baseline
    attempt A 1
    # shellcheck disable=SC2086
    if [ -n "$OK" ]; then
        set -- $OK; answered=$#
        set -- $DPI_URLS
        [ "$answered" -eq "$#" ] && conclude baseline_ok full
        conclude baseline_ok partial
    fi
    # The profile changes the first message of an open connection. Without one there
    # is nothing to change.
    if [ -z "$HTTP" ] && [ "$SENT" = 0 ]; then
        plain_cause
        wan_answers && conclude inconclusive no_tcp
        conclude inconclusive wan_unconfirmed
    fi
    comparable
    [ "$PROFILE" != auto ] || search

    if [ "$PROFILE" = custom ]; then
        read -r STRATEGY < "$DPI_LOCK/custom"
        STRATEGY="$(lua_strategies hit "$STRATEGY")"
    else
        dpi_profile_field STRATEGY "$PROFILE" args
    fi
    phase profile_test
    attempt B 2
    comparable
    first_ok="$OK"; hits="$HIT"
    phase control
    attempt A 3
    [ -z "$OK" ] || conclude inconclusive baseline_recovered
    comparable
    if [ -z "$first_ok" ]; then
        [ "$hits" = 1 ] || conclude inconclusive profile_not_confirmed
        conclude no_effect no_effect
    fi
    phase profile_test
    attempt B 4
    comparable
    [ -n "$OK" ] || conclude inconclusive unstable
    common "$first_ok" "$OK" || conclude inconclusive different_urls
    [ "$hits$HIT" = 11 ] || conclude inconclusive profile_not_confirmed
    remember
    conclude effect_observed effect_observed
}

#------------------------------------------------------------------------------
# Guard
#------------------------------------------------------------------------------

STOPPED=""
trap 'STOPPED="cancelled terminated"' TERM INT HUP

(trap - TERM INT HUP; worker) &
WORKER="$!"
# The caller waits for this line before it answers with the job id.
echo ok 1<>"$DPI_LOCK/ready"

worker_runs() {
    read -r _ _ worker_state _ < "/proc/$WORKER/stat" 2>/dev/null && [ "$worker_state" != Z ]
}

while [ -z "$STOPPED" ] && [ ! -f "$DPI_LOCK/outcome" ]; do
    if [ -e "$DPI_LOCK/cancel-$ID" ]; then STOPPED="cancelled cancelled"
    elif engine_changing; then STOPPED="inconclusive engine_changing"
    elif [ "$(time_left)" -le 0 ]; then STOPPED="inconclusive budget"
    elif ! worker_runs && [ ! -f "$DPI_LOCK/outcome" ]; then STOPPED="failed worker_died"
    else sleep 1; fi
done
trap '' TERM INT HUP
kill -9 "$WORKER" 2>/dev/null
wait "$WORKER" 2>/dev/null
if [ -z "$STOPPED" ]; then read -r STOPPED < "$DPI_LOCK/outcome"; fi

verdict="${STOPPED%% *}"; reason="${STOPPED#* }"
case "$verdict" in
    cancelled) dpi_finish "$ID" cancelled inconclusive "$reason" ;;
    failed) dpi_finish "$ID" error failed "$reason" ;;
    *) dpi_finish "$ID" "done" "$verdict" "$reason" ;;
esac
