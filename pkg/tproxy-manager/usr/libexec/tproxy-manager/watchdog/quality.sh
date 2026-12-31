# shellcheck shell=sh
#
# The "stable" mode: what the checks found goes to the history, and the history says which
# link to try first. Without this mode in the settings nothing here does anything. The
# calculations and the files belong to tproxy_manager/watchdog_quality*.lua.
#
# A check of a link leaves a note, and the operation it is a part of hands the notes over
# when it ends: one probe is one observation, however many steps it took.

QUALITY="${TPM_QUALITY:-/usr/libexec/tproxy-manager/watchdog-quality}"
QUALITY_DIR="${TPM_QUALITY_DIR:-/var/run/tproxy-manager.quality}"
QUALITY_NOTES=""
WAN_SEEN=""

quality_on() { [ "${SAVED_SELECTION_MODE:-}" = stable ] && [ -x "$QUALITY" ]; }

# The settings the operation works with; the addresses are not for the list of processes.
quality() {
    QUALITY_ENGINE="$PROXY_ENGINE" QUALITY_URLS="$CHECK_URL" QUALITY_PROXY="$PROXY_URL" QUALITY_FILE="$(quality_live_file)" \
        "$QUALITY" "$@" 2>/dev/null
}

# The file this process changes, which is not the one in the settings after they were edited.
quality_live_file() {
    case "$PROXY_ENGINE" in
        mihomo) printf '%s\n' "$MIHOMO_MANAGED_FILE" ;;
        singbox) printf '%s\n' "$SINGBOX_MANAGED_FILE" ;;
        *) printf '%s\n' "$OUTBOUND_FILE" ;;
    esac
}

quality_dir_ready() {
    if [ -L "$QUALITY_DIR" ] || { [ -e "$QUALITY_DIR" ] && [ ! -d "$QUALITY_DIR" ]; }; then return 1; fi
    [ -d "$QUALITY_DIR" ] || ( umask 077; mkdir -p "$QUALITY_DIR" ) 2>/dev/null
}

quality_begin() { # <source: c full check, t check of a link, k candidate, a extra check>
    QUALITY_NOTES=""; QUALITY_FAILS=""; QUALITY_SOURCE="$1"
    quality_on && quality_dir_ready || return 0
    # What a killed process has left.
    for quality_old in "$QUALITY_DIR"/notes.* "$QUALITY_DIR"/line.* "$QUALITY_DIR"/wan.*; do
        [ ! -f "$quality_old" ] || kill -0 "${quality_old##*.}" 2>/dev/null || rm -f "$quality_old"
    done
    QUALITY_NOTES="$QUALITY_DIR/notes.$$"
    ( umask 077; : > "$QUALITY_NOTES" ) 2>/dev/null || QUALITY_NOTES=""
}

# The answer of a server, not what kept the router from asking it.
quality_note() { # <hash> <code> <ms> <answered/asked> <strategy>
    [ -n "$QUALITY_NOTES" ] || return 0
    if ! probe_code_ok "$2"; then
        # The engine of the check is gone: nobody asked the server.
        [ -z "$TEST_PID" ] || kill -0 "$TEST_PID" 2>/dev/null || return 0
        QUALITY_FAILS=1
    fi
    read -r quality_now _ < "${TPM_UPTIME_FILE:-/proc/uptime}"
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "${quality_now%%.*}" "$1" "${2:-000}" "${3:-0}" "$4" "$5" >> "$QUALITY_NOTES" 2>/dev/null
}

# The batch check gave up and the links are checked again one by one.
quality_again() { [ -z "$QUALITY_NOTES" ] || : > "$QUALITY_NOTES"; QUALITY_FAILS=""; }

# One look at the internet for a whole operation.
quality_wan() {
    [ -n "$WAN_SEEN" ] || quality_look 60
    [ -n "$WAN_SEEN" ] || { if wan_reachable; then WAN_SEEN=up; else WAN_SEEN=down; fi; }
}

# The same question as wan_reachable, but where ping is blocked its silence takes seconds: after
# one without an answer the check addresses are asked past the proxy at the same time. The
# first answer counts; WAN_SEEN stays empty when there was none in time.
quality_look() { # <seconds>
    WAN_SEEN=""; wan_pipe="$QUALITY_DIR/wan.$$"
    rm -f "$wan_pipe"; mkfifo "$wan_pipe" 2>/dev/null || return 0
    {
        ( if wan_reachable; then echo up; else echo down; fi >&3 ) 2>/dev/null &
        WAN_PID=$!
        if ! read -r -t 1 WAN_SEEN <&3 && [ "$1" -gt 1 ]; then
            ( WAN_PING_HOSTS=""; wan_reachable && echo up >&3 ) 2>/dev/null &
            WAN_PID="$WAN_PID $!"
            read -r -t $(($1 - 1)) WAN_SEEN <&3
        fi
        # shellcheck disable=SC2086
        { kill $WAN_PID; wait $WAN_PID; } 2>/dev/null
    } 3<> "$wan_pipe"
    WAN_PID=""; rm -f "$wan_pipe"
}

quality_end() { # [prune]: the list has been read, forget links that are not in it
    [ -n "$QUALITY_NOTES" ] || return 0
    quality_file="$QUALITY_NOTES"; QUALITY_NOTES=""
    [ -z "$QUALITY_FAILS" ] || quality_wan
    if [ -s "$quality_file" ] || [ -n "${1:-}" ]; then
        quality_why="$(quality record "$QUALITY_SOURCE" "${WAN_SEEN:-unknown}" "${1:-}" < "$quality_file")" \
            || log_msg "история проверок не записана: ${quality_why:-ошибка}"
    fi
    rm -f "$quality_file"
}

quality_applied() { # <reason>: the link in APPLY_HASH got the traffic
    quality_on || return 0
    quality applied "$APPLY_HASH" "$1" >/dev/null || log_msg "история проверок: смена сервера не записана"
}

# The order of candidates. Without a usable history it is the one of the "ordered" mode.
quality_order() { # <candidates> <ordered>
    reorder_ordered "$1" > "$2.base"
    quality_leave="$(read_last_success_hash)"
    if quality_rated="$(quality_order_run "$2" "$quality_leave" 2>&1)" && [ -s "$2" ]; then
        log_msg "режим stable: ссылок с оценкой $quality_rated, остальные по порядку"
    else
        log_msg "режим stable: история проверок недоступна, выбор по порядку"
        awk -F '\t' '!seen[$1]++' "$2.base" > "$2"
    fi
    rm -f "$2.base"
}

quality_order_run() { "$QUALITY" order "$2" < "$1.base" > "$1"; }

# Whether the working configuration was made from this link: it is turned into a configuration
# again and compared. 0: yes, 2: the same connection under another name, 1: no, 3: there was
# no way to find out, as with a full RAM disk.
quality_is_link() { # <hash>
    working_link="$(dpi_find_link "$1")" || return 3
    [ -n "$working_link" ] || return 1
    working_dir="$(mktemp -d /tmp/tproxy-manager-working.XXXXXX)" || return 3
    working_rc=3
    if ( umask 077; printf '%s\n' "$working_link" > "$working_dir/link" ) 2>/dev/null; then
        working_rc=1
        case "$PROXY_ENGINE" in
            xray)
                XRAY_VERSION="${XRAY_VERSION:=$(xray version 2>/dev/null | head -n 1)}" "$VLESS2JSON" -r "$working_dir/link" \
                    -t "$(outbound_template_for_link "$working_link")" > "$working_dir/config" 2>/dev/null
                case "$(lua_dpi same "$working_dir/config" "$OUTBOUND_FILE")" in
                    name) working_rc=0 ;;
                    same) working_rc=2 ;;
                esac
                ;;
            mihomo)
                "$PROXY2MIHOMO" -r "$working_dir/link" --provider --vless-template "$MIHOMO_VLESS_OUTBOUND_TEMPLATE_FILE" \
                    --hy2-template "$MIHOMO_HY2_OUTBOUND_TEMPLATE_FILE" > "$working_dir/config" 2>/dev/null \
                    && cmp -s "$working_dir/config" "${MIHOMO_MANAGED_FILE:-$MIHOMO_PROVIDER_FILE}" && working_rc=0
                ;;
            singbox)
                "$PROXY2SINGBOX" -r "$working_dir/link" --outbounds --vless-template "$SINGBOX_VLESS_OUTBOUND_TEMPLATE_FILE" \
                    --hy2-template "$SINGBOX_HY2_OUTBOUND_TEMPLATE_FILE" > "$working_dir/outbounds" 2>/dev/null \
                    && { printf '{\n  "outbounds": '; cat "$working_dir/outbounds"; printf '\n}\n'; } > "$working_dir/config" \
                    && cmp -s "$working_dir/config" "${SINGBOX_MANAGED_FILE:-$SINGBOX_OUTBOUNDS_FILE}" && working_rc=0
                ;;
        esac
    fi
    # A "no" counts only when there was room for the whole configuration.
    [ "$working_rc" -ne 1 ] || dd if=/dev/zero of="$working_dir/room" bs=65536 count=1 2>/dev/null || working_rc=3
    rm -rf "${working_dir:?}"
    return "$working_rc"
}

# Which link of the list the working configuration was made from. The last applied one is
# the first guess, but it is kept in memory and gone after a reboot, and the file may have
# been changed since. Then every link to the same server and account is tried. Nothing is
# said and the code is 1 when none or several of them fit, 3 when there was no way to find out.
quality_working_link() { # <hash of the last applied link>
    guess_rc=1
    case "$1" in
        ''|*[!0-9a-f]*) ;;
        *) guess_rc=0; quality_is_link "$1" || guess_rc=$? ;;
    esac
    case "$guess_rc" in 0) printf '%s\n' "$1"; return 0 ;; 3) return 3 ;; esac
    candidates="$("$QUALITY" candidates 2>/dev/null)" || return 3
    named=""; alike=""
    for candidate in $candidates; do
        candidate_rc=0; quality_is_link "$candidate" || candidate_rc=$?
        case "$candidate_rc" in 0) named="$named $candidate" ;; 2) alike="$alike $candidate" ;; 3) return 3 ;; esac
    done
    # shellcheck disable=SC2086
    set -- "$1" $named
    [ $# -ne 2 ] || { printf '%s\n' "$2"; return 0; }
    [ $# -eq 1 ] || return 1
    # Nothing has the right name: the last applied link, or the only one with this connection.
    [ "$guess_rc" -ne 2 ] || { printf '%s\n' "$1"; return 0; }
    # shellcheck disable=SC2086
    set -- $alike
    [ $# -eq 1 ] || return 1
    printf '%s\n' "$1"
}

#------------------------------------------------------------------------------
# The scheduled check: what it says about the link at work and what follows from it
#------------------------------------------------------------------------------

QUALITY_SWITCH=""; QUALITY_SETTINGS=""; QUALITY_PROBE=""; EXTRA_PID=""; QUALITY_LATE=""; WAN_PID=""
QUALITY_PENDING="$QUALITY_DIR/pending"
EXTRA_LOCK_DIR="$QUALITY_DIR/extra.lock"

quality_watch() { # before a scheduled check; a check by hand is not one
    PROBE_LINE_OUT=""; WAN_SEEN=""; QUALITY_SWITCH=""; QUALITY_SETTINGS=""; QUALITY_PROBE=""; QUALITY_LATE=""
    quality_on && quality_dir_ready || return 0
    PROBE_LINE_OUT="$QUALITY_DIR/line.$$"
    rm -f "$PROBE_LINE_OUT"
    [ ! -f "$QUALITY_PENDING" ] || quality_reconcile
}

quality_tick() { # <ok|failed>
    [ -n "${PROBE_LINE_OUT:-}" ] || return 0
    # A failure is one of the server only while the router has internet.
    [ "$1" = ok ] || quality_wan
    tick_code=""; tick_ms=""; tick_text=""; tick_urls=""
    [ ! -f "$PROBE_LINE_OUT" ] || IFS="$(printf '\t')" read -r tick_code tick_ms tick_text tick_urls _ < "$PROBE_LINE_OUT"
    rm -f "$PROBE_LINE_OUT"; PROBE_LINE_OUT=""
    tick_line="$(printf '%s\t%s\t%s\t%s' "$tick_code" "$tick_ms" "$tick_text" "$tick_urls")"
    tick_blocked=""
    if subscriptions_only_active; then tick_blocked=SUBSCRIPTIONS_ONLY
    elif settings_trial_active; then tick_blocked=TRIAL_ACTIVE
    elif [ "$WAN_SEEN" = down ]; then tick_blocked=WAN_DOWN; tick_line=""
    fi
    tick_room=""
    [ "$1" != ok ] || [ -n "$tick_blocked" ] || ! quality_room || tick_room=probe
    while IFS='=' read -r tick_key tick_value; do
        case "$tick_key" in
            SWITCH) QUALITY_SWITCH="$tick_value" ;;
            FROM) QUALITY_FROM="$tick_value" ;;
            REASON) QUALITY_REASON="$tick_value" ;;
            SETTINGS) QUALITY_SETTINGS="$tick_value" ;;
            PROBE) QUALITY_PROBE="$tick_value" ;;
            BAD) log_msg "внимание: неверные настройки режима stable ($tick_value), зависящие от них функции выключены" ;;
        esac
    done <<EOF
$(quality tick "$tick_line" "$tick_blocked" "$tick_room")
EOF
}

# The pause between two checks. After a failure that is not yet the threshold the router looks
# for the internet meanwhile, so the threshold does not come later for it. No answer by the end
# of the pause, and the failure is left out; so it is when a link was applied meanwhile, which
# starts the count of failures anew.
quality_pause() { # <seconds>
    pause_left="$1"
    if [ -n "$QUALITY_LATE" ] && [ -n "${PROBE_LINE_OUT:-}" ]; then
        read -r pause_from _ < /proc/uptime
        quality_look "$1"
        read -r pause_now _ < /proc/uptime
        pause_left=$((pause_left - ${pause_now%%.*} + ${pause_from%%.*}))
        if [ -n "$WAN_SEEN" ] && [ ! -d "$LOCK_DIR" ] && [ "$(read_failcount)" = "$QUALITY_LATE" ]; then quality_tick failed
        else rm -f "$PROBE_LINE_OUT"; fi
    fi
    QUALITY_LATE=""
    [ "$pause_left" -le 0 ] || sleep "$pause_left"
}

# Asked after the candidate has been checked, right before the change: everything the
# decision was based on may have changed meanwhile.
quality_guard() { # <candidate>
    if subscriptions_only_active || settings_trial_active; then return 1; fi
    if [ "$QUALITY_REASON" = SEVERE_LATENCY ] && [ "${request_ms:-0}" -gt $((${tick_ms:-0} / 2)) ]; then
        log_msg "режим stable: ссылка $1 сейчас отвечает не вдвое быстрее текущей, смена отменена"
        return 1
    fi
    guard_why="$(quality verify "$QUALITY_FROM" "$1" "$QUALITY_REASON" "$QUALITY_SETTINGS")" && return 0
    log_msg "режим stable: смена на $1 отменена, условия изменились (${guard_why:-ошибка})"
    return 1
}

# Asked right after the change, while the old file is still there.
quality_confirm() { # <link>
    quality verify "$1" >/dev/null && return 0
    log_msg "режим stable: после смены рабочая ссылка не $1"
    return 1
}

# Leaves a server that still works for a better one, or goes back to the preferred one.
# Only without a restart of the engine and only with a way back.
quality_act() {
    [ -n "$QUALITY_SWITCH" ] || return 0
    act_to="$QUALITY_SWITCH"; QUALITY_SWITCH=""
    act_link="$(dpi_find_link "$act_to")"
    [ -n "$act_link" ] || return 0
    log_msg "режим stable: смена сервера $QUALITY_FROM на $act_to, причина $QUALITY_REASON"
    ( umask 077; printf '%s %s %s %s\n' "$$" "$PROXY_ENGINE" "$QUALITY_FROM" "$act_to" > "$QUALITY_PENDING" ) || return 0
    # The working server has just answered: the internet is there.
    WAN_SEEN=up
    quality_begin k
    HOT_ONLY=1; HOT_RESULT=""; APPLY_GUARD=quality_guard; APPLY_CONFIRM=quality_confirm; APPLY_FULL_ONLY=1
    apply_link_runtime "$act_to" "$act_link"; act_rc=$?
    HOT_ONLY=""; APPLY_GUARD=""; APPLY_CONFIRM=""; APPLY_FULL_ONLY=0
    cleanup_test_instance
    quality_end
    rm -f "$QUALITY_PENDING"
    case "$act_rc" in
        0)
            set_last_result "${HOT_CODE:--}" ROTATED
            quality_applied "$QUALITY_REASON"
            log_msg "режим stable: сервер сменён на $act_to"
            return 0
            ;;
        # Not the time any more: the next check decides anew, without a pause.
        5) quality failed "$act_to" SWITCH_CANCELLED >/dev/null; return 0 ;;
    esac
    HOT_RESULT="${HOT_RESULT:-CANDIDATE_FAILED}"
    [ "$HOT_RESULT" != RECOVERY_FAILED ] || set_last_result "000" RECOVERY_FAILED
    quality failed "$act_to" "$HOT_RESULT" >/dev/null
    log_msg "режим stable: смена на $act_to не удалась ($HOT_RESULT), следующая попытка после удержания"
    return 0
}

# The Watchdog was killed between the change in the engine and its confirmation: makes the
# engine and its file agree again. After a reboot they do, and this record is gone too.
quality_reconcile() {
    pending_pid=""; pending_engine=""; pending_from=""; pending_to=""
    read -r pending_pid pending_engine pending_from pending_to < "$QUALITY_PENDING"
    validate_number "$pending_pid" && [ "$pending_pid" != "$$" ] && kill -0 "$pending_pid" 2>/dev/null && return 0
    rm -f "$QUALITY_PENDING"
    [ "$pending_engine" = "$PROXY_ENGINE" ] || return 0
    log_msg "режим stable: прошлая смена сервера была прервана, рабочее ядро сверяется с конфигом"
    case "$PROXY_ENGINE" in
        singbox)
            rm -f "$SINGBOX_MANAGED_FILE.hot.$pending_pid" "$SINGBOX_MANAGED_FILE.hot-tmp"
            "$HOT_SWITCH" singbox-ensure "$SINGBOX_MANAGED_FILE" >>"$LOG_FILE" 2>&1 || restart_engine_service
            ;;
        mihomo) rm -f "$MIHOMO_MANAGED_FILE.hot.$pending_pid" "$MIHOMO_MANAGED_FILE.hot-tmp" "$MIHOMO_MANAGED_FILE.tmp.$pending_pid" ;;
        *)
            rm -f "$OUTBOUND_FILE.hot.$pending_pid" "$OUTBOUND_FILE.hot-tmp" "$OUTBOUND_FILE.tmp.$pending_pid" "$OUTBOUND_FILE.api.$pending_pid"
            # The file is written last: with the new server in it both sides have it.
            if ! quality verify "$pending_to" >/dev/null; then
                pending_link="$(dpi_find_link "$pending_from")"
                if [ -z "$pending_link" ] || ! apply_link_runtime "$pending_from" "$pending_link"; then restart_engine_service; fi
                cleanup_test_instance
            fi
            ;;
    esac
    quality failed "$pending_to" SWITCH_INTERRUPTED >/dev/null
}

#------------------------------------------------------------------------------
# Extra checks of the reserve
#------------------------------------------------------------------------------

lock_dir_held() { # <lock directory>
    [ -f "$1/pid" ] && kill -0 "$(cat "$1/pid" 2>/dev/null)" 2>/dev/null
}

# A slot is skipped, not put off, when the router has something else to do.
quality_room() {
    [ "${QUALITY_ADAPTIVE:-0}" = 1 ] || return 1
    if lock_dir_held "$SCAN_LOCK_DIR" || lock_dir_held "$EXTRA_LOCK_DIR" || [ -d "$DPI_BASE_LOCK" ]; then return 1; fi
    room_cpus="$(grep -c '^processor' /proc/cpuinfo 2>/dev/null)"; [ "${room_cpus:-0}" -gt 0 ] || room_cpus=1
    read -r room_load _ < /proc/loadavg
    [ "${room_load%%.*}" -lt $((room_cpus * 2)) ] || return 1
    room_free="$(sed -n 's/^MemAvailable: *\([0-9]*\) kB$/\1/p' /proc/meminfo)"
    [ "${room_free:-999999}" -ge 40960 ]
}
DPI_BASE_LOCK="${TPM_DPI_BASE:-/tmp/tproxy-manager-dpi}/lock"

quality_extra() {
    [ -n "$QUALITY_PROBE" ] || return 0
    /usr/bin/tproxy-manager-watchdog.sh quality-probe "$QUALITY_PROBE" >/dev/null 2>&1 &
    EXTRA_PID="$!"; QUALITY_PROBE=""
}

# A port outside of those of the other checks: they may start at any moment.
quality_port() {
    port_low="$BATCH_CHECK_PORT_START"; port_high=$((BATCH_CHECK_PORT_START + BATCH_CHECK_BATCH_SIZE - 1))
    [ "$TEST_PORT" -ge "$port_low" ] || port_low="$TEST_PORT"
    [ "$TEST_PORT" -le "$port_high" ] || port_high="$TEST_PORT"
    for port_try in $((port_high + 1)) $((port_high + 2)) $((port_low - 1)) $((port_low - 2)); do
        [ "$port_try" -gt 1024 ] && [ "$port_try" -le 65535 ] || continue
        if ! ( PROXY_URL="socks5h://127.0.0.1:$port_try"; local_proxy_listening ); then printf '%s\n' "$port_try"; return 0; fi
    done
    return 1
}

run_quality_probe() { # <hash>
    quality_on && quality_dir_ready || return 0
    case "$1" in ''|*[!0-9a-f]*) return 1 ;; esac
    extra_link="$(dpi_find_link "$1")"
    [ -n "$extra_link" ] || return 1
    acquire_lock_dir "$EXTRA_LOCK_DIR" "" || return 0
    trap 'cleanup_test_instance; release_lock_dir "$EXTRA_LOCK_DIR"; rm -f "$QUALITY_NOTES"; exit 0' INT TERM
    if TEST_PORT="$(quality_port)"; then
        # Nothing but the check: the country does not change from one to the next.
        COUNTRY_CHECK=0
        quality_begin a
        probe_link_runtime "$1" "$extra_link"
        cleanup_test_instance
        quality_end
    fi
    release_lock_dir "$EXTRA_LOCK_DIR"
}

# The service stops: nothing of it stays behind.
quality_stop() {
    # shellcheck disable=SC2086
    [ -z "$WAN_PID" ] || { kill $WAN_PID 2>/dev/null; rm -f "$QUALITY_DIR/wan.$$" "$PROBE_LINE_OUT"; }
    [ -n "$EXTRA_PID" ] || return 0
    kill -TERM "$EXTRA_PID" 2>/dev/null && wait "$EXTRA_PID" 2>/dev/null
    EXTRA_PID=""
}

# New lines of "status"; the other modes do not pay for them.
quality_summary() {
    if quality_on; then quality summary
    else printf 'QUALITY_STATE=off\nQUALITY_SCORE=\nQUALITY_SAMPLES=0\nQUALITY_REASON=\nQUALITY_HOLD_LEFT=0\nPREFERRED_AVAILABLE=\n'; fi
}

# The mode was switched off: its memory is given back.
quality_forget() {
    quality_on || [ ! -d "$QUALITY_DIR" ] || [ -L "$QUALITY_DIR" ] || rm -rf "${QUALITY_DIR:?}"
}
