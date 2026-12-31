# shellcheck shell=sh

# "Subscriptions only" mode: subscriptions and background link checks keep their
# schedule, but the active connection is neither probed nor switched.
#
# Read from UCI on every call, not once in load_config: LuCI restarts the service
# after a save, but a plain `uci commit` does not, and a check already in progress
# must see the option before it rotates.
subscriptions_only_active() {
    [ "$(uci_get watchdog_subscriptions_only)" = "1" ]
}

check_current_proxy() {
    log_msg "проверка: proxy=$PROXY_URL url=$CHECK_URL"
    code="$(probe_proxy_url "$PROXY_URL")"

    if probe_code_ok "$code"; then
        old_failcount="$(read_failcount)"
        if [ "$old_failcount" -ne 0 ]; then
            log_msg "проверка успешна, код=200, сброс счётчика ошибок $old_failcount -> 0"
        fi
        set_last_result "$code" "OK"
        reset_failcount
        quality_tick ok
        return 0
    fi

    failcount="$(read_failcount)"
    failcount=$((failcount + 1))
    set_failcount "$failcount"
    set_last_result "$code" "FAIL"
    log_msg "ошибка проверки, код=$code, счётчик=$failcount/$FAIL_THRESHOLD, url=$CHECK_URL"
    # Below the threshold the history has the whole pause to find out whose failure it was.
    if [ "$failcount" -ge "$FAIL_THRESHOLD" ]; then quality_tick failed; else QUALITY_LATE="$failcount"; fi

    if [ "$failcount" -ge "$FAIL_THRESHOLD" ]; then
        # Reached by a manual "Check now", or when the mode was enabled while this
        # very check was running.
        if subscriptions_only_active; then
            log_msg "достигнут порог ошибок, смена outbound отключена режимом «только обновление подписок»"
            return 1
        fi
        if settings_trial_active; then
            log_msg "настройки TPROXY на пробе, ротация отложена до её завершения"
            return 1
        fi
        # Без интернета на самом роутере ни одна ссылка не пройдёт проверку:
        # перебор только пометил бы весь список мёртвым.
        if [ "${WAN_SEEN:-}" = down ] || { [ "${WAN_SEEN:-}" != up ] && ! wan_reachable; }; then
            set_last_result "$code" "WAN_DOWN"
            log_msg "нет доступа в интернет с роутера, ротация отложена"
            return 1
        fi
        backoff_left="$(rotate_backoff_left)"
        if [ "$backoff_left" -gt 0 ]; then
            log_msg "ротация отложена ещё на ${backoff_left}s после неудачного перебора"
            return 1
        fi
        log_msg "достигнут порог ошибок, выполняется смена outbound"
        # The server is dead: its connections must not be left hanging.
        HOT_SWITCH_DROP=drop
        WAN_SEEN=up
        quality_begin k
        rotate_candidates; rotate_rc=$?
        quality_end
        HOT_SWITCH_DROP=""
        if [ "$rotate_rc" -eq 0 ]; then
            set_last_result "$code" "$ROTATE_RESULT"
            reset_failcount
            quality_applied "$ROTATE_RESULT"
            return 0
        fi
        set_last_result "$code" "ROTATE_FAILED"
        note_rotate_failure
        return 1
    fi

    return 1
}

run_once() { # [scheduled]
    with_lock_begin || return 1
    PROBE_LINE_OUT=""; WAN_SEEN=""
    [ "${1:-}" != scheduled ] || quality_watch
    check_current_proxy
    rc=$?
    quality_act
    with_lock_end
    quality_extra
    return $rc
}

test_rotate() {
    with_lock_begin || return 1
    if settings_trial_active; then
        log_msg "ошибка: настройки TPROXY на пробе, сначала подтвердите или отмените их"
        with_lock_end
        return 1
    fi
    log_msg "принудительная ротация, режим выбора $SELECTION_MODE"
    quality_begin k
    ROTATE_FORCED=1
    rotate_candidates
    rc=$?
    ROTATE_FORCED=""
    # A link that works is an answer of the internet too.
    if [ $rc -eq 0 ]; then
        WAN_SEEN=up
        quality_end
        set_last_result "-" "ROTATED"
        reset_failcount
        quality_applied FORCED
    else
        # The page may have stopped waiting: this is where the result is seen.
        set_last_result "-" "ROTATE_FAILED"
    fi
    with_lock_end
    # Whose failure it was is found out without the lock: that may take a while.
    quality_end
    return $rc
}

run_test_link() {
    hash="$1"
    entry="$(find_link_by_hash "$hash")"
    if [ -z "$entry" ]; then
        log_msg "ошибка: ссылка $hash не найдена"
        return 1
    fi
    link="$(printf '%s\n' "$entry" | awk -F '\t' '{print $2}')"

    with_lock_begin || return 1
    quality_begin t
    probe_link_runtime "$hash" "$link"
    rc=$?
    with_lock_end
    quality_end
    return $rc
}

# if-active: applies the link again, and only while it has the traffic. 75: try later.
run_apply_link() { # <link hash> [if-active]
    hash="$1"
    entry="$(find_link_by_hash "$hash")"
    if [ -z "$entry" ]; then
        log_msg "ошибка: ссылка $hash не найдена"
        return 1
    fi
    link="$(printf '%s\n' "$entry" | awk -F '\t' '{print $2}')"

    if [ "${2:-}" = if-active ]; then
        with_lock_begin || return 75
        APPLY_ONLY_ACTIVE=1
        if ! still_active "$hash"; then with_lock_end; return 0; fi
    else
        with_lock_begin || return 1
    fi
    if settings_trial_active; then
        log_msg "ошибка: настройки TPROXY на пробе, сначала подтвердите или отмените их"
        with_lock_end
        [ "${APPLY_ONLY_ACTIVE:-0}" = 1 ] && return 75
        return 1
    fi
    quality_begin k
    apply_link_runtime "$hash" "$link"
    rc=$?
    if [ $rc -eq 0 ]; then
        WAN_SEEN=up
        quality_end
        quality_applied MANUAL
        # The link the user picked sets the country rotations come back to.
        if [ "${APPLY_ONLY_ACTIVE:-0}" != 1 ]; then
            home_country="$(country_of "$hash")"
            set_country home "${home_country:--}"
        fi
        # Ссылка прошла тест отдельно; здесь проверяется уже рабочее ядро.
        live_code="$(probe_proxy_url "$PROXY_URL")"
        if probe_code_ok "$live_code"; then
            set_last_result "$live_code" "APPLIED"
        else
            set_last_result "$live_code" "APPLIED_UNVERIFIED"
            log_msg "внимание: ссылка применена, но рабочий прокси $PROXY_URL не ответил на проверку, код=$live_code"
        fi
        reset_failcount
    fi
    with_lock_end
    quality_end
    return $rc
}

run_check_all() {
    with_scan_lock_begin || return 1
    # Shown while the list is being read; the counters follow.
    scan_progress_start 0
    tmp_file="$(mktemp /tmp/tproxy-manager-watchdog-all.XXXXXX 2>/dev/null || printf '')"
    if [ -z "$tmp_file" ]; then
        scan_progress_end
        with_scan_lock_end
        log_msg "ошибка: не удалось создать временный список ссылок"
        return 1
    fi

    quality_begin c
    build_links_index > "$tmp_file"
    links_total="$(wc -l < "$tmp_file")"
    scan_progress_start $((links_total))
    if probe_links_batch_runtime "$tmp_file"; then
        alive="$BATCH_ALIVE"
        total="$BATCH_TOTAL"
        rm -f "$tmp_file"
        quality_end prune
        set_last_link_scan "OK" "$alive" "$total"
        scan_progress_end
        log_msg "проверка всех ссылок завершена: рабочих $alive из $total, пакетная"
        with_scan_lock_end
        return 0
    fi

    if [ "$BATCH_CHECK_ENABLED" = "1" ] && [ "$BATCH_CHECK_FALLBACK" = "1" ]; then
        log_msg "пакетная проверка недоступна, ссылки проверяются по одной"
    elif [ "$BATCH_CHECK_ENABLED" = "1" ]; then
        rm -f "$tmp_file"
        quality_end
        set_last_link_scan "BATCH_FAILED" "0" "0"
        scan_progress_end
        log_msg "пакетная проверка завершилась ошибкой, проверка по одной выключена"
        with_scan_lock_end
        return 1
    fi

    original_test_port="$TEST_PORT"
    TEST_PORT="$BATCH_CHECK_PORT_START"
    total=0
    alive=0
    # A failed batch run may have counted some links already.
    quality_again
    scan_progress_start $((links_total))
    while IFS="$(printf '\t')" read -r hash link comment lineno; do
        [ -n "$hash" ] || continue
        total=$((total + 1))
        LINK_UNSUPPORTED=""
        scan_progress_now 1
        if probe_link_runtime "$hash" "$link"; then
            alive=$((alive + 1))
            link_result=ok
        elif [ -n "$LINK_UNSUPPORTED" ]; then
            link_result=unsupported
        else
            link_result=failed
        fi
        SCAN_NOW=0
        scan_progress_note "$link_result"
        cleanup_test_instance
    done < "$tmp_file"
    TEST_PORT="$original_test_port"
    rm -f "$tmp_file"
    quality_end prune
    set_last_link_scan "OK" "$alive" "$total"
    scan_progress_end
    log_msg "проверка всех ссылок завершена: рабочих $alive из $total, по одной ссылке"
    with_scan_lock_end
    return 0
}

maybe_run_background_check() {
    [ "$BACKGROUND_CHECK_ENABLED" = "1" ] || return 1
    state_snapshot
    now="$(now_ts)"
    last="$OVERALL_LAST_LINK_SCAN_TS"
    validate_number "$last" || last=0
    if [ "$last" -gt 0 ] && [ $((now - last)) -lt "$BACKGROUND_CHECK_INTERVAL" ]; then
        return 1
    fi
    log_msg "запуск фоновой проверки ссылок по таймеру"
    /usr/bin/tproxy-manager-watchdog.sh check-all >/dev/null 2>&1 &
}

maybe_run_subscription_fetch() {
    [ -x /usr/bin/tproxy-manager-subscriptions.lua ] || return 1
    out="$(/usr/bin/tproxy-manager-subscriptions.lua fetch-due 2>&1)"
    rc=$?
    if [ -n "$out" ]; then
        log_msg "$out"
    fi
    return $rc
}

show_status() {
    state_snapshot
    # Asked from procd directly: the init script takes ten times longer to say it.
    if ubus call service list '{"name":"tproxy-manager-watchdog"}' 2>/dev/null \
        | jsonfilter -e '@["tproxy-manager-watchdog"].instances[*].running' 2>/dev/null | grep -q true; then
        running="yes"
    else
        running="no"
    fi
    subscriptions_only=0
    if subscriptions_only_active; then subscriptions_only=1; fi
    cat <<EOF
RUNNING=$running
PROXY_ENGINE=$PROXY_ENGINE
CHECK_URL=$CHECK_URL
PROXY_URL=$PROXY_URL
PROBE_ENGINE=$PROBE_ENGINE
PROBE_KIND=$PROBE_KIND
PROBE_PROTOCOLS=$PROBE_PROTOCOLS
PROBE_BATCH=$PROBE_BATCH
INTERVAL=$INTERVAL
FAIL_THRESHOLD=$FAIL_THRESHOLD
CONNECT_TIMEOUT=$CONNECT_TIMEOUT
MAX_TIME=$MAX_TIME
LINKS_FILE=$LINKS_FILE
TEMPLATE_FILE=$TEMPLATE_FILE
TEST_TEMPLATE_FILE=$TEST_TEMPLATE_FILE
BATCH_TEST_TEMPLATE_FILE=$BATCH_TEST_TEMPLATE_FILE
XRAY_HY2_TEMPLATE_FILE=$XRAY_HY2_TEMPLATE_FILE
XRAY_HY2_TEST_TEMPLATE_FILE=$XRAY_HY2_TEST_TEMPLATE_FILE
XRAY_HY2_BATCH_TEST_TEMPLATE_FILE=$XRAY_HY2_BATCH_TEST_TEMPLATE_FILE
MIHOMO_VLESS_OUTBOUND_TEMPLATE_FILE=$MIHOMO_VLESS_OUTBOUND_TEMPLATE_FILE
MIHOMO_HY2_OUTBOUND_TEMPLATE_FILE=$MIHOMO_HY2_OUTBOUND_TEMPLATE_FILE
SINGBOX_VLESS_OUTBOUND_TEMPLATE_FILE=$SINGBOX_VLESS_OUTBOUND_TEMPLATE_FILE
SINGBOX_HY2_OUTBOUND_TEMPLATE_FILE=$SINGBOX_HY2_OUTBOUND_TEMPLATE_FILE
MIHOMO_TEST_TEMPLATE_FILE=$MIHOMO_TEST_TEMPLATE_FILE
MIHOMO_BATCH_TEST_TEMPLATE_FILE=$MIHOMO_BATCH_TEST_TEMPLATE_FILE
SINGBOX_TEST_TEMPLATE_FILE=$SINGBOX_TEST_TEMPLATE_FILE
SINGBOX_BATCH_TEST_TEMPLATE_FILE=$SINGBOX_BATCH_TEST_TEMPLATE_FILE
OUTBOUND_FILE=$OUTBOUND_FILE
VLESS2JSON=$VLESS2JSON
PROXY2MIHOMO=$PROXY2MIHOMO
PROXY2SINGBOX=$PROXY2SINGBOX
SERVICE_PATH=$SERVICE_PATH
RESTART_CMD=$RESTART_CMD
TEST_COMMAND=$TEST_COMMAND
TPROXY_PORT=$TPROXY_PORT
MIHOMO_CONFIG_FILE=$MIHOMO_CONFIG_FILE
MIHOMO_PROVIDER_FILE=$MIHOMO_PROVIDER_FILE
MIHOMO_CONFIG_DIR=$MIHOMO_CONFIG_DIR
SINGBOX_CONFIG_FILE=$SINGBOX_CONFIG_FILE
SINGBOX_OUTBOUNDS_FILE=$SINGBOX_OUTBOUNDS_FILE
SINGBOX_CONFIG_DIR=$SINGBOX_CONFIG_DIR
SELECTION_MODE=$SELECTION_MODE
EXCLUDE_DEAD=$EXCLUDE_DEAD
PREFER_COUNTRY=${PREFER_COUNTRY:-0}
HOME_COUNTRY=$(country_of home)
DEAD_COOLDOWN_HOURS=$COOLDOWN_HOURS
DEAD_COOLDOWN_MINUTES=$COOLDOWN_MINUTES
TEST_PORT=$TEST_PORT
BACKGROUND_CHECK_ENABLED=$BACKGROUND_CHECK_ENABLED
BACKGROUND_CHECK_INTERVAL=$BACKGROUND_CHECK_INTERVAL
BATCH_CHECK_ENABLED=$BATCH_CHECK_ENABLED
BATCH_CHECK_PORT_START=$BATCH_CHECK_PORT_START
BATCH_CHECK_BATCH_SIZE=$BATCH_CHECK_BATCH_SIZE
BATCH_CHECK_CONCURRENCY=$BATCH_CHECK_CONCURRENCY
BATCH_CHECK_FALLBACK=$BATCH_CHECK_FALLBACK
SUBSCRIPTIONS_ONLY=$subscriptions_only
FAILCOUNT=$OVERALL_FAILCOUNT
ROTATE_FAILS=$OVERALL_ROTATE_FAILS
NEXT_ROTATE_TS=$OVERALL_NEXT_ROTATE_TS
LAST_HTTP_CODE=$OVERALL_LAST_HTTP_CODE
LAST_STATUS=$OVERALL_LAST_STATUS
LAST_TS=$OVERALL_LAST_TS
LAST_TS_HUMAN=$OVERALL_LAST_HUMAN
LAST_SUCCESS_HASH=$OVERALL_LAST_SUCCESS_HASH
LAST_APPLIED_HASH=$OVERALL_LAST_APPLIED_HASH
LAST_LINK_SCAN_TS=$OVERALL_LAST_LINK_SCAN_TS
LAST_LINK_SCAN_HUMAN=$OVERALL_LAST_LINK_SCAN_HUMAN
LAST_LINK_SCAN_STATUS=$OVERALL_LAST_LINK_SCAN_STATUS
LAST_LINK_SCAN_ALIVE=$OVERALL_LAST_LINK_SCAN_ALIVE
LAST_LINK_SCAN_TOTAL=$OVERALL_LAST_LINK_SCAN_TOTAL
STATE_FILE=$STATE_FILE
LINK_STATE_DIR=$LINK_STATE_DIR
LOG_FILE=$LOG_FILE
LOG_TAG=$LOG_TAG
EOF
    quality_summary
}

# The per-tick check of the active connection, or its absence in the
# subscriptions-only mode.
run_scheduled_check() {
    if ! subscriptions_only_active; then
        if [ "${SUBSCRIPTIONS_ONLY_LOGGED:-0}" = "1" ]; then
            log_msg "режим «только обновление подписок» выключен, проверка текущего подключения возобновлена"
            SUBSCRIPTIONS_ONLY_LOGGED=0
        fi
        run_once scheduled
        return $?
    fi

    if [ "${SUBSCRIPTIONS_ONLY_LOGGED:-0}" != "1" ]; then
        log_msg "режим «только обновление подписок»: текущее подключение не проверяется и не переключается"
        SUBSCRIPTIONS_ONLY_LOGGED=1
    fi
    # Failures counted before the mode was enabled must not trigger a rotation on
    # the first failed check after it is disabled.
    if [ "$(read_failcount)" -ne 0 ] && with_lock_begin; then
        reset_failcount
        with_lock_end
    fi
    return 0
}

loop_run() {
    log_msg "watchdog запущен, интервал=${INTERVAL}s, фоновая проверка ссылок=${BACKGROUND_CHECK_ENABLED}, таймер=${BACKGROUND_CHECK_INTERVAL}s"
    trap 'quality_stop; release_lock; exit 0' INT TERM
    quality_forget
    reserve_ports
    while true; do
        run_scheduled_check
        maybe_run_background_check >/dev/null 2>&1 || true
        maybe_run_subscription_fetch >/dev/null 2>&1 || true
        quality_pause "$INTERVAL"
    done
}
