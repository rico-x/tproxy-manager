# shellcheck shell=sh

# 204 is what connectivity-check endpoints answer with.
probe_code_ok() {
    [ "$1" = "200" ] || [ "$1" = "204" ]
}

# True when the router itself has internet access. The direct path is not
# intercepted (rules match LAN interfaces only). Any answer counts, from any
# target: a blocked check site must not look like a dead WAN.
wan_reachable() {
    for wan_host in $WAN_PING_HOSTS; do
        ping -c 1 -W 2 "$wan_host" >/dev/null 2>&1 && return 0
    done
    for wan_url in $CHECK_URL; do
        curl -s -o /dev/null --noproxy '*' --connect-timeout 5 --max-time 8 "$wan_url" 2>/dev/null && return 0
    done
    return 1
}
WAN_PING_HOSTS="${WAN_PING_HOSTS:-1.1.1.1 77.88.8.8 8.8.8.8}"

# HTTP code of the working proxy. With several check addresses any answer is a
# working proxy: a broken check site must not start a rotation.
probe_proxy_url() {
    probe_line="$(probe_proxy_url_with_time "$1")"
    # The time of this very request, for the history of the "stable" mode.
    [ -z "${PROBE_LINE_OUT:-}" ] || printf '%s\n' "$probe_line" > "$PROBE_LINE_OUT"
    printf '%s\n' "$probe_line" | {
        IFS="$(printf '\t')" read -r probe_code probe_ms probe_text probe_urls probe_failed
        if [ -n "$probe_urls" ]; then
            note_check_urls "${probe_urls%/*}" "$probe_failed"
            if [ "${probe_urls%/*}" -gt 0 ] && [ -n "$probe_failed" ]; then
                log_msg "ответили не все ресурсы проверки ($probe_urls), нет ответа: $probe_failed" >/dev/null
            fi
        fi
        printf '%s\n' "$probe_code"
    }
}

# CHECK_URL holds one or several addresses separated by spaces.
check_urls_many() {
    # shellcheck disable=SC2086
    set -- $CHECK_URL
    [ "$#" -gt 1 ]
}

# Prints: code, ms, text; with several addresses also "answered/total" and the
# addresses that did not answer.
probe_proxy_url_with_time() {
    if check_urls_many || [ -n "${COUNTRY_OUT:-}" ]; then
        probe_many_urls "$1"
    else
        probe_one_url "$1" "$CHECK_URL"
    fi
}

# Check sites that fail while others answer through the same proxy, one line per
# site: "<url> <misses in a row>". After CHECK_URL_MISSES of them the site gets
# CHECK_URL_SHORT_TIME seconds instead of MAX_TIME, otherwise a broken site would
# hold every link of a scan for the full timeout. One answer clears the record.
CHECK_URL_STATE="${CHECK_URL_STATE:-/tmp/tproxy-manager-watchdog.urls}"
CHECK_URL_MISSES=3
CHECK_URL_SHORT_TIME=5

note_check_urls() { # <answered> <failed addresses>
    # No answers at all says nothing about the sites.
    [ "$1" -gt 0 ] || return 0
    [ -n "$2" ] || [ -s "$CHECK_URL_STATE" ] || return 0
    [ -f "$CHECK_URL_STATE" ] || : > "$CHECK_URL_STATE"
    url_state_tmp="$CHECK_URL_STATE.$$"
    # A check that did not ask for the country says nothing about its site.
    url_keep=""; [ -n "${COUNTRY_OUT:-}" ] || url_keep="${COUNTRY_URL:-}"
    FAILED="$2" KEEP="$url_keep" awk '
        { misses[$1] = $2 }
        END {
            n = split(ENVIRON["FAILED"], f, " ")
            for (i = 1; i <= n; i++) { print f[i], misses[f[i]] + 1; if (f[i] == ENVIRON["KEEP"]) kept = 1 }
            if (!kept && ENVIRON["KEEP"] in misses) print ENVIRON["KEEP"], misses[ENVIRON["KEEP"]]
        }
    ' "$CHECK_URL_STATE" > "$url_state_tmp" && mv "$url_state_tmp" "$CHECK_URL_STATE"
}

# The exit country is asked for together with the check, through the proxy that is
# already running: one more request in the same curl. Its answer never changes the
# result of the check. Callers name the file for the answer in COUNTRY_OUT.
COUNTRY_TIME=5
COUNTRY_SHORT_TIME=2

country_in_check_urls() {
    case " $CHECK_URL " in *" $COUNTRY_URL "*) return 0 ;; esac
    return 1
}

read_country() { # <answer file>; sets COUNTRY, empty when unknown
    COUNTRY=""
    [ -f "$1" ] || return 0
    while read -r trace_line || [ -n "$trace_line" ]; do
        case "$trace_line" in
            loc=XX) ;;
            loc=[A-Z][A-Z]) COUNTRY="${trace_line#loc=}" ;;
        esac
        trace_line=""
    done < "$1"
}

note_link_probe() { # <code> <answered/total> <failed addresses> <country>
    noted_answers="${2%/*}"
    [ -n "$2" ] || { noted_answers=0; probe_code_ok "$1" && noted_answers=1; }
    noted_failed="$3"
    if [ -n "${COUNTRY_OUT:-}" ] && [ -z "$4" ] && ! country_in_check_urls; then
        noted_failed="$3 $COUNTRY_URL"
    fi
    note_check_urls "$noted_answers" "$noted_failed"
}

# Known countries survive a reboot: "<link hash> DE" lines and "home DE", the
# country to stay in. Written only when something changes, this is flash.
COUNTRY_FILE="${COUNTRY_FILE:-/etc/tproxy-manager/watchdog.countries}"

save_countries() { # <file with new lines, "-" removes> [links index to keep]
    country_tmp="$COUNTRY_FILE.$$"
    [ -f "$COUNTRY_FILE" ] || : > "$COUNTRY_FILE" || return 1
    awk -v index_file="${2:-}" -v new="$1" '
        FILENAME == index_file { listed[$1] = 1; next }
        { country[$1] = $2 }
        END {
            for (h in country)
                if (country[h] != "-" && (index_file == "" || h == "home" || h in listed)) print h, country[h]
        }
    ' ${2:+"$2"} "$COUNTRY_FILE" "$1" | sort > "$country_tmp"
    if [ -s "$country_tmp" ] || [ -s "$COUNTRY_FILE" ]; then
        cmp -s "$country_tmp" "$COUNTRY_FILE" || { mv "$country_tmp" "$COUNTRY_FILE"; return; }
    fi
    rm -f "$country_tmp"
}

set_country() { # <link hash|home> <country|->
    [ "$(country_of "$1")" != "$2" ] || return 0
    printf '%s %s\n' "$1" "$2" > "/tmp/tproxy-manager-watchdog-country.$$"
    save_countries "/tmp/tproxy-manager-watchdog-country.$$"
    rm -f "/tmp/tproxy-manager-watchdog-country.$$"
}

country_of() { # <link hash|home>
    [ -f "$COUNTRY_FILE" ] && sed -n "s/^$1 //p" "$COUNTRY_FILE"
}

# The country to stay in is the one of the link applied by hand. Rotations do not
# move it. Without it the link in use now decides.
ensure_home_country() {
    HOME_COUNTRY=""
    [ "${PREFER_COUNTRY:-0}" = "1" ] || return 0
    HOME_COUNTRY="$(country_of home)"
    [ -z "$HOME_COUNTRY" ] || return 0
    state_snapshot
    case "$OVERALL_LAST_APPLIED_HASH" in ""|-) return 0 ;; esac
    HOME_COUNTRY="$(country_of "$OVERALL_LAST_APPLIED_HASH")"
    [ -z "$HOME_COUNTRY" ] || set_country home "$HOME_COUNTRY"
}

probe_many_urls() {
    many_proxy="$1"
    many_short=" "
    if [ -s "$CHECK_URL_STATE" ]; then
        while read -r one_url one_misses; do
            [ "${one_misses:-0}" -lt "$CHECK_URL_MISSES" ] || many_short="$many_short$one_url "
        done < "$CHECK_URL_STATE"
    fi
    set --
    url_no=0
    for one_url in $CHECK_URL; do
        url_no=$((url_no + 1))
        url_connect="$CONNECT_TIMEOUT"; url_max="$MAX_TIME"
        case "$many_short" in
            *" $one_url "*)
                [ "$url_max" -le "$CHECK_URL_SHORT_TIME" ] || url_max="$CHECK_URL_SHORT_TIME"
                [ "$url_connect" -le "$url_max" ] || url_connect="$url_max"
                ;;
        esac
        [ "$url_no" -eq 1 ] || set -- "$@" --next
        url_out=/dev/null
        [ -z "${COUNTRY_OUT:-}" ] || [ "$one_url" != "$COUNTRY_URL" ] || url_out="$COUNTRY_OUT"
        set -- "$@" -sS -g -o "$url_out" -w "$url_no\t%{exitcode}\t%{http_code}\t%{time_total}\n" \
            --proxy "$many_proxy" --connect-timeout "$url_connect" --max-time "$url_max" --url "$one_url"
    done
    if [ -n "${COUNTRY_OUT:-}" ] && ! country_in_check_urls; then
        url_max="$COUNTRY_TIME"
        case "$many_short" in *" $COUNTRY_URL "*) url_max="$COUNTRY_SHORT_TIME" ;; esac
        [ "$url_max" -le "$MAX_TIME" ] || url_max="$MAX_TIME"
        set -- "$@" --next -sS -g -o "$COUNTRY_OUT" --proxy "$many_proxy" \
            --connect-timeout "$url_max" --max-time "$url_max" --url "$COUNTRY_URL"
    fi
    # One curl for all addresses: they run in parallel without a process each.
    curl --parallel "$@" 2>/dev/null | URLS="$CHECK_URL" awk -F '\t' '
        $2 == 0 { code[$1] = $3; time[$1] = $4 }
        END {
            total = split(ENVIRON["URLS"], url, " "); last = "000"
            for (i = 1; i <= total; i++) {
                if (code[i] == "200" || code[i] == "204") {
                    if (!ok++) first = code[i]
                    sum += time[i]
                } else {
                    failed = failed (failed == "" ? "" : " ") url[i]
                    if (code[i] != "") last = code[i]
                }
            }
            if (ok) { ms = int(sum * 1000 / ok + 0.5); text = ms " ms" } else { first = last; ms = 0; text = "timeout" }
            if (total == 1) {
                if (!ok && last != "000") { ms = int(time[1] * 1000 + 0.5); text = ms " ms" }
                printf "%s\t%d\t%s\n", first, ms, text
                exit
            }
            printf "%s\t%d\t%s\t%d/%d\t%s\n", first, ms, text, ok, total, failed
        }'
}

probe_one_url() {
    proxy_url="$1"
    result="$(curl -sS -o /dev/null -w '%{http_code}\t%{time_total}' \
        --proxy "$proxy_url" \
        --connect-timeout "$CONNECT_TIMEOUT" \
        --max-time "$MAX_TIME" \
        "$2" 2>/dev/null)"
    rc=$?
    http_code="$(printf '%s\n' "$result" | awk -F '\t' '{print $1}')"
    time_total="$(printf '%s\n' "$result" | awk -F '\t' '{print $2}')"
    if [ $rc -ne 0 ] || ! validate_number "$http_code"; then
        http_code="000"
        request_ms=0
        request_text="timeout"
    else
        request_ms="$(awk -v t="$time_total" 'BEGIN { if (t ~ /^[0-9]+([.][0-9]+)?$/) printf "%d", (t * 1000) + 0.5; else printf "0" }')"
        validate_number "$request_ms" || request_ms=0
        request_text="${request_ms} ms"
    fi
    printf '%s\t%s\t%s\n' "$http_code" "$request_ms" "$request_text"
}

generate_rendered_config() {
    single_links_file="$1"
    rendered_file="$2"
    source_link="${3:-}"
    render_template="$(outbound_template_for_link "$source_link")"

    if [ ! -x "$VLESS2JSON" ]; then
        log_msg "ошибка: не найден исполняемый скрипт $VLESS2JSON"
        return 1
    fi
    if [ ! -f "$single_links_file" ]; then
        log_msg "ошибка: не найден файл ссылок $single_links_file"
        return 1
    fi
    if [ ! -f "$render_template" ]; then
        log_msg "ошибка: не найден файл шаблона $render_template"
        return 1
    fi

    RENDER_UNSUPPORTED_REASON=""
    converter_err="${rendered_file}.err"
    rc=0
    "$VLESS2JSON" -r "$single_links_file" -t "$render_template" > "$rendered_file" 2>"$converter_err" || rc=$?
    converter_log "$converter_err"
    # 3: Xray cannot run this link. The caller reports it, not a dead server.
    if [ "$rc" -eq 3 ]; then
        RENDER_UNSUPPORTED_REASON="$(sed -n 's/^skipping link: //p' "$converter_err" | head -1)"
        rm -f "$converter_err"
        return 3
    fi
    rm -f "$converter_err"
    if [ "$rc" -eq 0 ]; then
        if grep -q '^[[:space:]]*\[[[:space:]]*$\|^[[:space:]]*\[' "$rendered_file" 2>/dev/null || grep -q '^[[:space:]]*{' "$rendered_file" 2>/dev/null; then
            return 0
        fi
        log_msg "ошибка: конвертер вернул неожидаемый формат шаблона/outbounds"
        return 1
    fi

    log_msg "ошибка: не удалось сгенерировать конфиг через $VLESS2JSON"
    return 1
}

extract_outbounds_array() {
    rendered_file="$1"
    array_file="$2"

    if grep -q '^[[:space:]]*\[' "$rendered_file" 2>/dev/null; then
        cp "$rendered_file" "$array_file"
        return 0
    fi

    if grep -q '^[[:space:]]*{' "$rendered_file" 2>/dev/null; then
        tmp_array="${array_file}.tmp.$$"
        if jsonfilter -i "$rendered_file" -e '@.outbounds' > "$tmp_array" 2>/dev/null && grep -q '^[[:space:]]*\[' "$tmp_array" 2>/dev/null; then
            mv "$tmp_array" "$array_file"
            return 0
        fi
        rm -f "$tmp_array"
    fi

    log_msg "ошибка: в сгенерированном конфиге нет валидного массива outbounds"
    return 1
}

first_outbound_tag() {
    tag="$(jsonfilter -i "$1" -e '@.outbounds[0].tag' 2>/dev/null | sed -n '1p')"
    [ -n "$tag" ] || tag="$(jsonfilter -a -i "$1" -e '@[0].tag' 2>/dev/null | sed -n '1p')"
    [ -n "$tag" ] || tag="$(grep -o '"tag"[[:space:]]*:[[:space:]]*"[^"]*"' "$1" 2>/dev/null | sed -n '1{s/.*:[[:space:]]*"\([^"]*\)"/\1/p}')"
    printf '%s\n' "$tag"
}

# render_wrapped_outbounds: только рендерит в tmp-файл рядом с target_file,
# НЕ подменяет живой файл — вызывающий код решает, промоутить ли его
# (после валидации), см. apply_generated_outbounds().
render_wrapped_outbounds() {
    rendered_file="$1"
    target_file="$2"
    tmp_file="${target_file}.tmp.$$"

    if grep -q '^[[:space:]]*{' "$rendered_file" 2>/dev/null; then
        cp "$rendered_file" "$tmp_file" || {
            rm -f "$tmp_file"
            return 1
        }
    else
        if ! {
            printf '{\n'
            printf '  "outbounds": '
            cat "$rendered_file"
            printf '\n}\n'
        } > "$tmp_file"; then
            rm -f "$tmp_file"
            return 1
        fi
    fi
    printf '%s\n' "$tmp_file"
}

# write_wrapped_outbounds: как раньше — рендерит и сразу промоутит в
# target_file. Оставлена для обратной совместимости (не используется в этом
# файле после добавления pre-flight валидации, см. apply_generated_outbounds).
write_wrapped_outbounds() {
    tmp_file="$(render_wrapped_outbounds "$1" "$2")" || return 1
    mv "$tmp_file" "$2" || { rm -f "$tmp_file"; return 1; }
}

# find_xray_bin: те же пути, что и get_xray_bin() в xray.lua.
find_xray_bin() {
    if command -v xray >/dev/null 2>&1; then
        command -v xray
    elif [ -x "/usr/bin/xray" ]; then
        printf '%s\n' "/usr/bin/xray"
    elif [ -x "/usr/sbin/xray" ]; then
        printf '%s\n' "/usr/sbin/xray"
    fi
}

render_test_config() {
    array_file="$1"
    config_file="$2"
    port="$3"
    source_link="${4:-}"
    test_template="$(test_template_for_link "$source_link")"

    if [ ! -f "$test_template" ]; then
        log_msg "ошибка: не найден тестовый шаблон $test_template"
        return 1
    fi

    first_tag="$(first_outbound_tag "$array_file")"
    [ -n "$first_tag" ] || first_tag="proxy"
    port_esc="$(printf '%s' "$port" | sed 's/[\/&]/\\&/g')"
    tag_esc="$(printf '%s' "$first_tag" | sed 's/[\/&]/\\&/g')"
    : > "$config_file"
    while IFS= read -r line || [ -n "$line" ]; do
        rendered_line="$(printf '%s\n' "$line" | sed \
            -e "s/__TEST_PORT__/$port_esc/g" \
            -e "s/__OUTBOUND_TAG__/$tag_esc/g")"
        case "$rendered_line" in
            *"__OUTBOUNDS__"*)
                prefix="${rendered_line%%__OUTBOUNDS__*}"
                suffix="${rendered_line#*__OUTBOUNDS__}"
                printf '%s' "$prefix" >> "$config_file"
                cat "$array_file" >> "$config_file"
                printf '%s\n' "$suffix" >> "$config_file"
                ;;
            *)
                printf '%s\n' "$rendered_line" >> "$config_file"
                ;;
        esac
    done < "$test_template"
}

# Перезапуск активного ядра после подмены управляемого фрагмента. Одна функция на
# три пути применения: раньше это было переписано в каждом, и вызов из mihomo/
# sing-box ссылался на функцию, которой не существовало.
restart_engine_service() {
    if [ ! -x "$SERVICE_PATH" ]; then
        log_msg "ошибка: сервис не найден или не исполняем: $SERVICE_PATH"
        return 1
    fi
    local_proxy_listening && was_listening=1 || was_listening=0
    ENGINE_STALE=""
    if ! "$SERVICE_PATH" "$RESTART_CMD"; then
        log_msg "ошибка: команда рестарта завершилась неуспешно: $SERVICE_PATH $RESTART_CMD"
        return 1
    fi
    # procd отвечает "успешно", даже если ядро сразу упало. Если до рестарта
    # локальный proxy-порт слушался, он обязан появиться снова; иначе вызывающий
    # код вернёт прежний конфиг. Порт, которого не было и раньше, не проверяем.
    [ "$was_listening" = "1" ] || return 0
    listen_waited=0
    while [ "$listen_waited" -lt "$ENGINE_START_TIMEOUT" ]; do
        sleep 1
        listen_waited=$((listen_waited + 1))
        # Два раза подряд: первый мог застать сокет завершающегося процесса.
        if local_proxy_listening && sleep 1 && local_proxy_listening; then
            return 0
        fi
    done
    log_msg "ошибка: после рестарта ядро не открыло локальный порт за ${ENGINE_START_TIMEOUT}s: $PROXY_URL"
    return 1
}
ENGINE_START_TIMEOUT="${ENGINE_START_TIMEOUT:-30}"

# Слушается ли порт из PROXY_URL. Отвечает "нет" для нелокального адреса: чужой
# порт по /proc не проверить.
local_proxy_listening() {
    listen_addr="${PROXY_URL:-}"
    listen_addr="${listen_addr#*://}"
    listen_addr="${listen_addr##*@}"
    listen_addr="${listen_addr%%/*}"
    case "$listen_addr" in
        127.*:*|localhost:*|"[::1]:"*) : ;;
        *) return 1 ;;
    esac
    listen_hex="$(printf '%04X' "${listen_addr##*:}" 2>/dev/null)" || return 1
    cat "${PROC_NET:-/proc/net}/tcp" "${PROC_NET:-/proc/net}/tcp6" 2>/dev/null \
        | awk -v p=":$listen_hex" '$4 == "0A" && substr($2, length($2) - 4) == p { f = 1 } END { exit(f ? 0 : 1) }'
}

HOT_SWITCH="${HOT_SWITCH:-/usr/libexec/tproxy-manager/hot-switch}"
HOT_SWITCH_DROP=""
# 1: a change the Watchdog makes of its own accord. It must not restart the engine and goes
# back when the new server does not answer. HOT_RESULT says how it ended.
# APPLY_CONFIRM is asked last whether the link really has the traffic.
HOT_ONLY=""; HOT_RESULT=""; HOT_CODE=""; APPLY_CONFIRM=""
# 1: the running engine may have another server than its file, until it is restarted.
ENGINE_STALE=""

hot_switch_enabled() {
    [ -x "$HOT_SWITCH" ] && [ "$(uci -q get tproxy-manager.main.watchdog_hot_switch 2>/dev/null)" != "0" ]
}

# Смена сервера в работающем ядре через его API. Успех -- ядро и управляемый файл
# уже новые. Иначе файл прежний, и вызывающий код применяет ссылку перезапуском. Если
# при этом ядро могло остаться на новом сервере, ставится ENGINE_STALE.
hot_switch_link() {
    hot_live="$2"
    [ -z "$HOT_ONLY" ] || HOT_RESULT=SWITCH_NEEDS_RESTART
    [ -s "$hot_live" ] && hot_switch_enabled || return 1
    hot_backup="$(free_copy_name "${hot_live}.hot.$$")"
    cp -p "$hot_live" "$hot_backup" || { rm -f "$hot_backup"; return 1; }
    hot_rc=0
    "$HOT_SWITCH" apply "$1" "$hot_live" "$3" "$4" "$SERVICE_PATH" "$HOT_SWITCH_DROP" >>"$LOG_FILE" 2>&1 || hot_rc=$?
    if [ "$hot_rc" -eq 0 ]; then
        if [ -n "$HOT_ONLY" ]; then
            hot_ours="$(md5sum < "$hot_live")"
            HOT_CODE="$(probe_proxy_url "$PROXY_URL")"
            if ! probe_code_ok "$HOT_CODE"; then
                log_msg "после переключения прокси не отвечает, возвращается прежний сервер"
                hot_switch_back "$1" "$hot_live" "$hot_backup" "$4" SWITCH_REVERTED
                return 1
            fi
            # The copy of the old file stays until it is certain which server has the traffic.
            if [ -n "$APPLY_CONFIRM" ] && ! "$APPLY_CONFIRM" "$APPLY_HASH"; then
                if [ "$(md5sum < "$hot_live")" != "$hot_ours" ]; then
                    log_msg "после переключения файл $hot_live изменил кто-то ещё, он оставлен как есть"
                    HOT_RESULT=SWITCH_UNCONFIRMED
                    rm -f "$hot_backup"
                    return 1
                fi
                log_msg "переключение не подтвердилось, возвращается прежний сервер"
                hot_switch_back "$1" "$hot_live" "$hot_backup" "$4" SWITCH_UNCONFIRMED
                return 1
            fi
            rm -f "$hot_backup"
            HOT_RESULT=""
            return 0
        fi
        if ! local_proxy_listening || probe_code_ok "$(probe_proxy_url "$PROXY_URL")"; then
            rm -f "$hot_backup"
            log_msg "сервер переключён без перезапуска ядра"
            return 0
        fi
        log_msg "после переключения без перезапуска прокси не отвечает, выполняется перезапуск"
        ENGINE_STALE=1
        restore_previous_file "$hot_live" "$hot_backup" 1
        return 1
    fi
    case "$hot_rc" in
        # Nothing was changed.
        1|2) rm -f "$hot_backup"; return 1 ;;
    esac
    # It failed halfway. 3: the engine has been given the previous server again.
    if [ -n "$HOT_ONLY" ]; then
        if [ "$hot_rc" -eq 3 ] && cmp -s "$hot_backup" "$hot_live" && hot_answers; then
            HOT_RESULT=SWITCH_REVERTED
            rm -f "$hot_backup"
            return 1
        fi
        log_msg "переключение выполнено не полностью, возвращается прежний сервер"
        hot_switch_back "$1" "$hot_live" "$hot_backup" "$4" SWITCH_REVERTED
        return 1
    fi
    [ "$hot_rc" -eq 3 ] || ENGINE_STALE=1
    restore_previous_file "$hot_live" "$hot_backup" 1
    return 1
}

# A change that failed in the end must not leave the engine with a server its file has not.
engine_settle() {
    [ -n "$ENGINE_STALE" ] || return 0
    log_msg "ядро перезапускается, чтобы работать по своему конфигу"
    restart_engine_service || log_msg "ошибка: ядро не перезапустилось"
}

# The old server gets the traffic again, without a restart if the engine still listens to
# its API.
hot_switch_back() { # <engine> <live> <copy of the old file> <config dir> <result>
    HOT_RESULT="$5"
    if "$HOT_SWITCH" apply "$1" "$2" "$3" "$4" "$SERVICE_PATH" "" >>"$LOG_FILE" 2>&1 && cmp -s "$3" "$2" && hot_answers; then
        rm -f "$3"
        return 0
    fi
    if ! restore_previous_file "$2" "$3" 1; then
        # The file still has the new server, and so will the engine: that is what is said.
        restart_engine_service
        HOT_RESULT=RECOVERY_FAILED
        set_last_applied_hash "$APPLY_HASH"
        return 1
    fi
    [ "$1" != mihomo ] || "${ASSEMBLE_CONFIG:-/usr/libexec/tproxy-manager/assemble-config}" mihomo >>"$LOG_FILE" 2>&1
    restart_engine_service && hot_answers && return 0
    HOT_RESULT=RECOVERY_FAILED
    log_msg "ошибка: прежний сервер после возврата не отвечает"
    return 1
}

hot_answers() {
    probe_code_ok "$(probe_proxy_url "$PROXY_URL")" || { sleep 2; probe_code_ok "$(probe_proxy_url "$PROXY_URL")"; }
}

# A name for a copy that is not taken: a copy kept after a failed return must survive the
# next attempt, and the service keeps its process number.
free_copy_name() { # <name>
    copy_name="$1"; copy_try=0
    while [ -e "$copy_name" ] || [ -L "$copy_name" ]; do
        copy_try=$((copy_try + 1))
        copy_name="$1.$copy_try"
    done
    printf '%s\n' "$copy_name"
}

# The previous file again, or no file if there was none. Its copy is removed only when the
# file has been compared with it; otherwise the copy stays and the log says where it is.
restore_previous_file() { # <file> <copy> <1: the file was there>
    if [ "$3" != "1" ]; then
        rm -f "$1" 2>>"$LOG_FILE"
        if [ ! -e "$1" ] && [ ! -L "$1" ]; then return 0; fi
        log_msg "ошибка: не удалось убрать новый файл $1, прежнего файла не было"
        return 1
    fi
    if ! cmp -s "$2" "$1"; then
        # A second name for the copy needs no free space; not every file system has them.
        restore_tmp="$1.restore.$$"
        rm -f "$restore_tmp"
        { ln "$2" "$restore_tmp" 2>/dev/null || cp -p "$2" "$restore_tmp" 2>>"$LOG_FILE"; } \
            && cmp -s "$2" "$restore_tmp" && mv -f "$restore_tmp" "$1" 2>>"$LOG_FILE"
        rm -f "$restore_tmp"
    fi
    if cmp -s "$2" "$1"; then rm -f "$2"; return 0; fi
    log_msg "ошибка: не удалось вернуть прежний файл $1, его копия сохранена: $2"
    return 1
}

# Первое применение ссылки на установке с одиночным файлом Mihomo или sing-box:
# рядом создаётся каталог ролей, и дальше работает обычный путь. Управляемого
# фрагмента в новом каталоге sing-box намеренно нет: до успешного применения набор
# неполон, и init-скрипт продолжает запускать прежний файл.
CONFIG_DEFAULTS="${CONFIG_DEFAULTS:-/usr/share/tproxy-manager/config-defaults}"

create_role_dir() { # <mihomo|sing-box> <каталог> [прежний файл]
    role_engine="$1"
    role_dir="$2"
    role_old="${3:-}"
    role_tmp="${role_dir}.tmp.$$"
    rm -rf "$role_tmp"
    if ! mkdir -p "$role_tmp" || ! cp "$CONFIG_DEFAULTS/$role_engine"/* "$role_tmp"/; then
        rm -rf "$role_tmp"
        return 1
    fi
    for role_file in "$role_tmp"/02-inbounds.*; do
        sed -i "s/61219/$TPROXY_PORT/" "$role_file" || { rm -rf "$role_tmp"; return 1; }
    done
    rm -f "$role_tmp/04-outbounds-managed.json"
    # Порты и доступ прежнего профиля остаются: их проверяет Watchdog и ими
    # пользуются клиенты.
    if ! role_skipped="$(printf '%s\n' 'os.exit(require("tproxy_manager.carry_listeners").run(unpack(arg)) and 0 or 1)' \
        | lua - "$(printf %s "$role_engine" | tr -d -)" "$role_old" "$(ls "$role_tmp"/02-inbounds.*)" "${PROXY_URL:-}" 2>>"$LOG_FILE")"; then
        rm -rf "$role_tmp"
        log_msg "ошибка: порты и доступ профиля $role_old не перенести без потерь, он не изменён: ${role_skipped:-внутренняя ошибка}"
        return 1
    fi
    chmod 0600 "$role_tmp"/02-inbounds.* || { rm -rf "$role_tmp"; return 1; }
    [ -z "$role_skipped" ] \
        || log_msg "из прежнего профиля $role_old не перенесены: $role_skipped"
    mv "$role_tmp" "$role_dir" || { rm -rf "$role_tmp"; return 1; }
}

# Копия профиля пользователя перед заменой. Любого: по содержимому не отличить
# файл пакета от дополненного своими правилами. Прежние копии не затираются.
# Имя копии -- в PROFILE_COPY, PROFILE_COPY_NEW=1, если она создана сейчас.
keep_profile_copy() {
    PROFILE_COPY="$1.pre-managed"; PROFILE_COPY_NEW=0
    copy_no=0
    while [ -e "$PROFILE_COPY" ] || [ -L "$PROFILE_COPY" ]; do
        [ ! -f "$PROFILE_COPY" ] || ! cmp -s "$1" "$PROFILE_COPY" || return 0
        copy_no=$((copy_no + 1))
        PROFILE_COPY="$1.pre-managed.$copy_no"
    done
    if cp -p "$1" "$PROFILE_COPY.tmp" && cmp -s "$1" "$PROFILE_COPY.tmp" \
        && mv "$PROFILE_COPY.tmp" "$PROFILE_COPY"; then
        PROFILE_COPY_NEW=1
        return 0
    fi
    rm -f "$PROFILE_COPY.tmp"
    return 1
}

convert_mihomo_and_apply() {
    single_file="${TPM_ASSEMBLED_OVERRIDE:-$(uci -q get tproxy-manager.main.mihomo_profile_assembled_file 2>/dev/null)}"
    single_file="${single_file:-$MIHOMO_CONFIG_FILE}"
    single_existed=0; PROFILE_COPY=""; PROFILE_COPY_NEW=0
    if [ -e "$single_file" ]; then
        if ! keep_profile_copy "$single_file"; then
            log_msg "ошибка: не удалось сохранить копию профиля $single_file, он не изменён"
            return 1
        fi
        single_existed=1
    fi
    if ! create_role_dir mihomo "$MIHOMO_CONFIG_DIR" "$single_file"; then
        [ "$PROFILE_COPY_NEW" = "0" ] || rm -f "$PROFILE_COPY"
        log_msg "ошибка: не удалось создать каталог конфигов $MIHOMO_CONFIG_DIR"
        return 1
    fi
    if apply_mihomo_generated "$1"; then
        log_msg "конфиг Mihomo переведён на каталог $MIHOMO_CONFIG_DIR${PROFILE_COPY:+, прежний профиль: $PROFILE_COPY}"
        return 0
    fi
    rm -rf "$MIHOMO_CONFIG_DIR"
    if [ "$single_existed" = "0" ]; then
        rm -f "$single_file"
        restart_engine_service >/dev/null 2>&1 || true
    elif ! cmp -s "$PROFILE_COPY" "$single_file"; then
        if ! cp -p "$PROFILE_COPY" "$single_file" || ! cmp -s "$PROFILE_COPY" "$single_file"; then
            log_msg "ошибка: не удалось вернуть профиль Mihomo, его копия: $PROFILE_COPY"
            return 1
        fi
        restart_engine_service >/dev/null 2>&1 || true
    fi
    [ "$PROFILE_COPY_NEW" = "0" ] || rm -f "$PROFILE_COPY"
    return 1
}

convert_singbox_and_apply() {
    if [ "$(dirname "${SINGBOX_MANAGED_FILE:-}")" != "$SINGBOX_CONFIG_DIR" ]; then
        log_msg "ошибка: управляемый файл sing-box должен лежать в каталоге $SINGBOX_CONFIG_DIR"
        return 1
    fi
    if ! create_role_dir sing-box "$SINGBOX_CONFIG_DIR" "${SINGBOX_CONFIG_FILE:-}"; then
        log_msg "ошибка: не удалось создать каталог конфигов $SINGBOX_CONFIG_DIR"
        return 1
    fi
    if apply_singbox_generated "$1"; then
        log_msg "конфиг sing-box переведён на каталог $SINGBOX_CONFIG_DIR, прежний файл сохранён"
        return 0
    fi
    rm -rf "$SINGBOX_CONFIG_DIR"
    return 1
}

apply_generated_outbounds() {
    rendered_file="$1"
    outdir="$(dirname "$OUTBOUND_FILE")"
    if [ ! -d "$outdir" ]; then
        log_msg "ошибка: каталог для outbounds не найден: $outdir"
        return 1
    fi

    outbound_tmp="$(render_wrapped_outbounds "$rendered_file" "$OUTBOUND_FILE")" || {
        log_msg "ошибка: не удалось подготовить сгенерированный outbounds-файл"
        return 1
    }

    outbound_plain="$outbound_tmp"
    outbound_api="${OUTBOUND_FILE}.api.$$"
    if hot_switch_enabled && cp "$outbound_plain" "$outbound_api" \
        && "$HOT_SWITCH" xray-api "$outbound_api" "$OUTBOUND_FILE" "$outdir" >>"$LOG_FILE" 2>&1; then
        if hot_switch_link xray "$OUTBOUND_FILE" "$outbound_api" "$outdir" \
            || { [ -z "$HOT_ONLY" ] && promote_xray_outbounds "$outbound_api"; }; then
            rm -f "$outbound_plain" "$outbound_api"
            return 0
        fi
        if [ -n "$HOT_ONLY" ]; then rm -f "$outbound_plain" "$outbound_api"; return 1; fi
        log_msg "конфигурация Xray с API не применилась, повтор без API"
    fi
    rm -f "$outbound_api"
    if [ -n "$HOT_ONLY" ]; then HOT_RESULT=SWITCH_NEEDS_RESTART; rm -f "$outbound_plain"; return 1; fi
    promote_xray_outbounds "$outbound_plain"
}

promote_xray_outbounds() {
    outbound_tmp="$1"
    # Pre-flight валидация (как у mihomo/sing-box, apply_mihomo_generated/
    # apply_singbox_generated ниже): проверяем итоговый merge конфигурации
    # Xray ДО того, как заменить живой outbounds-файл. Xray собирает конфиг
    # из ВСЕХ *.json в --confdir, поэтому проверяем на теневой копии каталога,
    # не трогая реальный $outdir, пока не убедимся, что всё валидно.
    xray_bin="$(find_xray_bin)"
    if [ -z "$xray_bin" ]; then
        rm -f "$outbound_tmp"
        log_msg "ошибка: не найден исполняемый файл Xray для проверки конфигурации"
        return 1
    fi
    shadow_dir="$(mktemp -d /tmp/tproxy-manager-xray.XXXXXX)" || {
        rm -f "$outbound_tmp"
        log_msg "ошибка: не удалось создать временный каталог Xray"
        return 1
    }
    if ! cp -a "$outdir"/. "$shadow_dir"/ 2>>"$LOG_FILE" \
        || ! cp "$outbound_tmp" "$shadow_dir/$(basename "$OUTBOUND_FILE")" 2>>"$LOG_FILE"; then
        rm -rf "$shadow_dir"
        rm -f "$outbound_tmp"
        log_msg "ошибка: не удалось подготовить теневой каталог Xray"
        return 1
    fi
    if ! "$xray_bin" -test -format json -confdir "$shadow_dir" >>"$LOG_FILE" 2>&1; then
        rm -rf "$shadow_dir"
        rm -f "$outbound_tmp"
        log_msg "ошибка: созданная конфигурация Xray не прошла проверку -test"
        return 1
    fi
    rm -rf "$shadow_dir"

    outbound_backup="$(free_copy_name "${OUTBOUND_FILE}.rollback.$$")"
    outbound_existed=0
    if [ -e "$OUTBOUND_FILE" ]; then
        cp -p "$OUTBOUND_FILE" "$outbound_backup" || {
            rm -f "$outbound_tmp" "$outbound_backup"
            log_msg "ошибка: не удалось сохранить предыдущий outbounds-файл"
            return 1
        }
        outbound_existed=1
    fi

    mv "$outbound_tmp" "$OUTBOUND_FILE" || {
        rm -f "$outbound_tmp"
        restore_previous_file "$OUTBOUND_FILE" "$outbound_backup" "$outbound_existed"
        log_msg "ошибка: не удалось применить сгенерированный outbounds-файл"
        return 1
    }

    if ! restart_engine_service; then
        restore_previous_file "$OUTBOUND_FILE" "$outbound_backup" "$outbound_existed"
        restart_engine_service >/dev/null 2>&1 || true
        return 1
    fi
    rm -f "$outbound_backup"
    return 0
}

apply_mihomo_generated() {
    single_links_file="$1"
    # Ровно один файл: тот, что подключён провайдером из каталога фрагментов.
    # Скелетон, пользовательские прокси, группы и правила принадлежат пользователю
    # и здесь не трогаются -- раньше перезаписывался весь конфиг, и рукописный
    # профиль пропадал целиком.
    managed_file="${MIHOMO_MANAGED_FILE:-${MIHOMO_PROVIDER_FILE:-$OUTBOUND_FILE}}"
    if [ ! -x "$PROXY2MIHOMO" ]; then
        log_msg "ошибка: не найден конвертер $PROXY2MIHOMO"
        return 1
    fi
    if [ ! -f "$MIHOMO_VLESS_OUTBOUND_TEMPLATE_FILE" ] || [ ! -f "$MIHOMO_HY2_OUTBOUND_TEMPLATE_FILE" ]; then
        log_msg "ошибка: не найдены outbound-шаблоны Mihomo"
        return 1
    fi
    if [ ! -d "$MIHOMO_CONFIG_DIR" ]; then
        if [ -n "$HOT_ONLY" ]; then HOT_RESULT=SWITCH_NEEDS_RESTART; return 1; fi
        convert_mihomo_and_apply "$single_links_file"
        return $?
    fi
    mkdir -p "$(dirname "$managed_file")" 2>/dev/null || {
        log_msg "ошибка: не удалось создать каталог для $managed_file"
        return 1
    }
    managed_tmp="${managed_file}.tmp.$$"
    set -- "$PROXY2MIHOMO" -r "$single_links_file" --provider \
        --vless-template "$MIHOMO_VLESS_OUTBOUND_TEMPLATE_FILE" \
        --hy2-template "$MIHOMO_HY2_OUTBOUND_TEMPLATE_FILE"
    if ! "$@" > "$managed_tmp" 2>>"$LOG_FILE"; then
        rm -f "$managed_tmp"
        log_msg "ошибка: не удалось сгенерировать управляемый фрагмент Mihomo"
        return 1
    fi
    assembler="${ASSEMBLE_CONFIG:-/usr/libexec/tproxy-manager/assemble-config}"
    if [ ! -x "$assembler" ]; then
        rm -f "$managed_tmp"
        log_msg "ошибка: не найден сборщик конфигурации Mihomo"
        return 1
    fi
    if ! TPM_MIHOMO_MANAGED_CANDIDATE="$managed_tmp" "$assembler" mihomo --check >>"$LOG_FILE" 2>&1; then
        rm -f "$managed_tmp"
        log_msg "ошибка: полная конфигурация Mihomo с новым provider не прошла проверку"
        return 1
    fi

    if hot_switch_link mihomo "$managed_file" "$managed_tmp" "$MIHOMO_CONFIG_DIR"; then
        rm -f "$managed_tmp"
        return 0
    fi
    if [ -n "$HOT_ONLY" ]; then rm -f "$managed_tmp"; return 1; fi

    managed_backup="$(free_copy_name "${managed_file}.rollback.$$")"
    managed_existed=0
    if [ -e "$managed_file" ]; then
        cp -p "$managed_file" "$managed_backup" || {
            rm -f "$managed_tmp" "$managed_backup"
            log_msg "ошибка: не удалось сохранить предыдущий provider Mihomo"
            return 1
        }
        managed_existed=1
    fi
    if ! mv "$managed_tmp" "$managed_file"; then
        rm -f "$managed_tmp"
        restore_previous_file "$managed_file" "$managed_backup" "$managed_existed"
        log_msg "ошибка: не удалось применить управляемый фрагмент Mihomo"
        return 1
    fi
    if ! "$assembler" mihomo >>"$LOG_FILE" 2>&1; then
        managed_back="provider восстановлен"
        restore_previous_file "$managed_file" "$managed_backup" "$managed_existed" || managed_back="прежний provider не восстановлен"
        "$assembler" mihomo >>"$LOG_FILE" 2>&1 || true
        log_msg "ошибка: не удалось собрать рабочую конфигурацию Mihomo; $managed_back"
        return 1
    fi
    if ! restart_engine_service; then
        restore_previous_file "$managed_file" "$managed_backup" "$managed_existed"
        "$assembler" mihomo >>"$LOG_FILE" 2>&1 || true
        restart_engine_service >/dev/null 2>&1 || true
        return 1
    fi
    rm -f "$managed_backup"
    return 0
}

apply_singbox_generated() {
    single_links_file="$1"
    # Тот же принцип: пишется только управляемый фрагмент каталога. sing-box
    # сливает массивы между фрагментами сам, поэтому пользовательские outbound
    # из своего файла остаются на месте.
    managed_file="${SINGBOX_MANAGED_FILE:-${SINGBOX_OUTBOUNDS_FILE:-$OUTBOUND_FILE}}"
    if [ ! -x "$PROXY2SINGBOX" ]; then
        log_msg "ошибка: не найден конвертер $PROXY2SINGBOX"
        return 1
    fi
    if [ ! -f "$SINGBOX_VLESS_OUTBOUND_TEMPLATE_FILE" ] || [ ! -f "$SINGBOX_HY2_OUTBOUND_TEMPLATE_FILE" ]; then
        log_msg "ошибка: не найдены outbound-шаблоны sing-box"
        return 1
    fi
    if [ ! -d "$SINGBOX_CONFIG_DIR" ]; then
        if [ -n "$HOT_ONLY" ]; then HOT_RESULT=SWITCH_NEEDS_RESTART; return 1; fi
        convert_singbox_and_apply "$single_links_file"
        return $?
    fi
    mkdir -p "$(dirname "$managed_file")" 2>/dev/null || {
        log_msg "ошибка: не удалось создать каталог для $managed_file"
        return 1
    }
    managed_tmp="${managed_file}.tmp.$$"
    set -- "$PROXY2SINGBOX" -r "$single_links_file" --outbounds \
        --vless-template "$SINGBOX_VLESS_OUTBOUND_TEMPLATE_FILE" \
        --hy2-template "$SINGBOX_HY2_OUTBOUND_TEMPLATE_FILE"
    outbounds_tmp="${managed_tmp}.outbounds"
    if ! "$@" > "$outbounds_tmp" 2>>"$LOG_FILE"; then
        rm -f "$managed_tmp" "$outbounds_tmp"
        log_msg "ошибка: не удалось сгенерировать outbound sing-box"
        return 1
    fi
    # Фрагмент каталога -- объект с ключом outbounds, а не голый массив: слияние
    # у sing-box идёт по ключам верхнего уровня.
    {
        printf '{\n  "outbounds": '
        cat "$outbounds_tmp"
        printf '\n}\n'
    } > "$managed_tmp" 2>>"$LOG_FILE" || {
        rm -f "$managed_tmp" "$outbounds_tmp"
        log_msg "ошибка: не удалось сгенерировать управляемый фрагмент sing-box"
        return 1
    }
    rm -f "$outbounds_tmp"

    managed_plain="$managed_tmp"
    managed_list="${managed_file}.list.$$"
    if hot_switch_enabled && render_singbox_list "$managed_file" "$managed_list"; then
        if hot_switch_link singbox "$managed_file" "$managed_list" "$SINGBOX_CONFIG_DIR"; then
            rm -f "$managed_plain" "$managed_list"
            return 0
        fi
        if [ -n "$HOT_ONLY" ]; then rm -f "$managed_plain" "$managed_list"; return 1; fi
        if promote_singbox_outbounds "$managed_file" "$managed_list" \
            && "$HOT_SWITCH" singbox-ensure "$managed_file" >>"$LOG_FILE" 2>&1; then
            rm -f "$managed_plain"
            return 0
        fi
        log_msg "конфигурация sing-box со списком серверов не применилась, повтор с одним сервером"
    fi
    rm -f "$managed_list"
    if [ -n "$HOT_ONLY" ]; then HOT_RESULT=SWITCH_NEEDS_RESTART; rm -f "$managed_plain"; return 1; fi
    promote_singbox_outbounds "$managed_file" "$managed_plain"
}

# Управляемый фрагмент со всеми ссылками: sing-box не умеет добавлять outbound на
# ходу, только выбирать из загруженных при запуске.
render_singbox_list() {
    list_controller="$(uci -q get tproxy-manager.main.singbox_profile_controller 2>/dev/null)"
    list_index="$2.index"; list_outbounds="$2.outbounds"
    # A subshell: its loop would replace $hash, the link being applied.
    (build_links_index) > "$list_index" \
        && "$PROXY2SINGBOX" --selector "${APPLY_HASH:-}" --index "$list_index" \
            --vless-template "$SINGBOX_VLESS_OUTBOUND_TEMPLATE_FILE" \
            --hy2-template "$SINGBOX_HY2_OUTBOUND_TEMPLATE_FILE" > "$list_outbounds" 2>>"$LOG_FILE" \
        && (umask 077; "$HOT_SWITCH" singbox-wrap "$list_outbounds" "$1" "$SINGBOX_CONFIG_DIR" \
            "${list_controller:-127.0.0.1:9091}" > "$2") 2>>"$LOG_FILE"
    list_rc=$?
    rm -f "$list_index" "$list_outbounds"
    return "$list_rc"
}

promote_singbox_outbounds() {
    managed_file="$1"
    managed_tmp="$2"
    singbox_bin="$(command -v sing-box 2>/dev/null || true)"
    if [ ! -x "$singbox_bin" ]; then
        rm -f "$managed_tmp"
        log_msg "ошибка: не найден исполняемый файл sing-box для проверки конфигурации"
        return 1
    fi
    shadow_dir="$(mktemp -d /tmp/tproxy-manager-singbox.XXXXXX)" || {
        rm -f "$managed_tmp"
        log_msg "ошибка: не удалось создать временный каталог sing-box"
        return 1
    }
    if ! cp -a "$SINGBOX_CONFIG_DIR"/. "$shadow_dir"/ 2>>"$LOG_FILE" \
        || ! cp "$managed_tmp" "$shadow_dir/$(basename "$managed_file")" 2>>"$LOG_FILE"; then
        rm -rf "$shadow_dir"
        rm -f "$managed_tmp"
        log_msg "ошибка: не удалось подготовить теневой каталог sing-box"
        return 1
    fi
    if ! "$singbox_bin" check -C "$shadow_dir" >>"$LOG_FILE" 2>&1; then
        rm -rf "$shadow_dir"
        rm -f "$managed_tmp"
        log_msg "ошибка: полная конфигурация sing-box с новым outbound не прошла проверку"
        return 1
    fi
    rm -rf "$shadow_dir"

    managed_backup="$(free_copy_name "${managed_file}.rollback.$$")"
    managed_existed=0
    if [ -e "$managed_file" ]; then
        cp -p "$managed_file" "$managed_backup" || {
            rm -f "$managed_tmp" "$managed_backup"
            log_msg "ошибка: не удалось сохранить предыдущий outbound sing-box"
            return 1
        }
        managed_existed=1
    fi
    if ! mv "$managed_tmp" "$managed_file"; then
        rm -f "$managed_tmp"
        restore_previous_file "$managed_file" "$managed_backup" "$managed_existed"
        log_msg "ошибка: не удалось применить управляемый фрагмент sing-box"
        return 1
    fi
    if ! restart_engine_service; then
        restore_previous_file "$managed_file" "$managed_backup" "$managed_existed"
        restart_engine_service >/dev/null 2>&1 || true
        return 1
    fi
    rm -f "$managed_backup"
    return 0
}

still_active() { # <link hash>
    [ "$(active_link)" != "$1" ] || return 0
    log_msg "ссылка $1 уже не рабочая или рабочую нельзя определить однозначно, повторное применение отменено"
    return 1
}

apply_link_runtime() {
    hash="$1"
    link="$2"

    probe_link_runtime "$hash" "$link" || {
        log_msg "ссылка $hash не прошла тест, применение отменено"
        return 1
    }
    # Rotation looks for a link that answers on every address first.
    if [ "${APPLY_FULL_ONLY:-0}" = "1" ] && [ -n "$PROBE_FAILED" ]; then
        log_msg "ссылка $hash: ответили не все ресурсы проверки ($PROBE_URLS), отложена"
        return 4
    fi

    # The check takes a while, and the engine may be switched without the lock.
    if [ "${APPLY_ONLY_ACTIVE:-0}" = "1" ] && ! still_active "$hash"; then return 5; fi
    if [ -n "${APPLY_GUARD:-}" ] && ! "$APPLY_GUARD" "$hash"; then return 5; fi

    single_links_file="$TEST_DIR/one-link.txt"
    APPLY_HASH="$hash"
    case "$PROXY_ENGINE" in
        mihomo)
            apply_mihomo_generated "$single_links_file" || { engine_settle; return 1; }
            set_last_success_hash "$hash"
            set_last_applied_hash "$hash"
            return 0
            ;;
        singbox)
            apply_singbox_generated "$single_links_file" || { engine_settle; return 1; }
            set_last_success_hash "$hash"
            set_last_applied_hash "$hash"
            return 0
            ;;
    esac

    rendered_file="$TEST_DIR/rendered.json"
    [ -f "$rendered_file" ] || return 1
    strategy="$(strategy_of "$hash")"
    if [ -n "$strategy" ]; then
        if ! live_use "$hash" "$strategy" "$single_links_file" || ! lane_mark "$rendered_file" "$LIVE_MARK"; then
            log_msg "ссылка $hash: стратегия обхода DPI не запустилась ($LANE_WHY), применение отменено"
            live_undo
            return 1
        fi
    fi
    if ! apply_generated_outbounds "$rendered_file"; then
        engine_settle
        [ -z "$strategy" ] || live_undo
        return 1
    fi
    if [ -n "$strategy" ]; then log_msg "ссылка $hash работает со стратегией обхода DPI"; else live_drop; fi
    set_last_success_hash "$hash"
    set_last_applied_hash "$hash"
    return 0
}
