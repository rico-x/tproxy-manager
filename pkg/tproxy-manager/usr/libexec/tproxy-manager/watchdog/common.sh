# shellcheck shell=sh

PKG="tproxy-manager"

ENGINES_CONF="${TPM_ENGINES_CONF:-/usr/share/tproxy-manager/engines.conf}"
[ -r "$ENGINES_CONF" ] || { echo "engine definitions not found: $ENGINES_CONF" >&2; exit 1; }
# shellcheck source=/dev/null
. "$ENGINES_CONF"

STATE_FILE="/tmp/tproxy-manager-watchdog.state"
LINK_STATE_DIR="/tmp/tproxy-manager-watchdog-links"
LOCK_DIR="/tmp/tproxy-manager-watchdog.lock"
SCAN_LOCK_DIR="/tmp/tproxy-manager-watchdog-scan.lock"
SCAN_PROGRESS_FILE="/tmp/tproxy-manager-watchdog-scan.progress"
LOG_FILE="/tmp/tproxy-manager-watchdog.log"
LOG_TAG_DEFAULT="tproxy-manager-watchdog"
# The log lives in tmpfs, so an unbounded one eats the router's RAM.
LOG_MAX_BYTES="${LOG_MAX_BYTES:-524288}"

PROXY_ENGINE_DEFAULT="xray"
CHECK_URL_DEFAULT="https://ifconfig.me/ip"
# Answers with "loc=DE" for the address the request came from.
COUNTRY_URL_DEFAULT="https://www.cloudflare.com/cdn-cgi/trace"
PROXY_URL_DEFAULT="$ENGINE_xray_proxy_url"
INTERVAL_DEFAULT="60"
FAIL_THRESHOLD_DEFAULT="3"
CONNECT_TIMEOUT_DEFAULT="15"
MAX_TIME_DEFAULT="20"
LINKS_FILE_DEFAULT="/etc/tproxy-manager/watchdog.links"
TEMPLATE_FILE_DEFAULT="/etc/tproxy-manager/watchdog-outbound.template.jsonc"
TEST_TEMPLATE_FILE_DEFAULT="/etc/tproxy-manager/watchdog-test-config.template.jsonc"
BATCH_TEST_TEMPLATE_FILE_DEFAULT="/etc/tproxy-manager/watchdog-batch-test-config.template.jsonc"
# Xray-only: Hysteria 2 is a stream transport there, not an outbound protocol.
# The name says so now -- read as "the hysteria template" these were easy to take
# for something every engine used.
XRAY_HY2_TEMPLATE_FILE_DEFAULT="/etc/tproxy-manager/watchdog-hysteria-outbound.template.jsonc"
XRAY_HY2_TEST_TEMPLATE_FILE_DEFAULT="/etc/tproxy-manager/watchdog-hysteria-test-config.template.jsonc"
XRAY_HY2_BATCH_TEST_TEMPLATE_FILE_DEFAULT="/etc/tproxy-manager/watchdog-hysteria-batch-test-config.template.jsonc"
MIHOMO_VLESS_OUTBOUND_TEMPLATE_FILE_DEFAULT="/etc/tproxy-manager/watchdog-mihomo-vless-outbound.template.yaml"
MIHOMO_HY2_OUTBOUND_TEMPLATE_FILE_DEFAULT="/etc/tproxy-manager/watchdog-mihomo-hysteria-outbound.template.yaml"
SINGBOX_VLESS_OUTBOUND_TEMPLATE_FILE_DEFAULT="/etc/tproxy-manager/watchdog-singbox-vless-outbound.template.jsonc"
SINGBOX_HY2_OUTBOUND_TEMPLATE_FILE_DEFAULT="/etc/tproxy-manager/watchdog-singbox-hysteria-outbound.template.jsonc"
MIHOMO_TEST_TEMPLATE_FILE_DEFAULT="/etc/tproxy-manager/watchdog-mihomo-test-config.template.yaml"
MIHOMO_BATCH_TEST_TEMPLATE_FILE_DEFAULT="/etc/tproxy-manager/watchdog-mihomo-batch-test-config.template.yaml"
SINGBOX_TEST_TEMPLATE_FILE_DEFAULT="/etc/tproxy-manager/watchdog-singbox-test-config.template.jsonc"
SINGBOX_BATCH_TEST_TEMPLATE_FILE_DEFAULT="/etc/tproxy-manager/watchdog-singbox-batch-test-config.template.jsonc"
OUTBOUND_FILE_DEFAULT="$ENGINE_xray_outbound_file"
VLESS2JSON_DEFAULT="/usr/bin/vless2json.sh"
PROXY2MIHOMO_DEFAULT="/usr/bin/proxy2mihomo.lua"
PROXY2SINGBOX_DEFAULT="/usr/bin/proxy2singbox.lua"
SERVICE_PATH_DEFAULT="$ENGINE_xray_service_path"
RESTART_CMD_DEFAULT="restart"
TEST_COMMAND_DEFAULT="$ENGINE_xray_test_command"
TPROXY_PORT_DEFAULT="$ENGINE_xray_tproxy_port"
MIHOMO_CONFIG_FILE_DEFAULT="$ENGINE_mihomo_config_file"
MIHOMO_PROVIDER_FILE_DEFAULT="$ENGINE_mihomo_managed_provider_file"
MIHOMO_CONFIG_DIR_DEFAULT="$ENGINE_mihomo_config_dir"
SINGBOX_CONFIG_FILE_DEFAULT="$ENGINE_singbox_config_file"
SINGBOX_OUTBOUNDS_FILE_DEFAULT="$ENGINE_singbox_managed_outbounds_file"
SINGBOX_CONFIG_DIR_DEFAULT="$ENGINE_singbox_config_dir"
SELECTION_MODE_DEFAULT="random"
EXCLUDE_DEAD_DEFAULT="0"
COOLDOWN_HOURS_DEFAULT="0"
COOLDOWN_MINUTES_DEFAULT="0"
TEST_PORT_DEFAULT="10881"
BACKGROUND_CHECK_ENABLED_DEFAULT="0"
BACKGROUND_CHECK_INTERVAL_DEFAULT="1800"
BATCH_CHECK_ENABLED_DEFAULT="1"
BATCH_CHECK_PORT_START_DEFAULT="10882"
BATCH_CHECK_BATCH_SIZE_DEFAULT="64"
BATCH_CHECK_CONCURRENCY_DEFAULT="8"
BATCH_CHECK_FALLBACK_DEFAULT="1"

TEST_PID=""
TEST_DIR=""

# Replaced by quality.sh, which not every user of these files loads.
quality_note() { :; }
quality_begin() { :; }
quality_again() { :; }
quality_end() { :; }
quality_applied() { :; }
quality_watch() { :; }
quality_tick() { :; }
quality_act() { :; }
quality_extra() { :; }
quality_stop() { :; }
quality_pause() { sleep "$1"; }
quality_forget() { :; }
quality_summary() { :; }

# shellcheck source=/dev/null
. "${WATCHDOG_LIB_DIR:-/usr/libexec/tproxy-manager/watchdog}/dpi_lane.sh"

usage() {
    cat <<EOF
Использование:
  $0 once
  $0 run
  $0 status
  $0 reset
  $0 test-rotate
  $0 test-link <line_hash>
  $0 apply-link <line_hash>
  $0 check-all
  $0 quality-status [line_hash]
  $0 quality-explain
  $0 quality-clear
  $0 dpi-capabilities
  $0 dpi-start <line_hash> <profile_id>
  $0 dpi-status <job_id>
  $0 dpi-cancel <job_id>
  $0 dpi-clear <job_id>
  $0 dpi-stop
  $0 help
EOF
}

# Keep the newest half. The file is rewritten in place rather than replaced:
# engines and converters may still be appending to the same open file.
rotate_log() {
    log_size="$(wc -c < "$LOG_FILE" 2>/dev/null)" || return 0
    [ "${log_size:-0}" -gt "$LOG_MAX_BYTES" ] || return 0
    log_tail="$(mktemp /tmp/tproxy-manager-watchdog-log.XXXXXX 2>/dev/null)" || return 0
    if tail -c "$((LOG_MAX_BYTES / 2))" "$LOG_FILE" > "$log_tail" 2>/dev/null; then
        sed 1d "$log_tail" > "$LOG_FILE"
    fi
    rm -f "$log_tail"
}

log_msg() {
    msg="$*"
    rotate_log
    ts="$(now_human)"
    printf '%s %s\n' "$ts" "$msg" >> "$LOG_FILE" 2>/dev/null || true
    logger -t "$LOG_TAG" "$msg" 2>/dev/null || true
    printf '%s\n' "$msg"
}

# The converters are separate tools and speak English; the log is in Russian.
converter_text() {
    sed -e 's/^skipping link: /ссылка пропущена: /' \
        -e 's/^unsupported-port: [0-9]* /ссылка пропущена: /' \
        -e 's/^vless2json: //' \
        -e 's/^no supported proxy links found.*/поддерживаемых ссылок нет/' \
        -e 's/^no valid proxy links found/правильных ссылок нет/' \
        -e 's/unsupported sing-box VLESS transport: /sing-box не поддерживает транспорт VLESS: /' \
        -e 's/VLESS encryption needs Xray \(.*\) or newer/для шифрования VLESS нужен Xray \1 или новее/' \
        -e 's/VLESS encryption is not supported/шифрование VLESS не поддерживается/' \
        -e 's/invalid encryption value/неверное значение encryption/' \
        -e 's/v2ray-plugin mode /режим v2ray-plugin /' \
        -e 's/Shadowsocks plugin /плагин Shadowsocks /' \
        -e 's/ transport \([^ ]* is not supported\)/ с транспортом \1/' \
        -e 's/ with an HTTP header / с HTTP-заголовком /' \
        -e 's/ without TLS / без TLS /' -e 's/ over TLS / поверх TLS /' \
        -e 's/ is not supported by / не поддерживается в /' \
        -e 's/TUIC v4 is not supported/TUIC v4 не поддерживается/' \
        -e 's/ is not supported/ не поддерживается/' \
        -e 's/only TLS is supported/поддерживается только TLS/' \
        -e 's/XTLS is obsolete/XTLS устарел/' \
        -e 's/unsupported cipher /неподдерживаемый шифр /' \
        -e 's/unsupported scheme/неподдерживаемый протокол/' \
        -e 's/unknown security /неизвестное значение security /' \
        -e 's/missing password/нет пароля/' -e 's/missing credentials/нет учётных данных/' \
        -e 's/missing userinfo or host/нет учётных данных или адреса/' -e 's/missing host/нет адреса/' \
        -e 's/invalid proxy link: /неверная ссылка: /' \
        -e 's/invalid vless link/неверная ссылка VLESS/' -e 's/invalid hysteria2 link/неверная ссылка Hysteria2/' \
        -e 's/invalid link/неверная ссылка/' \
        -e 's/invalid server address/неверный адрес сервера/' \
        -e 's/invalid host:port/неверные адрес и порт/' -e 's/invalid port/неверный порт/' \
        -e 's/invalid UUID/неверный UUID/' -e 's/invalid key for /неверный ключ для /' \
        -e 's/invalid credentials/неверные учётные данные/' \
        -e 's/invalid REALITY public key/неверный открытый ключ REALITY/' \
        -e 's/invalid REALITY short id/неверный short id REALITY/' \
        -e 's/invalid sing-box outbound template /неверный шаблон outbound sing-box /' \
        -e 's/template is not valid JSON.JSONC/шаблон не является правильным JSON\/JSONC/' \
        -e 's/cannot read template /не удалось прочитать шаблон /' \
        -e 's/cannot read ports file /не удалось прочитать список портов /' \
        -e 's/unable to read template file: /не удалось прочитать шаблон: /' \
        -e 's/unable to read links file/не удалось прочитать файл ссылок/' "$@"
}

# Appends what a converter said to the log.
converter_log() {
    [ -s "$1" ] && converter_text "$1" >> "$LOG_FILE"
    return 0
}

trim_text() {
    printf '%s' "$1" | sed -e 's/\r//g' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//'
}

validate_number() {
    case "$1" in
        ''|*[!0-9]*)
            return 1
            ;;
        *)
            return 0
            ;;
    esac
}

require_number_or_default() {
    value="$1"
    fallback="$2"
    if validate_number "$value"; then
        printf '%s\n' "$value"
    else
        printf '%s\n' "$fallback"
    fi
}

shellescape() {
    case "$1" in
        '')
            printf "''"
            ;;
        *)
            printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
            ;;
    esac
}

now_ts() {
    date '+%s' 2>/dev/null || echo 0
}

now_human() {
    date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo unknown_time
}

ensure_runtime_dirs() {
    [ -d "$LINK_STATE_DIR" ] || mkdir -p "$LINK_STATE_DIR"
    : >> "$LOG_FILE" 2>/dev/null || true
}

uci_get() {
    key="$1"
    uci -q get "$PKG.main.$key" 2>/dev/null || true
}

# engine_field VAR id field: one value of engines.conf. The id must be one of
# $ENGINES: it becomes part of a variable name.
engine_field() {
    eval "$1=\"\${ENGINE_$2_$3-}\""
}

# How the active engine wants to be probed, from engines.conf and from the
# engine's own profile, instead of guessing from a stored command.
#
# Sets PROBE_KIND, PROBE_LOG_NAME, PROBE_CONFIG_EXT, PROBE_PROTOCOLS,
# PROBE_BATCH, PROBE_TEST_COMMAND, PROBE_ENGINE, PROBE_LABEL, plus
# PROBE_ENGINE_UNKNOWN when the configured engine is not one we know.
load_probe_descriptor() {
    PROBE_ENGINE_UNKNOWN=""
    # Both always defined. A caller may load the descriptor without having read
    # UCI first -- the suites do exactly that -- and under `set -u` reading an
    # unset TEST_COMMAND below would kill the shell.
    TEST_COMMAND="${TEST_COMMAND:-}"
    TEST_COMMAND_STALE="${TEST_COMMAND_STALE:-}"

    case " $ENGINES " in
        *" $PROXY_ENGINE "*) : ;;
        *)
            # An engine nobody can describe is reported, not quietly turned into
            # Xray. Probing every link with the wrong engine marks them all dead,
            # which reads exactly like every server being down.
            PROBE_ENGINE_UNKNOWN="$PROXY_ENGINE"
            PROXY_ENGINE="$PROXY_ENGINE_DEFAULT"
            ;;
    esac
    PROBE_ENGINE="$PROXY_ENGINE"
    engine_field PROBE_LABEL "$PROBE_ENGINE" label
    engine_field PROBE_KIND "$PROBE_ENGINE" probe_kind
    engine_field PROBE_LOG_NAME "$PROBE_ENGINE" probe_log
    engine_field PROBE_CONFIG_EXT "$PROBE_ENGINE" probe_ext
    engine_field PROBE_PROTOCOLS "$PROBE_ENGINE" protocols
    engine_field PROBE_BATCH "$PROBE_ENGINE" probe_batch
    # The profile is what the user may have edited, so it wins over the default.
    cfg_get PROBE_TEST_COMMAND "${PROBE_ENGINE}_profile_test_command"
    [ -n "$PROBE_TEST_COMMAND" ] || engine_field PROBE_TEST_COMMAND "$PROBE_ENGINE" test_command

    # The stored command can fall out of step with the active engine: a fresh
    # install that is not on Xray, a restored backup, a hand edit, or saving the
    # Watchdog form. Running the wrong binary against a config it cannot read
    # fails every probe, which is indistinguishable from every server being
    # down -- so the engine's own profile wins and the disagreement is reported.
    #
    # Reconciled HERE, not in load_config, so that this function is the only
    # thing a caller has to re-run after PROXY_ENGINE changes. With it in the
    # caller, refreshing the descriptor alone kept the previous engine's command:
    # a Mihomo YAML config handed to Xray, and every link reported dead.
    if [ -n "$PROBE_TEST_COMMAND" ]; then
        if [ -z "$TEST_COMMAND" ] || [ "$TEST_COMMAND" = "$PROBE_TEST_COMMAND" ]; then
            TEST_COMMAND="$PROBE_TEST_COMMAND"
            TEST_COMMAND_STALE=""
        else
            TEST_COMMAND_STALE="$TEST_COMMAND"
            TEST_COMMAND="$PROBE_TEST_COMMAND"
        fi
    fi
}

engine_supports_protocol() {
    for supported in $PROBE_PROTOCOLS; do
        [ "$supported" = "$1" ] && return 0
    done
    return 1
}

# cfg_load / cfg_get VAR key: one `uci show` for the whole section instead of one
# `uci get` process per option. A value is taken as is only when it is a plain
# single-line string; a list or a value with a quote or a line break is left to uci.
cfg_load() {
    CFG_LOADED=0
    _cfg_dump="$(uci -q show "$PKG.main" 2>/dev/null || true)"
    # Split by the shell itself: `read` takes one system call per byte here.
    _cfg_ifs="$IFS"; IFS='
'; set -f
    for _cfg_line in $_cfg_dump; do
        case "$_cfg_line" in "$PKG.main."*=*) ;; *) continue ;; esac
        _cfg_line="${_cfg_line#"$PKG.main."}"
        _cfg_key="${_cfg_line%%=*}"
        case "$_cfg_key" in ''|*[!A-Za-z0-9_]*) continue ;; esac
        _cfg_v="${_cfg_line#*=}"
        case "$_cfg_v" in
            \'*\'*\') _cfg_v="'" ;;
            \'*\') _cfg_v="${_cfg_v#\'}"; _cfg_v="${_cfg_v%\'}" ;;
            *) _cfg_v="'" ;;
        esac
        eval "CFG_$_cfg_key=\$_cfg_v"
        CFG_LOADED=1
    done
    set +f; IFS="$_cfg_ifs"
}

cfg_get() {
    eval "_cfg_v=\"\${CFG_$2-}\""
    [ "$_cfg_v" != "'" ] || _cfg_v="$(uci -q get "$PKG.main.$2" 2>/dev/null || true)"
    eval "$1=\$_cfg_v"
}

load_config() {
    cfg_load
    cfg_get PROXY_ENGINE proxy_engine
    cfg_get CHECK_URL watchdog_check_url
    cfg_get PROXY_URL watchdog_proxy_url
    cfg_get INTERVAL watchdog_interval
    cfg_get FAIL_THRESHOLD watchdog_fail_threshold
    cfg_get CONNECT_TIMEOUT watchdog_connect_timeout
    cfg_get MAX_TIME watchdog_max_time
    cfg_get LINKS_FILE watchdog_links_file
    cfg_get TEMPLATE_FILE watchdog_template_file
    cfg_get TEST_TEMPLATE_FILE watchdog_test_template_file
    cfg_get BATCH_TEST_TEMPLATE_FILE watchdog_batch_test_template_file
    cfg_get XRAY_HY2_TEMPLATE_FILE watchdog_hysteria_template_file
    cfg_get XRAY_HY2_TEST_TEMPLATE_FILE watchdog_hysteria_test_template_file
    cfg_get XRAY_HY2_BATCH_TEST_TEMPLATE_FILE watchdog_hysteria_batch_test_template_file
    cfg_get MIHOMO_VLESS_OUTBOUND_TEMPLATE_FILE watchdog_mihomo_vless_outbound_template_file
    cfg_get MIHOMO_HY2_OUTBOUND_TEMPLATE_FILE watchdog_mihomo_hysteria_outbound_template_file
    cfg_get SINGBOX_VLESS_OUTBOUND_TEMPLATE_FILE watchdog_singbox_vless_outbound_template_file
    cfg_get SINGBOX_HY2_OUTBOUND_TEMPLATE_FILE watchdog_singbox_hysteria_outbound_template_file
    cfg_get MIHOMO_TEST_TEMPLATE_FILE watchdog_mihomo_test_template_file
    cfg_get MIHOMO_BATCH_TEST_TEMPLATE_FILE watchdog_mihomo_batch_test_template_file
    cfg_get SINGBOX_TEST_TEMPLATE_FILE watchdog_singbox_test_template_file
    cfg_get SINGBOX_BATCH_TEST_TEMPLATE_FILE watchdog_singbox_batch_test_template_file
    cfg_get OUTBOUND_FILE watchdog_outbound_file
    cfg_get VLESS2JSON watchdog_vless2json
    cfg_get PROXY2MIHOMO watchdog_proxy2mihomo
    cfg_get PROXY2SINGBOX watchdog_proxy2singbox
    cfg_get SERVICE_PATH watchdog_service_path
    cfg_get RESTART_CMD watchdog_restart_cmd
    cfg_get TEST_COMMAND watchdog_test_command
    cfg_get TPROXY_PORT tproxy_port
    cfg_get MIHOMO_CONFIG_FILE mihomo_profile_config_file
    cfg_get MIHOMO_PROVIDER_FILE mihomo_profile_managed_provider_file
    cfg_get MIHOMO_CONFIG_DIR mihomo_profile_config_dir
    cfg_get SINGBOX_CONFIG_FILE singbox_profile_config_file
    cfg_get SINGBOX_OUTBOUNDS_FILE singbox_profile_managed_outbounds_file
    cfg_get SINGBOX_CONFIG_DIR singbox_profile_config_dir
    cfg_get SELECTION_MODE watchdog_selection_mode
    # A choice for one rotation does not start the work of the "stable" mode.
    SAVED_SELECTION_MODE="$SELECTION_MODE"
    cfg_get QUALITY_ADAPTIVE watchdog_quality_adaptive
    if [ -n "${WATCHDOG_SELECTION_MODE:-}" ]; then
        SELECTION_MODE="$WATCHDOG_SELECTION_MODE"
    fi
    cfg_get EXCLUDE_DEAD watchdog_exclude_dead
    cfg_get COUNTRY_CHECK watchdog_country_check
    cfg_get PREFER_COUNTRY watchdog_prefer_country
    cfg_get COUNTRY_URL watchdog_country_url
    cfg_get COOLDOWN_HOURS watchdog_dead_cooldown_hours
    cfg_get COOLDOWN_MINUTES watchdog_dead_cooldown_minutes
    cfg_get TEST_PORT watchdog_test_port
    cfg_get BACKGROUND_CHECK_ENABLED watchdog_background_check_enabled
    cfg_get BACKGROUND_CHECK_INTERVAL watchdog_background_check_interval
    cfg_get BATCH_CHECK_ENABLED watchdog_batch_check_enabled
    cfg_get BATCH_CHECK_PORT_START watchdog_batch_check_port_start
    cfg_get BATCH_CHECK_BATCH_SIZE watchdog_batch_check_batch_size
    cfg_get BATCH_CHECK_CONCURRENCY watchdog_batch_check_concurrency
    cfg_get BATCH_CHECK_FALLBACK watchdog_batch_check_fallback
    cfg_get MIHOMO_MANAGED_FILE mihomo_profile_managed_file
    cfg_get SINGBOX_MANAGED_FILE singbox_profile_managed_file
    cfg_get LOG_TAG watchdog_log_tag

    [ -n "$PROXY_ENGINE" ] || PROXY_ENGINE="$PROXY_ENGINE_DEFAULT"
    case "$PROXY_ENGINE" in
        sing-box|sing_box) PROXY_ENGINE="singbox" ;;
    esac
    load_probe_descriptor
    [ -n "$CHECK_URL" ] || CHECK_URL="$CHECK_URL_DEFAULT"
    # shellcheck disable=SC2086
    case "$CHECK_URL" in
        *[[:space:]]*) CHECK_URL="$(printf '%s\n' $CHECK_URL | awk '!seen[$0]++ { printf "%s%s", sep, $0; sep = " " }')" ;;
    esac
    [ -n "$COUNTRY_URL" ] || COUNTRY_URL="$COUNTRY_URL_DEFAULT"
    [ -n "$PROXY_URL" ] || PROXY_URL="$PROXY_URL_DEFAULT"
    [ -n "$LINKS_FILE" ] || LINKS_FILE="$LINKS_FILE_DEFAULT"
    [ -n "$TEMPLATE_FILE" ] || TEMPLATE_FILE="$TEMPLATE_FILE_DEFAULT"
    [ -n "$TEST_TEMPLATE_FILE" ] || TEST_TEMPLATE_FILE="$TEST_TEMPLATE_FILE_DEFAULT"
    [ -n "$BATCH_TEST_TEMPLATE_FILE" ] || BATCH_TEST_TEMPLATE_FILE="$BATCH_TEST_TEMPLATE_FILE_DEFAULT"
    [ -n "$XRAY_HY2_TEMPLATE_FILE" ] || XRAY_HY2_TEMPLATE_FILE="$XRAY_HY2_TEMPLATE_FILE_DEFAULT"
    [ -n "$XRAY_HY2_TEST_TEMPLATE_FILE" ] || XRAY_HY2_TEST_TEMPLATE_FILE="$XRAY_HY2_TEST_TEMPLATE_FILE_DEFAULT"
    [ -n "$XRAY_HY2_BATCH_TEST_TEMPLATE_FILE" ] || XRAY_HY2_BATCH_TEST_TEMPLATE_FILE="$XRAY_HY2_BATCH_TEST_TEMPLATE_FILE_DEFAULT"
    [ -n "$MIHOMO_VLESS_OUTBOUND_TEMPLATE_FILE" ] || MIHOMO_VLESS_OUTBOUND_TEMPLATE_FILE="$MIHOMO_VLESS_OUTBOUND_TEMPLATE_FILE_DEFAULT"
    [ -n "$MIHOMO_HY2_OUTBOUND_TEMPLATE_FILE" ] || MIHOMO_HY2_OUTBOUND_TEMPLATE_FILE="$MIHOMO_HY2_OUTBOUND_TEMPLATE_FILE_DEFAULT"
    [ -n "$SINGBOX_VLESS_OUTBOUND_TEMPLATE_FILE" ] || SINGBOX_VLESS_OUTBOUND_TEMPLATE_FILE="$SINGBOX_VLESS_OUTBOUND_TEMPLATE_FILE_DEFAULT"
    [ -n "$SINGBOX_HY2_OUTBOUND_TEMPLATE_FILE" ] || SINGBOX_HY2_OUTBOUND_TEMPLATE_FILE="$SINGBOX_HY2_OUTBOUND_TEMPLATE_FILE_DEFAULT"
    [ -n "$MIHOMO_TEST_TEMPLATE_FILE" ] || MIHOMO_TEST_TEMPLATE_FILE="$MIHOMO_TEST_TEMPLATE_FILE_DEFAULT"
    [ -n "$MIHOMO_BATCH_TEST_TEMPLATE_FILE" ] || MIHOMO_BATCH_TEST_TEMPLATE_FILE="$MIHOMO_BATCH_TEST_TEMPLATE_FILE_DEFAULT"
    [ -n "$SINGBOX_TEST_TEMPLATE_FILE" ] || SINGBOX_TEST_TEMPLATE_FILE="$SINGBOX_TEST_TEMPLATE_FILE_DEFAULT"
    [ -n "$SINGBOX_BATCH_TEST_TEMPLATE_FILE" ] || SINGBOX_BATCH_TEST_TEMPLATE_FILE="$SINGBOX_BATCH_TEST_TEMPLATE_FILE_DEFAULT"
    [ -n "$OUTBOUND_FILE" ] || OUTBOUND_FILE="$OUTBOUND_FILE_DEFAULT"
    [ -n "$VLESS2JSON" ] || VLESS2JSON="$VLESS2JSON_DEFAULT"
    [ -n "$PROXY2MIHOMO" ] || PROXY2MIHOMO="$PROXY2MIHOMO_DEFAULT"
    [ -n "$PROXY2SINGBOX" ] || PROXY2SINGBOX="$PROXY2SINGBOX_DEFAULT"
    [ -n "$SERVICE_PATH" ] || SERVICE_PATH="$SERVICE_PATH_DEFAULT"
    [ -n "$RESTART_CMD" ] || RESTART_CMD="$RESTART_CMD_DEFAULT"
    [ -n "$TEST_COMMAND" ] || TEST_COMMAND="$TEST_COMMAND_DEFAULT"
    [ -n "$MIHOMO_CONFIG_FILE" ] || MIHOMO_CONFIG_FILE="$MIHOMO_CONFIG_FILE_DEFAULT"
    [ -n "$MIHOMO_PROVIDER_FILE" ] || MIHOMO_PROVIDER_FILE="$MIHOMO_PROVIDER_FILE_DEFAULT"
    [ -n "$MIHOMO_CONFIG_DIR" ] || MIHOMO_CONFIG_DIR="$MIHOMO_CONFIG_DIR_DEFAULT"
    [ -n "$SINGBOX_CONFIG_FILE" ] || SINGBOX_CONFIG_FILE="$SINGBOX_CONFIG_FILE_DEFAULT"
    [ -n "$SINGBOX_OUTBOUNDS_FILE" ] || SINGBOX_OUTBOUNDS_FILE="$SINGBOX_OUTBOUNDS_FILE_DEFAULT"
    [ -n "$SINGBOX_CONFIG_DIR" ] || SINGBOX_CONFIG_DIR="$SINGBOX_CONFIG_DIR_DEFAULT"
    # Единственный файл, который пакет перезаписывает у активного ядра. Остальное
    # в каталоге конфигов принадлежит пользователю.
    [ -n "$MIHOMO_MANAGED_FILE" ] || MIHOMO_MANAGED_FILE="$MIHOMO_PROVIDER_FILE"
    [ -n "$SINGBOX_MANAGED_FILE" ] || SINGBOX_MANAGED_FILE="$SINGBOX_OUTBOUNDS_FILE"
    [ -n "$LOG_TAG" ] || LOG_TAG="$LOG_TAG_DEFAULT"

    validate_number "$INTERVAL" || INTERVAL="$INTERVAL_DEFAULT"
    validate_number "$FAIL_THRESHOLD" || FAIL_THRESHOLD="$FAIL_THRESHOLD_DEFAULT"
    validate_number "$CONNECT_TIMEOUT" || CONNECT_TIMEOUT="$CONNECT_TIMEOUT_DEFAULT"
    validate_number "$MAX_TIME" || MAX_TIME="$MAX_TIME_DEFAULT"
    validate_number "$TPROXY_PORT" || TPROXY_PORT="$TPROXY_PORT_DEFAULT"
    validate_number "$COOLDOWN_HOURS" || COOLDOWN_HOURS="$COOLDOWN_HOURS_DEFAULT"
    validate_number "$COOLDOWN_MINUTES" || COOLDOWN_MINUTES="$COOLDOWN_MINUTES_DEFAULT"
    validate_number "$TEST_PORT" || TEST_PORT="$TEST_PORT_DEFAULT"
    validate_number "$BACKGROUND_CHECK_INTERVAL" || BACKGROUND_CHECK_INTERVAL="$BACKGROUND_CHECK_INTERVAL_DEFAULT"
    validate_number "$BATCH_CHECK_PORT_START" || BATCH_CHECK_PORT_START="$BATCH_CHECK_PORT_START_DEFAULT"
    validate_number "$BATCH_CHECK_BATCH_SIZE" || BATCH_CHECK_BATCH_SIZE="$BATCH_CHECK_BATCH_SIZE_DEFAULT"
    validate_number "$BATCH_CHECK_CONCURRENCY" || BATCH_CHECK_CONCURRENCY="$BATCH_CHECK_CONCURRENCY_DEFAULT"

    [ "$INTERVAL" -ge 1 ] || INTERVAL="$INTERVAL_DEFAULT"
    [ "$FAIL_THRESHOLD" -ge 1 ] || FAIL_THRESHOLD="$FAIL_THRESHOLD_DEFAULT"
    [ "$CONNECT_TIMEOUT" -ge 1 ] || CONNECT_TIMEOUT="$CONNECT_TIMEOUT_DEFAULT"
    [ "$MAX_TIME" -ge "$CONNECT_TIMEOUT" ] || MAX_TIME="$MAX_TIME_DEFAULT"
    [ "$MAX_TIME" -ge "$CONNECT_TIMEOUT" ] || MAX_TIME="$CONNECT_TIMEOUT"
    [ "$TPROXY_PORT" -ge 1 ] && [ "$TPROXY_PORT" -le 65535 ] || TPROXY_PORT="$TPROXY_PORT_DEFAULT"
    [ "$TEST_PORT" -ge 1 ] && [ "$TEST_PORT" -le 65535 ] || TEST_PORT="$TEST_PORT_DEFAULT"
    [ "$BACKGROUND_CHECK_INTERVAL" -ge 1 ] || BACKGROUND_CHECK_INTERVAL="$BACKGROUND_CHECK_INTERVAL_DEFAULT"
    [ "$BATCH_CHECK_PORT_START" -ge 1 ] && [ "$BATCH_CHECK_PORT_START" -le 65535 ] || BATCH_CHECK_PORT_START="$BATCH_CHECK_PORT_START_DEFAULT"
    [ "$BATCH_CHECK_BATCH_SIZE" -ge 1 ] || BATCH_CHECK_BATCH_SIZE="$BATCH_CHECK_BATCH_SIZE_DEFAULT"
    [ "$BATCH_CHECK_CONCURRENCY" -ge 1 ] || BATCH_CHECK_CONCURRENCY="$BATCH_CHECK_CONCURRENCY_DEFAULT"
    batch_end=$((BATCH_CHECK_PORT_START + BATCH_CHECK_BATCH_SIZE - 1))
    if [ "$BATCH_CHECK_PORT_START" -le "$TEST_PORT" ] && [ "$batch_end" -ge "$TEST_PORT" ] && [ "$TEST_PORT" -lt 65535 ]; then
        BATCH_CHECK_PORT_START=$((TEST_PORT + 1))
    fi
    max_batch_size=$((65535 - BATCH_CHECK_PORT_START + 1))
    [ "$BATCH_CHECK_BATCH_SIZE" -le "$max_batch_size" ] || BATCH_CHECK_BATCH_SIZE="$max_batch_size"
    [ "$BATCH_CHECK_CONCURRENCY" -le "$BATCH_CHECK_BATCH_SIZE" ] || BATCH_CHECK_CONCURRENCY="$BATCH_CHECK_BATCH_SIZE"

    case "$SELECTION_MODE" in
        random|ordered|fastest|stable) : ;;
        *) SELECTION_MODE="$SELECTION_MODE_DEFAULT" ;;
    esac
    case "$EXCLUDE_DEAD" in
        0|1) : ;;
        *) EXCLUDE_DEAD="$EXCLUDE_DEAD_DEFAULT" ;;
    esac
    case "$BACKGROUND_CHECK_ENABLED" in
        0|1) : ;;
        *) BACKGROUND_CHECK_ENABLED="$BACKGROUND_CHECK_ENABLED_DEFAULT" ;;
    esac
    case "$BATCH_CHECK_ENABLED" in
        0|1) : ;;
        *) BATCH_CHECK_ENABLED="$BATCH_CHECK_ENABLED_DEFAULT" ;;
    esac
    case "$BATCH_CHECK_FALLBACK" in
        0|1) : ;;
        *) BATCH_CHECK_FALLBACK="$BATCH_CHECK_FALLBACK_DEFAULT" ;;
    esac

    COOLDOWN_SECONDS=$((COOLDOWN_HOURS * 3600 + COOLDOWN_MINUTES * 60))

    ensure_runtime_dirs

    if [ -n "$PROBE_ENGINE_UNKNOWN" ]; then
        log_msg "внимание: движок '$PROBE_ENGINE_UNKNOWN' неизвестен, проверка идёт через $PROBE_LABEL; исправьте proxy_engine"
    fi
    if [ -n "$TEST_COMMAND_STALE" ]; then
        log_msg "внимание: команда проверки '$TEST_COMMAND_STALE' не соответствует активному ядру $PROBE_LABEL, используется '$TEST_COMMAND'"
    fi
}

# The kernel must not hand out the ports of the checks and of the proxy as source ports of
# ordinary connections: one that has just been closed still holds its port for a minute, and an
# engine that is told to listen there exits. optimize-sysctl.sh makes that likely, its range
# of source ports includes ours. Only adds to the list, which may have entries of the user.
RESERVED_PORTS_FILE="${RESERVED_PORTS_FILE:-/proc/sys/net/ipv4/ip_local_reserved_ports}"

reserve_ports() {
    [ -w "$RESERVED_PORTS_FILE" ] || return 0
    reserved=""
    read -r reserved < "$RESERVED_PORTS_FILE" || :
    # Two more on each side: quality_port() takes one of them.
    set -- "$((TEST_PORT - 2))-$((TEST_PORT + 2))" \
        "$((BATCH_CHECK_PORT_START - 2))-$((BATCH_CHECK_PORT_START + BATCH_CHECK_BATCH_SIZE + 1))" "$TPROXY_PORT-$TPROXY_PORT"
    case "$PROXY_URL" in
        *://127.*:*|*://localhost:*|*@127.*:*|*@localhost:*|*"[::1]:"*)
            proxy_port="${PROXY_URL##*:}"; proxy_port="${proxy_port%%/*}"
            ! validate_number "$proxy_port" || set -- "$@" "$proxy_port-$proxy_port" ;;
    esac
    ports_new="$reserved"
    for ports_want in "$@"; do
        ports_from="${ports_want%-*}"; ports_to="${ports_want##*-}"
        [ "$ports_from" -ge 1 ] || ports_from=1
        [ "$ports_to" -le 65535 ] || ports_to=65535
        [ "$ports_from" -le "$ports_to" ] || continue
        # The kernel joins neighbours, so one entry covers a range that is there already.
        ports_known=0; ports_ifs="$IFS"; IFS=,
        for ports_have in $ports_new; do
            [ "${ports_have%-*}" -gt "$ports_from" ] || [ "${ports_have##*-}" -lt "$ports_to" ] || ports_known=1
        done
        IFS="$ports_ifs"
        [ "$ports_known" = 1 ] || ports_new="${ports_new:+$ports_new,}$ports_from-$ports_to"
    done
    [ "$ports_new" = "$reserved" ] || printf '%s\n' "$ports_new" 2>/dev/null > "$RESERVED_PORTS_FILE" || :
}

state_get() {
    key="$1"
    if [ -f "$STATE_FILE" ]; then
        sed -n "s/^${key}=//p" "$STATE_FILE" 2>/dev/null | tail -n 1
    fi
}

# check-all runs in the background under its own lock and writes the same file
# as the main loop, so every read-modify-write holds this short lock. A holder
# only copies a few lines; one that is still there after five seconds is dead.
state_lock() {
    state_waited=0
    while ! mkdir "$STATE_FILE.lock" 2>/dev/null; do
        state_waited=$((state_waited + 1))
        # Take the stale lock over instead of waiting for ever.
        [ "$state_waited" -le 5 ] || return 0
        sleep 1
    done
}

state_unlock() {
    rmdir "$STATE_FILE.lock" 2>/dev/null || true
}

state_snapshot() {
    OVERALL_FAILCOUNT=""
    OVERALL_ROTATE_FAILS=""
    OVERALL_NEXT_ROTATE_TS=""
    OVERALL_LAST_HTTP_CODE=""
    OVERALL_LAST_STATUS=""
    OVERALL_LAST_TS=""
    OVERALL_LAST_HUMAN=""
    OVERALL_LAST_SUCCESS_HASH=""
    OVERALL_LAST_APPLIED_HASH=""
    OVERALL_LAST_LINK_SCAN_TS=""
    OVERALL_LAST_LINK_SCAN_HUMAN=""
    OVERALL_LAST_LINK_SCAN_STATUS=""
    OVERALL_LAST_LINK_SCAN_ALIVE=""
    OVERALL_LAST_LINK_SCAN_TOTAL=""
    # One pass over the file; the last line of a key wins, as with state_get.
    if [ -f "$STATE_FILE" ]; then
        while IFS= read -r state_line || [ -n "$state_line" ]; do
            state_value="${state_line#*=}"
            case "$state_line" in
                FAILCOUNT=*) OVERALL_FAILCOUNT="$state_value" ;;
                ROTATE_FAILS=*) OVERALL_ROTATE_FAILS="$state_value" ;;
                NEXT_ROTATE_TS=*) OVERALL_NEXT_ROTATE_TS="$state_value" ;;
                LAST_HTTP_CODE=*) OVERALL_LAST_HTTP_CODE="$state_value" ;;
                LAST_STATUS=*) OVERALL_LAST_STATUS="$state_value" ;;
                LAST_TS=*) OVERALL_LAST_TS="$state_value" ;;
                LAST_TS_HUMAN=*) OVERALL_LAST_HUMAN="$state_value" ;;
                LAST_SUCCESS_HASH=*) OVERALL_LAST_SUCCESS_HASH="$state_value" ;;
                LAST_APPLIED_HASH=*) OVERALL_LAST_APPLIED_HASH="$state_value" ;;
                LAST_LINK_SCAN_TS=*) OVERALL_LAST_LINK_SCAN_TS="$state_value" ;;
                LAST_LINK_SCAN_HUMAN=*) OVERALL_LAST_LINK_SCAN_HUMAN="$state_value" ;;
                LAST_LINK_SCAN_STATUS=*) OVERALL_LAST_LINK_SCAN_STATUS="$state_value" ;;
                LAST_LINK_SCAN_ALIVE=*) OVERALL_LAST_LINK_SCAN_ALIVE="$state_value" ;;
                LAST_LINK_SCAN_TOTAL=*) OVERALL_LAST_LINK_SCAN_TOTAL="$state_value" ;;
            esac
        done < "$STATE_FILE"
    fi
    validate_number "$OVERALL_FAILCOUNT" || OVERALL_FAILCOUNT=0
    validate_number "$OVERALL_ROTATE_FAILS" || OVERALL_ROTATE_FAILS=0
    validate_number "$OVERALL_NEXT_ROTATE_TS" || OVERALL_NEXT_ROTATE_TS=0

    [ -n "$OVERALL_LAST_HTTP_CODE" ] || OVERALL_LAST_HTTP_CODE="-"
    [ -n "$OVERALL_LAST_STATUS" ] || OVERALL_LAST_STATUS="-"
    [ -n "$OVERALL_LAST_TS" ] || OVERALL_LAST_TS="0"
    [ -n "$OVERALL_LAST_HUMAN" ] || OVERALL_LAST_HUMAN="-"
    validate_number "$OVERALL_LAST_LINK_SCAN_TS" || OVERALL_LAST_LINK_SCAN_TS=0
    [ -n "$OVERALL_LAST_LINK_SCAN_HUMAN" ] || OVERALL_LAST_LINK_SCAN_HUMAN="-"
    [ -n "$OVERALL_LAST_LINK_SCAN_STATUS" ] || OVERALL_LAST_LINK_SCAN_STATUS="-"
    validate_number "$OVERALL_LAST_LINK_SCAN_ALIVE" || OVERALL_LAST_LINK_SCAN_ALIVE=0
    validate_number "$OVERALL_LAST_LINK_SCAN_TOTAL" || OVERALL_LAST_LINK_SCAN_TOTAL=0
}

state_text() {
    cat <<EOF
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
EOF
}

state_write() {
    state_tmp="$STATE_FILE.tmp.$$"
    # Renamed into place so a reader never sees a half-written file. When the RAM disk has no
    # room for a second one, the state takes the place of the old: an empty file would lose the
    # count of failures and the link at work.
    if state_text > "$state_tmp" 2>/dev/null; then mv -f "$state_tmp" "$STATE_FILE"
    else rm -f "$state_tmp"; state_text 2>/dev/null > "$STATE_FILE"; fi
}

set_failcount() {
    state_lock
    state_snapshot
    OVERALL_FAILCOUNT="$1"
    state_write
    state_unlock
}

set_last_result() {
    code="$1"
    status="$2"
    state_lock
    state_snapshot
    OVERALL_LAST_HTTP_CODE="$code"
    OVERALL_LAST_STATUS="$status"
    OVERALL_LAST_TS="$(now_ts)"
    OVERALL_LAST_HUMAN="$(now_human)"
    state_write
    state_unlock
}

set_last_success_hash() {
    state_lock
    state_snapshot
    OVERALL_LAST_SUCCESS_HASH="$1"
    state_write
    state_unlock
}

set_last_applied_hash() {
    state_lock
    state_snapshot
    OVERALL_LAST_APPLIED_HASH="$1"
    state_write
    state_unlock
}

set_last_link_scan() {
    status="$1"
    alive="$2"
    total="$3"
    state_lock
    state_snapshot
    OVERALL_LAST_LINK_SCAN_TS="$(now_ts)"
    OVERALL_LAST_LINK_SCAN_HUMAN="$(now_human)"
    OVERALL_LAST_LINK_SCAN_STATUS="$status"
    OVERALL_LAST_LINK_SCAN_ALIVE="$alive"
    OVERALL_LAST_LINK_SCAN_TOTAL="$total"
    state_write
    state_unlock
}

read_failcount() {
    state_snapshot
    echo "$OVERALL_FAILCOUNT"
}

reset_failcount() {
    state_lock
    state_snapshot
    OVERALL_FAILCOUNT=0
    OVERALL_ROTATE_FAILS=0
    OVERALL_NEXT_ROTATE_TS=0
    state_write
    state_unlock
}

# A failed rotation has just walked the whole list. Repeating that on every cycle
# keeps the router busy for nothing, so the pause doubles from one interval up to
# ten minutes. The active proxy is still checked every cycle, and a success there
# clears the pause.
ROTATE_BACKOFF_MAX="${ROTATE_BACKOFF_MAX:-600}"

note_rotate_failure() {
    state_lock
    state_snapshot
    OVERALL_ROTATE_FAILS=$((OVERALL_ROTATE_FAILS + 1))
    backoff="$INTERVAL"
    step=1
    while [ "$step" -lt "$OVERALL_ROTATE_FAILS" ] && [ "$backoff" -lt "$ROTATE_BACKOFF_MAX" ]; do
        backoff=$((backoff * 2))
        step=$((step + 1))
    done
    if [ "$backoff" -gt "$ROTATE_BACKOFF_MAX" ]; then
        backoff="$ROTATE_BACKOFF_MAX"
        [ "$backoff" -ge "$INTERVAL" ] || backoff="$INTERVAL"
    fi
    OVERALL_NEXT_ROTATE_TS=$(($(now_ts) + backoff))
    state_write
    state_unlock
    log_msg "следующая попытка ротации не раньше чем через ${backoff}s"
}

rotate_backoff_left() {
    state_snapshot
    left=$((OVERALL_NEXT_ROTATE_TS - $(now_ts)))
    # A clock stepped backwards (NTP after boot) must not freeze rotation.
    if [ "$left" -le 0 ] || [ "$left" -gt $((ROTATE_BACKOFF_MAX + INTERVAL)) ]; then
        left=0
    fi
    printf '%s\n' "$left"
}

read_last_success_hash() {
    state_snapshot
    printf '%s\n' "$OVERALL_LAST_SUCCESS_HASH"
}

link_state_file() {
    printf '%s/%s.state\n' "$LINK_STATE_DIR" "$1"
}

link_state_get() {
    hash="$1"
    key="$2"
    file="$(link_state_file "$hash")"
    if [ -f "$file" ]; then
        sed -n "s/^${key}=//p" "$file" 2>/dev/null | tail -n 1
    fi
}

write_link_state() {
    hash="$1"
    status="$2"
    code="$3"
    checked_ts="$4"
    checked_human="$5"
    cooldown_ts="$6"
    cooldown_human="$7"
    request_ms="${8:-0}"
    request_text="${9:-}"
    urls="${10:-}"
    validate_number "$request_ms" || request_ms=0
    [ -n "$request_text" ] || request_text="-"
    cat > "$(link_state_file "$hash")" <<EOF
LINK_HASH=$hash
LAST_STATUS=$status
LAST_HTTP_CODE=$code
LAST_CHECKED_TS=$checked_ts
LAST_CHECKED_HUMAN=$checked_human
LAST_REQUEST_TIME_MS=$request_ms
LAST_REQUEST_TIME_TEXT=$request_text
COOLDOWN_UNTIL_TS=$cooldown_ts
COOLDOWN_UNTIL_HUMAN=$cooldown_human
EOF
    [ -z "$urls" ] || printf 'LAST_URLS=%s\nLAST_URLS_FAILED=%s\n' "$urls" "${11:-}" >> "$(link_state_file "$hash")"
}

# Progress of a full check, for LuCI. Shell builtins and one line in tmpfs only:
# this runs for every link, and a process each would slow the check down.
# Outside a full check SCAN_ACTIVE is empty and nothing is written.
SCAN_ACTIVE=""

scan_progress_write() {
    [ -n "$SCAN_ACTIVE" ] || return 0
    printf '%s %s %s %s %s %s\n' "$SCAN_TOTAL" $((SCAN_OK + SCAN_FAILED + SCAN_UNSUPPORTED)) \
        "$SCAN_OK" "$SCAN_FAILED" "$SCAN_UNSUPPORTED" "$SCAN_NOW" > "$SCAN_PROGRESS_FILE"
}

scan_progress_start() { # <total>
    SCAN_ACTIVE=1
    SCAN_TOTAL="$1"; SCAN_OK=0; SCAN_FAILED=0; SCAN_UNSUPPORTED=0; SCAN_NOW=0
    scan_progress_write
}

scan_progress_now() { # <links being checked>
    SCAN_NOW="$1"
    scan_progress_write
}

scan_progress_note() { # <ok|failed|unsupported> [count]
    [ -n "$SCAN_ACTIVE" ] || return 0
    case "$1" in
        ok) SCAN_OK=$((SCAN_OK + ${2:-1})) ;;
        unsupported) SCAN_UNSUPPORTED=$((SCAN_UNSUPPORTED + ${2:-1})) ;;
        *) SCAN_FAILED=$((SCAN_FAILED + ${2:-1})) ;;
    esac
    scan_progress_write
}

scan_progress_end() {
    SCAN_ACTIVE=""
    rm -f "$SCAN_PROGRESS_FILE"
}

mark_link_alive() {
    hash="$1"
    code="$2"
    request_ms="${3:-0}"
    request_text="${4:-}"
    ts="$(now_ts)"
    human="$(now_human)"
    write_link_state "$hash" "alive" "$code" "$ts" "$human" "0" "-" "$request_ms" "$request_text" "${5:-}" "${6:-}"
}

mark_link_dead() {
    hash="$1"
    code="$2"
    request_ms="${3:-0}"
    request_text="${4:-}"
    ts="$(now_ts)"
    human="$(now_human)"
    cooldown_ts=0
    cooldown_human="-"
    if [ "$EXCLUDE_DEAD" = "1" ] && [ "$COOLDOWN_SECONDS" -gt 0 ]; then
        cooldown_ts=$((ts + COOLDOWN_SECONDS))
        cooldown_human="$(date -d "@$cooldown_ts" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo "$cooldown_ts")"
    fi
    write_link_state "$hash" "dead" "$code" "$ts" "$human" "$cooldown_ts" "$cooldown_human" "$request_ms" "$request_text"
}

# A link whose protocol the active engine cannot run. Distinct from dead: nothing
# was measured, the server was never contacted, and switching engines can make it
# usable again with no change to the link. It gets no cooldown for the same
# reason -- there is no failure to back off from.
mark_link_unsupported() {
    hash="$1"
    reason="${2:-unknown}"
    ts="$(now_ts)"
    human="$(now_human)"
    # The converter's wording when it gave one -- it names the transport, not just
    # the protocol -- otherwise the protocol name is all we have.
    case "$reason" in
        *" "*) text="$reason" ;;
        *) text="$reason не поддерживается ядром ${PROBE_LABEL:-$PROXY_ENGINE}" ;;
    esac
    LINK_UNSUPPORTED=1
    write_link_state "$hash" "unsupported" "000" "$ts" "$human" "0" "-" "0" "$text"
}

cooldown_active() {
    hash="$1"
    [ "$EXCLUDE_DEAD" = "1" ] || return 1
    until_ts="$(link_state_get "$hash" COOLDOWN_UNTIL_TS)"
    validate_number "$until_ts" || return 1
    [ "$until_ts" -gt "$(now_ts)" ]
}


cleanup_test_instance() {
    if [ -n "$TEST_PID" ]; then
        kill "$TEST_PID" 2>/dev/null || true
        sleep 1
        kill -9 "$TEST_PID" 2>/dev/null || true
        TEST_PID=""
    fi
    lane_close
    if [ -n "$TEST_DIR" ] && [ -d "$TEST_DIR" ]; then
        rm -rf "$TEST_DIR"
        TEST_DIR=""
    fi
}

acquire_lock_dir() {
    lock_dir="$1"
    busy_msg="$2"
    if mkdir "$lock_dir" 2>/dev/null; then
        printf '%s\n' "$$" > "$lock_dir/pid" 2>/dev/null || true
        return 0
    fi
    holder_pid=""
    if [ -f "$lock_dir/pid" ]; then
        holder_pid="$(cat "$lock_dir/pid" 2>/dev/null)"
    fi
    if ! validate_number "$holder_pid" || ! kill -0 "$holder_pid" 2>/dev/null; then
        rm -f "$lock_dir/pid" 2>/dev/null || true
        rmdir "$lock_dir" 2>/dev/null || true
        if mkdir "$lock_dir" 2>/dev/null; then
            printf '%s\n' "$$" > "$lock_dir/pid" 2>/dev/null || true
            log_msg "снята блокировка, оставшаяся от завершённого процесса"
            return 0
        fi
    fi
    [ -n "$busy_msg" ] && log_msg "$busy_msg"
    return 1
}

release_lock_dir() {
    lock_dir="$1"
    rm -f "$lock_dir/pid" 2>/dev/null || true
    rmdir "$lock_dir" 2>/dev/null || true
}

acquire_lock() {
    acquire_lock_dir "$LOCK_DIR" "watchdog занят другой операцией"
}

acquire_scan_lock() {
    acquire_lock_dir "$SCAN_LOCK_DIR" "check-all уже выполняется"
}

release_lock() {
    cleanup_test_instance
    release_lock_dir "$LOCK_DIR"
}

release_scan_lock() {
    cleanup_test_instance
    release_lock_dir "$SCAN_LOCK_DIR"
}

# A trial of TPROXY settings (tproxy_manager/safe_apply.lua) is not finished: the engine
# must not be switched under it. Asked after taking the lock; the trial waits for the lock.
settings_trial_active() {
    _txn="${TPM_TXN_DIR:-/etc/tproxy-manager/.safe-apply/txn}"
    [ -f "$_txn/stage" ] || return 1
    read -r _stage _reason < "$_txn/stage" || true
    # Decided in this boot, perhaps with the flash not writable: see decide() there.
    if [ -f "${TPM_TXN_RAM:-/var/run/tproxy-manager.safe-apply}/decided" ]; then
        _id=""; _now=""
        read -r _id _now _reason < "${TPM_TXN_RAM:-/var/run/tproxy-manager.safe-apply}/decided" || true
        [ -z "$_id" ] || [ "$_id" != "$(cat "$_txn/id" 2>/dev/null)" ] || _stage="$_now"
    fi
    case "$_stage" in ''|prepared|confirmed|rolled_back) return 1 ;; esac
    # The settings are back, only the service of resource routing is not, and that may last:
    # a server that fails has to be replaced meanwhile.
    [ "$_stage $_reason" != "rollback_incomplete service" ] || return 1
    return 0
}

with_lock_begin() {
    acquire_lock || return 1
}

with_lock_end() {
    release_lock
}

with_scan_lock_begin() {
    acquire_scan_lock || return 1
}

with_scan_lock_end() {
    release_scan_lock
}
