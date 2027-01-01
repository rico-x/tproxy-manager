#!/bin/sh
# TPROXY via nftables (IPv4+IPv6, multi-iface, SRC only/bypass) — OpenWrt friendly
#
# Описание:
#   Скрипт настраивает прозрачное проксирование (TPROXY) трафика через nftables
#   для IPv4/IPv6 на OpenWrt с nft v1.1.1. Работает идемпотентно: перед стартом
#   очищает созданные им правила маршрутизации и nft-таблицу.
#
# Возможности:
# - Несколько интерфейсов-источников (LAN_IFACES), по умолчанию br-lan; можно перечислять: "br-lan wg0 tun0".
# - Режим портов: "bypass" (исключить перечисленные) | "only" (проксировать ТОЛЬКО перечисленные).
# - Режимы по источникам (SRC_MODE): off | only | bypass.
# - Исключения по dst (приватные/пользовательские/on-link/порты) применяются в любом SRC_MODE.
# - Совместимо с nft v1.1.1: без auto-merge и без "return invert".
# - Идемпотентно: перед start чистим свои ip rule/route и nft-таблицу.
# - Полное отключение IPv6 по флагу ENV IPV6_ENABLED=0 или UCI option ipv6_enabled '0'.
#
# --------------------------- UCI КОНФИГ (опционально) ---------------------------
#   config main 'main'
#     option log_enabled '1'
#     option nft_table    'tp_mgr'
#     option ifaces       'br-lan wg0'
#     option ipv6_enabled '1'
#     option tproxy_port      '61219'
#     option tproxy_port_tcp  '61219'
#     option tproxy_port_udp  '61219'
#     option fwmark_tcp  '0x1'
#     option fwmark_udp  '0x2'
#     option rttab_tcp   '100'
#     option rttab_udp   '101'
#     option port_mode   'bypass'    # bypass|only
#     option ports_file  '/etc/tproxy-manager/tproxy-manager.ports'
#     option bypass_v4_file '/etc/tproxy-manager/tproxy-manager.v4'
#     option bypass_v6_file '/etc/tproxy-manager/tproxy-manager.v6'
#     option src_mode          'off' # off|only|bypass
#     option src_only_v4_file  '/etc/tproxy-manager/tproxy-manager.src4.only'
#     option src_only_v6_file  '/etc/tproxy-manager/tproxy-manager.src6.only'
#     option src_bypass_v4_file '/etc/tproxy-manager/tproxy-manager.src4.bypass'
#     option src_bypass_v6_file '/etc/tproxy-manager/tproxy-manager.src6.bypass'
#
# ПОРТ-ФАЙЛ (пример):
#   80
#   tcp:443
#   udp:53
#   both:123
#   1000-2000
#   udp:6000-7000
#
# Запуск:
#   tproxy-manager start [-q] [bypass|only]
#   tproxy-manager restart [-q] [bypass|only]
#   tproxy-manager stop|status|diag [-q]

set -eu
# set -e : падать при ошибке любой команды
# set -u : падать при обращении к несуществующим переменным

# ===== ДЕФОЛТЫ (ENV/UCI могут перекрыть) =====
# Базовые параметры TPROXY-портов, меток и таблиц маршрутизации
TPORT_DEFAULT="${TPORT_DEFAULT:-61219}"
TPORT_TCP="${TPORT_TCP:-$TPORT_DEFAULT}"
TPORT_UDP="${TPORT_UDP:-$TPORT_DEFAULT}"

FWMARK_TCP="${FWMARK_TCP:-0x1}"
FWMARK_UDP="${FWMARK_UDP:-0x2}"
RTTAB_TCP="${RTTAB_TCP:-100}"
RTTAB_UDP="${RTTAB_UDP:-101}"

# Файл фактически применённого состояния. Нужен потому, что очистка «по
# текущему UCI» ломается ровно тогда, когда UCI поменяли: если сменить
# nft_table/fwmark/rttab и перезапуститься, старые объекты удалить уже
# нечем — их имена известны только из предыдущего запуска. Осиротевшая
# nft-таблица при этом остаётся с живым prerouting-хуком и продолжает
# заворачивать трафик в порт, где уже никто не слушает.
STATE_FILE="${STATE_FILE:-/var/run/tproxy-manager.state}"

# Резервный файл состояния. Пишется, когда основной state записать не
# удалось (например, /var/run переполнен или подменён каталогом): без него
# следующий запуск не знал бы, какие объекты уже созданы, и они остались бы
# висеть навсегда. Имеет приоритет над основным при чтении.
RECOVERY_FILE="${STATE_FILE}.recovery"

# Правила и маршруты, которые создал этот скрипт: строка пишется до каждого создания и
# после каждого удаления, поэтому прерванный запуск не оставляет ничего неучтённого. В
# state лежит копия на случай, если этот файл пропадёт.
OWNED_FILE="${STATE_FILE%.state}.owned"

# Отпечаток LAN на момент последнего применения и отметка "start не состоялся,
# потому что интерфейса ещё нет". По ним команда refresh решает, нужно ли
# что-то делать; без них она ничего не трогает.
LAN_SIG_FILE="${STATE_FILE}.lan"
PENDING_FILE="${STATE_FILE}.pending"
PROC_NET="${PROC_NET:-/proc/net}"

# Модель последнего успешного применения: параметры и копии списков, из которых
# построены работающие правила. Настройки на диске могли измениться позже, поэтому
# по ним нельзя узнать, что работает сейчас. Только в памяти, как и сами правила.
APPLIED_DIR="${STATE_FILE%.state}.applied"

# Пробное применение (tproxy_manager/safe_apply.lua): его запись на диске и номер,
# который исполнитель передаёт в TPM_TXN.
TXN_DIR="${TPM_TXN_DIR:-/etc/tproxy-manager/.safe-apply/txn}"
TXN_RAM="${TPM_TXN_RAM:-/var/run/tproxy-manager.safe-apply}"
SAFE_APPLY="${TPM_SAFE_APPLY:-/usr/libexec/tproxy-manager/safe-apply}"

# Временные файлы одного запуска лежат в ПРИВАТНОМ каталоге 0700, а не прямо
# в /tmp по путям с $$. Прежняя схема была уязвима: PID предсказуем, /tmp имеет
# режим 1777, поэтому локальный пользователь заранее создавал симлинк по
# ожидаемому пути, и root писал nft-конфиг сквозь него в чужой файл — это
# воспроизведено на роутере. Каталог создаётся ЭКСКЛЮЗИВНО (`mkdir` без -p
# падает, если имя уже существует в любом виде) и проверяется по владельцу и
# режиму; внутрь него посторонний уже не заглянет.
TMP_ROOT="${TMP_ROOT:-/tmp}"
RUNDIR=""

# tmp_rand: короткая случайная строка. `od` есть не во всех сборках busybox,
# поэтому пробуем hexdump, затем md5sum от случайных байт. Случайность здесь
# нужна не для секретности, а чтобы предсказуемым именем нельзя было заранее
# занять путь и устроить отказ в обслуживании.
tmp_rand(){
  _r=""
  if command -v hexdump >/dev/null 2>&1; then
    _r="$(dd if=/dev/urandom bs=8 count=1 2>/dev/null | hexdump -v -e '1/1 "%02x"' 2>/dev/null)" || _r=""
  fi
  if [ -z "$_r" ] && command -v md5sum >/dev/null 2>&1; then
    _r="$(dd if=/dev/urandom bs=8 count=1 2>/dev/null | md5sum 2>/dev/null | cut -c1-16)" || _r=""
  fi
  [ -n "$_r" ] || _r="$$.$(date +%s 2>/dev/null || echo 0)"
  printf "%s" "$_r"
}

# rundir_create: приватный каталог этого запуска. Имя несёт PID, чтобы
# `sweep_stale_tmp` мог отличить брошенный каталог от живого.
rundir_create(){
  [ -n "$RUNDIR" ] && return 0
  _i=0
  while [ "$_i" -lt 8 ]; do
    _i=$((_i+1))
    _cand="$TMP_ROOT/.tpm-run.$$.$(tmp_rand)"
    if mkdir -m 0700 "$_cand" 2>/dev/null; then
      # Проверяем то, что получили: каталог, наш, 0700 — иначе не используем.
      _own="$(ls -ldn "$_cand" 2>/dev/null | awk '{print $1" "$3}')"
      case "$_own" in
        drwx------\ 0) RUNDIR="$_cand"; return 0 ;;
      esac
      rm -rf "$_cand" 2>/dev/null || true
      return 1
    fi
  done
  return 1
}

# Пути внутри RUNDIR присваиваются после его создания (rundir_init).
RULESET_NEW=""        # желаемый набор ip rule
RULESET_OLD=""        # наши правила, которые были до этого запуска
CREATED_RULES=""      # созданное ИМЕННО этим запуском
CREATED_ROUTES=""
NFT_CONFIG=""         # собранный batch до nft --check
STALE_LEFT=""         # объекты прежних версий, которые не удалось убрать
STALE_ROUTES_LEFT=""
STALE_NFT_LEFT=""

rundir_init(){
  rundir_create || { echo "error: could not create a private temp directory under $TMP_ROOT" >&2; exit 1; }
  RULESET_NEW="$RUNDIR/rules-new"
  RULESET_OLD="$RUNDIR/rules-old"
  CREATED_RULES="$RUNDIR/rules-created"
  CREATED_ROUTES="$RUNDIR/routes-created"
  NFT_CONFIG="$RUNDIR/nft"
  STALE_LEFT="$RUNDIR/stale-rules"
  STALE_ROUTES_LEFT="$RUNDIR/stale-routes"
  STALE_NFT_LEFT="$RUNDIR/stale-nft"
  : > "$STALE_LEFT"; : > "$STALE_ROUTES_LEFT"; : > "$STALE_NFT_LEFT"
}

# ===== ГЛОБАЛЬНАЯ БЛОКИРОВКА ЖИЗНЕННОГО ЦИКЛА =====
# start/stop/restart меняют одни и те же объекты: policy-правила, nft-таблицу,
# файл состояния и его recovery. Запущенные одновременно (init.d + LuCI +
# watchdog — обычная ситуация), они перемешивали эти изменения: один запуск
# удалял правила, которые другой только что создал, а nft-commit и запись
# state приходили в произвольном порядке. Взаимное исключение — единственный
# способ этого не допустить.
#
# Реализация совпадает с остальным пакетом: каталог в root-only 0700 корне,
# `mkdir` как атомарный примитив, владелец в файле pid, и владелец считается
# мёртвым только когда его процесса действительно нет.
LOCK_ROOT="${LOCK_ROOT:-/var/lock/tproxy-manager}"
LIFECYCLE_LOCK="$LOCK_ROOT/tproxy-lifecycle.lock"
LOCK_HELD=0
LOCK_WAIT_SECONDS="${LOCK_WAIT_SECONDS:-30}"

lock_root_ok(){
  # /var/lock тоже 1777, поэтому корень либо создаём сами, либо принимаем
  # только настоящий каталог root:0700.
  if mkdir -m 0700 "$LOCK_ROOT" 2>/dev/null; then return 0; fi
  _lr="$(ls -ldn "$LOCK_ROOT" 2>/dev/null | awk '{print $1" "$3}')"
  case "$_lr" in
    drwx------\ 0) return 0 ;;
  esac
  chmod 0700 "$LOCK_ROOT" 2>/dev/null || true
  _lr="$(ls -ldn "$LOCK_ROOT" 2>/dev/null | awk '{print $1" "$3}')"
  case "$_lr" in
    drwx------\ 0) return 0 ;;
  esac
  return 1
}

lock_release(){
  [ "$LOCK_HELD" -eq 1 ] || return 0
  rm -rf "$LIFECYCLE_LOCK" 2>/dev/null || true
  LOCK_HELD=0
  return 0
}

# lock_acquire: ждём до LOCK_WAIT_SECONDS, затем отказываемся. Отказ лучше
# параллельного выполнения: вызывающий увидит ненулевой код и сообщение, а не
# наполовину переписанную конфигурацию.
lock_acquire(){
  [ "$LOCK_HELD" -eq 0 ] || return 0
  lock_root_ok || { say "error: refusing to run: unsafe lock directory $LOCK_ROOT"; return 1; }
  _waited=0
  while :; do
    if mkdir "$LIFECYCLE_LOCK" 2>/dev/null; then
      # Записанный PID — единственное, по чему следующий вызов отличит живого
      # владельца от умершего. Если он не записался, замок остаётся ownerless,
      # и через пять секунд его снимет любой другой процесс прямо посреди нашей
      # работы. Поэтому такой замок сразу отдаём и отказываемся.
      if ! echo "$$" > "$LIFECYCLE_LOCK/pid" 2>/dev/null; then
        rm -rf "$LIFECYCLE_LOCK" 2>/dev/null || true
        say "error: could not record the lock owner pid"
        return 1
      fi
      _check="$(cat "$LIFECYCLE_LOCK/pid" 2>/dev/null || true)"
      if [ "$_check" != "$$" ]; then
        rm -rf "$LIFECYCLE_LOCK" 2>/dev/null || true
        say "error: could not record the lock owner pid"
        return 1
      fi
      LOCK_HELD=1
      return 0
    fi
    _owner="$(cat "$LIFECYCLE_LOCK/pid" 2>/dev/null || true)"
    case "$_owner" in
      ''|*[!0-9]*) _owner="" ;;
    esac
    if [ -n "$_owner" ] && [ ! -d "/proc/$_owner" ]; then
      # Владелец умер, не сняв замок.
      say "warning: removing a lock left by dead pid $_owner"
      rm -rf "$LIFECYCLE_LOCK" 2>/dev/null || true
      continue
    fi
    if [ -z "$_owner" ] && [ "$_waited" -ge 5 ]; then
      # Замок без владельца: либо кто-то между mkdir и записью pid (это
      # мгновение), либо он там умер. Пять секунд отделяют одно от другого.
      say "warning: removing an ownerless lock"
      rm -rf "$LIFECYCLE_LOCK" 2>/dev/null || true
      continue
    fi
    [ "$_waited" -ge "$LOCK_WAIT_SECONDS" ] && {
      say "error: another tproxy-manager lifecycle operation is in progress (pid ${_owner:-unknown})"
      return 1
    }
    sleep 1
    _waited=$((_waited+1))
  done
}

# Настраиваемые приоритеты ip rule
RULE_PRIO_TCP="${RULE_PRIO_TCP:-10000}"
RULE_PRIO_UDP="${RULE_PRIO_UDP:-10001}"

# Имя nft-таблицы и список интерфейсов источника
NFT_TABLE="${NFT_TABLE:-tp_mgr}"
LAN_IFACES="${LAN_IFACES:-br-lan}"

# Файлы с исключениями/портами
BYPASS_V4_FILE="${BYPASS_V4_FILE:-/etc/tproxy-manager/tproxy-manager.v4}"
BYPASS_V6_FILE="${BYPASS_V6_FILE:-/etc/tproxy-manager/tproxy-manager.v6}"
BYPASS_PORTS_FILE="${BYPASS_PORTS_FILE:-/etc/tproxy-manager/tproxy-manager.ports}"

# Режимы по источникам: off|only|bypass и файлы для них
SRC_MODE="${SRC_MODE:-off}"  # off|only|bypass
SRC_ONLY_V4_FILE="${SRC_ONLY_V4_FILE:-/etc/tproxy-manager/tproxy-manager.src4.only}"
SRC_ONLY_V6_FILE="${SRC_ONLY_V6_FILE:-/etc/tproxy-manager/tproxy-manager.src6.only}"
SRC_BYPASS_V4_FILE="${SRC_BYPASS_V4_FILE:-/etc/tproxy-manager/tproxy-manager.src4.bypass}"
SRC_BYPASS_V6_FILE="${SRC_BYPASS_V6_FILE:-/etc/tproxy-manager/tproxy-manager.src6.bypass}"

# Режим портов по умолчанию
PORT_MODE_DEFAULT="${PORT_MODE_DEFAULT:-bypass}"  # bypass|only

# Встроенные приватные сети (v4/v6), не отправляем в прокси
BYPASS_CIDRS4_DEFAULT="10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 127.0.0.0/8 169.254.0.0/16 224.0.0.0/4 240.0.0.0/4 100.64.0.0/10"
BYPASS_CIDRS6_DEFAULT="::1/128 fc00::/7 fe80::/10 ff00::/8"

# Логирование
LOGGER_TAG="${LOGGER_TAG:-tproxy-manager}"
LOG_ENABLED="${LOG_ENABLED:-1}"
QUIET="${QUIET:-0}"

# Включение IPv6
IPV6_ENABLED="${IPV6_ENABLED:-1}"

# ===== ХЕЛПЕРЫ =====
# say/log: единая точка вывода в stdout/syslog
say(){ [ "$QUIET" -eq 1 ] && return 0; echo "$*"; }
log(){ [ "$LOG_ENABLED" -eq 1 ] && logger -t "$LOGGER_TAG" -- "$*"; [ "$QUIET" -eq 1 ] || echo "$LOGGER_TAG: $*"; }

# sweep_stale_tmp: убрать собственные временные файлы, оставшиеся от
# прерванных запусков. Обычный путь чистит за собой сам, но процесс может
# быть убит (сигнал, ошибка под `set -e`), и без этой уборки такие файлы
# копились бы в tmpfs до перезагрузки. Трогаем строго свой префикс и
# только файлы, чей PID уже не существует.
sweep_stale_tmp(){
  # Каталоги этого пакета: .tpm-run.<pid>.<rand>. PID берётся из имени, а не из
  # конца строки — случайный суффикс идёт последним.
  for _d in "$TMP_ROOT"/.tpm-run.*; do
    [ -d "$_d" ] || continue
    _pid="${_d#*/.tpm-run.}"
    _pid="${_pid%%.*}"
    case "$_pid" in
      ''|*[!0-9]*) continue ;;
    esac
    [ "$_pid" = "$$" ] && continue
    [ -d "/proc/$_pid" ] && continue
    rm -rf "$_d" 2>/dev/null || true
  done
  # Плоские файлы прежней схемы: остаются на роутерах, обновившихся с
  # предыдущей версии, и без этого висели бы в tmpfs до перезагрузки.
  for _f in "$TMP_ROOT"/.tpm-rules-*.* "$TMP_ROOT"/.tpm-routes-*.* "$TMP_ROOT"/.tpm-nft.* \
            "$TMP_ROOT"/.tpm-stale-*.* "$TMP_ROOT"/.tpm-retry-left.*; do
    [ -f "$_f" ] || continue
    _pid="${_f##*.}"
    case "$_pid" in
      ''|*[!0-9]*) continue ;;
    esac
    [ "$_pid" = "$$" ] && continue
    [ -d "/proc/$_pid" ] && continue
    rm -f "$_f" 2>/dev/null || true
  done
  return 0
}

# preflight: проверка наличия необходимых утилит (BusyBox)
preflight(){
  sweep_stale_tmp
  # Приватный каталог этого запуска создаётся до первой временной записи.
  rundir_init
  for b in nft ip awk sed grep mktemp tr cut sort xargs; do
    command -v "$b" >/dev/null 2>&1 || { say "missing binary: $b"; exit 1; }
  done
}

# usage: краткая справка по CLI
usage(){
  cat <<EOF
Usage: $0 [-q] {start|stop|restart|refresh|reapply|status|diag} [bypass|only]
  refresh  rebuild the running rules after a change of LAN addresses
  reapply  the same rules once more, from the settings they were built from
Flags:
  -q, --quiet      Quiet mode.

ENV:
  IPV6_ENABLED=0   Disable IPv6 completely.
  RULE_PRIO_TCP / RULE_PRIO_UDP  (defaults: 10000 / 10001)

Ports file ($BYPASS_PORTS_FILE) examples:
  80
  tcp:443
  udp:53
  1000-2000
  udp:6000-7000
EOF
}

# parse_args: разбор аргументов команды и режима портов
parse_args(){
  QUIET=0; CMD=""; MODE_ARG=""; CMD_ARG=""
  while [ $# -gt 0 ]; do
    case "$1" in
      -q|--quiet) QUIET=1; shift ;;
      start|stop|restart|status|diag|refresh|reapply|check|check-list|check-objects|model|verify) CMD="$1"; shift; case "${1:-}" in bypass|only) MODE_ARG="$1"; shift ;; esac ;;
      bypass|only) MODE_ARG="$1"; shift ;;
      /*|v4|v6|port) CMD_ARG="$1"; shift ;;
      *) usage; exit 1 ;;
    esac
  done
  [ -n "$CMD" ] || { usage; exit 1; }
  SET_CMD="$CMD"; SET_MODE="${MODE_ARG:-$PORT_MODE_DEFAULT}"
}

# ===== UCI =====
# cfg_load / cfg_get VAR key: one `uci show` for the whole section instead of one
# `uci get` process per option. A value is taken as is only when it is a plain
# single-line string; a list or a value with a quote or a line break is left to uci.
cfg_uci() { # a candidate is read from its own directory, without staged changes
  if [ -n "${TPM_UCI_DIR:-}" ]; then uci -c "$TPM_UCI_DIR" -t "$TPM_UCI_DIR/.staged" "$@"; else uci "$@"; fi
}

cfg_load() {
  CFG_LOADED=0
  _cfg_dump="$(cfg_uci -q show "tproxy-manager.main" 2>/dev/null || true)"
  # Split by the shell itself: `read` takes one system call per byte here.
  _cfg_ifs="$IFS"; IFS='
'; set -f
  for _cfg_line in $_cfg_dump; do
    case "$_cfg_line" in "tproxy-manager.main."*=*) ;; *) continue ;; esac
    _cfg_line="${_cfg_line#"tproxy-manager.main."}"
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
  [ "$_cfg_v" != "'" ] || _cfg_v="$(cfg_uci -q get "tproxy-manager.main.$2" 2>/dev/null || true)"
  eval "$1=\$_cfg_v"
}

# load_uci: подстановка конфигурации из UCI (если есть секция tproxy-manager.main)
load_uci(){
  cfg_get u_table nft_table
  cfg_get u_ifaces ifaces
  cfg_get u_log log_enabled
  cfg_get u_ipv6 ipv6_enabled
  [ -n "$u_table" ]  && NFT_TABLE="$u_table"
  [ -n "$u_ifaces" ] && LAN_IFACES="$u_ifaces"
  case "$u_log" in 0|1) LOG_ENABLED="$u_log" ;; esac
  case "$u_ipv6" in 0|1) IPV6_ENABLED="$u_ipv6" ;; esac

  cfg_get u_tport tproxy_port
  cfg_get u_tport_tcp tproxy_port_tcp
  cfg_get u_tport_udp tproxy_port_udp
  if [ -n "$u_tport" ]; then TPORT_TCP="$u_tport"; TPORT_UDP="$u_tport"; fi
  [ -n "$u_tport_tcp" ] && TPORT_TCP="$u_tport_tcp"
  [ -n "$u_tport_udp" ] && TPORT_UDP="$u_tport_udp"

  cfg_get u_fwmark_tcp fwmark_tcp
  cfg_get u_fwmark_udp fwmark_udp
  cfg_get u_rttab_tcp rttab_tcp
  cfg_get u_rttab_udp rttab_udp
  [ -n "$u_fwmark_tcp" ] && FWMARK_TCP="$u_fwmark_tcp"
  [ -n "$u_fwmark_udp" ] && FWMARK_UDP="$u_fwmark_udp"
  [ -n "$u_rttab_tcp" ] && RTTAB_TCP="$u_rttab_tcp"
  [ -n "$u_rttab_udp" ] && RTTAB_UDP="$u_rttab_udp"

  cfg_get u_mode port_mode
  cfg_get u_ports_file ports_file
  case "$u_mode" in bypass|only) PORT_MODE_DEFAULT="$u_mode" ;; esac
  [ -n "$u_ports_file" ] && BYPASS_PORTS_FILE="$u_ports_file"

  cfg_get u_bypass_v4 bypass_v4_file
  cfg_get u_bypass_v6 bypass_v6_file
  [ -n "$u_bypass_v4" ] && BYPASS_V4_FILE="$u_bypass_v4"
  [ -n "$u_bypass_v6" ] && BYPASS_V6_FILE="$u_bypass_v6"

  cfg_get u_srcmode src_mode
  cfg_get u_src_only4 src_only_v4_file
  cfg_get u_src_only6 src_only_v6_file
  cfg_get u_src_byp4 src_bypass_v4_file
  cfg_get u_src_byp6 src_bypass_v6_file
  case "$u_srcmode" in off|only|bypass) SRC_MODE="$u_srcmode" ;; esac
  [ -n "$u_src_only4" ] && SRC_ONLY_V4_FILE="$u_src_only4"
  [ -n "$u_src_only6" ] && SRC_ONLY_V6_FILE="$u_src_only6"
  [ -n "$u_src_byp4" ]  && SRC_BYPASS_V4_FILE="$u_src_byp4"
  [ -n "$u_src_byp6" ]  && SRC_BYPASS_V6_FILE="$u_src_byp6"
  return 0  # иначе set -e молча завершит скрипт, если последняя опция не задана
}

# ===== МОДЕЛЬ ПРИМЕНЕНИЯ =====
# Каталог с файлом params и копиями списков: всё, от чего зависят правила. start
# сначала делает копию и строит правила из неё, поэтому сохранённая модель точно
# соответствует работающим правилам, даже если список в это время меняли.
RESOURCES_FILE="/etc/tproxy-manager/resources/prerouting.nft"
RESOURCES_TABLE="tproxy_mgr_res"
MODEL_VARS="NFT_TABLE LAN_IFACES FWMARK_TCP FWMARK_UDP RTTAB_TCP RTTAB_UDP RULE_PRIO_TCP RULE_PRIO_UDP TPORT_TCP TPORT_UDP IPV6_ENABLED SRC_MODE PORT_MODE_DEFAULT LOG_ENABLED"
MODEL_LISTS="BYPASS_PORTS_FILE BYPASS_V4_FILE BYPASS_V6_FILE SRC_ONLY_V4_FILE SRC_ONLY_V6_FILE SRC_BYPASS_V4_FILE SRC_BYPASS_V6_FILE"

# model_build DIR: модель из текущих значений. TPM_LIST_PATH/TPM_LIST_COPY подставляют
# ещё не записанное содержимое одного списка.
model_build(){
  ( umask 077
    rm -rf "$1" && mkdir "$1" || exit 1
    for _v in $MODEL_VARS $MODEL_LISTS; do
      eval "_x=\$$_v"
      printf '%s=%s\n' "$_v" "$_x" >> "$1/params" || exit 1
    done
    for _v in $MODEL_LISTS; do
      eval "_x=\$$_v"
      [ -n "${TPM_LIST_PATH:-}" ] && [ "$_x" = "$TPM_LIST_PATH" ] && _x="$TPM_LIST_COPY"
      [ -f "$_x" ] || continue
      cat "$_x" > "$1/$_v" || exit 1
    done
    # Правила маршрутизации ресурсов собраны заранее, см. resource_build.lua.
    _x="${TPM_RESOURCES:-$RESOURCES_FILE}"
    if [ -s "$_x" ]; then cat "$_x" > "$1/RESOURCES" || exit 1; fi
    echo "COMPLETE=1" >> "$1/params" || exit 1
  ) 2>/dev/null
}

model_ok(){ grep -qx 'COMPLETE=1' "$1/params" 2>/dev/null; }

# model_load DIR: значения и списки берутся из модели, а не из UCI. Файл не
# выполняется: принимаются только известные имена.
model_load(){
  model_ok "$1" || { say "error: no usable model in $1"; return 1; }
  while IFS= read -r _line; do
    _v="${_line%%=*}"; _x="${_line#*=}"
    case " $MODEL_VARS $MODEL_LISTS " in *" $_v "*) eval "$_v=\$_x" ;; esac
  done < "$1/params"
}

# model_use DIR / model_unuse: списки читаются из копий; SHOWN_* помнит настоящие
# пути для сообщений.
model_use(){
  for _v in $MODEL_LISTS; do eval "SHOWN_$_v=\$$_v; $_v=\$1/\$_v"; done
}
model_unuse(){
  for _v in $MODEL_LISTS; do eval "$_v=\${SHOWN_$_v:-\$$_v}"; done
}

# model_take: модель этого запуска во временном каталоге и чтение списков из неё.
model_take(){
  if [ -n "${TPM_MODEL:-}" ]; then
    rm -rf "$RUNDIR/model"; cp -r "$TPM_MODEL" "$RUNDIR/model" 2>/dev/null && model_ok "$RUNDIR/model"
  else
    model_build "$RUNDIR/model"
  fi || { say "error: could not copy the settings to $RUNDIR"; return 1; }
  model_use "$RUNDIR/model"
}

# emit_resources WHERE: строки правил маршрутизации ресурсов, предназначенные для этого места
# (h — начало цепочки, - — рядом с ней). Без этой функции файла нет, и правила прежние.
emit_resources(){
  [ -s "$RUNDIR/model/RESOURCES" ] || return 0
  _er="^$1[-]"; [ "$IPV6_ENABLED" -ne 1 ] || _er="^$1[-6]"
  sed -n -e "s/@TCP@/$FWMARK_TCP/g; s/@UDP@/$FWMARK_UDP/g; s/$_er/    /p" "$RUNDIR/model/RESOURCES"
}
# emit_refuse6: слушателя нет (ядро остановлено или перезапускается), и правило TPROXY
# оставило пакету только метку. Дальше таблица маршрутов отдала бы его самому роутеру, и на
# чужой адрес IPv6 ответили бы LuCI или SSH роутера. IPv4 ядро системы так не отвечает.
emit_refuse6(){
  echo "    ip6 nexthdr tcp meta mark $FWMARK_TCP reject with tcp reset"
  echo "    ip6 nexthdr udp meta mark $FWMARK_UDP reject"
}
# resources_guard on|off: отказ защищённым ресурсам, пока правил перехвата нет. Отдельная
# таблица переживает их пересборку; остановка пользователем этот отказ снимает.
resources_guard(){
  nft list set inet "$RESOURCES_TABLE" guarded >/dev/null 2>&1 || return 0
  if [ "$1" = off ]; then nft flush set inet "$RESOURCES_TABLE" guarded 2>/dev/null || true; return 0; fi
  _rg=""
  for _i in $LAN_IFACES; do _rg="${_rg:+$_rg, }\"$_i\""; done
  nft add element inet "$RESOURCES_TABLE" guarded "{ $_rg }" 2>/dev/null || true
}

# ===== ПРОБНОЕ ПРИМЕНЕНИЕ =====
# txn_stage [why]: стадия незавершённой пробы (и её причина) или пусто. prepared ничего не меняла.
txn_stage(){
  _st=""; _why=""
  [ -f "$TXN_DIR/stage" ] && read -r _st _why < "$TXN_DIR/stage" || true
  # Решённое в эту загрузку важнее: на flash его могло не выйти записать.
  if [ -f "$TXN_RAM/decided" ]; then
    read -r _did _dst _x < "$TXN_RAM/decided" || true
    [ -z "$_did" ] || [ "$_did" != "$(cat "$TXN_DIR/id" 2>/dev/null)" ] || { _st="$_dst"; _why="$_x"; }
  fi
  case "$_st" in ''|prepared|confirmed|rolled_back) return 0 ;; esac
  [ "${1:-}" != why ] || { printf '%s %s' "$_st" "$_why"; return 0; }
  printf '%s' "$_st"
}

# txn_gate: пока проба не завершена, правила меняет только её исполнитель. Проба,
# прерванная перезагрузкой, сначала отменяется: неподтверждённое не запускается.
txn_gate(){
  [ -d "$TXN_DIR" ] || return 0
  [ -z "$(txn_stage)" ] && return 0
  [ -n "${TPM_TXN:-}" ] && [ "$TPM_TXN" = "$(cat "$TXN_DIR/id" 2>/dev/null)" ] && return 0
  # Сохранение на диск длится мгновение; прерванное отменяется так же.
  if [ -x "$SAFE_APPLY" ]; then
    for _i in 1 2 3 4 5; do
      "$SAFE_APPLY" recover >/dev/null 2>&1 || true
      case "$(txn_stage)" in '') return 0 ;; saving) sleep 1 ;; *) break ;; esac
    done
  fi
  # После перезагрузки прежние настройки уже на месте, не поднялась или ещё поднимается только
  # служба правил для ресурсов. Без TPROXY весь трафик пошёл бы мимо прокси, поэтому он запускается.
  case "$(txn_stage why)" in "rollback_incomplete service"|"rolling_back service") return 0 ;; esac
  log "refused: a trial of TPROXY settings is not finished ($(txn_stage)). Confirm it or roll it back in LuCI, or run: $SAFE_APPLY rollback"
  return 1
}

# ===== IO/ПАРСИНГ =====
# read_lines_file: читает файл, убирая CR, комментарии, хвостовые пробелы и пустые строки
read_lines_file(){ [ -f "$1" ] || return 0; sed -e 's/\r$//' -e 's/#.*$//' -e 's/[[:space:]]\+$//' -e '/^[[:space:]]*$/d' "$1"; }

# ===== ВАЛИДАЦИЯ ВХОДНЫХ ДАННЫХ =====
# Некорректная строка в списке раньше просто молча выпадала из набора:
# пользователь видел «применено», а половина его адресов не работала.
# Теперь любая непустая некорректная строка останавливает preflight с
# указанием файла и номера строки.
is_ipv4_cidr(){
  echo "$1" | grep -qE '^([0-9]{1,3}\.){3}[0-9]{1,3}(/([0-9]|[12][0-9]|3[0-2]))?$' || return 1
  _ip="${1%%/*}"
  for _o in $(echo "$_ip" | tr '.' ' '); do
    [ "$_o" -le 255 ] 2>/dev/null || return 1
  done
  return 0
}
# The charset check alone accepted things nft then silently dropped from the
# set — "::::" passed, and the resulting bypass rule was simply absent from a
# start that reported success. Structure is what matters, so it is checked:
# at most one "::", and no more than 8 hextets (7 when "::" is present, since
# it stands for at least one zero group).
is_ipv6_cidr(){
  echo "$1" | grep -qE '^[0-9A-Fa-f:]+(/([0-9]|[1-9][0-9]|1[01][0-9]|12[0-8]))?$' || return 1
  _v6="${1%%/*}"
  echo "$_v6" | grep -q ':' || return 1
  # ":::" and beyond are never valid, and "::" may appear at most once.
  case "$_v6" in *:::*) return 1 ;; esac
  _dcol="$(printf '%s' "$_v6" | awk '{n=0; for(i=1;i<length($0);i++) if (substr($0,i,2)=="::") n++; print n}')"
  [ "$_dcol" -le 1 ] || return 1
  # A single colon may not start or end the address unless it is part of "::".
  case "$_v6" in
    ::*|*::) : ;;
    :*|*:) return 1 ;;
  esac
  # Count hextets and validate each one.
  _groups=0
  for _g in $(printf '%s' "$_v6" | tr ':' ' '); do
    echo "$_g" | grep -qE '^[0-9A-Fa-f]{1,4}$' || return 1
    _groups=$((_groups+1))
  done
  if [ "$_dcol" -eq 1 ]; then
    [ "$_groups" -le 7 ] || return 1
  else
    [ "$_groups" -eq 8 ] || return 1
  fi
  return 0
}
# A descending range such as "100-50" passed the per-number check and was then
# dropped by nft, so the port was silently never bypassed. The range has to be
# ordered, and a range must actually have two ends.
is_port_spec(){
  echo "$1" | grep -qE '^((tcp|udp|both):)?[0-9]+(-[0-9]+)?$' || return 1
  _spec="${1#*:}"
  for _p in $(echo "$_spec" | tr '-' ' '); do
    [ "$_p" -ge 1 ] 2>/dev/null && [ "$_p" -le 65535 ] 2>/dev/null || return 1
  done
  case "$_spec" in
    *-*)
      _lo="${_spec%%-*}"; _hi="${_spec##*-}"
      [ "$_lo" -le "$_hi" ] 2>/dev/null || return 1
      ;;
  esac
  return 0
}

# validate_list_file FILE KIND(v4|v6|port) — проверяет каждую значимую
# строку и печатает точное место ошибки.
validate_list_file(){
  _f="$1"; _kind="$2"; _shown="${3:-$1}"
  [ -f "$_f" ] || return 0
  _n=0; _bad=0
  while IFS= read -r _raw || [ -n "$_raw" ]; do
    _n=$((_n+1))
    _line="$(printf '%s' "$_raw" | sed -e 's/\r$//' -e 's/#.*$//' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
    [ -z "$_line" ] && continue
    case "$_kind" in
      v4)   is_ipv4_cidr "$_line" || { say "error: $_shown:$_n: not a valid IPv4 address/CIDR: $_line"; _bad=1; } ;;
      v6)   is_ipv6_cidr "$_line" || { say "error: $_shown:$_n: not a valid IPv6 address/CIDR: $_line"; _bad=1; } ;;
      port) is_port_spec "$_line" || { say "error: $_shown:$_n: not a valid port spec: $_line"; _bad=1; } ;;
    esac
  done < "$_f"
  [ "$_bad" -eq 0 ] || return 1
  return 0
}

# validate_ifaces: каждый настроенный интерфейс должен существовать.
# Без этого iifname-gate молча не совпадал бы ни с чем, и весь перехват
# тихо переставал работать.
validate_ifaces(){
  _missing=""
  for i in $LAN_IFACES; do
    ip link show "$i" >/dev/null 2>&1 || _missing="$_missing $i"
  done
  if [ -n "$_missing" ]; then
    say "error: configured LAN interface(s) do not exist:$_missing"
    return 1
  fi
  [ -n "$(printf '%s' "$LAN_IFACES" | tr -d '[:space:]')" ] || {
    say "error: no LAN interfaces configured"; return 1; }
  return 0
}

# validate_all_lists: единая точка вызова перед любыми изменениями сети.
validate_all_lists(){
  _rc=0
  validate_list_file "$BYPASS_PORTS_FILE" port "${SHOWN_BYPASS_PORTS_FILE:-}" || _rc=1
  validate_list_file "$BYPASS_V4_FILE" v4 "${SHOWN_BYPASS_V4_FILE:-}" || _rc=1
  validate_list_file "$SRC_ONLY_V4_FILE" v4 "${SHOWN_SRC_ONLY_V4_FILE:-}" || _rc=1
  validate_list_file "$SRC_BYPASS_V4_FILE" v4 "${SHOWN_SRC_BYPASS_V4_FILE:-}" || _rc=1
  if [ "$IPV6_ENABLED" -eq 1 ]; then
    validate_list_file "$BYPASS_V6_FILE" v6 "${SHOWN_BYPASS_V6_FILE:-}" || _rc=1
    validate_list_file "$SRC_ONLY_V6_FILE" v6 "${SHOWN_SRC_ONLY_V6_FILE:-}" || _rc=1
    validate_list_file "$SRC_BYPASS_V6_FILE" v6 "${SHOWN_SRC_BYPASS_V6_FILE:-}" || _rc=1
  fi
  return "$_rc"
}

# detect_lan4_all/detect_lan6_all: собирают все адреса из указанных интерфейсов
detect_lan4_all(){
  for i in $LAN_IFACES; do
    ip -4 -o addr show "$i" 2>/dev/null | awk '{print $4}'
  done
}
detect_lan6_all(){
  [ "$IPV6_ENABLED" -eq 1 ] || return 0
  for i in $LAN_IFACES; do
    ip -6 -o addr show "$i" 2>/dev/null | awk '{print $4}' | grep -v '^fe80' || true
  done
}

# collect_direct4/6: on-link маршруты только по LAN_IFACES
collect_direct4(){
  for i in $LAN_IFACES; do
    ip -4 -o route show scope link dev "$i" 2>/dev/null | awk '{print $1}'
  done | grep -vE '^(default|0\.0\.0\.0/0)$' | sort -u || true
}
collect_direct6(){
  [ "$IPV6_ENABLED" -eq 1 ] || return 0
  for i in $LAN_IFACES; do
    ip -6 -o route show scope link dev "$i" 2>/dev/null | awk '{print $1}'
  done | grep -vE '^(default|::/0|fe80::/64)$' | sort -u || true
}

# lan_signature: отпечаток адресов и on-link маршрутов LAN, попавших в nft-сеты.
lan_signature(){
  { echo "$LAN_IFACES"; detect_lan4_all | sort -u; detect_lan6_all | sort -u; collect_direct4; collect_direct6; } | md5sum | awk '{print $1}'
}

# port_listening PORT: есть ли в системе TCP-сокет в состоянии LISTEN на порту.
# Читаем /proc напрямую: ss есть не везде.
port_listening(){
  _hex="$(printf '%04X' "$1" 2>/dev/null)" || return 1
  cat "$PROC_NET/tcp" "$PROC_NET/tcp6" 2>/dev/null \
    | awk -v p=":$_hex" '$4 == "0A" && substr($2, length($2) - 4) == p { f = 1 } END { exit(f ? 0 : 1) }'
}

# join_commas: преобразует список в формат "a, b, c"
join_commas(){ [ $# -eq 0 ] && return 0; printf "%s" "$1"; shift; for x in "$@"; do printf ", %s" "$x"; done; }

# ===== ДОП. ВАЛИДАЦИИ (п.4 и п.8) =====
# valid_port: 1..65535
valid_port(){ p="$1"; [ "$p" -ge 1 ] && [ "$p" -le 65535 ]; }

# valid_octet: 0..255, только цифры
valid_octet(){ o="$1"; case "$o" in ''|*[!0-9]*) return 1;; esac; [ "$o" -ge 0 ] && [ "$o" -le 255 ]; }

# valid_ipv4: строгая проверка IPv4-адреса (защита от инъекции в generate-nft файл)
valid_ipv4(){
  ip="$1"
  printf '%s' "$ip" | grep -Eq '^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$' || return 1
  o1="${ip%%.*}"; r="${ip#*.}"
  o2="${r%%.*}"; r="${r#*.}"
  o3="${r%%.*}"; o4="${r#*.}"
  valid_octet "$o1" && valid_octet "$o2" && valid_octet "$o3" && valid_octet "$o4"
}

# valid_ipv4_cidr: IPv4 + необязательный /prefix (0..32)
valid_ipv4_cidr(){
  spec="$1"
  case "$spec" in
    */*) addr="${spec%/*}"; prefix="${spec#*/}" ;;
    *) return 1 ;;
  esac
  valid_ipv4 "$addr" || return 1
  case "$prefix" in ''|*[!0-9]*) return 1;; esac
  [ "$prefix" -ge 0 ] && [ "$prefix" -le 32 ]
}

# valid_ipv6: разрешаем только hex-группы/двоеточия (и хвост IPv4 для v4-mapped адресов) —
# не полноценный RFC-парсер, но исключает любые символы, способные сломать синтаксис nft
valid_ipv6(){
  ip="$1"
  [ -n "$ip" ] || return 1
  case "$ip" in *[!0-9A-Fa-f:.]*) return 1;; esac
  case "$ip" in *:*) : ;; *) return 1;; esac
  case "$ip" in :::*|*:::*) return 1;; esac
  return 0
}

# valid_ipv6_cidr: IPv6 + необязательный /prefix (0..128)
valid_ipv6_cidr(){
  spec="$1"
  case "$spec" in
    */*) addr="${spec%/*}"; prefix="${spec#*/}" ;;
    *) return 1 ;;
  esac
  valid_ipv6 "$addr" || return 1
  case "$prefix" in ''|*[!0-9]*) return 1;; esac
  [ "$prefix" -ge 0 ] && [ "$prefix" -le 128 ]
}

# valid_ipv4_entry / valid_ipv6_entry: адрес ИЛИ CIDR (для sets с "flags interval")
valid_ipv4_entry(){ case "$1" in */*) valid_ipv4_cidr "$1";; *) valid_ipv4 "$1";; esac; }
valid_ipv6_entry(){ case "$1" in */*) valid_ipv6_cidr "$1";; *) valid_ipv6 "$1";; esac; }

# validate_marks: защита от пересечения битов меток и нулевых значений
validate_marks(){
  mt=$((FWMARK_TCP))
  mu=$((FWMARK_UDP))
  [ "$mt" -ne 0 ] && [ "$mu" -ne 0 ] || { say "error: fwmark must be non-zero"; exit 1; }
  [ $(( mt & mu )) -eq 0 ] || { say "error: fwmark bits overlap"; exit 1; }
}

# validate_tports: проверка валидности TPROXY-портов
validate_tports(){
  for p in "$TPORT_TCP" "$TPORT_UDP"; do
    printf "%s" "$p" | grep -Eq '^[0-9]{1,5}$' && [ "$p" -ge 1 ] && [ "$p" -le 65535 ] || {
      say "error: invalid TPROXY port: $p"; exit 1; }
  done
}

# ===== МАРШРУТИЗАЦИЯ =====
# Policy-правило в delta-модели опознаётся четвёркой
# (family, mark, table, priority), маршрутная таблица — парой (family, table).
# Всё ниже оперирует ровно этими ключами: add/del/present обязаны говорить об
# одном и том же объекте, иначе запуск либо плодит дубликаты, либо считает
# удалённым то, что осталось в системе.

# ip_fam: ключ семейства для ip(8). Вынесен отдельно, чтобы ни одна ветка не
# забыла -6 и не выполнила v6-операцию над v4-таблицей.
ip_fam(){ if [ "$1" = "6" ]; then echo "-6"; else echo "-4"; fi; }

# norm_mark: ip(8) печатает fwmark всегда в hex, а в UCI марка допустима и
# десятичной ("1"), и шестнадцатеричной ("0x1"). Без приведения к одному виду
# rule_present не узнал бы собственное правило и каждый запуск добавлял бы
# ещё одну копию.
norm_mark(){ printf "0x%x" "$(( $1 ))"; }

# rt_number: номер таблицы маршрутов, если в настройках стоит её имя из rt_tables.
# Все сравнения ниже идут с выводом `ip -N`, где таблицы всегда числом.
rt_number(){
  case "$1" in
    *[!0-9]*)
      _rtn="$(awk -v n="$1" '$1 !~ /^#/ && $2 == n { print $1; exit }' /etc/iproute2/rt_tables 2>/dev/null)"
      printf "%s" "${_rtn:-$1}" ;;
    *) printf "%s" "$1" ;;
  esac
}

# ===== ЧЬИ ЭТО ОБЪЕКТЫ =====
# Имя таблицы в настройках, в state или в модели пробы ещё не значит, что объект наш: под
# ним мог появиться чужой. Таблица nft узнаётся по комментарию, который ставит только этот
# скрипт. Правило и маршрут комментария не имеют, а номер протокола 221 может быть и у
# чужих, поэтому своим считается то, что записано как созданное нами ($OWNED_FILE) и стоит
# в системе точно в том виде, в каком мы его создаём. Без записи о создании своим считается
# только то, что подтверждает state версии, которая меток не ставила. Остальное не удаляется
# и не заменяется никогда; если чужое ведёт туда же, куда вело бы наше, оно используется.
OWNER_NOTE="TPROXY rules of tproxy-manager"
OWNER_PROTO=221

# nft_scan: "имя handle вид" каждой таблицы inet. Вид: mark — с меткой, like — без неё, но
# устроена как таблица прежних версий, other — чужая.
nft_scan(){
  nft -a -t list ruleset inet 2>/dev/null | awk -v note="comment \"$OWNER_NOTE\"" '
    /^table inet / { name = $3; handle = $NF; mark = sets = chain = 0 }
    /^\tcomment / { line = $0; sub(/^\t/, "", line); if (line == note) mark = 1 }
    /^\tset (bypass_cidrs|direct_cidrs|ports_tcp|ports_udp|src_only4|src_bypass4) / { sets++ }
    /^\tchain prerouting / { chain = 1 }
    /^}/ { print name, handle, (mark ? "mark" : sets == 6 && chain ? "like" : "other") }'
}

# owned_list FILE: "rule семейство метка таблица приоритет" и "route семейство таблица" —
# созданное нами и ещё не снятое. Строка, записанная не до конца, не значит ничего.
owned_list(){
  awk -F= '
    /^(OWN|DEL)_RULE=[46],0x[0-9a-f]+,[0-9]+,[0-9]+;$/ || /^(OWN|DEL)_ROUTE=[46],[0-9]+;$/ {
      k = tolower(substr($1, 5)) " " $2; gsub(/,/, " ", k); sub(/;$/, "", k)
      if (!(k in s)) n[++c] = k
      s[k] = substr($1, 1, 3) }
    END { for (i = 1; i <= c; i++) if (s[n[i]] == "OWN") print n[i] }' "$1" 2>/dev/null
}

# owned_lines: нынешний список в том виде, в каком он лежит в файлах.
owned_lines(){
  { printf '%s\n' "$OWN_RULES"; printf '%s\n' "$OWN_ROUTES"; } | awk '
    NF == 4 { print "OWN_RULE=" $1 "," $2 "," $3 "," $4 ";" }
    NF == 2 { print "OWN_ROUTE=" $1 "," $2 ";" }'
}

# owned_begin: полный список перед первым изменением; дальше к нему дописываются строки.
owned_begin(){
  _ob="$(owned_lines)"
  ( umask 077; printf 'OWNED=1\n%s\n' "$_ob" > "$OWNED_FILE.new" ) 2>/dev/null \
    && mv -f "$OWNED_FILE.new" "$OWNED_FILE" 2>/dev/null && [ -f "$OWNED_FILE" ] && return 0
  rm -f "$OWNED_FILE.new" 2>/dev/null
  say "error: could not write $OWNED_FILE, the record of what TPROXY creates"
  return 1
}

# owned_note OWN|DEL rule|route KEY: строка в файле. Откату прежние правила важнее записи о них.
owned_note(){
  _on="$1_RULE"; [ "$2" = rule ] || _on="$1_ROUTE"
  # shellcheck disable=SC2086
  set -- $3
  { echo "$_on=$1,$2${3:+,$3,$4};" >> "$OWNED_FILE"; } 2>/dev/null || [ -n "${TPM_RESTORE:-}" ]
}
owned_add(){
  if [ "$1" = rule ]; then OWN_RULES="$OWN_RULES
$2"; else OWN_ROUTES="$OWN_ROUTES
$2"; fi
  owned_note OWN "$1" "$2"
}
owned_drop(){
  if [ "$1" = rule ]; then OWN_RULES="$(printf '%s\n' "$OWN_RULES" | grep -vxF "$2" || true)"
  else OWN_ROUTES="$(printf '%s\n' "$OWN_ROUTES" | grep -vxF "$2" || true)"; fi
  owned_note DEL "$1" "$2" || true
}

# owner_init: что из найденного в системе создано этим скриптом. Вызывается под
# блокировкой перед любым изменением.
owner_init(){
  NFT_SEEN="$(nft_scan)"
  OLD_TABLES=""; OLD_RULES=""; OLD_ROUTES=""; OWN_KNOWN=""; _oi_own=""
  _oi_src="$(state_source)"
  if grep -qsx 'OWNED=1' "$OWNED_FILE"; then OWN_KNOWN=1; _oi_own="$(owned_list "$OWNED_FILE")"; fi
  if [ -z "$_oi_src" ]; then
    # До 26.8.12 state не было. Тогда о своём говорит устройство работающей таблицы.
    if printf '%s\n' "$NFT_SEEN" | grep -qx "$NFT_TABLE [0-9]* like"; then
      OLD_TABLES="$NFT_TABLE"; OLD_RULES="$(desired_rules)"
    fi
  else
    if ! grep -qx 'MARKED=1' "$_oi_src"; then
      OLD_TABLES="$(state_get NFT_TABLE)"; OLD_RULES="$(state_rules)"
    elif grep -qx 'OWNED=1' "$_oi_src"; then
      [ -n "$OWN_KNOWN" ] || { OWN_KNOWN=1; _oi_own="$(owned_list "$_oi_src")"; }
    else
      # 26.12.28 ставила метки, но списка не вела: её объекты названы в state.
      OWN_KNOWN=1; _oi_own="$_oi_own
$(state_rules | awk '{ print "rule " $0; print "route " $1 " " $3 }')"
    fi
    OLD_TABLES="$OLD_TABLES $(sed -n 's/^STALE_NFT=//p' "$_oi_src" | tr '\n' ' ')"
    OLD_ROUTES="$(sed -n 's/^STALE_ROUTE=//p' "$_oi_src" | tr ',' ' ')"
  fi
  OWN_RULES="$(printf '%s\n' "$_oi_own" | awk '$1 == "rule" && !seen[$0]++ { print $2, $3, $4, $5 }')"
  OWN_ROUTES="$(printf '%s\n' "$_oi_own" | awk '$1 == "route" && !seen[$0]++ { print $2, $3 }')"
  # Номер таблицы в старом state о маршруте в ней ничего не говорит, если правила прежней
  # версии, которое ведёт в эту таблицу, уже нет.
  [ -z "$OLD_RULES" ] || OLD_ROUTES="$(printf '%s\n' "$OLD_RULES" | while read -r _f _m _t _p; do
    [ -n "$_p" ] && has_line "$(rule_seen "$_f" "$_m" "$_t" "$_p")" plain && echo "$_f $_t"; done || true)
$OLD_ROUTES"
  [ -z "$_oi_src" ] || OLD_RULES="$OLD_RULES
$(sed -n 's/^STALE_RULE=//p' "$_oi_src" | tr ',' ' ')"
}

# has_line LIST LINE
has_line(){ case "
$1
" in *"
$2
"*) return 0 ;; esac; return 1; }

# own_tables: "имя handle" наших таблиц.
own_tables(){
  printf '%s\n' "$NFT_SEEN" | awk -v old=" $OLD_TABLES " '$3 == "mark" || $3 == "like" && index(old, " " $1 " ") { print $1, $2 }'
}
table_ours(){ own_tables | grep -q "^$1 "; }

# rule_seen FAM MARK TABLE PRIO: правила с этими меткой, маской, таблицей и приоритетом в
# порядке ядра: mark — точно такое, какое создаём мы, plain — такое же без протокола, other —
# с другими условиями, other221 — с другими условиями и нашим номером протокола.
rule_seen(){
  ip -N "$(ip_fam "$1")" rule show 2>/dev/null | awk -v p="$4:" -v m="$(norm_mark "$2")" -v t="$3" -v o="$OWNER_PROTO" '
    $1 == p {
      $1 = ""; sub(/^ +/, ""); sub(/ +$/, "")
      same = "from all fwmark " m "/" m " lookup " t
      if ($0 == same " proto " o) print "mark"
      else if ($0 == same) print "plain"
      else if (index($0 " ", " fwmark " m "/" m " ") && index($0 " ", " lookup " t " "))
        print (index($0 " ", " proto " o " ") ? "other221" : "other")
    }'
}

# rule_present FAM MARK TABLE PRIO — работает ли ИМЕННО наше правило.
rule_present(){
  _rk="$1 $(norm_mark "$2") $3 $4"; _rp="$(rule_seen "$@")"
  { has_line "$_rp" mark && has_line "$OWN_RULES" "$_rk"; } || { has_line "$_rp" plain && has_line "$OLD_RULES" "$_rk"; }
}

# rule_add_one FAM MARK TABLE PRIO: 0 — правило создано нами, 2 — точно такое же успел
# поставить кто-то ещё, 1 — не вышло. О создании говорит только код ip: ядро не добавляет
# второе такое же.
rule_add_one(){
  _am="$(norm_mark "$2")"
  owned_add rule "$1 $_am $3 $4" || return 1
  ! ip "$(ip_fam "$1")" rule add fwmark "$_am/$_am" lookup "$3" priority "$4" protocol "$OWNER_PROTO" 2>/dev/null || return 0
  owned_drop rule "$1 $_am $3 $4"
  ! has_line "$(rule_seen "$@")" mark || return 2
  return 1
}

# rule_del_one FAM MARK TABLE PRIO [own|old]: снять правило, созданное нами, прежней версией
# или оба. Чужое такое же остаётся. Ядро удаляет первое подходящее правило, а условия, которых
# в команде нет, не сравнивает: если раньше нашего стоит чужое, наше остаётся до следующего
# раза. Код 1 — что-то наше осталось.
rule_del_one(){
  _dm="$(norm_mark "$2")"; _df="$(ip_fam "$1")"; _dk="$1 $_dm $3 $4"; _dl=0
  _seen="$(rule_seen "$1" "$2" "$3" "$4")"
  if [ "${5:-own}" = own ] && has_line "$OWN_RULES" "$_dk"; then
    if ! has_line "$_seen" mark || { [ "$(printf '%s\n' "$_seen" | grep -E '^(mark|other221)$' | head -n1)" = mark ] \
        && ip "$_df" rule del fwmark "$_dm/$_dm" lookup "$3" priority "$4" protocol "$OWNER_PROTO" 2>/dev/null; }; then
      owned_drop rule "$_dk"; _seen="$(printf '%s\n' "$_seen" | grep -vx mark || true)"
    else _dl=1; fi
  fi
  if [ "${5:-old}" = old ] && has_line "$OLD_RULES" "$_dk" && has_line "$_seen" plain; then
    { [ "${_seen%%
*}" = plain ] && ip "$_df" rule del fwmark "$_dm/$_dm" lookup "$3" priority "$4" 2>/dev/null; } || _dl=1
  fi
  return "$_dl"
}

# route_seen FAM TABLE: записи таблицы в порядке ядра. mark — точно такая, какую создаём мы,
# plain — такая же без протокола, like и like221 — весь трафик на lo с другими параметрами,
# away — весь трафик в другое место, part — часть адресов.
route_seen(){
  ip -N "$(ip_fam "$1")" route show table "$2" 2>/dev/null | awk -v f="$1" -v o="$OWNER_PROTO" '
    { sub(/ +$/, ""); form = "2 default dev lo"; tail = (f == 6 ? " metric 1024 pref medium" : " scope 254")
      sub(/^2 (0\.0\.0\.0\/0|::\/0) /, "2 default ") }
    $0 == form " proto " o tail { print "mark"; next }
    $0 == form tail { print "plain"; next }
    index($0 " ", form " ") == 1 { print (index($0 " ", " proto " o " ") ? "like221" : "like"); next }
    { d = ($1 ~ /^[0-9]+$/ ? $2 : $1); print (d == "default" || d == "0.0.0.0/0" || d == "::/0" ? "away" : "part") }'
}

# route_use FAM TABLE: own — стоит наш маршрут, old — маршрут прежней версии, free — таблица
# пуста, same — в ней чужой маршрут, который делает то же самое, и больше ничего, twin — он
# ещё и неотличим от нашего, но записи о нём нет, busy — занята другим.
route_use(){
  _us="$(route_seen "$1" "$2")"
  if has_line "$_us" mark && has_line "$OWN_ROUTES" "$1 $2"; then echo own
  elif has_line "$_us" plain && has_line "$OLD_ROUTES" "$1 $2"; then echo old
  elif [ -z "$_us" ]; then echo free
  else case "$_us" in *away*|*part*) echo busy ;; *mark*) echo twin ;; *) echo same ;; esac; fi
}

# route_works FAM TABLE: весь ли трафик этой таблицы идёт на lo, чьим бы маршрутом ни было.
route_works(){
  case "$(route_seen "$1" "$2" | grep -vx part | head -n1)" in mark|plain|like*) return 0 ;; esac
  return 1
}

route_default(){ if [ "$1" = 6 ]; then echo "::/0"; else echo "0.0.0.0/0"; fi; }

# route_add_one FAM TABLE: 0 — маршрут создан нами, 2 — туда же ведёт чужой, он остаётся
# чужим, 1 — не вышло. Маршрут прежней версии заменяется нашим без перерыва.
route_add_one(){
  _ra=add
  ! has_line "$OLD_ROUTES" "$1 $2" || ! has_line "$(route_seen "$1" "$2")" plain || _ra=replace
  owned_add route "$1 $2" || return 1
  ! ip "$(ip_fam "$1")" route "$_ra" local "$(route_default "$1")" dev lo table "$2" proto "$OWNER_PROTO" 2>/dev/null || return 0
  owned_drop route "$1 $2"
  case "$(route_use "$1" "$2")" in same|twin) return 2 ;; esac
  return 1
}

# route_del_one FAM TABLE [own]: только наш маршрут, с той же оговоркой, что и для правила.
# Таблица целиком не очищается: в ней могут быть чужие. Код 1 — наш маршрут остался.
route_del_one(){
  _ds="$(route_seen "$1" "$2")"; _df="$(ip_fam "$1")"; _dd="$(route_default "$1")"
  _dr=""; [ "$1" != 6 ] || _dr=1024
  if has_line "$OWN_ROUTES" "$1 $2"; then
    ! has_line "$_ds" mark || { [ "$(printf '%s\n' "$_ds" | grep -E '^(mark|like221)$' | head -n1)" = mark ] \
      && ip "$_df" route del local "$_dd" dev lo table "$2" proto "$OWNER_PROTO" ${_dr:+metric "$_dr"} 2>/dev/null; } || return 1
    owned_drop route "$1 $2"
  fi
  [ "${3:-old}" = old ] && has_line "$OLD_ROUTES" "$1 $2" && has_line "$_ds" plain || return 0
  [ "$(printf '%s\n' "$_ds" | grep -vE '^(away|part)$' | head -n1)" = plain ] \
    && ip "$_df" route del local "$_dd" dev lo table "$2" ${_dr:+metric "$_dr"} 2>/dev/null
}

# table_still_used FAM TABLE — нужна ли таблица новой конфигурации. Ровно этим
# защищена общая таблица для TCP и UDP: сняв одно из двух правил, вымывать её
# нельзя, пока второе живо.
table_still_used(){
  [ -s "$RULESET_NEW" ] || return 1
  awk -v f="$1" -v t="$2" '$1==f && $3==t{ok=1; exit} END{exit !ok}' "$RULESET_NEW"
}

# desired_rules: набор правил, который должна создать ТЕКУЩАЯ конфигурация.
desired_rules(){
  _dmt="$(norm_mark "$FWMARK_TCP")"; _dmu="$(norm_mark "$FWMARK_UDP")"
  _dtt="$(rt_number "$RTTAB_TCP")"; _dtu="$(rt_number "$RTTAB_UDP")"
  echo "4 $_dmt $_dtt $RULE_PRIO_TCP"
  echo "4 $_dmu $_dtu $RULE_PRIO_UDP"
  if [ "$IPV6_ENABLED" -eq 1 ]; then
    echo "6 $_dmt $_dtt $RULE_PRIO_TCP"
    echo "6 $_dmu $_dtu $RULE_PRIO_UDP"
  fi
  return 0
}

# state_rules: набор правил, который ФАКТИЧЕСКИ создал предыдущий запуск.
# Берётся из state (или recovery — см. state_source), а не из текущего UCI:
# именно смена UCI и делает старые объекты неудаляемыми по текущим значениям.
# IPv6-строки выдаются по сохранённому флагу, иначе выключение IPv6 навсегда
# оставило бы v6-правила без учёта.
state_rules(){
  _s_v6="$(state_get IPV6_ENABLED)"
  for _s_set in "$(state_get FWMARK_TCP) $(state_get RTTAB_TCP) $(state_get RULE_PRIO_TCP)" \
                "$(state_get FWMARK_UDP) $(state_get RTTAB_UDP) $(state_get RULE_PRIO_UDP)"; do
    # shellcheck disable=SC2086
    set -- $_s_set
    [ -n "${1:-}" ] && [ -n "${2:-}" ] && [ -n "${3:-}" ] || continue
    set -- "$1" "$(rt_number "$2")" "$3"
    # Марку из state пропускаем через тот же фильтр, что и всё остальное
    # оттуда: повреждённое значение не должно превращаться в 0x0 и подставно
    # «совпадать» с несуществующим правилом.
    case "$1" in
      0x*|0X*) case "${1#0[xX]}" in ''|*[!0-9a-fA-F]*) continue ;; esac ;;
      ''|*[!0-9]*) continue ;;
    esac
    _s_m="$(norm_mark "$1")"
    echo "4 $_s_m $2 $3"
    if [ "$_s_v6" = "1" ]; then echo "6 $_s_m $2 $3"; fi
  done
  return 0
}

# ===== RUNTIME STATE =====
# state_get: одно валидированное поле из STATE_FILE.
# Файл принципиально НЕ выполняется через `.`/source: он лежит в /var/run,
# и любое повреждение или подмена превратились бы в исполнение произвольного
# кода от root. Разбираем построчно и пропускаем только безопасный набор
# символов; всё остальное молча игнорируется как отсутствующее.
# Читаем основной state, а при его отсутствии/неполноте — recovery.
# state_source: выбирает ОДИН файл-источник целиком. Recovery пишется ровно
# тогда, когда основной state записать не удалось, поэтому при его наличии
# он и есть актуальное применённое состояние. Пофайловый выбор принципиален:
# поле-за-полем можно было бы взять NFT_TABLE из recovery, а FWMARK из
# старого основного state, собрав несуществующее «поколение» конфигурации.
state_source(){
  if [ -f "$RECOVERY_FILE" ]; then
    printf "%s" "$RECOVERY_FILE"
  elif [ -f "$STATE_FILE" ]; then
    printf "%s" "$STATE_FILE"
  else
    printf ""
  fi
}

state_get(){
  _src="$(state_source)"
  [ -n "$_src" ] || return 0
  sed -n "s/^$1=\([A-Za-z0-9_.:-]*\)\$/\1/p" "$_src" 2>/dev/null | head -n1
}

# state_get_from: чтение из КОНКРЕТНОГО файла, минуя выбор источника.
# Нужно для самопроверки записи: сравнивать записанное с тем, что вернёт
# state_get, нельзя — тот отдаст значение из ещё существующего recovery и
# объявит успешную запись неудачной.
state_get_from(){
  [ -f "$1" ] || return 0
  sed -n "s/^$2=\([A-Za-z0-9_.:-]*\)\$/\1/p" "$1" 2>/dev/null | head -n1
}

# write_state_file TARGET: атомарная проверяемая запись одного state-файла.
# Содержимое подаётся на stdin. Единая реализация для основного state и для
# recovery — раньше это были две копии с разными проверками, и recovery
# записывался без верификации результата.
# Возвращает 0 только если файл действительно оказался на месте, является
# обычным файлом и содержит ожидаемый маркер NFT_TABLE.
write_state_file(){
  _wsf_target="$1"; _wsf_expect="$2"
  _wsf_tmp="$_wsf_target.tmp.$$"
  cat > "$_wsf_tmp" 2>/dev/null || { rm -f "$_wsf_tmp" 2>/dev/null; return 1; }
  chmod 0600 "$_wsf_tmp" 2>/dev/null || true
  mv -f "$_wsf_tmp" "$_wsf_target" 2>/dev/null || { rm -f "$_wsf_tmp" 2>/dev/null; return 1; }
  # Проверяем РЕЗУЛЬТАТ, а не код возврата: если по пути оказался каталог,
  # `mv file dir` кладёт файл ВНУТРЬ него и возвращает 0.
  [ -f "$_wsf_target" ] || return 1
  [ "$(state_get_from "$_wsf_target" NFT_TABLE)" = "$_wsf_expect" ] || return 1
  chmod 0600 "$_wsf_target" 2>/dev/null || true
  return 0
}

# state_write: снимок фактически применённой конфигурации. Пишем только
# после полного успеха, атомарной подменой — половинчатый state хуже, чем
# его отсутствие, потому что по нему потом будут удалять объекты.
state_write(){
  _stale_lines(){
    [ -s "$STALE_LEFT" ] && while read -r _f _m _t _p; do
      [ -n "$_f" ] && echo "STALE_RULE=$_f,$_m,$_t,$_p"; done < "$STALE_LEFT"
    [ -s "$STALE_ROUTES_LEFT" ] && while read -r _f _t; do
      [ -n "$_f" ] && echo "STALE_ROUTE=$_f,$_t"; done < "$STALE_ROUTES_LEFT"
    [ -s "$STALE_NFT_LEFT" ] && while read -r _t; do
      [ -n "$_t" ] && echo "STALE_NFT=$_t"; done < "$STALE_NFT_LEFT"
    return 0
  }
  _state_body(){
    # Первыми: обрезанный файл не должен сойти за файл версии, которая меток не ставила.
    echo "MARKED=1"; echo "OWNED=1"
    echo "NFT_TABLE=$NFT_TABLE"
    echo "FWMARK_TCP=$FWMARK_TCP"; echo "FWMARK_UDP=$FWMARK_UDP"
    echo "RTTAB_TCP=$RTTAB_TCP";   echo "RTTAB_UDP=$RTTAB_UDP"
    echo "RULE_PRIO_TCP=$RULE_PRIO_TCP"; echo "RULE_PRIO_UDP=$RULE_PRIO_UDP"
    echo "IPV6_ENABLED=$IPV6_ENABLED"
    [ -z "$MOVED_TCP" ] || echo "MOVED_TCP=$MOVED_TCP"
    [ -z "$MOVED_UDP" ] || echo "MOVED_UDP=$MOVED_UDP"
    owned_lines
    _stale_lines
  }

  if _state_body | write_state_file "$STATE_FILE" "$NFT_TABLE"; then
    # Основной state записан и теперь авторитетен — recovery не нужен.
    rm -f "$RECOVERY_FILE" 2>/dev/null || true
    return 0
  fi

  # Основной state записать не удалось — сохраняем recovery тем же
  # проверяемым способом, чтобы следующий запуск знал, что вычищать.
  if _state_body | write_state_file "$RECOVERY_FILE" "$NFT_TABLE"; then
    return 1
  fi
  # Ни один файл записать не удалось.
  return 2
}

# ours_before: наши правила и маршруты, которые были до этого запуска.
ours_before(){
  { printf '%s\n' "$OWN_RULES"; printf '%s\n' "$OLD_RULES"; } | awk 'NF == 4 && !seen[$0]++' > "$RULESET_OLD"
  { printf '%s\n' "$OWN_ROUTES"; printf '%s\n' "$OLD_ROUTES"; } | awk 'NF == 2 && !seen[$0]++' > "$RULESET_OLD.routes"
}

# apply_iprules: добавляет ТОЛЬКО отсутствующие правила и фиксирует, что
# именно создал этот запуск — чтобы при откате снести ровно их, не трогая
# совпадающие старые.
apply_iprules(){
  desired_rules > "$RULESET_NEW"
  ours_before
  : > "$CREATED_RULES"; : > "$CREATED_ROUTES"
  while read -r fam mk tb pr; do
    [ -z "$fam" ] && continue
    # Маршрут таблицы — отдельно: он мог существовать до нас (общая таблица
    # для TCP/UDP), тогда создавать и откатывать его нельзя. Чужой, который ведёт туда же,
    # работает вместо нашего и остаётся чужим.
    _use="$(route_use "$fam" "$tb")"; _rc=2
    case "$_use" in own|same|twin) ;; *) _rc=0; route_add_one "$fam" "$tb" || _rc=$? ;; esac
    case "$_rc" in
      0) [ "$_use" = old ] || echo "$fam $tb" >> "$CREATED_ROUTES" ;;
      1) say "error: could not add local route (family=$fam table=$tb)"; return 1 ;;
    esac
    ! has_line "$(rule_seen "$fam" "$mk" "$tb" "$pr")" mark || continue
    _rc=0; rule_add_one "$fam" "$mk" "$tb" "$pr" || _rc=$?
    case "$_rc" in
      0) echo "$fam $mk $tb $pr" >> "$CREATED_RULES" ;;
      1) say "error: could not add ip rule (family=$fam mark=$mk table=$tb prio=$pr)"; return 1 ;;
    esac
  done < "$RULESET_NEW"
  return 0
}

# remove_iprules_delta: снять только те наши старые правила, которых НЕТ в новой
# конфигурации, и маршруты таблиц, которые ей больше не нужны. Правило прежней версии
# снимается и тогда, когда нужно: рядом уже стоит такое же с меткой.
remove_iprules_delta(){
  while read -r fam mk tb pr; do
    if grep -qx "$fam $mk $tb $pr" "$RULESET_NEW"; then
      has_line "$OLD_RULES" "$fam $mk $tb $pr" || continue
      rule_del_one "$fam" "$mk" "$tb" "$pr" old || rule_left "$fam" "$mk" "$tb" "$pr"
      continue
    fi
    say "[state] removing stale ip rule (family=$fam mark=$mk table=$tb prio=$pr)"
    rule_del_one "$fam" "$mk" "$tb" "$pr" || rule_left "$fam" "$mk" "$tb" "$pr"
  done < "$RULESET_OLD"
  while read -r fam tb; do
    ! table_still_used "$fam" "$tb" || continue
    route_del_one "$fam" "$tb" || route_left "$fam" "$tb"
  done < "$RULESET_OLD.routes"
  return 0
}

# rule_left / route_left: наш объект остался после удаления. Созданный нами остаётся в
# списке созданного; объект прежней версии запоминается в state.
rule_left(){
  say "warning: our policy rule survived deletion (family=$1 mark=$2 table=$3 prio=$4)"
  ! has_line "$OLD_RULES" "$1 $2 $3 $4" || echo "$1 $2 $3 $4" >> "$STALE_LEFT"
}
route_left(){
  say "warning: our local route survived deletion (family=$1 table=$2)"
  ! has_line "$OLD_ROUTES" "$1 $2" || echo "$1 $2" >> "$STALE_ROUTES_LEFT"
}

# rollback_created_rules: откат ровно того, что создал текущий запуск.
rollback_created_rules(){
  while read -r fam mk tb pr; do
    say "[rollback] removing rule added in this run (family=$fam mark=$mk table=$tb prio=$pr)"
    rule_del_one "$fam" "$mk" "$tb" "$pr" own || rule_left "$fam" "$mk" "$tb" "$pr"
  done < "$CREATED_RULES"
  # Маршрут, который был до нас, нужен работающей конфигурации и остаётся.
  while read -r fam tb; do
    say "[rollback] removing local route added in this run (family=$fam table=$tb)"
    route_del_one "$fam" "$tb" own || route_left "$fam" "$tb"
  done < "$CREATED_ROUTES"
  return 0
}

# emit_set_block: утилита для декларации nft-сетов
emit_set_block(){ # $1 name, $2 type, $3 flags, $4 elements
  echo "  set $1 {"
  echo "    type $2;"
  [ -n "${3:-}" ] && echo "    $3"
  [ -n "${4:-}" ] && echo "    elements = { $4 }"
  echo "  }"
}

# ===== ПОРТЫ (bypass/only) =====
# parse_ports_file: читает файл портов и формирует два набора (TCP/UDP)
parse_ports_file(){
  TCP_PORTS=""; UDP_PORTS=""
  PORTS_TCP_FLAGS=""; PORTS_UDP_FLAGS=""
  [ -f "$BYPASS_PORTS_FILE" ] || { PORTS_TCP_SET=""; PORTS_UDP_SET=""; return 0; }

  while IFS= read -r raw || [ -n "$raw" ]; do
    line="${raw%%#*}"; line="$(printf "%s" "$line" | tr -d '\r')"
    line="$(printf "%s" "$line" | sed -e 's/^[[:space:]]\+//' -e 's/[[:space:]]\+$//')"
    [ -z "$line" ] && continue
    proto="both"; spec="$line"
    case "$line" in
      tcp:*)  proto="tcp";  spec="${line#tcp:}";;
      udp:*)  proto="udp";  spec="${line#udp:}";;
      both:*) proto="both"; spec="${line#both:}";;
      *) : ;;
    esac
    spec="$(printf "%s" "$spec" | sed -e 's/^[[:space:]]\+//' -e 's/[[:space:]]\+$//')"
    # (п.1) Более строгая проверка формата портов/диапазонов
    printf "%s" "$spec" | grep -Eq '^[0-9]{1,5}(-[0-9]{1,5})?$' || continue
    # (п.1) Числовая валидация диапазона и портов (1..65535, L<=R)
    case "$spec" in
      *-*)
        L="${spec%-*}"; R="${spec#*-}"
        if ! valid_port "$L" || ! valid_port "$R" || [ "$L" -gt "$R" ]; then
          continue
        fi
        ;;
      *)
        if ! valid_port "$spec"; then
          continue
        fi
        ;;
    esac
    case "$proto" in
      tcp)  TCP_PORTS="$TCP_PORTS $spec" ;;
      udp)  UDP_PORTS="$UDP_PORTS $spec" ;;
      both) TCP_PORTS="$TCP_PORTS $spec"; UDP_PORTS="$UDP_PORTS $spec" ;;
    esac
  done < "$BYPASS_PORTS_FILE"

  # (п.2) Включаем flags interval, если в списках есть диапазоны
  printf "%s" " $TCP_PORTS " | grep -q -- '-' && PORTS_TCP_FLAGS="flags interval;"
  printf "%s" " $UDP_PORTS " | grep -q -- '-' && PORTS_UDP_FLAGS="flags interval;"

  PORTS_TCP_SET="$( [ -n "$TCP_PORTS" ] && join_commas $TCP_PORTS || printf "" )"
  PORTS_UDP_SET="$( [ -n "$UDP_PORTS" ] && join_commas $UDP_PORTS || printf "" )"
}

# ===== СБОР СЕТОВ =====
# build_sets: формирует наборы исключений/адресов/портов на основе дефолтов и файлов
build_sets(){
  # v4 dst bypass
  CIDR4_LIST="$BYPASS_CIDRS4_DEFAULT"; HOST4_LIST=""
  if [ -f "$BYPASS_V4_FILE" ]; then
    while IFS= read -r it || [ -n "$it" ]; do
      it="${it%%#*}"
      it="$(printf "%s" "$it" | tr -d '\r' | sed -e 's/^[[:space:]]\+//' -e 's/[[:space:]]\+$//')"
      [ -z "$it" ] && continue
      case "$it" in
        */*) valid_ipv4_cidr "$it" && CIDR4_LIST="$CIDR4_LIST $it" ;;
        *)   valid_ipv4 "$it" && HOST4_LIST="$HOST4_LIST $it" ;;
      esac
    done < "$BYPASS_V4_FILE"
  fi
  # Дедуп v4
  CIDR4_LIST="$(printf "%s\n" $CIDR4_LIST | awk 'NF' | sort -u | xargs || true)"
  HOST4_LIST="$(printf "%s\n" $HOST4_LIST | awk 'NF' | sort -u | xargs || true)"
  BYPASS_CIDR4_SET="$( [ -n "${CIDR4_LIST:-}" ] && join_commas $CIDR4_LIST || printf "" )"
  BYPASS_HOST4_SET="$( [ -n "${HOST4_LIST:-}" ] && join_commas $HOST4_LIST || printf "" )"

  # v6 dst bypass
  CIDR6_LIST=""; HOST6_LIST=""
  if [ "$IPV6_ENABLED" -eq 1 ]; then
    CIDR6_LIST="$BYPASS_CIDRS6_DEFAULT"
    if [ -f "$BYPASS_V6_FILE" ]; then
      while IFS= read -r it || [ -n "$it" ]; do
        it="${it%%#*}"
        it="$(printf "%s" "$it" | tr -d '\r' | sed -e 's/^[[:space:]]\+//' -e 's/[[:space:]]\+$//')"
        [ -z "$it" ] && continue
        case "$it" in
          */*) valid_ipv6_cidr "$it" && CIDR6_LIST="$CIDR6_LIST $it" ;;
          *)   valid_ipv6 "$it" && HOST6_LIST="$HOST6_LIST $it" ;;
        esac
      done < "$BYPASS_V6_FILE"
    fi
    # Дедуп v6
    CIDR6_LIST="$(printf "%s\n" $CIDR6_LIST | awk 'NF' | sort -u | xargs || true)"
    HOST6_LIST="$(printf "%s\n" $HOST6_LIST | awk 'NF' | sort -u | xargs || true)"
  fi
  BYPASS_CIDR6_SET="$( [ -n "${CIDR6_LIST:-}" ] && join_commas $CIDR6_LIST || printf "" )"
  BYPASS_HOST6_SET="$( [ -n "${HOST6_LIST:-}" ] && join_commas $HOST6_LIST || printf "" )"

  # direct (on-link)
  DIRECT4_LIST="$(collect_direct4)"
  DIRECT6_LIST="$(collect_direct6)"
  DIRECT4_SET="$( [ -n "${DIRECT4_LIST:-}" ] && join_commas $DIRECT4_LIST || printf "" )"
  DIRECT6_SET="$( [ -n "${DIRECT6_LIST:-}" ] && join_commas $DIRECT6_LIST || printf "" )"

  # ports
  parse_ports_file

  # SRC only/bypass lists
  SRC_ONLY4_LIST=""; SRC_ONLY6_LIST=""; SRC_BYP4_LIST=""; SRC_BYP6_LIST=""
  if [ -f "$SRC_ONLY_V4_FILE" ]; then
    while IFS= read -r it || [ -n "$it" ]; do
      it="${it%%#*}"; it="$(printf "%s" "$it" | tr -d '\r' | sed -e 's/^[[:space:]]\+//' -e 's/[[:space:]]\+$//')"
      [ -z "$it" ] || { valid_ipv4_entry "$it" && SRC_ONLY4_LIST="$SRC_ONLY4_LIST $it"; }
    done < "$SRC_ONLY_V4_FILE"
  fi
  if [ "$IPV6_ENABLED" -eq 1 ] && [ -f "$SRC_ONLY_V6_FILE" ]; then
    while IFS= read -r it || [ -n "$it" ]; do
      it="${it%%#*}"; it="$(printf "%s" "$it" | tr -d '\r' | sed -e 's/^[[:space:]]\+//' -e 's/[[:space:]]\+$//')"
      [ -z "$it" ] || { valid_ipv6_entry "$it" && SRC_ONLY6_LIST="$SRC_ONLY6_LIST $it"; }
    done < "$SRC_ONLY_V6_FILE"
  fi
  if [ -f "$SRC_BYPASS_V4_FILE" ]; then
    while IFS= read -r it || [ -n "$it" ]; do
      it="${it%%#*}"; it="$(printf "%s" "$it" | tr -d '\r' | sed -e 's/^[[:space:]]\+//' -e 's/[[:space:]]\+$//')"
      [ -z "$it" ] || { valid_ipv4_entry "$it" && SRC_BYP4_LIST="$SRC_BYP4_LIST $it"; }
    done < "$SRC_BYPASS_V4_FILE"
  fi
  if [ "$IPV6_ENABLED" -eq 1 ] && [ -f "$SRC_BYPASS_V6_FILE" ]; then
    while IFS= read -r it || [ -n "$it" ]; do
      it="${it%%#*}"; it="$(printf "%s" "$it" | tr -d '\r' | sed -e 's/^[[:space:]]\+//' -e 's/[[:space:]]\+$//')"
      [ -z "$it" ] || { valid_ipv6_entry "$it" && SRC_BYP6_LIST="$SRC_BYP6_LIST $it"; }
    done < "$SRC_BYPASS_V6_FILE"
  fi
  # Дедуп SRC-листов
  SRC_ONLY4_LIST="$(printf "%s\n" $SRC_ONLY4_LIST | awk 'NF' | sort -u | xargs || true)"
  SRC_ONLY6_LIST="$(printf "%s\n" $SRC_ONLY6_LIST | awk 'NF' | sort -u | xargs || true)"
  SRC_BYP4_LIST="$( printf "%s\n" $SRC_BYP4_LIST  | awk 'NF' | sort -u | xargs || true)"
  SRC_BYP6_LIST="$( printf "%s\n" $SRC_BYP6_LIST  | awk 'NF' | sort -u | xargs || true)"

  SRC_ONLY4_SET="$( [ -n "${SRC_ONLY4_LIST:-}" ] && join_commas $SRC_ONLY4_LIST || printf "" )"
  SRC_ONLY6_SET="$( [ -n "${SRC_ONLY6_LIST:-}" ] && join_commas $SRC_ONLY6_LIST || printf "" )"
  SRC_BYP4_SET="$(  [ -n "${SRC_BYP4_LIST:-}"  ] && join_commas $SRC_BYP4_LIST  || printf "" )"
  SRC_BYP6_SET="$(  [ -n "${SRC_BYP6_LIST:-}"  ] && join_commas $SRC_BYP6_LIST  || printf "" )"
}

# LAN-сеты по всем интерфейсам (для фильтрации источников по их подсетям)
emit_lan_sets(){
  HAVE_LAN4=0; HAVE_LAN6=0
  LAN4_ELEMS="$(detect_lan4_all | awk '{printf "%s, ", $1}' | sed 's/, $//')"
  [ -n "$LAN4_ELEMS" ] && { emit_set_block "lan_saddr4" "ipv4_addr" "flags interval;" "$LAN4_ELEMS"; HAVE_LAN4=1; }
  if [ "$IPV6_ENABLED" -eq 1 ]; then
    LAN6_ELEMS="$(detect_lan6_all | awk '{printf "%s, ", $1}' | sed 's/, $//')"
    [ -n "$LAN6_ELEMS" ] && { emit_set_block "lan_saddr6" "ipv6_addr" "flags interval;" "$LAN6_ELEMS"; HAVE_LAN6=1; }
  fi
}

# ===== NFT APPLY =====
# apply_nft: строит конфиг nft из временного файла и атомарно применяет его
apply_nft(){
  build_sets

  PORT_MODE="${1:-$PORT_MODE_DEFAULT}"  # bypass|only

  # Атомарная подмена одной транзакцией: удаление прежних таблиц и создание новой лежат в
  # одном файле, который сначала проверяет `nft --check`. При любой ошибке работающая
  # таблица остаётся нетронутой, перехват не прерывается.
  #
  # Свои таблицы удаляются по handle, а новая создаётся через `create`: если между проверкой
  # и применением под этим именем появилась чужая, не применится ничего. nft 1.1.6 не
  # забывает при этом прежние наборы и сверяет с ними новые, поэтому далее `destroy` по
  # имени: в ядре к этому моменту таблицы уже нет, и чужую он не заденет.
  # Собственный trap здесь не ставим: он затёр бы trap, установленный start().
  tmpfile="$NFT_CONFIG"
  {
    own_tables | awk '{ print "delete table inet handle " $2; print "destroy table inet " $1 }'
    echo "create table inet $NFT_TABLE { comment \"$OWNER_NOTE\"; }"
    echo "table inet $NFT_TABLE {"
    emit_lan_sets
    emit_set_block "bypass_cidrs"  "ipv4_addr" "flags interval;" "$BYPASS_CIDR4_SET"
    emit_set_block "bypass_hosts"  "ipv4_addr" ""                "$BYPASS_HOST4_SET"
    if [ "$IPV6_ENABLED" -eq 1 ]; then
      emit_set_block "bypass_cidrs6" "ipv6_addr" "flags interval;" "$BYPASS_CIDR6_SET"
      emit_set_block "bypass_hosts6" "ipv6_addr" ""                "$BYPASS_HOST6_SET"
    fi
    emit_set_block "direct_cidrs"  "ipv4_addr" "flags interval;" "$DIRECT4_SET"
    [ "$IPV6_ENABLED" -eq 1 ] && emit_set_block "direct_cidrs6" "ipv6_addr" "flags interval;" "$DIRECT6_SET"
    # (п.2) Сеты портов с условным flags interval;
    emit_set_block "ports_tcp"     "inet_service" "$PORTS_TCP_FLAGS" "$PORTS_TCP_SET"
    emit_set_block "ports_udp"     "inet_service" "$PORTS_UDP_FLAGS" "$PORTS_UDP_SET"
    emit_set_block "src_only4"     "ipv4_addr" "flags interval;" "$SRC_ONLY4_SET"
    [ "$IPV6_ENABLED" -eq 1 ] && emit_set_block "src_only6"     "ipv6_addr" "flags interval;" "$SRC_ONLY6_SET"
    emit_set_block "src_bypass4"   "ipv4_addr" "flags interval;" "$SRC_BYP4_SET"
    [ "$IPV6_ENABLED" -eq 1 ] && emit_set_block "src_bypass6"   "ipv6_addr" "flags interval;" "$SRC_BYP6_SET"

    emit_resources -
    echo "  chain prerouting {"
    # ВАЖНО: приоритет не меняем (как вы просили), оставляем alias 'filter'
    echo "    type filter hook prerouting priority filter; policy accept;"

    # Явный iifname-gate: перехватываем только трафик, реально пришедший
    # с настроенных LAN-интерфейсов. Гейт по подсетям (@lan_saddr*) ниже
    # остаётся вторым слоем, но сам по себе он пропустил бы пакет с
    # подходящим saddr, пришедший с любого другого интерфейса.
    _ifl=""
    for _i in $LAN_IFACES; do
      if [ -z "$_ifl" ]; then _ifl="\"$_i\""; else _ifl="$_ifl, \"$_i\""; fi
    done
    [ -n "$_ifl" ] && echo "    iifname != { $_ifl } return"
    emit_resources h

    # (п.3) Ранний отсев не-TCP/UDP
    echo "    meta l4proto != { tcp, udp } return"

    # Уже помеченный трафик — не трогаем (исключаем повторную обработку)
    echo "    meta l4proto tcp meta mark & $FWMARK_TCP == $FWMARK_TCP return"
    echo "    meta l4proto udp meta mark & $FWMARK_UDP == $FWMARK_UDP return"

    # Локальные/мультикаст/бродкаст — пропускаем
    echo "    fib daddr type { local, multicast, broadcast } return"

    # Гейт по LAN-подсетям (обрабатываем только трафик из нужных внутренних сетей)
    [ "${HAVE_LAN4:-0}" -eq 1 ] && echo "    ip  saddr != @lan_saddr4 return"
    if [ "$IPV6_ENABLED" -eq 1 ]; then
      [ "${HAVE_LAN6:-0}" -eq 1 ] && echo "    ip6 saddr != @lan_saddr6 return"
    fi

    # SRC режимы: only/bypass по спискам источников
    case "$SRC_MODE" in
      only)
        # "only" = проксировать ТОЛЬКО перечисленные источники.
        # Пустой список для семейства раньше означал, что правило-фильтр
        # вообще не эмитилось, и через прокси уходили ВСЕ адреса этого
        # семейства — прямо противоположно тому, что просил пользователь
        # (fail-open). Теперь пустой список честно означает "ни один
        # источник этого семейства не проксируется": возвращаем весь
        # трафик семейства до TPROXY-правил.
        if [ -n "$SRC_ONLY4_SET" ]; then
          echo "    ip  saddr != @src_only4 return"
        else
          echo "    meta nfproto ipv4 return"
        fi
        if [ "$IPV6_ENABLED" -eq 1 ]; then
          if [ -n "$SRC_ONLY6_SET" ]; then
            echo "    ip6 saddr != @src_only6 return"
          else
            echo "    meta nfproto ipv6 return"
          fi
        fi
        ;;
      bypass)
        [ -n "$SRC_BYP4_SET" ]  && echo "    ip  saddr @src_bypass4 return"
        if [ "$IPV6_ENABLED" -eq 1 ]; then
          [ -n "$SRC_BYP6_SET" ]  && echo "    ip6 saddr @src_bypass6 return"
        fi
        ;;
      *) : ;;
    esac

    # Исключить on-link (dst)
    echo "    ip  daddr @direct_cidrs  return"
    [ "$IPV6_ENABLED" -eq 1 ] && echo "    ip6 daddr @direct_cidrs6 return"

    # Исключить приватные/пользовательские dst сети/хосты
    echo "    ip  daddr @bypass_cidrs  return"
    echo "    ip  daddr @bypass_hosts  return"
    if [ "$IPV6_ENABLED" -eq 1 ]; then
      echo "    ip6 daddr @bypass_cidrs6 return"
      echo "    ip6 daddr @bypass_hosts6 return"
    fi

    # --- Портовая логика ---
    if [ "$PORT_MODE" = "bypass" ]; then
      # В режиме bypass перечисленные порты пропускаются мимо прокси
      [ -n "$PORTS_TCP_SET" ] && echo "    tcp dport @ports_tcp return"
      [ -n "$PORTS_UDP_SET" ] && echo "    udp dport @ports_udp return"
      [ ! -s "$RUNDIR/model/RESOURCES" ] || echo "    jump resources"
      # Всё остальное — в TPROXY (v4/v6)
      echo "    meta l4proto tcp meta mark set $FWMARK_TCP tproxy ip  to 127.0.0.1:$TPORT_TCP accept"
      echo "    meta l4proto udp meta mark set $FWMARK_UDP tproxy ip  to 127.0.0.1:$TPORT_UDP accept"
      if [ "$IPV6_ENABLED" -eq 1 ]; then
        echo "    ip6 nexthdr tcp meta mark set $FWMARK_TCP tproxy ip6 to :$TPORT_TCP accept"
        echo "    ip6 nexthdr udp meta mark set $FWMARK_UDP tproxy ip6 to :$TPORT_UDP accept"
        emit_refuse6
      fi
    else
      if [ -s "$RUNDIR/model/RESOURCES" ]; then
        [ -n "$PORTS_TCP_SET" ] && echo "    meta l4proto tcp tcp dport @ports_tcp jump resources"
        [ -n "$PORTS_UDP_SET" ] && echo "    meta l4proto udp udp dport @ports_udp jump resources"
      fi
      # В режиме only — проксируем ТОЛЬКО перечисленные порты
      [ -n "$PORTS_TCP_SET" ] && echo "    meta l4proto tcp tcp dport @ports_tcp meta mark set $FWMARK_TCP tproxy ip  to 127.0.0.1:$TPORT_TCP accept"
      [ -n "$PORTS_UDP_SET" ] && echo "    meta l4proto udp udp dport @ports_udp meta mark set $FWMARK_UDP tproxy ip  to 127.0.0.1:$TPORT_UDP accept"
      if [ "$IPV6_ENABLED" -eq 1 ]; then
        [ -n "$PORTS_TCP_SET" ] && echo "    ip6 nexthdr tcp tcp dport @ports_tcp meta mark set $FWMARK_TCP tproxy ip6 to :$TPORT_TCP accept"
        [ -n "$PORTS_UDP_SET" ] && echo "    ip6 nexthdr udp udp dport @ports_udp meta mark set $FWMARK_UDP tproxy ip6 to :$TPORT_UDP accept"
        emit_refuse6
      fi
      echo "    return"
    fi

    echo "  }" # prerouting
    echo "}"   # table
  } >"$tmpfile"

  return 0
}

# check_nft: валидация собранного конфига БЕЗ применения. Вызывается до
# любых изменений policy routing, чтобы невалидная конфигурация вообще не
# приводила к касанию сети (раньше правила уже были добавлены и их
# приходилось откатывать).
check_nft(){
  if ! nft --check -f "$NFT_CONFIG"; then
    say "nft validation failed"
    return 1
  fi
  return 0
}

# commit_nft: применение уже проверенного конфига одной транзакцией.
commit_nft(){
  if ! nft -f "$NFT_CONFIG"; then
    say "nft apply failed"
    return 1
  fi
  return 0
}

# remove_nft: удаление наших таблиц, под каким бы именем они ни работали.
remove_nft(){
  own_tables | while read -r _t _h; do nft delete table inet handle "$_h" 2>/dev/null || true; done
}

# tproxy_rules FILE: "протокол семейство порт" каждого правила перехвата из файла для nft
# или из `nft list`. С need — только те, до которых может дойти трафик: семейство, целиком
# выведенное из-под перехвата, и протокол со всеми портами в исключениях слушателя не требуют.
tproxy_rules(){
  awk -v need="${2:-}" '
    function covered(list,   n, a, i, r, from, moved) {
      n = split(list, a, /, */); from = 1
      do {
        moved = 0
        for (i = 1; i <= n; i++) {
          split(a[i], r, "-"); if (r[2] == "") r[2] = r[1]
          if (r[1] + 0 <= from && r[2] + 0 >= from) { from = r[2] + 1; moved = 1 }
        }
      } while (moved && from <= 65535)
      return from > 65535
    }
    { gsub(/[ \t]+/, " "); sub(/^ /, "") }
    /^set / { set = $2 }
    /^elements = / { sub(/^elements = \{ */, ""); sub(/ *\}.*/, ""); sets[set] = $0; next }
    /^meta nfproto ipv[46] return/ { off[substr($3, 4)] = 1 }
    /^ip6? daddr @[a-z0-9_]+ return/ {
      s = sets[substr($3, 2)]
      if (s ~ /(^|, )(0\.0\.0\.0|::)\/0(,|$)/) off[$1 == "ip" ? 4 : 6] = 1
    }
    /^(tcp|udp) dport @[a-z_]+ return/ { if (covered(sets[substr($3, 2)])) off[$1] = 1 }
    / tproxy ip6? to / {
      proto = /(^| )udp / ? "udp" : "tcp"; fam = / tproxy ip6 to / ? 6 : 4
      port = $0; sub(/.* to [^ ]*:/, "", port); sub(/ .*/, "", port)
      if (need == "" || !(proto in off) && !(fam in off)) print proto, fam, port
    }' "$1"
}

# diag: человекочитаемая диагностика текущей конфигурации/правил
diag(){
  # Обновим парсинг портов для корректного вывода
  parse_ports_file

  say "=== TPROXY DIAG ==="
  say "[ifaces]        $LAN_IFACES"
  say "[src_mode]      $SRC_MODE"
  say "[port_mode]     ${SET_MODE:-$PORT_MODE_DEFAULT}"
  say "[IPv6]          $( [ "$IPV6_ENABLED" -eq 1 ] && echo enabled || echo disabled )"

  say "[LAN v4 subnets]"
  detect_lan4_all | sed 's/^/  /' || true
  if [ "$IPV6_ENABLED" -eq 1 ]; then
    say "[LAN v6 subnets]"
    detect_lan6_all | sed 's/^/  /' || true
  fi

  say "[ip rule]";    ip rule | grep -E "lookup ($RTTAB_TCP|$RTTAB_UDP)" || say "No IPv4 fwmark rules"
  if [ "$IPV6_ENABLED" -eq 1 ]; then
    say "[ip -6 rule]"; ip -6 rule | grep -E "lookup ($RTTAB_TCP|$RTTAB_UDP)" || say "No IPv6 fwmark rules"
  else
    say "[ip -6 rule]    IPv6 disabled"
  fi
  say "[route tables]"
  say "[IPv4 table $RTTAB_TCP]"; ip route show table "$RTTAB_TCP" || true
  say "[IPv4 table $RTTAB_UDP]"; ip route show table "$RTTAB_UDP" || true
  if [ "$IPV6_ENABLED" -eq 1 ]; then
    say "[IPv6 table $RTTAB_TCP]"; ip -6 route show table "$RTTAB_TCP" || true
    say "[IPv6 table $RTTAB_UDP]"; ip -6 route show table "$RTTAB_UDP" || true
  else
    say "[IPv6 tables]   IPv6 disabled"
  fi
  say "[nft $NFT_TABLE]"; nft -a list table inet "$NFT_TABLE" 2>/dev/null || say "No table inet $NFT_TABLE"
  say "--- Port file parsed ---"
  say "TCP ports: ${PORTS_TCP_SET:-<none>}"
  say "UDP ports: ${PORTS_UDP_SET:-<none>}"
  say "--- SRC files ---"
  say "[only v4]   $SRC_ONLY_V4_FILE:";   read_lines_file "$SRC_ONLY_V4_FILE"   | sed 's/^/  /' || true
  if [ "$IPV6_ENABLED" -eq 1 ]; then
    say "[only v6]   $SRC_ONLY_V6_FILE:";   read_lines_file "$SRC_ONLY_V6_FILE"   | sed 's/^/  /' || true
  else
    say "[only v6]   IPv6 disabled"
  fi
  say "[bypass v4] $SRC_BYPASS_V4_FILE:"; read_lines_file "$SRC_BYPASS_V4_FILE" | sed 's/^/  /' || true
  if [ "$IPV6_ENABLED" -eq 1 ]; then
    say "[bypass v6] $SRC_BYPASS_V6_FILE:"; read_lines_file "$SRC_BYPASS_V6_FILE" | sed 's/^/  /' || true
  else
    say "[bypass v6] IPv6 disabled"
  fi
  say "--- DST bypass files ---"
  say "[v4] $BYPASS_V4_FILE:"; read_lines_file "$BYPASS_V4_FILE" | sed 's/^/  /' || true
  if [ "$IPV6_ENABLED" -eq 1 ]; then
    say "[v6] $BYPASS_V6_FILE:"; read_lines_file "$BYPASS_V6_FILE" | sed 's/^/  /' || true
  else
    say "[v6] IPv6 disabled"
  fi
  say "[ports] $BYPASS_PORTS_FILE:"; read_lines_file "$BYPASS_PORTS_FILE" | sed 's/^/  /' || true
  say "========================"
}

# has_prerouting_chain: работает ли НАША таблица. Чужая с тем же именем не в счёт.
# Без 'nft -j' (JSON), т.к. в nft v1.1.1 этой опции ещё не было.
has_prerouting_chain(){
  _hp="$(nft -t list table inet "$NFT_TABLE" 2>/dev/null)" || return 1
  case "$_hp" in *"comment \"$OWNER_NOTE\""*|*"set bypass_cidrs {"*) ;; *) return 1 ;; esac
  case "$_hp" in *"chain prerouting {"*) return 0 ;; esac
  return 1
}

# has_fwmark: есть ли метка в списке правил $_s_rules. Список читается один раз на
# семейство адресов: status вызывается при каждом открытии страницы.
has_fwmark(){
  case "$_s_rules" in *"fwmark $1 "*|*"fwmark $1/"*|*"fwmark $1
"*) return 0 ;; esac
  return 1
}

# status: компактная проверка "жив/не жив" по ключевым артефактам
status(){
  if ! has_prerouting_chain; then
    say "inactive (nft: no prerouting)"; exit 1
  fi
  miss=0
  # ip(8) prints fwmark ALWAYS in hex, while UCI accepts decimal too: a config
  # with fwmark_tcp='1' made every check below fail and status report "degraded"
  # on a perfectly working setup. Compare the normalized form, the same way
  # rule_present() does.
  _s_mt="$(norm_mark "$FWMARK_TCP")"; _s_mu="$(norm_mark "$FWMARK_UDP")"
  _s_rules="$(ip rule 2>/dev/null)
"
  has_fwmark "$_s_mt" || { say "degraded (no IPv4 rule TCP)"; miss=1; }
  has_fwmark "$_s_mu" || { say "degraded (no IPv4 rule UDP)"; miss=1; }
  if [ "$IPV6_ENABLED" -eq 1 ]; then
    _s_rules="$(ip -6 rule 2>/dev/null)
"
    has_fwmark "$_s_mt" || { say "degraded (no IPv6 rule TCP)"; miss=1; }
    has_fwmark "$_s_mu" || { say "degraded (no IPv6 rule UDP)"; miss=1; }
  fi
  if [ "$miss" -eq 0 ]; then
    [ "$IPV6_ENABLED" -eq 1 ] && say "running" || say "running (IPv6 disabled)"
    exit 0
  else
    exit 1
  fi
}

# ===== Основные команды =====
# start: полный цикл применения — очистка, правила маршрутизации, nft и диагностика
start(){
  MODE="${1:-$PORT_MODE_DEFAULT}" # bypass|only
  case "$MODE" in bypass|only) ;; *) say "invalid port mode: $MODE (use bypass|only)"; exit 1;; esac
  # Взаимное исключение со stop и с другим start. Замок НЕ снимается через
  # trap намеренно: `apply_nft` ставит свой trap и в конце делает `trap - EXIT`,
  # затирая чужой. Аварийный выход оставляет замок с нашим PID, и следующий
  # вызов забирает его сразу же, увидев, что процесса нет, — поэтому явное
  # снятие ниже это оптимизация, а не условие корректности.
  lock_acquire || exit 1
  preflight
  PORT_MODE_DEFAULT="$MODE"
  model_take || exit 1
  # Жёсткая проверка: LAN_IFACES не должен быть пустым/состоять из одних пробелов/переводов строки.
  if [ -z "$(printf '%s' "$LAN_IFACES" | tr -d '[:space:]')" ]; then
    say "error: LAN_IFACES is empty (set e.g. LAN_IFACES='br-lan' or via UCI option ifaces)"; exit 1
  fi
  validate_marks     # (п.4)
  validate_tports    # (п.8)
  # Полная проверка входных данных ДО любых изменений сети.
  if ! validate_ifaces; then
    # Проба не ждёт: отменённое не должно запуститься само. Возвращённые после перезагрузки
    # настройки ждут, как при загрузке.
    [ -z "${TPM_TXN:-}" ] || [ -n "${TPM_WAIT:-}" ] || exit 1
    # Интерфейс может подняться позже (wg0, tun0): hotplug повторит запуск.
    echo "$MODE" > "$PENDING_FILE" 2>/dev/null || true
    log "start postponed until the LAN interfaces appear: $LAN_IFACES"
    exit 1
  fi
  validate_all_lists || { say "aborting: fix the list files above and retry"; exit 1; }
  # Чужое под нашими именами могло появиться и после проверки в LuCI.
  owner_init
  if [ -n "${TPM_RESTORE:-}" ] && ! table_ours "$NFT_TABLE" && printf '%s\n' "$NFT_SEEN" | grep -q "^$NFT_TABLE "; then
    # Прежние правила важнее имени их таблицы.
    say "warning: nft table inet $NFT_TABLE is taken, restoring the rules as ${NFT_TABLE}_restored"
    NFT_TABLE="${NFT_TABLE}_restored"
    sed -i "s/^NFT_TABLE=.*/NFT_TABLE=$NFT_TABLE/" "$RUNDIR/model/params"
  fi
  MOVED_TCP=""; MOVED_UDP=""
  [ -z "${TPM_RESTORE:-}" ] || restore_tables
  foreign_objects || { say "aborting: nothing was changed"; exit 1; }
  # Порядок важен: сначала ДОБАВЛЯЕМ новые policy-правила (старые продолжают работать),
  # затем одной транзакцией подменяем таблицу nft и только после её успеха снимаем
  # устаревшие правила. Ошибка на любом шаге оставляет прежний перехват работающим.
  # Явная уборка на КАЖДОЙ ветке выхода вместо опоры на trap: apply_nft
  # ставит собственный trap и в конце снимает его через `trap - EXIT`,
  # затирая наш — на ветках с ошибкой файлы иначе утекают в /tmp.
  # Убираем каталог целиком: все временные файлы этого запуска лежат внутри.
  rules_cleanup(){ [ -n "$RUNDIR" ] && rm -rf "$RUNDIR" 2>/dev/null; return 0; }
  trap 'rules_cleanup' INT TERM
  # Сначала собираем и ПРОВЕРЯЕМ nft-конфиг — до единого изменения в сети.
  # Раньше правила уже добавлялись, и невалидный конфиг приходилось
  # откатывать; теперь при ошибке валидации сеть вообще не трогается.
  # Снимаем отпечаток ДО сборки: изменение во время применения вызовет лишний
  # refresh, а не потеряется.
  _lan_sig="$(lan_signature)"
  if ! apply_nft "$MODE" || ! check_nft; then
    say "nft config is invalid - no network changes were made"
    rules_cleanup
    exit 1
  fi
  # Чего нельзя записать, то потом нельзя и снять. Откату это не препятствие.
  if ! owned_begin && [ -z "${TPM_RESTORE:-}" ]; then
    say "aborting: nothing was changed"
    rules_cleanup
    exit 1
  fi
  if ! apply_iprules; then
    say "policy routing setup failed - rolling back"
    rollback_created_rules
    rules_cleanup
    exit 1
  fi
  # С этого места и до записи новой модели неизвестно, чем построены правила: прерванный
  # запуск не должен выглядеть так, будто работает прежняя.
  rm -rf "$APPLIED_DIR.before"
  [ ! -d "$APPLIED_DIR" ] || mv "$APPLIED_DIR" "$APPLIED_DIR.before" 2>/dev/null || true
  if ! commit_nft; then
    [ ! -d "$APPLIED_DIR.before" ] || mv "$APPLIED_DIR.before" "$APPLIED_DIR" 2>/dev/null || true
    say "nft apply failed - rolling back only what this run created"
    rollback_created_rules
    rules_cleanup
    exit 1
  fi
  remove_iprules_delta
  resources_guard on
  # Что действительно нужно от ядра прокси этим правилам.
  tproxy_rules "$NFT_CONFIG" need > "$RUNDIR/model/needs" || true
  rm -f "$PENDING_FILE" 2>/dev/null || true
  echo "$_lan_sig $MODE" > "$LAN_SIG_FILE" 2>/dev/null || true
  # Устаревшая модель хуже отсутствующей: по ней восстановили бы не то, что работало.
  rm -rf "$APPLIED_DIR" "$APPLIED_DIR.before"
  mv "$RUNDIR/model" "$APPLIED_DIR" 2>/dev/null || {
    rm -rf "$APPLIED_DIR"; say "warning: the applied settings could not be recorded in $APPLIED_DIR"; }
  model_unuse
  # Только предупреждение: при загрузке ядро прокси стартует позже этого скрипта.
  port_listening "$TPORT_TCP" || \
    log "warning: nothing listens on TPROXY port $TPORT_TCP yet; intercepted LAN traffic has no way out until the proxy engine starts"
  # Не удалившиеся stale-объекты дописываем в state, чтобы следующий
  # start/stop попробовал их снова.
  if [ -s "$STALE_LEFT" ]; then
    say "warning: some stale objects could not be removed - recorded for retry"
  fi
  # `state_write` возвращает 1/2 как штатный сигнал, а не как аварию. Под
  # `set -e` вызов на отдельной строке завершал бы shell ДО чтения $?, и
  # ни предупреждение, ни ошибка, ни уборка не выполнялись бы вовсе.
  # `|| _sw_rc=$?` делает команду частью условия и снимает это поведение.
  _sw_rc=0
  state_write || _sw_rc=$?
  if [ "$_sw_rc" -eq 1 ]; then
    say "WARNING: primary runtime state could not be written; recorded in $RECOVERY_FILE instead"
  elif [ "$_sw_rc" -ne 0 ]; then
    # Ни основной state, ни recovery. Созданное записано в $OWNED_FILE, следующий запуск
    # найдёт его и так, но молчать об этом нельзя.
    say "ERROR: configuration applied but NEITHER $STATE_FILE NOR $RECOVERY_FILE could be written"
    rules_cleanup; trap - INT TERM
    lock_release
    diag
    exit 2
  fi
  rules_cleanup; trap - INT TERM
  lock_release
  diag
}

# stop: снимает всё, что создали этот скрипт и его прежние версии. Настройки не нужны: они
# могли измениться после start. Чужое с теми же именами и номерами остаётся, как и то, о чём
# нет записи.
stop(){
  lock_acquire || exit 1
  rundir_init
  rm -f "$PENDING_FILE" "$LAN_SIG_FILE" 2>/dev/null || true
  rm -rf "$APPLIED_DIR" "$APPLIED_DIR.before" 2>/dev/null || true
  owner_init
  : > "$RULESET_NEW"
  ours_before
  _left=0
  # Записи нет, а таблица работала: правила и маршруты с нашим номером протокола могут быть
  # и нашими, но это уже не доказать.
  [ -n "$OWN_KNOWN" ] || [ -z "$(own_tables)" ] || say "warning: there is no record of what TPROXY has created; policy rules and routes with protocol $OWNER_PROTO are left as they are"
  resources_guard off
  remove_nft
  while read -r fam mk tb pr; do
    rule_del_one "$fam" "$mk" "$tb" "$pr" || { rule_left "$fam" "$mk" "$tb" "$pr"; _left=1; }
  done < "$RULESET_OLD"
  while read -r fam tb; do
    route_del_one "$fam" "$tb" || { route_left "$fam" "$tb"; _left=1; }
  done < "$RULESET_OLD.routes"
  NFT_SEEN="$(nft_scan)"
  for _t in $(own_tables | cut -d' ' -f1); do
    say "warning: nft table $_t is still present after stop"; _left=1
  done
  if [ "$_left" -eq 0 ]; then
    rm -f "$STATE_FILE" "$RECOVERY_FILE" "$OWNED_FILE" 2>/dev/null || true
  else
    # Файлы остаются: по ним следующий запуск узнает то, что не удалось снять.
    say "warning: keeping runtime state - some objects could not be removed"
  fi
  [ -n "$RUNDIR" ] && rm -rf "$RUNDIR" 2>/dev/null
  lock_release
  diag
}

# restart: прокси к start с текущим режимом
restart(){ start "${1:-$PORT_MODE_DEFAULT}"; }

# refresh: вызывается из hotplug при изменении интерфейсов. Выключенный перехват
# не включает: действует, только если таблица активна и адреса LAN изменились
# (новый IPv6-префикс) либо предыдущий start ждал интерфейс.
refresh(){
  _r_mode=""
  if [ -f "$PENDING_FILE" ]; then
    validate_ifaces >/dev/null 2>&1 || return 0
    _r_mode="$(cat "$PENDING_FILE" 2>/dev/null || true)"
  elif has_prerouting_chain; then
    _r_old=""
    [ -f "$LAN_SIG_FILE" ] && read -r _r_old _r_mode < "$LAN_SIG_FILE" || true
    # Интерфейс пропал временно: прежние правила полезнее неудачного запуска.
    validate_ifaces >/dev/null 2>&1 || return 0
    [ "$(lan_signature)" != "$_r_old" ] || return 0
  else
    return 0
  fi
  case "$_r_mode" in bypass|only) ;; *) _r_mode="$PORT_MODE_DEFAULT" ;; esac
  log "LAN addresses changed, re-applying TPROXY rules"
  start "$_r_mode"
}

# reapply: те же правила ещё раз, например после обновления пакета. Сохранённые, но
# не применённые настройки остаются неприменёнными.
reapply(){ start "$PORT_MODE_DEFAULT"; }

# restore_tables: таблица маршрутов, которой пользовались прежние правила, занята тем, что
# ведёт не туда. Чужое остаётся, а прежние правила получают свободную таблицу до следующего
# start: оставить сеть без них хуже, чем сменить номер.
restore_tables(){
  for _x in TCP UDP; do
    eval "_t=\$RTTAB_$_x"; _t="$(rt_number "$_t")"
    [ "$(route_use 4 "$_t")" = busy ] || { [ "$IPV6_ENABLED" -eq 1 ] && [ "$(route_use 6 "$_t")" = busy ]; } || continue
    if [ "$_x" = UDP ] && [ "$MOVED_TCP" = "$_t" ]; then _n="$RTTAB_TCP"
    else
      [ "$_t" -lt 100000 ] && _n=$((_t + 1000)) || _n=1000
      _end=$((_n + 100))
      until spare_table "$_n"; do _n=$((_n + 1)); [ "$_n" -lt "$_end" ] || break; done
      [ "$_n" -lt "$_end" ] || continue
      say "warning: routing table $_t is used by someone else and is left as it is, the restored rules use table $_n until the next start"
    fi
    eval "RTTAB_$_x=\$_n; MOVED_$_x=\$_t"
    sed -i "s/^RTTAB_$_x=.*/RTTAB_$_x=$_n/" "$RUNDIR/model/params"
  done
}
# spare_table TABLE: своя с прошлой попытки или пустая, на которую никто не ссылается.
spare_table(){
  case "$(route_use 4 "$1") $(route_use 6 "$1")" in
    "own own"|"own free"|"free own") return 0 ;;
    "free free") ! { ip -N -4 rule show; ip -N -6 rule show; } 2>/dev/null | grep -qE " lookup $1( |\$)" ;;
    *) return 1 ;;
  esac
}

# foreign_objects: не занято ли кем-то ещё то, что нужно этим настройкам. Только чтение;
# owner_init уже выполнен. Уже работающее наше правило или маршрут занятостью не считается:
# чужая запись рядом с ним не мешает ни нам, ни ей. Чужой маршрут, который ведёт туда же,
# годится, если эту таблицу уже используют работающие правила или работающих правил нет;
# переходить на такую таблицу не предлагается.
foreign_objects(){
  _bad=0
  if printf '%s\n' "$NFT_SEEN" | grep -q "^$NFT_TABLE " && ! table_ours "$NFT_TABLE"; then
    say "error: nft table inet $NFT_TABLE already exists and does not belong to TPROXY"; _bad=1
  fi
  _alone="${TPM_RESTORE:-}"; [ -n "$_alone" ] || [ -n "$(own_tables)" ] || _alone=1
  desired_rules > "$RULESET_NEW"
  while read -r _f _m _t _p; do
    case "$_t" in 0|253|254|255) say "error: routing table $_t is a system table"; _bad=1; continue ;; esac
    _use="$(route_use "$_f" "$_t")"
    if [ "$_use" = same ] && [ -z "$_alone" ] && ! state_rules | grep -q "^$_f [^ ]* $_t "; then _use=busy; fi
    # Откат уже выбрал таблицу, см. restore_tables.
    if [ "$_use" = busy ] && [ -z "${TPM_RESTORE:-}" ]; then
      say "error: routing table $_t is already in use (IPv$_f)"; _bad=1
    fi
    rule_present "$_f" "$_m" "$_t" "$_p" || case "$(rule_taken "$_f" "$_m" "$_t" "$_p")" in
      same) [ -n "$_alone" ] || { say "error: a policy rule for mark $_m and routing table $_t already exists and does not belong to TPROXY (IPv$_f)"; _bad=1; } ;;
      # Откат возвращает правила и так, а о том, что они не работают, скажет verify.
      before) [ -n "${TPM_RESTORE:-}" ] || { say "error: another policy rule takes the packets with mark $_m first (IPv$_f)"; _bad=1; } ;;
    esac
  done < "$RULESET_NEW"
  return "$_bad"
}

# rule_taken FAM MARK TABLE PRIO: чужое правило, с которым наше не сработает: same — точно
# такое же, before — без дополнительных условий забирает пакеты с нашей меткой раньше и ведёт
# их не на lo. Такое же с нашим номером протокола делает то же, что наше.
rule_taken(){
  ip -N "$(ip_fam "$1")" rule show 2>/dev/null | while read -r _p _from _all _fw _mm _look _t _rest; do
    [ "$_from $_all $_fw $_look" = "from all fwmark lookup" ] || continue
    _p="${_p%:}"
    case "$_rest" in ''|"proto "*) ;; *) continue ;; esac
    if [ "$_p $_mm $_t" = "$4 $2/$2 $3" ]; then
      [ "$_rest" = "proto $OWNER_PROTO" ] || echo same
      break
    fi
    [ "$_rest" != "proto $OWNER_PROTO" ] || ! has_line "$OWN_RULES" "$1 ${_mm%/*} $_t $_p" || [ "${_mm%/*}" != "${_mm#*/}" ] || continue
    _v="${_mm%/*}"; _k="${_mm#*/}"; [ "$_k" != "$_mm" ] || _k=0xffffffff
    if [ "$_p" -le "$4" ] && [ "$(( $2 & _k ))" -eq "$(( _v ))" ] && [ "$_t" != "$3" ] && ! route_works "$1" "$_t"; then echo before; break; fi
  done
}

# check_objects: только занятость имён и номеров; остальное настройкам, которые пока лишь
# сохраняют, не помеха.
check_objects(){
  preflight
  trap 'rm -rf "$RUNDIR"' EXIT
  validate_marks
  owner_init
  foreign_objects || exit 1
  exit 0
}

# check: годится ли модель TPM_MODEL. Проверки те же, что у start; ни правила, ни
# state, ни отложенный запуск не меняются. Печатает, какие порты должно слушать ядро:
# "needs протокол семейство порт".
check(){
  preflight
  model_take || exit 1
  trap 'rm -rf "$RUNDIR"' EXIT
  validate_marks
  validate_tports
  _failed=0
  validate_ifaces || _failed=1
  validate_all_lists || _failed=1
  owner_init
  foreign_objects || _failed=1
  [ "$_failed" -eq 0 ] || exit 1
  apply_nft "$PORT_MODE_DEFAULT" && check_nft || exit 1
  tproxy_rules "$NFT_CONFIG" need | sed 's/^/needs /'
  exit 0
}

# verify: работает ли именно модель TPM_MODEL и нет ли других наших объектов.
verify(){
  _failed=0
  owner_init
  # Без модели: перехват должен быть выключен.
  [ -n "${TPM_MODEL:-}" ] || { verify_only "" "" || _failed=1; exit "$_failed"; }
  [ -z "${TPM_RESTORE:-}" ] || table_ours "$NFT_TABLE" || ! table_ours "${NFT_TABLE}_restored" || NFT_TABLE="${NFT_TABLE}_restored"
  # Откат мог сменить занятую таблицу маршрутов: тогда state называет и прежний номер.
  if [ -n "${TPM_RESTORE:-}" ]; then for _x in TCP UDP; do
    eval "_t=\$RTTAB_$_x"
    [ "$(state_get "MOVED_$_x")" != "$(rt_number "$_t")" ] || eval "RTTAB_$_x=\$(state_get RTTAB_$_x)"
  done; fi
  _live=""
  ! table_ours "$NFT_TABLE" || _live="$(nft -t list table inet "$NFT_TABLE" 2>/dev/null)" || _live=""
  case "$_live" in
    *"chain prerouting {"*)
      _want="tcp udp"
      if [ "$PORT_MODE_DEFAULT" = only ]; then
        model_use "$TPM_MODEL"; parse_ports_file; model_unuse
        _want="${PORTS_TCP_SET:+tcp} ${PORTS_UDP_SET:+udp}"
      fi
      _have="$(printf '%s\n' "$_live" | tproxy_rules -)"
      for _proto in $_want; do
        [ "$_proto" = tcp ] && _port="$TPORT_TCP" || _port="$TPORT_UDP"
        has_line "$_have" "$_proto 4 $_port" || { say "error: no IPv4 $_proto interception to port $_port"; _failed=1; }
        [ "$IPV6_ENABLED" -ne 1 ] || has_line "$_have" "$_proto 6 $_port" || { say "error: no IPv6 $_proto interception to port $_port"; _failed=1; }
      done
      [ "$IPV6_ENABLED" -eq 1 ] || case "$_live" in *"tproxy ip6 "*) say "error: IPv6 is still intercepted"; _failed=1 ;; esac ;;
    *) say "error: nft chain inet $NFT_TABLE prerouting is missing"; _failed=1 ;;
  esac
  _mine="$(desired_rules)"
  _ifs="$IFS"; IFS='
'
  for _r in $_mine; do
    IFS="$_ifs"; set -- $_r
    rule_present "$1" "$2" "$3" "$4" || has_line "$_rp" mark || { say "error: policy rule is missing (family=$1 mark=$2 table=$3)"; _failed=1; }
    route_works "$1" "$3" || { say "error: local route is missing (family=$1 table=$3)"; _failed=1; }
    # Правило на месте, но пакеты до него не доходят. Спрашивает только проба: работающим
    # настройкам, которые она заменит, это не упрёк.
    [ -z "${TPM_TXN:-}" ] || [ "$(rule_taken "$1" "$2" "$3" "$4")" != before ] || { say "error: another policy rule takes the packets with mark $2 first (IPv$1)"; _failed=1; }
  done
  IFS="$_ifs"
  verify_only "$NFT_TABLE" "$_mine" || _failed=1
  exit "$_failed"
}

# verify_only TABLE RULES: других наших объектов, например от другой модели, быть не должно.
verify_only(){
  _left=0
  for _t in $(own_tables | cut -d' ' -f1); do
    [ "$_t" = "$1" ] || { say "error: nft table $_t is still present"; _left=1; }
  done
  _more="$(printf '%s\n' "$OWN_RULES" | while read -r _f _m _t _p; do
    [ -n "$_p" ] && ! has_line "$2" "$_f $_m $_t $_p" && rule_present "$_f" "$_m" "$_t" "$_p" && echo "$_f $_m $_t $_p"; done || true)"
  [ -z "$_more" ] || { say "error: policy rules are still present: $(echo "$_more" | tr '\n' ';')"; _left=1; }
  _keep="$(printf '%s\n' "$2" | awk 'NF == 4 { print $1, $3 }')"
  _more="$(printf '%s\n' "$OWN_ROUTES" | while read -r _f _t; do
    [ -n "$_t" ] && ! has_line "$_keep" "$_f $_t" && [ "$(route_use "$_f" "$_t")" = own ] && echo "$_f $_t"; done || true)"
  [ -z "$_more" ] || { say "error: local routes are still present: $(echo "$_more" | tr '\n' ';')"; _left=1; }
  return "$_left"
}

# ===== MAIN =====
parse_args "$@"

# Блокировка берётся ДО чтения настроек: процесс, прочитавший их и потом ждавший
# очереди, применил бы устаревшее поверх свежего.
case "$SET_CMD" in
  start|stop|restart|refresh|reapply)
    lock_acquire || exit 1
    trap 'lock_release' EXIT
    # refresh работающих правил перестраивает их же, в том числе и пробу.
    { [ "$SET_CMD" = refresh ] && [ ! -f "$PENDING_FILE" ]; } || txn_gate || exit 3 ;;
esac

# Чем правила построены сейчас, известно из модели; настройки на диске могли измениться.
case "$SET_CMD" in
  status|diag|reapply) ! model_ok "$APPLIED_DIR" || TPM_MODEL="$APPLIED_DIR" ;;
  refresh) [ -f "$PENDING_FILE" ] || ! model_ok "$APPLIED_DIR" || TPM_MODEL="$APPLIED_DIR" ;;
esac

if [ -n "${TPM_MODEL:-}" ]; then
  model_load "$TPM_MODEL" || exit 1
elif command -v uci >/dev/null 2>&1; then
  # Загрузка UCI-конфига (если есть точная секция tproxy-manager.main) — без grep по всему uci show
  cfg_load
  if [ "$CFG_LOADED" = 1 ]; then
    load_uci
  fi
fi
SET_MODE="${MODE_ARG:-$PORT_MODE_DEFAULT}"

case "$SET_CMD" in
  start)   start "$SET_MODE" ;;
  stop)    stop ;;
  restart) restart "$SET_MODE" ;;
  status)  status ;;
  diag)    diag ;;
  refresh) refresh ;;
  reapply) reapply ;;
  # Для пробного применения; ничего не меняют.
  check)   check ;;
  check-objects) check_objects ;;
  check-list) validate_list_file "$TPM_LIST_COPY" "$CMD_ARG" "$TPM_LIST_PATH" ;;
  model)   model_build "$CMD_ARG" ;;
  verify)  verify ;;
esac
