# shellcheck shell=sh
#
# DPI diagnostics of one Xray link: the dpi-* commands. This file only keeps the job:
# registers it, reads its state, asks it to stop and cleans up after it. The test
# itself runs in a process of its own, see dpi_run.sh.
#
# Everything lives in $DPI_BASE, in tmpfs, so nothing comes back after a reboot:
#   lock/        the running job; mkdir makes it the only one
#     job        its id
#     head       the part of the state that does not change
#     attempts   finished requests, one JSON object per line
#     outcome    "<verdict> <reason>", written when the test has come to an end
#     cancel-ID  somebody asked to stop
#   run-ID/      configs and logs, they hold credentials; removed first of all
#   jobs/ID.json the state shown to the user, no credentials
#   jobs/ID.fp   what the result depends on, to tell an outdated one
#
# Whatever a job starts carries "run-ID/" in its command line, and its nft table is
# tpm_dpi_ID. Cleaning goes by these names, never by a saved PID.

DPI_LIB_DIR="${WATCHDOG_LIB_DIR:-/usr/libexec/tproxy-manager/watchdog}"
DPI_BASE="${TPM_DPI_BASE:-/tmp/tproxy-manager-dpi}"
DPI_LOCK="$DPI_BASE/lock"
DPI_PROFILES_CONF="${TPM_DPI_PROFILES:-/usr/share/tproxy-manager/dpi-profiles.conf}"
DPI_ZAPRET_DIR="${TPM_DPI_ZAPRET_DIR:-/opt/zapret2}"
DPI_NFQWS="$DPI_ZAPRET_DIR/nfq2/nfqws2"
DPI_ENGINE_LOCK="${TPM_DPI_ENGINE_LOCK:-/var/lock/tproxy-manager/engine-change.lock}"
DPI_QUEUES="${TPM_DPI_QUEUES:-/proc/net/netfilter/nfnetlink_queue}"
# For the tests: programs to use instead of the installed ones.
[ -z "${TPM_DPI_PATH:-}" ] || PATH="$TPM_DPI_PATH:$PATH"
DPI_KEEP_MINUTES=1440
DPI_KEEP_JOBS=20

dpi_now() { date +%s; }

# The id comes from the page: nothing but these characters reaches a path.
dpi_valid_hex() { # <text> <length>
    case "$1" in ''|*[!0-9a-f]*) return 1 ;; esac
    [ "${#1}" -eq "$2" ]
}

dpi_refuse() { # <verdict> <reason> [job id]
    printf '{"verdict":"%s","reason":"%s"%s}\n' "$1" "$2" "${3:+,\"job_id\":\"$3\"}"
    return 1
}

dpi_profile_field() { # <variable> <profile id> <field>
    eval "$1=\"\${DPI_$2_$3-}\""
}

dpi_known_profile() {
    case "$1" in ''|*[!a-z0-9_]*) return 1 ;; esac
    case " $DPI_PROFILES " in *" $1 "*) return 0 ;; esac
    return 1
}

dpi_load_profiles() {
    DPI_PROFILES=""; DPI_LIBRARIES=""
    # shellcheck source=/dev/null
    [ -r "$DPI_PROFILES_CONF" ] && . "$DPI_PROFILES_CONF"
}

# Settings of the Watchdog, without its files: nothing of the diagnostics may end up
# in its log, its state or its list of countries.
dpi_context() {
    # shellcheck source=/dev/null
    . "$DPI_LIB_DIR/common.sh"
    . "$DPI_LIB_DIR/render_apply.sh"
    . "$DPI_LIB_DIR/probe.sh"
    . "$DPI_LIB_DIR/links.sh"
    log_msg() { :; }
    LOG_FILE=/dev/null
    LINK_STATE_DIR="$DPI_BASE"
    STATE_FILE="$DPI_BASE/none"; CHECK_URL_STATE="$DPI_BASE/none"; COUNTRY_FILE="$DPI_BASE/none"
    load_config
    # The same two addresses for every attempt.
    # shellcheck disable=SC2086
    set -- $CHECK_URL
    DPI_URLS="$1${2:+ $2}"
}

# Why a check cannot be started, empty when it can. Looks at files only.
dpi_unavailable() {
    if [ "$(uci -q get tproxy-manager.main.watchdog_dpi_enabled)" != "1" ]; then echo disabled; return; fi
    case "$(uci -q get tproxy-manager.main.proxy_engine)" in ''|xray) ;; *) echo engine_not_xray; return ;; esac
    if [ ! -x "$DPI_NFQWS" ]; then echo nfqws2_missing; return; fi
    if [ ! -e "$DPI_QUEUES" ]; then echo nfqueue_missing; return; fi
    for dpi_tool in nft curl ip flock setsid pgrep lua; do
        command -v "$dpi_tool" >/dev/null 2>&1 || { echo tools_missing; return; }
    done
    [ -n "$DPI_PROFILES" ] || echo profiles_missing
}

dpi_base_ready() {
    # A directory made by somebody else could be a link to elsewhere.
    if [ -L "$DPI_BASE" ] || { [ -e "$DPI_BASE" ] && [ ! -O "$DPI_BASE" ]; }; then return 1; fi
    mkdir -p "$DPI_BASE" && chmod 700 "$DPI_BASE" && mkdir -p "$DPI_BASE/jobs"
}

dpi_job() { # sets DPI_JOB to the id of the job that holds the lock
    DPI_JOB=""
    [ -f "$DPI_LOCK/job" ] && read -r DPI_JOB < "$DPI_LOCK/job"
    dpi_valid_hex "$DPI_JOB" 16 || DPI_JOB=""
}

dpi_alive() { pgrep -f "dpi_run.sh $1" >/dev/null 2>&1; }

#------------------------------------------------------------------------------
# State
#------------------------------------------------------------------------------

DPI_ENDED='"phase":"\(done\|cancelled\|error\)"'

dpi_ended() { grep -q "$DPI_ENDED" "$DPI_BASE/jobs/$1.json" 2>/dev/null; }

dpi_write_state() { # <id> <phase> <verdict> <reason> <cleanup_ok>
    dpi_ts="$(dpi_now)"
    dpi_list=""
    [ -f "$DPI_LOCK/attempts" ] && while read -r dpi_line; do
        dpi_list="$dpi_list${dpi_list:+,}$dpi_line"
    done < "$DPI_LOCK/attempts"
    dpi_head=""
    [ -f "$DPI_LOCK/head" ] && read -r dpi_head < "$DPI_LOCK/head"
    case "$2" in done|cancelled|error) dpi_end="\"finished\":$dpi_ts," ;; *) dpi_end="" ;; esac
    # Renamed into place, so that a reader never sees a part of it.
    printf '{"job_id":"%s",%s"phase":"%s","verdict":"%s","reason":"%s","cleanup_ok":%s,"updated":%s,%s"attempts":[%s]}\n' \
        "$1" "$dpi_head${dpi_head:+,}" "$2" "$3" "$4" "$5" "$dpi_ts" "$dpi_end" "$dpi_list" \
        > "$DPI_BASE/jobs/.$1.new" 2>/dev/null \
        && mv -f "$DPI_BASE/jobs/.$1.new" "$DPI_BASE/jobs/$1.json" 2>/dev/null
}

# Everything the answer depends on besides the link itself. Binaries by inode, size
# and date: a checksum of 30 MB would take seconds.
dpi_fingerprint() {
    {
        echo "$PROXY_ENGINE $DPI_URLS"
        ls -Llin "$(find_xray_bin)" "$DPI_NFQWS" "$DPI_ZAPRET_DIR"/lua/zapret-lib.lua* \
            "$DPI_ZAPRET_DIR"/lua/zapret-antidpi.lua* 2>/dev/null
        cat "$DPI_PROFILES_CONF" "$TEMPLATE_FILE" "$XRAY_GENERIC_TEMPLATE_FILE" 2>/dev/null
    } | md5sum | cut -c1-32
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

# "<fingerprint> <checksum of the list of links>"
dpi_snapshot() {
    dpi_links_sum="$(md5sum < "$LINKS_FILE" 2>/dev/null)"
    echo "$(dpi_fingerprint) ${dpi_links_sum%% *}"
}

# True when the result no longer describes the present configuration.
dpi_outdated() { # <id> <link hash>
    # The job ended before it looked at the configuration.
    [ -f "$DPI_BASE/jobs/$1.fp" ] || return 1
    read -r dpi_old_fp dpi_old_links < "$DPI_BASE/jobs/$1.fp"
    dpi_snapshot > "$DPI_BASE/jobs/.$1.now.$$"
    read -r dpi_fp dpi_links < "$DPI_BASE/jobs/.$1.now.$$"
    rm -f "$DPI_BASE/jobs/.$1.now.$$"
    [ "$dpi_fp" = "$dpi_old_fp" ] || return 0
    # Another link in the list changed; look for this one.
    [ "$dpi_links" = "$dpi_old_links" ] || [ -n "$(dpi_find_link "$2")" ] || return 0
    return 1
}

#------------------------------------------------------------------------------
# Cleaning
#------------------------------------------------------------------------------

dpi_kill() { # <text in the command line>
    for dpi_signal in TERM TERM TERM KILL KILL KILL; do
        dpi_pids="$(pgrep -f "$1")" || return 0
        # shellcheck disable=SC2086
        kill -s "$dpi_signal" $dpi_pids 2>/dev/null
        sleep 1
    done
    ! pgrep -f "$1" >/dev/null 2>&1
}

dpi_drop_table() { # <id>
    if nft list table inet "tpm_dpi_$1" >/dev/null 2>&1; then
        nft delete table inet "tpm_dpi_$1" 2>/dev/null
    fi
}

# Removes what the job made and checks that it is gone. Our table goes first: from
# then on nothing depends on the handler.
dpi_cleanup() { # <id>
    dpi_clean=0
    dpi_drop_table "$1"
    dpi_kill "run-$1/" || dpi_clean=1
    # nft may have been busy the first time, or a load of the table was still under way.
    dpi_drop_table "$1"
    rm -rf "$DPI_BASE/run-$1"
    [ ! -e "$DPI_BASE/run-$1" ] || dpi_clean=1
    # No answer from nft is not a confirmation.
    dpi_tables="$(nft list tables 2>/dev/null)" || dpi_clean=1
    case "$dpi_tables" in *"tpm_dpi_$1"*) dpi_clean=1 ;; esac
    return "$dpi_clean"
}

dpi_release() { rm -rf "$DPI_LOCK"; }

# Cleans, publishes the final state and lets the next job in. Until the cleaning is
# confirmed the lock stays, and so does the refusal to start.
dpi_finish() { # <id> <phase> <verdict> <reason>
    dpi_write_state "$1" cleanup "" "" false
    if dpi_cleanup "$1"; then
        dpi_write_state "$1" "$2" "$3" "$4" true
        dpi_release
        return 0
    fi
    dpi_write_state "$1" error failed cleanup_failed false
    return 1
}

# A job whose processes are all gone. Called with the start lock held.
dpi_recover() { # <id>
    if dpi_ended "$1" && grep -q '"cleanup_ok":true' "$DPI_BASE/jobs/$1.json"; then
        dpi_cleanup "$1" && dpi_release
        return
    fi
    dpi_finish "$1" error failed runner_lost
}

# Serialises start, clear and recovery. The kernel drops it with the process.
dpi_serialize() {
    dpi_base_ready || return 1
    exec 9>"$DPI_BASE/start.lck"
    flock -n 9 || { sleep 1; flock -n 9; }
}

dpi_purge() {
    find "$DPI_BASE/jobs" -type f -mmin "+$DPI_KEEP_MINUTES" -exec rm -f {} \; 2>/dev/null
    # shellcheck disable=SC2012
    ls -t "$DPI_BASE/jobs" 2>/dev/null | sed -n 's/\.json$//p' | sed "1,$((DPI_KEEP_JOBS - 1))d" | while read -r dpi_old; do
        rm -f "$DPI_BASE/jobs/$dpi_old.json" "$DPI_BASE/jobs/$dpi_old.fp"
    done
    # Directories of jobs that never finished; the lock is free, so nobody uses them.
    rm -rf "$DPI_BASE"/run-*
}

#------------------------------------------------------------------------------
# Commands
#------------------------------------------------------------------------------

dpi_capabilities() {
    dpi_why="$(dpi_unavailable)"
    dpi_job
    dpi_items=""
    for dpi_id in $DPI_PROFILES; do
        dpi_profile_field dpi_version "$dpi_id" version
        dpi_items="$dpi_items${dpi_items:+,}{\"id\":\"$dpi_id\",\"version\":\"$dpi_version\"}"
    done
    printf '{"available":%s,"reason":"%s","job_id":"%s","profiles":[%s]}\n' \
        "$([ -z "$dpi_why" ] && echo true || echo false)" "$dpi_why" "$DPI_JOB" "$dpi_items"
}

dpi_start() { # <link hash> <profile id>
    dpi_valid_hex "$1" 32 || { dpi_refuse failed bad_link_id; return; }
    dpi_known_profile "$2" || { dpi_refuse failed bad_profile_id; return; }
    dpi_why="$(dpi_unavailable)"
    [ -z "$dpi_why" ] || { dpi_refuse unavailable "$dpi_why"; return; }
    umask 077
    dpi_base_ready || { dpi_refuse failed no_directory; return; }
    dpi_serialize || { dpi_refuse busy job_running; return; }
    dpi_job
    if [ -d "$DPI_LOCK" ]; then
        if [ -n "$DPI_JOB" ] && dpi_alive "$DPI_JOB"; then dpi_refuse busy job_running "$DPI_JOB"; return; fi
        # Without an id nothing was started yet.
        if [ -z "$DPI_JOB" ]; then dpi_release; else
            dpi_recover "$DPI_JOB" || { dpi_refuse failed cleanup_failed "$DPI_JOB"; return; }
        fi
    fi
    dpi_context
    [ -n "$(dpi_find_link "$1")" ] || { dpi_refuse failed link_not_found; return; }
    dpi_purge

    dpi_new="$(hexdump -n 8 -e '8/1 "%02x"' /dev/urandom)"
    dpi_valid_hex "$dpi_new" 16 || { dpi_refuse failed spawn_failed; return; }
    dpi_profile_field dpi_version "$2" version
    if ! { mkdir "$DPI_LOCK" && mkfifo "$DPI_LOCK/ready" && echo "$dpi_new" > "$DPI_LOCK/job" \
        && printf '"link_hash":"%s","engine":"xray","profile_id":"%s","profile_version":"%s","started":%s\n' \
            "$1" "$2" "$dpi_version" "$(dpi_now)" > "$DPI_LOCK/head" \
        && dpi_write_state "$dpi_new" queued "" "" true; } 2>/dev/null; then
        dpi_release
        dpi_refuse failed no_space
        return
    fi
    exec 8<>"$DPI_LOCK/ready"
    setsid sh "$DPI_LIB_DIR/dpi_run.sh" "$dpi_new" "$1" "$2" </dev/null >/dev/null 2>&1 8>&- 9>&- &
    if ! read -r -t 5 dpi_line <&8; then
        dpi_kill "dpi_run.sh $dpi_new"
        dpi_finish "$dpi_new" error failed spawn_failed
        dpi_refuse failed spawn_failed "$dpi_new"
        return
    fi
    printf '{"job_id":"%s","phase":"queued"}\n' "$dpi_new"
}

# The state as it is, whatever the number of links. With "check" also whether the result
# still describes the present configuration, which means a look at the list of links. A
# running job makes that comparison itself, at its start and its end.
dpi_status() { # <job id> [check]
    dpi_valid_hex "$1" 16 || { dpi_refuse failed bad_job_id; return; }
    dpi_file="$DPI_BASE/jobs/$1.json"
    [ -f "$dpi_file" ] && [ -z "$(find "$dpi_file" -mmin "+$DPI_KEEP_MINUTES")" ] || { dpi_refuse failed job_not_found; return; }
    read -r dpi_json < "$dpi_file" || { dpi_refuse failed job_not_found; return; }
    if ! dpi_ended "$1" && ! dpi_alive "$1"; then
        # It may be finishing right now.
        sleep 1
        read -r dpi_json < "$dpi_file"
        if ! dpi_ended "$1" && ! dpi_alive "$1"; then
            printf '%s\n' "$dpi_json" | sed -e 's/"phase":"[a-z_]*"/"phase":"error"/' \
                -e 's/"verdict":"[a-z_]*","reason":"[a-z0-9_]*","cleanup_ok":[a-z]*/"verdict":"failed","reason":"runner_lost","cleanup_ok":false/'
            return 0
        fi
    fi
    if [ "${2:-}" = check ] && dpi_ended "$1"; then
        dpi_context
        dpi_hash="${dpi_json#*\"link_hash\":\"}"
        dpi_outdated "$1" "${dpi_hash%%\"*}" && dpi_stale=true || dpi_stale=false
        dpi_json="${dpi_json%\}},\"outdated\":$dpi_stale}"
    fi
    printf '%s\n' "$dpi_json"
}

dpi_cancel() { # <job id>
    dpi_valid_hex "$1" 16 || { dpi_refuse failed bad_job_id; return; }
    [ -f "$DPI_BASE/jobs/$1.json" ] || { dpi_refuse failed job_not_found; return; }
    dpi_job
    if [ "$DPI_JOB" = "$1" ]; then
        # The name holds the id, so a late request cannot stop the next job.
        : > "$DPI_LOCK/cancel-$1" 2>/dev/null
        if ! dpi_alive "$1"; then
            umask 077
            if dpi_serialize; then
                dpi_job
                [ "$DPI_JOB" != "$1" ] || dpi_alive "$1" || dpi_recover "$1"
            fi
        fi
    fi
    read -r dpi_json < "$DPI_BASE/jobs/$1.json" && printf '%s\n' "$dpi_json"
}

dpi_clear() { # <job id>
    dpi_valid_hex "$1" 16 || { dpi_refuse failed bad_job_id; return; }
    umask 077
    dpi_serialize || { dpi_refuse busy job_running; return; }
    dpi_job
    if [ "$DPI_JOB" = "$1" ]; then
        if dpi_alive "$1"; then dpi_refuse busy job_running "$1"; return; fi
        dpi_recover "$1" || { dpi_refuse failed cleanup_failed "$1"; return; }
    fi
    rm -f "$DPI_BASE/jobs/$1.json" "$DPI_BASE/jobs/$1.fp"
    printf '{"job_id":"%s","cleared":true}\n' "$1"
}

# Stops whatever runs and tries to clean up until it works or the time is over: removal
# of the package, emergencies. False when something may be left; the lock then stays.
dpi_stop() {
    [ -d "$DPI_LOCK" ] || return 0
    umask 077
    dpi_limit=$(($(dpi_now) + 20))
    while :; do
        dpi_job
        if [ -n "$DPI_JOB" ] && dpi_alive "$DPI_JOB"; then
            : > "$DPI_LOCK/cancel-$DPI_JOB" 2>/dev/null
        else
            # In a subshell, so that the start lock is free between the tries.
            (
                dpi_serialize || exit 0
                dpi_job
                if [ -z "$DPI_JOB" ]; then dpi_release
                elif ! dpi_alive "$DPI_JOB"; then dpi_recover "$DPI_JOB"; fi
            )
        fi
        [ -d "$DPI_LOCK" ] || return 0
        [ "$(dpi_now)" -lt "$dpi_limit" ] || break
        sleep 1
    done
    dpi_refuse failed cleanup_failed "$DPI_JOB"
}

dpi_main() {
    dpi_load_profiles
    case "$1" in
        dpi-capabilities) dpi_capabilities ;;
        dpi-start) dpi_start "${2:-}" "${3:-}" ;;
        dpi-status) dpi_status "${2:-}" "${3:-}" ;;
        dpi-cancel) dpi_cancel "${2:-}" ;;
        dpi-clear) dpi_clear "${2:-}" ;;
        dpi-stop) dpi_stop ;;
        *) echo "unknown command: $1" >&2; return 1 ;;
    esac
}
