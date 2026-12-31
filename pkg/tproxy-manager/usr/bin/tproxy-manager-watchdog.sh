#!/bin/sh

PATH="/usr/sbin:/usr/bin:/sbin:/bin"

WATCHDOG_LIB_DIR="/usr/libexec/tproxy-manager/watchdog"

[ -f "$WATCHDOG_LIB_DIR/common.sh" ] || {
    echo "watchdog library not found: $WATCHDOG_LIB_DIR/common.sh" >&2
    exit 1
}

# DPI diagnostics keep their own files and load only what a command needs.
case "${1:-}" in
    dpi-*)
        . "$WATCHDOG_LIB_DIR/dpi.sh"
        dpi_main "$@"
        exit
        ;;
    # Asked by the history of the "stable" mode; the directory is one the Watchdog has anyway.
    quality-active)
        TPM_DPI_BASE=/tmp/tproxy-manager-watchdog-links
        . "$WATCHDOG_LIB_DIR/dpi.sh"
        dpi_context
        . "$WATCHDOG_LIB_DIR/quality.sh"
        quality_working_link "${2:-}"
        exit
        ;;
esac

. "$WATCHDOG_LIB_DIR/common.sh"
. "$WATCHDOG_LIB_DIR/render_apply.sh"
. "$WATCHDOG_LIB_DIR/probe.sh"
. "$WATCHDOG_LIB_DIR/batch.sh"
. "$WATCHDOG_LIB_DIR/links.sh"
. "$WATCHDOG_LIB_DIR/loop_status.sh"
. "$WATCHDOG_LIB_DIR/quality.sh"

MODE="${1:-help}"

load_config

case "$MODE" in
    once)
        run_once
        ;;
    run)
        loop_run
        ;;
    status)
        show_status
        ;;
    reset)
        reset_failcount
        log_msg "счётчик ошибок сброшен"
        ;;
    test-rotate)
        test_rotate
        ;;
    test-link)
        [ -n "${2:-}" ] || { usage >&2; exit 1; }
        run_test_link "$2"
        ;;
    apply-link)
        [ -n "${2:-}" ] || { usage >&2; exit 1; }
        run_apply_link "$2" "${3:-}"
        ;;
    check-all)
        run_check_all
        ;;
    quality-probe)
        run_quality_probe "${2:-}"
        ;;
    quality-status|quality-explain|quality-clear)
        quality "${MODE#quality-}" "${2:-}"
        ;;
    help|-h|--help)
        usage
        ;;
    *)
        usage >&2
        exit 1
        ;;
esac
