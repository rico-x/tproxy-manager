#!/bin/sh
#
# Regression suite: cfg_load / cfg_get in the Watchdog library and in
# tproxy-manager.sh must return exactly what `uci get` returns, whatever the
# value looks like. Uses a UCI directory of its own.

BASE="${TPM_TEST_BASE:-/tmp/tpm-config-test}/config-loading"
LIB="${TPM_STAGE_LIBEXEC:-/usr/libexec/tproxy-manager/watchdog}"
BIN="${TPM_STAGE_BIN:-/usr/bin}"
pass=0
fail=0

rm -rf "$BASE"; mkdir -p "$BASE/cfg" "$BASE/delta" || exit 1
cat > "$BASE/cfg/tproxy-manager" <<'CFG'
config main 'main'
	option plain 'value'
	option number '61219'
	option url 'https://example.com/a?b=c&d=e=f#frag'
	option spaces '  two  spaces  '
	option empty ''
	option glob '/etc/*'
	option dollar '$(touch /tmp/pwned) `id` ${HOME} \n \\'
	option quote "it's"
	option quotes "'a' 'b'"
	option onequote "'"
	option dquote 'say "hi"'
	option multi 'first
tproxy-manager.main.plain=injected
last'
	list many 'one'
	list many 'two words'
	list single 'only'
	option cyrillic 'мой прокси'
	option cmd '/etc/init.d/xray restart; sleep 1'

config other 'other'
	option plain 'wrong section'
CFG

uci() { command uci -c "$BASE/cfg" -P "$BASE/delta" "$@"; }
PKG=tproxy-manager

compare() {
    cfg_load
    for key in plain number url spaces empty glob dollar quote quotes onequote dquote multi many single cyrillic cmd missing; do
        cfg_get got "$key"
        want="$(uci -q get "tproxy-manager.main.$key" 2>/dev/null || true)"
        if [ "$got" = "$want" ]; then
            pass=$((pass + 1)); printf '  PASS %s: %s\n' "$1" "$key"
        else
            fail=$((fail + 1)); printf "  FAIL %s: %s  <- got '%s', want '%s'\n" "$1" "$key" "$got" "$want"
        fi
    done
}

printf '== CONFIG LOADING ==\n'
for file in "$LIB/common.sh" "$BIN/tproxy-manager.sh"; do
    sed -n '/^cfg_uci() {/,/^}/p; /^cfg_load() {/,/^}/p; /^cfg_get() {/,/^}/p' "$file" > "$BASE/functions"
    unset -f cfg_load cfg_get 2>/dev/null
    # shellcheck source=/dev/null
    . "$BASE/functions"
    compare "${file##*/}"
done
[ "$(uci -q get tproxy-manager.main.spaces)" = "  two  spaces  " ] || { fail=$((fail + 1)); echo "  FAIL the test config is not read"; }

rm -rf "$BASE"
printf '\nTOTAL: PASS=%s FAIL=%s\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
