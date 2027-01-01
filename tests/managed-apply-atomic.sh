#!/bin/sh
# A rejected candidate must never replace the live managed fragment or restart
# the service. Tests use real engine validators and temporary profile trees.

set -u

BASE="${TPM_TEST_BASE:-/tmp/tpm-managed-apply-test}"
LIB="${TPM_STAGE_LIBEXEC:-/usr/libexec/tproxy-manager/watchdog}"
BIN="${TPM_STAGE_BIN:-/usr/bin}"
SHARE="${TPM_STAGE_SHARE:-/usr/share/tproxy-manager}"
DEFAULTS="$SHARE/config-defaults"
EXAMPLES="${TPM_STAGE_EXAMPLES:-}"
ASSEMBLE="${TPM_ASSEMBLE_CONFIG:-/usr/libexec/tproxy-manager/assemble-config}"

pass=0; fail=0; skipped=0
check() {
  name="$1"; got="$2"; want="$3"
  if [ "$got" = "$want" ]; then
    pass=$((pass + 1)); printf '  PASS %s\n' "$name"
  else
    fail=$((fail + 1)); printf '  FAIL %s <- got %s, want %s\n' "$name" "$got" "$want"
  fi
}
digest() { md5sum "$1" | cut -d' ' -f1; }

rm -rf "$BASE"; mkdir -p "$BASE"
LOG_FILE="$BASE/watchdog.log"
SERVICE_PATH="$BASE/service"
RESTART_CMD=restart
cat > "$SERVICE_PATH" <<EOF
#!/bin/sh
printf '%s\n' called >> '$BASE/service.calls'
exit 0
EOF
chmod +x "$SERVICE_PATH"
log_msg() { printf '%s\n' "$*" >> "$LOG_FILE"; }

# shellcheck source=/dev/null
. "$LIB/render_apply.sh"

printf '== MANAGED APPLY: validation happens before promotion ==\n'

if command -v xray >/dev/null 2>&1 && [ -d "$EXAMPLES/xray" ]; then
  cp -a "$EXAMPLES/xray" "$BASE/xray"
  OUTBOUND_FILE="$BASE/xray/04-outbounds-managed.json"
  before="$(digest "$OUTBOUND_FILE")"
  cat > "$BASE/xray-candidate.json" <<'EOF'
[
  { "protocol": "freedom", "tag": "duplicate" },
  { "protocol": "freedom", "tag": "duplicate" }
]
EOF
  rm -f "$BASE/service.calls"
  apply_generated_outbounds "$BASE/xray-candidate.json" >/dev/null 2>&1; rc=$?
  check "Xray rejects a duplicate-tag candidate" "$rc" "1"
  check "Xray live outbounds stay byte-identical" "$(digest "$OUTBOUND_FILE")" "$before"
  check "Xray service was not restarted" "$([ -e "$BASE/service.calls" ] && echo yes || echo no)" "no"
else
  skipped=$((skipped + 3)); printf '  SKIP Xray unavailable\n'
fi

if command -v mihomo >/dev/null 2>&1 && [ -d "$DEFAULTS/mihomo" ]; then
  cp -a "$DEFAULTS/mihomo" "$BASE/mihomo"
  MIHOMO_CONFIG_DIR="$BASE/mihomo"
  MIHOMO_MANAGED_FILE="$BASE/tproxy-manager-proxies.yaml"
  MIHOMO_PROVIDER_FILE="$MIHOMO_MANAGED_FILE"
  PROXY2MIHOMO="$BIN/proxy2mihomo.lua"
  MIHOMO_VLESS_OUTBOUND_TEMPLATE_FILE="$BASE/mihomo-bad.yaml"
  MIHOMO_HY2_OUTBOUND_TEMPLATE_FILE="$SHARE/watchdog-mihomo-hysteria-outbound.template.yaml"
  ASSEMBLE_CONFIG="$ASSEMBLE"
  OUTBOUND_FILE="$MIHOMO_MANAGED_FILE"
  TPROXY_PORT=61219
  printf 'proxies:\n  - name: previous\n    type: direct\n' > "$MIHOMO_MANAGED_FILE"
  cat > "$MIHOMO_VLESS_OUTBOUND_TEMPLATE_FILE" <<'EOF'
  - name: __NAME__
    type: vless
    server: __ADDRESS__
    port: __PORT__
    uuid: __UUID__
    broken: [
EOF
  printf '%s\n' 'vless://00000000-0000-0000-0000-000000000000@example.com:443?type=tcp&security=tls&sni=example.com#bad' > "$BASE/link"
  before="$(digest "$MIHOMO_MANAGED_FILE")"
  rm -f "$BASE/service.calls"
  TPM_CONFIG_DIR_OVERRIDE="$MIHOMO_CONFIG_DIR" \
  TPM_ASSEMBLED_OVERRIDE="$BASE/mihomo-assembled.yaml" \
  TPM_MIHOMO_WORKDIR_OVERRIDE=/etc/mihomo \
    apply_mihomo_generated "$BASE/link" >/dev/null 2>&1; rc=$?
  check "Mihomo rejects an invalid provider candidate" "$rc" "1"
  check "Mihomo live provider stays byte-identical" "$(digest "$MIHOMO_MANAGED_FILE")" "$before"
  check "Mihomo service was not restarted" "$([ -e "$BASE/service.calls" ] && echo yes || echo no)" "no"
else
  skipped=$((skipped + 3)); printf '  SKIP Mihomo unavailable\n'
fi

if command -v sing-box >/dev/null 2>&1 && [ -d "$DEFAULTS/sing-box" ]; then
  cp -a "$DEFAULTS/sing-box" "$BASE/sing-box"
  SINGBOX_CONFIG_DIR="$BASE/sing-box"
  SINGBOX_MANAGED_FILE="$BASE/sing-box/04-outbounds-managed.json"
  SINGBOX_OUTBOUNDS_FILE="$SINGBOX_MANAGED_FILE"
  PROXY2SINGBOX="$BIN/proxy2singbox.lua"
  SINGBOX_VLESS_OUTBOUND_TEMPLATE_FILE="$BASE/singbox-bad.jsonc"
  SINGBOX_HY2_OUTBOUND_TEMPLATE_FILE="$SHARE/watchdog-singbox-hysteria-outbound.template.jsonc"
  OUTBOUND_FILE="$SINGBOX_MANAGED_FILE"
  TPROXY_PORT=61219
  printf '{ "tag": "direct" }\n' > "$SINGBOX_VLESS_OUTBOUND_TEMPLATE_FILE"
  printf '%s\n' 'vless://00000000-0000-0000-0000-000000000000@example.com:443?type=tcp&security=tls&sni=example.com#bad' > "$BASE/link"
  before="$(digest "$SINGBOX_MANAGED_FILE")"
  rm -f "$BASE/service.calls"
  apply_singbox_generated "$BASE/link" >/dev/null 2>&1; rc=$?
  check "sing-box rejects a duplicate-tag candidate" "$rc" "1"
  check "sing-box live outbounds stay byte-identical" "$(digest "$SINGBOX_MANAGED_FILE")" "$before"
  check "sing-box service was not restarted" "$([ -e "$BASE/service.calls" ] && echo yes || echo no)" "no"
else
  skipped=$((skipped + 3)); printf '  SKIP sing-box unavailable\n'
fi

printf '\n== SINGLE-FILE INSTALLS: the first applied link moves them to the role directory ==\n'

LINK='vless://00000000-0000-0000-0000-000000000000@new.example.com:443?type=tcp&security=tls&sni=example.com#new'
CONFIG_DEFAULTS="$DEFAULTS"
TPROXY_PORT=62001
MIHOMO_VLESS_OUTBOUND_TEMPLATE_FILE="$SHARE/watchdog-mihomo-vless-outbound.template.yaml"
SINGBOX_VLESS_OUTBOUND_TEMPLATE_FILE="$SHARE/watchdog-singbox-vless-outbound.template.jsonc"
printf '%s\n' "$LINK" > "$BASE/link"
present() { [ -e "$1" ] && echo yes || echo no; }

if command -v mihomo >/dev/null 2>&1 && [ -d "$DEFAULTS/mihomo" ]; then
  M="$BASE/single-mihomo"; mkdir -p "$M"
  MIHOMO_CONFIG_DIR="$M/tproxy-manager.d"
  MIHOMO_MANAGED_FILE="$M/tproxy-manager-proxies.yaml"
  export TPM_CONFIG_DIR_OVERRIDE="$MIHOMO_CONFIG_DIR" TPM_ASSEMBLED_OVERRIDE="$M/tproxy-manager.yaml" \
    TPM_MIHOMO_WORKDIR_OVERRIDE="$M"
  printf 'mode: rule\nmixed-port: 10808\nrules:\n  - MATCH,DIRECT\n# mine\n' > "$M/tproxy-manager.yaml"
  printf 'proxies:\n  - name: previous\n    type: direct\n' > "$MIHOMO_MANAGED_FILE"
  config_before="$(digest "$M/tproxy-manager.yaml")"
  provider_before="$(digest "$MIHOMO_MANAGED_FILE")"

  printf '#!/bin/sh\nexit 1\n' > "$SERVICE_PATH"
  apply_mihomo_generated "$BASE/link" >/dev/null 2>&1; rc=$?
  check "Mihomo: a failed restart fails the apply" "$rc" "1"
  check "Mihomo: the single file is restored" "$(digest "$M/tproxy-manager.yaml")" "$config_before"
  check "Mihomo: the provider is restored" "$(digest "$MIHOMO_MANAGED_FILE")" "$provider_before"
  check "Mihomo: nothing else is left behind" "$(ls "$M" | tr '\n' ' ')" "tproxy-manager-proxies.yaml tproxy-manager.yaml "

  printf '#!/bin/sh\nexit 0\n' > "$SERVICE_PATH"
  apply_mihomo_generated "$BASE/link" >/dev/null 2>&1; rc=$?
  check "Mihomo: the link is applied" "$rc" "0"
  check "Mihomo: the user's file is kept" "$(digest "$M/tproxy-manager.yaml.pre-managed")" "$config_before"
  check "Mihomo: every role is there" "$(ls "$MIHOMO_CONFIG_DIR" | wc -l | tr -d ' ')" "6"
  check "Mihomo: the configured TPROXY port is used" "$(grep -c 'port: 62001' "$M/tproxy-manager.yaml")" "1"
  check "Mihomo: the provider has the new link" "$(grep -c new.example.com "$MIHOMO_MANAGED_FILE")" "1"
  printf 'proxies:\n  - name: mine\n    type: direct\n' > "$MIHOMO_CONFIG_DIR/03-proxies-user.yaml"
  apply_mihomo_generated "$BASE/link" >/dev/null 2>&1; rc=$?
  check "Mihomo: the next link keeps the user's role" "$rc $(grep -c 'name: mine' "$M/tproxy-manager.yaml")" "0 1"

  # Nothing in the text tells a generated file from one with the user's own rules.
  rm -rf "$MIHOMO_CONFIG_DIR" "$M/tproxy-manager.yaml.pre-managed"
  printf 'mode: rule\nmixed-port: 10808\nproxy-groups:\n  - {name: TPROXY-MANAGER, type: select, proxies: [DIRECT]}\nrules:\n  - MATCH,TPROXY-MANAGER\n' > "$M/tproxy-manager.yaml"
  apply_mihomo_generated "$BASE/link" >/dev/null 2>&1; rc=$?
  check "Mihomo: a generated file is converted, with a copy" "$rc $(present "$M/tproxy-manager.yaml.pre-managed")" "0 yes"

  printf 'someone else\n' > "$M/tproxy-manager.yaml.pre-managed"
  cat > "$M/profile" <<'EOF'
mode: rule
# where the LAN clients connect
mixed-port: 17890
socks-port: 17891 # second
allow-lan: true
authentication:
# household
- "user:pass"
tproxy-port: 61219
listeners:
- name: own-tproxy
  type: tproxy
  port: 61219
- name: guests
  type: socks
  port: 17892
  # users: comment
  users:
    - username: guest
      password: guest
- {name: ruled, type: mixed, port: 17893, proxy: TPROXY-MANAGER}
proxies:
  - {name: mine, type: direct}
proxy-groups:
  - {name: TPROXY-MANAGER, type: select, proxies: [mine, DIRECT]}
rules:
  - DOMAIN-SUFFIX,mine.example,mine
  - MATCH,TPROXY-MANAGER
EOF
  single() { rm -rf "$MIHOMO_CONFIG_DIR"; cp "$M/profile" "$M/tproxy-manager.yaml"; }
  PROXY_URL=socks5h://user:pass@127.0.0.1:17890
  config_before="$(digest "$M/profile")"

  single
  printf '#!/bin/sh\nexit 1\n' > "$SERVICE_PATH"
  apply_mihomo_generated "$BASE/link" >/dev/null 2>&1; rc=$?
  check "Mihomo: a profile with own rules survives a failed move" "$rc $(digest "$M/tproxy-manager.yaml")" "1 $config_before"
  check "Mihomo:   and no extra copy stays" "$(present "$M/tproxy-manager.yaml.pre-managed.1")" "no"
  printf '#!/bin/sh\nexit 0\n' > "$SERVICE_PATH"

  cp() { case "$*" in *pre-managed*) command cp "$@" && : > "$3" ;; *) command cp "$@" ;; esac; }
  apply_mihomo_generated "$BASE/link" >/dev/null 2>&1; rc=$?
  unset -f cp
  check "Mihomo: a copy that differs stops the move" \
    "$rc $(digest "$M/tproxy-manager.yaml") $(present "$MIHOMO_CONFIG_DIR") $(ls "$M" | grep -c 'pre-managed')" "1 $config_before no 1"

  apply_mihomo_generated "$BASE/link" >/dev/null 2>&1; rc=$?
  check "Mihomo: a profile with own rules is copied before the move" \
    "$rc $(digest "$M/tproxy-manager.yaml.pre-managed.1")" "0 $config_before"
  check "Mihomo: an older copy is not overwritten" "$(cat "$M/tproxy-manager.yaml.pre-managed")" "someone else"
  A="$M/tproxy-manager.yaml"
  check "Mihomo: the proxy ports are carried over" "$(grep -E '^(port|socks-port|mixed-port):' "$A" | tr '\n' '|')" \
    "mixed-port: 17890|socks-port: 17891 # second|"
  check "Mihomo: so are LAN access and passwords" \
    "$(grep -c '^allow-lan: true' "$A") $(grep -c '^allow-lan' "$A") $(grep -c '^bind-address' "$A") $(grep -c 'user:pass' "$A")" "1 1 0 1"
  check "Mihomo: an extra listener stays, the package's TPROXY one is single" \
    "$(grep -c 'name: guests' "$A") $(grep -c 'username: guest' "$A") $(grep -c 'type: tproxy' "$A") $(grep -c 'port: 62001' "$A")" "1 1 1 1"
  check "Mihomo: a listener bound to an old group is reported" "$(grep -c 'не перенесены: ruled$' "$LOG_FILE")" "2"
  check "Mihomo: passwords are not world-readable" "$(ls -l "$MIHOMO_CONFIG_DIR/02-inbounds.yaml" | cut -c1-10)" "-rw-------"
  check "Mihomo: the result is valid" "$(mihomo -t -d "$M" -f "$A" >/dev/null 2>&1; echo $?)" "0"

  printf 'mixed-port: 17890\nallow-lan: true\nmode: rule\n"authentication":\n  - "user:pass"\n' > "$M/profile"; single
  apply_mihomo_generated "$BASE/link" >/dev/null 2>&1; rc=$?
  check "Mihomo: a password under a quoted key stays" "$rc $(grep -c 'user:pass' "$A") $(mihomo -t -d "$M" -f "$A" >/dev/null 2>&1; echo $?)" "0 1 0"
  printf 'mixed-port: 17890\nallow-lan: true\nmode: rule\n? authentication\n: ["user:pass"]\n' > "$M/profile"; single
  config_before="$(digest "$M/profile")"; copies="$(ls "$M" | grep -c pre-managed)"
  apply_mihomo_generated "$BASE/link" >/dev/null 2>&1; rc=$?
  check "Mihomo: a profile that is not understood is left alone" \
    "$rc $(digest "$A") $(present "$MIHOMO_CONFIG_DIR") $(ls "$M" | grep -c pre-managed)" "1 $config_before no $copies"
  check "Mihomo:   and the log says why" "$(grep -c 'не перенести без потерь.*строка 4' "$LOG_FILE")" "1"

  rm -rf "$MIHOMO_CONFIG_DIR" "$A"
  PROXY_URL=socks5h://127.0.0.1:17899
  apply_mihomo_generated "$BASE/link" >/dev/null 2>&1; rc=$?
  check "Mihomo: without a profile the port Watchdog checks is used" "$rc $(grep '^mixed-port' "$A")" "0 mixed-port: 17899"
  unset TPM_CONFIG_DIR_OVERRIDE TPM_ASSEMBLED_OVERRIDE TPM_MIHOMO_WORKDIR_OVERRIDE
else
  skipped=$((skipped + 26)); printf '  SKIP Mihomo unavailable\n'
fi

if command -v sing-box >/dev/null 2>&1 && [ -d "$DEFAULTS/sing-box" ]; then
  B="$BASE/single-singbox"; mkdir -p "$B"
  SINGBOX_CONFIG_DIR="$B/tproxy-manager.d"
  SINGBOX_MANAGED_FILE="$SINGBOX_CONFIG_DIR/04-outbounds-managed.json"
  SINGBOX_CONFIG_FILE="$B/tproxy-manager.json"
  printf '{ "outbounds": [ { "type": "direct", "tag": "mine" } ] }\n' > "$SINGBOX_CONFIG_FILE"
  config_before="$(digest "$SINGBOX_CONFIG_FILE")"

  # The service sees the new directory while it is being tried.
  printf '#!/bin/sh\nexit 1\n' > "$SERVICE_PATH"
  apply_singbox_generated "$BASE/link" >/dev/null 2>&1; rc=$?
  check "sing-box: a failed restart fails the apply" "$rc" "1"
  check "sing-box: only the single file is left" "$(ls "$B" | tr '\n' ' ')" "tproxy-manager.json "

  create_role_dir sing-box "$SINGBOX_CONFIG_DIR"
  sing-box check -C "$SINGBOX_CONFIG_DIR" >/dev/null 2>&1; rc=$?
  check "sing-box: an interrupted move leaves the single file in charge" "$([ "$rc" = 0 ] && echo no || echo yes)" "yes"
  rm -rf "$SINGBOX_CONFIG_DIR"

  printf '#!/bin/sh\nexit 0\n' > "$SERVICE_PATH"
  SINGBOX_MANAGED_FILE="$B/elsewhere.json"
  apply_singbox_generated "$BASE/link" >/dev/null 2>&1; rc=$?
  check "sing-box: a managed file outside the directory is refused" "$rc $(present "$SINGBOX_CONFIG_DIR")" "1 no"
  SINGBOX_MANAGED_FILE="$SINGBOX_CONFIG_DIR/04-outbounds-managed.json"

  apply_singbox_generated "$BASE/link" >/dev/null 2>&1; rc=$?
  check "sing-box: the link is applied" "$rc $(grep -c new.example.com "$SINGBOX_MANAGED_FILE")" "0 1"
  check "sing-box: the whole directory is valid" "$(sing-box check -C "$SINGBOX_CONFIG_DIR" >/dev/null 2>&1; echo $?)" "0"
  check "sing-box: the configured TPROXY port is used" "$(grep -c '"listen_port": 62001' "$SINGBOX_CONFIG_DIR/02-inbounds.json")" "1"
  check "sing-box: the user's file is untouched" "$(digest "$SINGBOX_CONFIG_FILE")" "$config_before"
  R="$SINGBOX_CONFIG_DIR/02-inbounds.json"
  check "sing-box: without a proxy port in it the one Watchdog checks is used" "$(grep -c '"listen_port": 17899' "$R")" "1"

  rm -rf "$SINGBOX_CONFIG_DIR"
  cat > "$SINGBOX_CONFIG_FILE" <<'EOF'
{ // mine
  "inbounds": [
    { "type": "mixed", "tag": "home", "listen": "0.0.0.0", "listen_port": 17890,
      "sniff": true, "sniff_override_destination": true, "sniff_timeout": "500ms",
      "domain_strategy": "prefer_ipv4", "udp_disable_domain_unmapping": true,
      "users": [ { "username": "user", "password": "pass//word" } ] },
    { "type": "socks", "tag": "guests", "listen": "127.0.0.1", "listen_port": 17891, "users": [] },
    { "type": "tproxy", "tag": "old", "listen": "::", "listen_port": 61219 } ],
  "outbounds": [ { "type": "direct", "tag": "mine" } ]
}
EOF
  PROXY_URL=socks5h://user:pass@127.0.0.1:17890
  apply_singbox_generated "$BASE/link" >/dev/null 2>&1; rc=$?
  check "sing-box: the proxy ports are carried over" \
    "$rc $(grep -o '"listen_port": [0-9]*' "$R" | cut -d' ' -f2 | sort | tr '\n' ' ')" "0 17890 17891 62001 "
  check "sing-box: so are the address and the password" "$(grep -c '0\.0\.0\.0' "$R") $(grep -c 'pass.*word' "$R")" "1 1"
  check "sing-box: the sniff rules replace the old fields" "$(grep -c '"action": "sniff"' "$R") $(grep -c 'sniff_' "$R")" "2 0"
  check "sing-box: the result is valid" "$(sing-box check -C "$SINGBOX_CONFIG_DIR" >/dev/null 2>&1; echo $?)" "0"
else
  skipped=$((skipped + 13)); printf '  SKIP sing-box unavailable\n'
fi

printf '\n== THE OLD FILE CANNOT BE PUT BACK: its copy is the only one left ==\n'
# The service refuses the new config, and from that moment nothing can replace the file.
F="$BASE/back"; STUCK="$F/stuck"; export F
blocked() { [ -e "$STUCK" ] || return 1; for last; do :; done; [ "$last" = "$LIVE" ] || return 1; echo "cannot replace $last" >&2; }
mv() { if blocked "$@"; then return 1; fi; command mv "$@"; }
cp() { if blocked "$@"; then return 1; fi; command cp "$@"; }
copies() { for copy in "$LIVE".*; do [ -f "$copy" ] && [ "$(digest "$copy")" = "$before" ] && echo "$copy"; done; }
fresh() { rm -rf "$F"; mkdir -p "$F"; : > "$LOG_FILE"; printf '#!/bin/sh\n: > "%s"\nexit 1\n' "$STUCK" > "$SERVICE_PATH"; }
verdict() { # <name>: the exit code is in rc, the sum of the old file in before
  check "$1: the apply fails" "$rc" "1"
  check "$1: the old file is kept as a copy" "$(copies | wc -l | tr -d ' ')" "1"
  check "$1: the log names it" "$(grep -cF "$( (copies; echo no-copy) | head -n 1)" "$LOG_FILE")" "1"
  check "$1: nobody says it is back" "$(grep -c 'восстановлен$' "$LOG_FILE" | tr -d ' ') $(grep -c 'не восстановлен$' "$LOG_FILE")" "${2:-0 0}"
  was="$(copies)"; rm -f "$STUCK"; again; stuck_copy="$(digest "$was" 2>/dev/null)"
  check "$1: the next attempt does not overwrite it" "$stuck_copy" "$before"; }
HOT_SWITCH="$BASE/none"; HOT_ONLY=""; PROXY_URL=socks5h://127.0.0.1:17899; APPLY_HASH=x

if command -v xray >/dev/null 2>&1 && [ -d "$EXAMPLES/xray" ]; then
  fresh; cp -a "$EXAMPLES/xray" "$F/xray"; LIVE="$F/xray/04-outbounds-managed.json"; OUTBOUND_FILE="$LIVE"; before="$(digest "$LIVE")"
  printf '[ { "protocol": "freedom", "tag": "proxy" }, { "protocol": "freedom", "tag": "direct" }, { "protocol": "blackhole", "tag": "block" } ]\n' > "$F/new.json"
  again() { apply_generated_outbounds "$F/new.json" >/dev/null 2>&1; rc=$?; }
  again; verdict Xray
else
  skipped=$((skipped + 5)); printf '  SKIP Xray unavailable\n'
fi
if command -v mihomo >/dev/null 2>&1 && [ -d "$DEFAULTS/mihomo" ]; then
  for case in restart assemble; do
    fresh; cp -a "$DEFAULTS/mihomo" "$F/mihomo.d"; LIVE="$F/tproxy-manager-proxies.yaml"
    MIHOMO_CONFIG_DIR="$F/mihomo.d"; MIHOMO_MANAGED_FILE="$LIVE"; MIHOMO_PROVIDER_FILE="$LIVE"
    export TPM_CONFIG_DIR_OVERRIDE="$MIHOMO_CONFIG_DIR" TPM_ASSEMBLED_OVERRIDE="$F/tproxy-manager.yaml" TPM_MIHOMO_WORKDIR_OVERRIDE="$F"
    printf 'proxies:\n  - name: previous\n    type: direct\n' > "$LIVE"; before="$(digest "$LIVE")"; printf '%s\n' "$LINK" > "$F/link"
    ASSEMBLE_CONFIG="$ASSEMBLE"; want="0 0"
    if [ "$case" = assemble ]; then
      # The check passes, the assembly for real does not: no space for its result.
      printf '#!/bin/sh\n[ "$2" != --check ] || exec "%s" "$@"\n: > "%s"\nexit 1\n' "$ASSEMBLE" "$STUCK" > "$F/assemble"; chmod +x "$F/assemble"
      ASSEMBLE_CONFIG="$F/assemble"; want="1 1"
    fi
    again() { apply_mihomo_generated "$F/link" >/dev/null 2>&1; rc=$?; }
    again; verdict "Mihomo, $case" "$want"
  done
  ASSEMBLE_CONFIG="$ASSEMBLE"; unset TPM_CONFIG_DIR_OVERRIDE TPM_ASSEMBLED_OVERRIDE TPM_MIHOMO_WORKDIR_OVERRIDE
else
  skipped=$((skipped + 10)); printf '  SKIP Mihomo unavailable\n'
fi
if command -v sing-box >/dev/null 2>&1 && [ -d "$DEFAULTS/sing-box" ]; then
  fresh; cp -a "$DEFAULTS/sing-box" "$F/sing-box"; LIVE="$F/sing-box/04-outbounds-managed.json"
  SINGBOX_CONFIG_DIR="$F/sing-box"; SINGBOX_MANAGED_FILE="$LIVE"; before="$(digest "$LIVE")"; printf '%s\n' "$LINK" > "$F/link"
  again() { apply_singbox_generated "$F/link" >/dev/null 2>&1; rc=$?; }
  again; verdict sing-box
else
  skipped=$((skipped + 5)); printf '  SKIP sing-box unavailable\n'
fi

# A change without a restart that broke off: the engine has the new server, the file too.
fresh; LIVE="$F/live.json"; echo old > "$LIVE"; echo new > "$F/new.json"; before="$(digest "$LIVE")"; HOT_SWITCH="$F/hot"
printf '#!/bin/sh\ncat "$4" > "$3"; : > "%s"; exit 4\n' "$STUCK" > "$HOT_SWITCH"; chmod +x "$HOT_SWITCH"
again() { hot_switch_link xray "$LIVE" "$F/new.json" "$F" >/dev/null 2>&1; rc=$?; }
again; verdict "without a restart"

# And when it can be put back, nothing is left beside it, with its rights.
fresh; echo old > "$LIVE"; chmod 0640 "$LIVE"; before="$(digest "$LIVE")"; printf '#!/bin/sh\ncat "$4" > "$3"; exit 4\n' > "$HOT_SWITCH"; echo new > "$F/new.json"
mkdir -p "$F"; chmod +x "$HOT_SWITCH"; again
check "put back: the old file, no copy" "$(digest "$LIVE") $(ls -l "$LIVE" | cut -c1-10) $(ls "$F" | grep -c 'live.json')" "$before -rw-r----- 1"
unset -f mv cp

rm -rf "$BASE"
printf '\n%d passed, %d failed, %d skipped\n' "$pass" "$fail" "$skipped"
[ "$fail" -eq 0 ]
