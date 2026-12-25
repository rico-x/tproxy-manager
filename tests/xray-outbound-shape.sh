#!/bin/sh
#
# Xray 26.12.22 removed the nested VLESS form ("settings.vnext"), and releases
# before 25.9.11 do not know the flat one. Checks that every place writing or
# reading a VLESS outbound copes with both, with the real binaries when
# $TPM_ENGINES holds them (scripts/fetch-test-engines.sh).
#
# The install/rollback cases replace an Xray binary and call its init script, so
# they run only with TPM_DISPOSABLE=1, never on a router.

BIN="${TPM_STAGE_BIN:-/usr/bin}"
SHARE="${TPM_STAGE_SHARE:-/usr/share/tproxy-manager}"
ENGINES="${TPM_ENGINES:-/nonexistent}"
BASE="${TPM_TEST_BASE:-/tmp/tpm-test-run}/xray-shape"
rm -rf "$BASE"; mkdir -p "$BASE"

pass=0; fail=0; skipped=0
check() {
  if [ "$2" = "$3" ]; then pass=$((pass + 1)); printf '  PASS %s\n' "$1"
  else fail=$((fail + 1)); printf "  FAIL %s  <- got '%s', want '%s'\n" "$1" "$2" "$3"; fi
}
skip() { skipped=$((skipped + 1)); printf '  SKIP %s\n' "$1"; }
group() { printf '\n== %s ==\n' "$1"; }

LINK='vless://11111111-2222-3333-4444-555555555555@192.0.2.10:8443?type=tcp&security=reality&pbk=gkxLlrezdTjW03joL4PVcYM2GSNLrafqUiyyYTPmszU&sid=0123456789abcdef&fp=chrome&sni=example.com&flow=xtls-rprx-vision#shape'
echo "$LINK" > "$BASE/links"
render() { # <version> [args]
  _v="$1"; shift
  XRAY_VERSION="$_v" "$BIN/vless2json.sh" -r "$BASE/links" -t "$SHARE/watchdog-outbound.template.jsonc" "$@"
}
shape() { # stdin -> nested | flat
  tr -d ' \t\n' | awk '/"vnext":/ { print "nested"; next } /"address":/ { print "flat" }'
}

##########################################################################
group "SHAPE: chosen by the installed version"
##########################################################################
check "25.1.30 gets the nested form"  "$(render 'Xray 25.1.30 (Xray)' | shape)" "nested"
check "26.11.9 keeps the template's form" "$(render 'Xray 26.11.9 (Xray)' | shape)" "nested"
check "26.12.22 gets the flat form"   "$(render 'Xray 26.12.22 (Xray)' | shape)" "flat"
check "a later release too"           "$(render 'Xray 27.1.1 (Xray)' | shape)" "flat"
check "a batch outbound is converted as well" \
  "$(render 'Xray 26.12.22' --one-outbound --tag t1 | shape)" "flat"
check "an unknown version changes nothing" "$(render '' | shape)" "nested"

cat > "$BASE/unit.lua" <<'EOF'
local x, j = require "tproxy_manager.xray_outbound", require "luci.jsonc"
local function out(settings) return { outbounds = { { protocol = "vless", settings = settings } } } end
local nested = out { vnext = { { address = "a", port = 1, users = { { id = "u", flow = "f", encryption = "none", level = 3 } } } } }
print("flattened", x.adapt(nested, "26.12.22"), nested.outbounds[1].settings.id, nested.outbounds[1].settings.level)
print("nested back", x.adapt(nested, "25.1.30"), nested.outbounds[1].settings.vnext[1].users[1].level, nested.outbounds[1].settings.id)
print("idempotent", x.adapt(nested, "25.1.30"))
local two = out { vnext = { { address = "a", port = 1, users = { { id = "u" }, { id = "v" } } } } }
print("two users", x.adapt(two, "26.12.22"))
print("other protocol", x.adapt({ { protocol = "freedom", settings = { address = "x" } } }, "25.1.30"))
local api = { outbounds = {}, api = { tag = x.API.tag, listen = x.API.listen } }
print("API kept", x.adapt(api, "26.11.9"), api.api ~= nil)
print("API dropped", x.adapt(api, "26.4.25"), api.api ~= nil)
local own = { outbounds = {}, api = { tag = "mine" } }
print("own API", x.adapt(own, "25.1.30"), own.api ~= nil)
print("reads flat", x.endpoint({ address = "a", port = 1, id = "u" }).id)
print("reads nothing", x.endpoint({}))
EOF
check "conversion keeps every user field both ways" "$(lua "$BASE/unit.lua" | tr '\t\n' ' |')" \
  "flattened true u 3|nested back true 3 nil|idempotent false|two users false|other protocol false|API kept false true|API dropped true false|own API false true|reads flat u|reads nothing nil|"

blocker() { tr -d ' \t\n' | awk '/"blackhole"/ { print "blackhole"; next } /"firewall":/ && /"redirect":"127.0.0.1:1"/ { print "firewall" }'; }
check "26.11.9 blocks with blackhole" "$(render 'Xray 26.11.9' | blocker)" "blackhole"
check "26.12.22 blocks with a firewall rule" "$(render 'Xray 26.12.22' | blocker)" "firewall"
cat > "$BASE/block.lua" <<'EOF'
local x = require "tproxy_manager.xray_outbound"
local b = { protocol = "blackhole", tag = "block", settings = { response = { type = "http" } } }
print(x.is_block(b), x.adapt(b, "26.12.22"), b.protocol, b.settings.firewall[1].reply.type, x.is_block(b))
print(x.adapt(b, "26.11.9"), b.protocol, b.settings.response.type, b.settings.firewall)
print(x.is_block({ protocol = "freedom", settings = { domainStrategy = "AsIs" } }),
  x.is_block({ protocol = "freedom", settings = { firewall = { { action = "block", port = "25" } } } }),
  x.adapt({ protocol = "freedom", settings = { firewall = { { action = "block" } } } }, "26.11.9"))
EOF
check "the block converts both ways, a user's own firewall does not" "$(lua "$BASE/block.lua" | tr '\t\n' ' |')" \
  "true true freedom http true|true blackhole http nil|false false false|"

##########################################################################
group "REAL XRAY: each release accepts what is rendered for it"
##########################################################################
for name in xray-nested xray xray-flat; do
  x="$ENGINES/$name"
  if [ ! -x "$x" ]; then skip "$name is not available"; continue; fi
  ver="$("$x" version | sed -n 1p)"
  render "$ver" > "$BASE/$name.json"
  "$x" -test -format json -c "$BASE/$name.json" > "$BASE/log" 2>&1
  check "$(echo "$ver" | cut -d' ' -f1,2) accepts its VLESS outbound" "$?" "0"
  check "  without a deprecation warning" "$(grep -c deprecated "$BASE/log")" "0"
done

##########################################################################
group "INSTALL AND ROLLBACK: the managed file follows the binary"
##########################################################################
if [ "${TPM_DISPOSABLE:-0}" = 1 ] && [ -x "$ENGINES/xray-flat" ] && [ "$(uname -m)" = x86_64 ]; then
  CONF="$BASE/conf"; S="$BASE/stub"; mkdir -p "$CONF" "$S" "$BASE/rel"
  OLD="$BASE/xray-bin"
  cat > "$S/uci" <<EOF
#!/bin/sh
case "\$*" in
  *proxy_engine*) cat "$BASE/engine" ;;
  *watchdog_outbound_file*) [ "\$(cat "$BASE/engine")" = xray ] && echo "$CONF/03_outbounds.json" || echo /etc/mihomo/x.yaml ;;
  *xray_profile_outbound_file*) echo "$CONF/03_outbounds.json" ;;
  *xray_profile_managed_file*) echo "$CONF/04_outbounds.json" ;;
  *) exit 1 ;;
esac
EOF
  cat > "$S/curl" <<EOF
#!/bin/sh
while [ "\$#" -gt 1 ]; do [ "\$1" = "-o" ] && out="\$2"; shift; done
case "\$1" in
  *api.github.com*) cat "$BASE/rel/list" ;;
  *) cp "$BASE/rel/\${1##*/}" "\$out" ;;
esac
EOF
  printf '#!/bin/sh\ncp "$2" "$5/xray"\n' > "$S/unzip"
  chmod +x "$S/uci" "$S/curl" "$S/unzip"
  Z=Xray-linux-64.zip
  # The "archive" is the binary itself: OpenWrt has no tool that writes a zip.
  cp "$ENGINES/xray-flat" "$BASE/rel/$Z"
  echo "SHA2-256= $(sha256sum "$BASE/rel/$Z" | cut -d' ' -f1)" > "$BASE/rel/$Z.dgst"
  printf '[{"tag_name":"v26.12.22","prerelease":false,"assets":[{"name":"%s","browser_download_url":"http://x/%s"},{"name":"%s.dgst","browser_download_url":"http://x/%s.dgst"}]}]' $Z $Z $Z $Z > "$BASE/rel/list"
  tool() { PATH="$S:$PATH" XRAY_BIN="$OLD" "$BIN/tproxy-manager-xray-version.lua" "$@" 2>&1; }
  running() { "$OLD" version | sed -n '1s/^Xray \([0-9.]*\).*/\1/p'; }
  # An install that predates the role layout: the link lives in 03_outbounds.json
  # while xray_profile_managed_file already names 04_outbounds.json.
  echo xray > "$BASE/engine"
  reset() {
    rm -rf /tmp/tproxy-manager-xray-backup /tmp/tproxy-manager-xray-cache "$CONF"; mkdir -p "$CONF"
    cp "$ENGINES/xray" "$OLD"; render 26.11.9 > "$CONF/03_outbounds.json"
  }

  reset
  out="$(tool install v26.12.22)"
  check "the new version is installed" "$(running)" "26.12.22"
  check "  the managed file is converted" "$(shape < "$CONF/03_outbounds.json")" "flat"
  check "  and accepted by it" "$("$OLD" -test -confdir "$CONF" >/dev/null 2>&1; echo $?)" "0"
  check "  the message says so" "$(echo "$out" | grep -c 'converted ')" "1"
  tool rollback >/dev/null
  check "rollback brings the old version back" "$(running)" "26.11.9"
  check "  with a config it accepts" "$("$OLD" -test -confdir "$CONF" >/dev/null 2>&1; echo $?)" "0"

  reset
  cp "$ENGINES/xray-nested" "$OLD"
  render 25.1.30 > "$CONF/03_outbounds.json"
  tool install v26.12.22 >/dev/null
  check "an upgrade straight from 25.1.30 converts too" \
    "$(running) $(shape < "$CONF/03_outbounds.json")" "26.12.22 flat"
  tool rollback >/dev/null
  check "rollback to a release without the flat form converts back" \
    "$(running) $(shape < "$CONF/03_outbounds.json")" "25.1.30 nested"

  reset
  render 26.11.9 --one-outbound --tag mine > "$BASE/one"
  { printf '{ // user file\n"outbounds": ['; cat "$BASE/one"; printf ']}\n'; } > "$CONF/03_outbounds_user.json"
  cp "$CONF/03_outbounds_user.json" "$BASE/user.before"
  out="$(tool install v26.12.22)"
  check "a user file the new version rejects blocks the install" "$(running)" "26.11.9"
  check "  the reason is shown" "$(echo "$out" | grep -c 'not installed.*vnext')" "1"
  check "  the user file is untouched" "$(cmp -s "$CONF/03_outbounds_user.json" "$BASE/user.before"; echo $?)" "0"
  check "  and so is the managed one" "$(shape < "$CONF/03_outbounds.json")" "nested"

  # Both ways the binary used to change and leave a config it rejects, with "done".
  accepts() { "$OLD" -test -confdir "$CONF" >/dev/null 2>&1 && echo accepted || echo rejected; }
  reset
  cp "$CONF/03_outbounds.json" "$BASE/managed.before"
  mkdir "$CONF/03_outbounds.json.tmp"
  out="$(tool install v26.12.22)"; rc=$?
  check "a config that cannot be written stops the install" "$rc $(running) $(accepts)" "1 26.11.9 accepted"
  check "  with the reason" "$(echo "$out" | grep -c 'not installed: could not write')" "1"
  rmdir "$CONF/03_outbounds.json.tmp"

  reset
  # Accepted where it was unpacked, rejected once it is in place.
  { printf '#!/bin/sh\ncase "$0 $*" in "%s "*-test*) echo "Failed to start: broken"; exit 1 ;; esac\n' "$OLD"
    printf 'exec "%s" "$@"\n' "$ENGINES/xray-flat"; } > "$BASE/rel/$Z"
  echo "SHA2-256= $(sha256sum "$BASE/rel/$Z" | cut -d' ' -f1)" > "$BASE/rel/$Z.dgst"
  out="$(tool install v26.12.22)"; rc=$?
  check "a version that fails after the swap is undone" "$rc $(running) $(accepts)" "1 26.11.9 accepted"
  check "  the managed file is the old one" "$(cmp -s "$CONF/03_outbounds.json" "$BASE/managed.before"; echo $?)" "0"
  check "  and the message says so" "$(echo "$out" | grep -c 'previous version and configuration were restored')" "1"
  cp "$ENGINES/xray-flat" "$BASE/rel/$Z"
  echo "SHA2-256= $(sha256sum "$BASE/rel/$Z" | cut -d' ' -f1)" > "$BASE/rel/$Z.dgst"

  reset
  cp "$ENGINES/xray-nested" "$OLD"; render 25.1.30 > "$CONF/03_outbounds.json"
  tool install v26.12.22 >/dev/null
  render 26.12.22 --one-outbound --tag mine > "$BASE/one"
  { printf '{"outbounds": ['; cat "$BASE/one"; printf ']}\n'; } > "$CONF/03_outbounds_user.json"
  cp "$CONF/03_outbounds.json" "$BASE/managed.before"; cp "$CONF/03_outbounds_user.json" "$BASE/user.before"
  check "a user outbound for the new version is accepted by it" "$(running) $(accepts)" "26.12.22 accepted"
  out="$(tool rollback)"; rc=$?
  check "a rollback that the user's file does not fit is refused" "$rc $(running) $(accepts)" "1 26.12.22 accepted"
  check "  with the reason" "$(echo "$out" | grep -c 'not rolled back: this Xray version does not accept')" "1"
  check "  no file is changed" "$(cmp -s "$CONF/03_outbounds.json" "$BASE/managed.before" && cmp -s "$CONF/03_outbounds_user.json" "$BASE/user.before"; echo $?)" "0"
  rm "$CONF/03_outbounds_user.json"
  mkdir "$CONF/03_outbounds.json.tmp"
  tool rollback >/dev/null; rc=$?
  check "a rollback whose config cannot be written is refused" "$rc $(running) $(accepts)" "1 26.12.22 accepted"
  rmdir "$CONF/03_outbounds.json.tmp"
  tool rollback >/dev/null; rc=$?
  check "  and works once it can" "$rc $(running) $(accepts)" "0 25.1.30 accepted"

  reset
  echo '{ broken' > "$CONF/09_user.json"
  out="$(tool install v26.12.22)"; rc=$?
  check "a config that was already broken does not block an update" "$rc $(running)" "0 26.12.22"
  check "  but the message warns" "$(echo "$out" | grep -c 'not valid before and is still rejected')" "1"

  export TPM_START_TIMEOUT=8
  # A service that behaves like procd: "restart" succeeds before Xray has started.
  # $BASE/bad is the version that misbehaves, $BASE/how the way it does.
  SVC=/etc/init.d/xray; svc_saved=""
  [ ! -e "$SVC" ] || { svc_saved="$BASE/svc.saved"; cp -p "$SVC" "$svc_saved"; }
  cat > "$SVC" <<EOF
#!/bin/sh
echo call >> "$BASE/restarts"
bad=""; [ "\$("$OLD" version | sed -n '1s/^Xray \([0-9.]*\).*/\1/p')" != "\$(cat "$BASE/bad" 2>/dev/null)" ] || bad="\$(cat "$BASE/how")"
[ "\$bad" != refuse ] || { echo "no luck"; exit 1; }
[ ! -f "$BASE/pid" ] || kill "\$(cat "$BASE/pid")" 2>/dev/null
case "\$bad" in
  crash) sleep 2 >/dev/null 2>&1 & ;;
  deaf) sleep 300 >/dev/null 2>&1 & ;;
  *) "$OLD" run -format json -confdir "$CONF" >/dev/null 2>&1 & ;;
esac
echo \$! > "$BASE/pid"
EOF
  cat > "$S/ubus" <<EOF
#!/bin/sh
p="\$(cat "$BASE/pid" 2>/dev/null)"
[ -n "\$p" ] && [ -d "/proc/\$p" ] && ! grep -q '^State:.*Z' "/proc/\$p/status" || { echo '{"xray":{"instances":{}}}'; exit 0; }
echo "{\"xray\":{\"instances\":{\"instance1\":{\"running\":true,\"pid\":\$p}}}}"
EOF
  chmod +x "$SVC" "$S/ubus"
  alive() { curl -s -m 5 -o /dev/null -x socks5h://127.0.0.1:${1:-18188} http://127.0.0.1:1/ 2>/dev/null; [ $? != 7 ] && echo up || echo down; }
  served() { # a running service on the version in $OLD
    rm -f "$BASE/bad" "$BASE/restarts"
    echo '{"inbounds":[{"tag":"in","listen":"127.0.0.1","port":18188,"protocol":"socks"}]}' > "$CONF/02_inbounds.json"
    cp "$CONF/03_outbounds.json" "$BASE/managed.before"
    "$SVC" restart; sleep 2; rm -f "$BASE/restarts"
  }
  same() { cmp -s "$CONF/03_outbounds.json" "$BASE/managed.before" && echo same || echo changed; }

  reset; served
  out="$(tool install v26.12.22)"; rc=$?
  check "an update of a running Xray ends with it running" "$rc $(running) $(alive)" "0 26.12.22 up"
  cp "$CONF/03_outbounds.json" "$BASE/managed.before"
  for how in refuse crash deaf; do
    echo 26.11.9 > "$BASE/bad"; echo $how > "$BASE/how"
    out="$(tool rollback)"; rc=$?
    check "rollback, the old version fails to start ($how): undone" "$rc $(running) $(same) $(alive)" "1 26.12.22 same up"
    check "  and reported" "$(echo "$out" | grep -c 'not rolled back:.*were restored$')" "1"
  done
  rm -f "$BASE/bad"; tool rollback >/dev/null; rc=$?
  check "  the copy is still good for another try" "$rc $(running) $(alive)" "0 26.11.9 up"
  for how in refuse crash deaf; do
    reset; served; echo 26.12.22 > "$BASE/bad"; echo $how > "$BASE/how"
    out="$(tool install v26.12.22)"; rc=$?
    check "update, the new version fails to start ($how): undone" "$rc $(running) $(same) $(alive)" "1 26.11.9 same up"
    check "  and reported" "$(echo "$out" | grep -c 'not installed:.*were restored$')" "1"
  done

  reset; served; mkdir /tmp/tproxy-manager-watchdog.lock; echo $$ > /tmp/tproxy-manager-watchdog.lock/pid
  out="$(TPM_WATCHDOG_WAIT=1 tool install v26.12.22)"; rc=$?
  check "a busy Watchdog: nothing is changed" "$rc $(running) $(alive) $(echo "$out" | grep -c 'Watchdog is busy')" "1 26.11.9 up 1"
  check "  and the download is not left in memory" "$(ls -d /tmp/tproxy-manager-xray.* 2>/dev/null)" ""
  rm -r /tmp/tproxy-manager-watchdog.lock

  reset; served
  sed -i 's/18188/18189/' "$CONF/02_inbounds.json"
  out="$(tool install v26.12.22)"; rc=$?
  check "ports edited since the last start do not undo an update" "$rc $(running) $(alive 18189)" "0 26.12.22 up"

  reset; served
  echo '{ broken' > "$CONF/09_user.json"
  out="$(tool install v26.12.22)"; rc=$?
  check "a config broken after Xray loaded it blocks the change" "$rc $(running) $(alive) $(cat "$BASE/restarts" 2>/dev/null)" "1 26.11.9 up "
  check "  with the reason" "$(echo "$out" | grep -c 'is broken, and Xray runs only because')" "1"

  # The new version would start with this file, the one that runs would not any more.
  reset; cp "$ENGINES/xray-nested" "$OLD"; render 25.1.30 > "$CONF/03_outbounds.json"; served
  render 26.12.22 --one-outbound --tag mine > "$BASE/one"
  { printf '{"outbounds": ['; cat "$BASE/one"; printf ']}\n'; } > "$CONF/03_outbounds_user.json"
  echo 26.12.22 > "$BASE/bad"; echo crash > "$BASE/how"
  out="$(tool install v26.12.22)"; rc=$?
  check "a config the running version cannot start with again blocks an update" "$rc $(running) $(same) $(alive) $(cat "$BASE/restarts" 2>/dev/null)" "1 25.1.30 same up "
  check "  with the reason" "$(echo "$out" | grep -c 'not installed: .*could not start again')" "1"
  kill "$(cat "$BASE/pid")"; rm -f "$BASE/pid" "$BASE/bad"
  tool install v26.12.22 >/dev/null; rc=$?
  check "  a stopped Xray can still be updated" "$rc $(running) $(alive)" "0 26.12.22 up"
  render 25.1.30 --one-outbound --tag mine > "$BASE/one"
  { printf '{"outbounds": ['; cat "$BASE/one"; printf ']}\n'; } > "$CONF/03_outbounds_user.json"
  cp "$CONF/03_outbounds.json" "$BASE/managed.before"; rm -f "$BASE/restarts"
  echo 25.1.30 > "$BASE/bad"; out="$(tool rollback)"; rc=$?
  check "  and a rollback" "$rc $(running) $(same) $(alive) $(cat "$BASE/restarts" 2>/dev/null) $(echo "$out" | grep -c 'not rolled back: .*could not start again')" "1 26.12.22 same up  1"
  rm -f "$BASE/bad"

  reset; served; rm -f "$CONF"/*
  out="$(tool install v26.12.22)"; rc=$?
  check "a config removed under a running Xray blocks the change" "$rc $(running) $(alive) $(echo "$out" | grep -c 'there is no configuration in')" "1 26.11.9 up 1"

  reset; kill "$(cat "$BASE/pid")"; rm -f "$BASE/pid" "$BASE/restarts" "$BASE/bad"; echo mihomo > "$BASE/engine"
  tool install v26.12.22 >/dev/null; rc=$?
  check "an idle Xray next to another engine is not started" "$rc $(running) $(cat "$BASE/restarts" 2>/dev/null)" "0 26.12.22 "
  echo xray > "$BASE/engine"
  if [ -n "$svc_saved" ]; then cp -p "$svc_saved" "$SVC"; else rm -f "$SVC"; fi
  rm -f "$S/ubus"; unset TPM_START_TIMEOUT

  reset
  cp "$ENGINES/xray-flat" "$OLD"
  tool convert >/dev/null
  check "convert repairs a config after opkg or apk replaced Xray" "$(shape < "$CONF/03_outbounds.json")" "flat"
  check "  and has nothing to do the second time" "$(tool convert)" "nothing to convert"
  render 26.11.9 > "$CONF/03_outbounds.json"; echo mihomo > "$BASE/engine"
  tool convert >/dev/null
  check "  another active engine does not hide the Xray file" "$(shape < "$CONF/03_outbounds.json")" "flat"
  rm -rf /tmp/tproxy-manager-xray-backup /tmp/tproxy-manager-xray-cache
else
  skip "install cases need a disposable x86_64 system with the pinned engines"
fi

rm -rf "$BASE"
printf '\n%d passed, %d failed, %d skipped\n' "$pass" "$fail" "$skipped"
[ "$fail" -eq 0 ]
