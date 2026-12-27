#!/bin/sh
#
# Replacing the binary of Mihomo and sing-box: the engine has to run afterwards, else
# the previous binary comes back; nobody else touches the engine meanwhile. Uses a
# stand-in engine and service of its own, so no real engine is touched.

BASE="${TPM_TEST_BASE:-/tmp/tpm-test-run}/engine-change"
rm -rf "$BASE"; mkdir -p "$BASE/bin" "$BASE/store"; chmod 0700 "$BASE/store"
pass=0; fail=0
check() {
  if [ "$2" = "$3" ]; then pass=$((pass + 1)); printf '  PASS %s\n' "$1"
  else fail=$((fail + 1)); printf "  FAIL %s  <- got '%s', want '%s'\n" "$1" "$2" "$3"; fi
}
if [ "${TPM_DISPOSABLE:-0}" != 1 ]; then echo "  SKIP needs a disposable system"; exit 0; fi

BIN="$BASE/engine"; COPY="$BASE/store/engine.previous"; SVC="$BASE/service"
SCAN=/tmp/tproxy-manager-watchdog-scan.lock; LOCK=/tmp/tproxy-manager-watchdog.lock
export TPM_START_TIMEOUT=8 TPM_WATCHDOG_WAIT=5
echo 18190 > "$BASE/port"; echo mihomo > "$BASE/active"

engine() { # <file> <version> <good|crash|deaf>
  cat > "$1" <<EOF
#!/usr/bin/lua
if arg[1] == "-v" then print("v$2"); os.exit(0) end
if "$3" == "crash" then os.execute("sleep 1"); os.exit(1) end
local port = io.open("$BASE/port"):read("*l")
local s = "$3" ~= "deaf" and require("nixio").bind("127.0.0.1", port)
if s then s:listen(5) end
require("nixio").nanosleep(120, 0)
EOF
  chmod 0755 "$1"
}
cat > "$SVC" <<EOF
#!/bin/sh
echo "\$([ -d $SCAN ] && [ -d $LOCK ] && echo locked || echo open)" >> "$BASE/restarts"
[ ! -e "$BASE/refuse" ] || { echo "no luck"; exit 1; }
[ ! -f "$BASE/pid" ] || kill "\$(cat "$BASE/pid")" 2>/dev/null
"$BIN" run >/dev/null 2>&1 &
echo \$! > "$BASE/pid"
EOF
cat > "$BASE/bin/ubus" <<EOF
#!/bin/sh
p="\$(cat "$BASE/pid" 2>/dev/null)"
[ -n "\$p" ] && [ -d "/proc/\$p" ] && ! grep -q '^State:.*Z' "/proc/\$p/status" || { echo '{"service":{"instances":{}}}'; exit 0; }
echo "{\"service\":{\"instances\":{\"instance1\":{\"running\":true,\"pid\":\$p}}}}"
EOF
printf '#!/bin/sh\ncat "%s/active"\n' "$BASE" > "$BASE/bin/uci"
printf '#!/bin/sh\necho "$*" >> "%s/log"\n' "$BASE" > "$BASE/bin/logger"
chmod +x "$SVC" "$BASE/bin/"*
tool() {
  printf '%s\n' 'require("tproxy_manager.core_version").dispatch({ name = "test", binary = "engine",
    bin_paths = { "'"$BIN"'" }, env_bin = "NO_SUCH", version_args = { "-v" }, backup_dir = "'"$BASE"'/store",
    backup_file = "'"$COPY"'", backup_meta = "'"$COPY"'.version",
    check = "[ ! -e '"$BASE"'/reject ] || { echo first; printf '"'\\\\033[31mbad option\\\\033[0m\\\\nfile test failed\\\\n'"'; exit 1; }",
    engine = { id = "mihomo", label = "Mihomo", service = "'"$SVC"'" } }, { "rollback" })' > "$BASE/run.lua"
  PATH="$BASE/bin:$PATH" lua "$BASE/run.lua" 2>&1
}
installed() { "$BIN" -v; }
up() { p="$(cat "$BASE/pid" 2>/dev/null)"; [ -n "$p" ] && kill -0 "$p" 2>/dev/null && echo up || echo down; }
start() { # the engine runs on 2.0.0, the copy is 1.0.0 of the given kind
  rm -f "$BASE/refuse" "$BASE/reject" "$BASE/store/"*; engine "$BIN" 2.0.0 good; engine "$COPY" 1.0.0 "$1"
  "$SVC"; sleep 1; rm -f "$BASE/restarts" "$BASE/log"
}

echo "== THE ENGINE RUNS AFTER THE CHANGE, OR THE PREVIOUS ONE IS BACK =="
start good
out="$(tool)"; rc=$?
check "a version that starts is kept" "$rc $(installed) $(up) $out" "0 v1.0.0 up rollback completed"
check "  the Watchdog was held off" "$(cat "$BASE/restarts")" "locked"
check "  and is let go" "$(ls -d $SCAN $LOCK 2>/dev/null | wc -l | tr -d ' ')" "0"
check "  the result is in the system log" "$(grep -c 'Mihomo: rollback completed' "$BASE/log")" "1"
for kind in crash deaf; do
  start $kind; out="$(tool)"; rc=$?
  check "one that does not ($kind) is undone" "$rc $(installed) $(up)" "1 v2.0.0 up"
  check "  and reported" "$(echo "$out" | grep -c '^not rolled back: Mihomo .*previous version was restored$')" "1"
  check "  the copy stays for another try" "$("$COPY" -v) $(ls "$BASE/store" | grep -c current)" "v1.0.0 0"
done
start good; touch "$BASE/refuse"; out="$(tool)"; rc=$?
check "a service that refuses to restart is a failure" "$rc $(installed) $(up) $(echo "$out" | grep -c 'no luck')" "1 v2.0.0 up 1"
start good; echo 18191 > "$BASE/port"; tool >/dev/null; rc=$?
check "ports edited since the last start do not matter" "$rc $(installed) $(up)" "0 v1.0.0 up"

start crash; touch "$BASE/reject"; out="$(tool)"; rc=$?
check "a config the running version cannot start with again blocks the change" "$rc $(installed) $(up) $(cat "$BASE/restarts" 2>/dev/null)" "1 v2.0.0 up "
check "  with the reason" "$(echo "$out" | grep -c '^not rolled back: .*could not start again.*: bad option$')" "1"

echo "== AN ENGINE THAT WAS NOT RUNNING =="
start good; touch "$BASE/reject"; kill "$(cat "$BASE/pid")"; rm -f "$BASE/pid"; tool >/dev/null; rc=$?
check "its config is no obstacle" "$rc $(installed) $(up)" "0 v1.0.0 up"
start good; kill "$(cat "$BASE/pid")"; rm -f "$BASE/pid"; echo xray > "$BASE/active"
tool >/dev/null; rc=$?
check "an idle one next to the active one is not started" "$rc $(installed) $(cat "$BASE/restarts" 2>/dev/null)" "0 v1.0.0 "
echo mihomo > "$BASE/active"
start crash; kill "$(cat "$BASE/pid")"; rm -f "$BASE/pid"; out="$(tool)"; rc=$?
check "the active one: the change stays, the message says it does not run" "$rc $(installed) $(echo "$out" | grep -c 'still is not: Mihomo stops right after')" "0 v1.0.0 1"

echo "== ONE AT A TIME =="
start good; mkdir "$LOCK"; sleep 3 & echo $! > "$LOCK/pid"
tool >/dev/null; rc=$?
check "a busy Watchdog is waited for" "$rc $(installed)" "0 v1.0.0"
start good; mkdir "$SCAN"; sleep 60 & holder=$!; echo $holder > "$SCAN/pid"
out="$(tool)"; rc=$?
check "but not forever, and nothing is changed" "$rc $(installed) $(up) $(echo "$out" | grep -c 'Watchdog is busy') $(cat "$BASE/restarts" 2>/dev/null)" "1 v2.0.0 up 1 "
check "  its lock is left alone" "$(cat "$SCAN/pid") $(ls -d $LOCK 2>/dev/null)" "$holder "
kill $holder; tool >/dev/null; rc=$?
check "a lock left by a dead process is removed" "$rc $(installed)" "0 v1.0.0"
start deaf; tool > "$BASE/first" & first=$!; sleep 3
out="$(tool)"; rc=$?; wait $first
check "a second change is refused while one is running" "$rc $out" "1 another version change is still running"
check "  the first one ends as usual" "$(installed) $(up)" "v2.0.0 up"

echo "== NO SPACE FOR TWO BINARIES =="
# A real program is needed here: a script does not hold its file while it runs. The
# "versions" are Lua with a tail, which ELF ignores, on a partition of their own.
halt() { [ ! -f "$BASE/pid" ] || kill "$(cat "$BASE/pid")" 2>/dev/null; rm -f "$BASE/pid"; sleep 1; }
halt; rm -f "$BASE/refuse" "$BASE/reject"
SMALL="${TPM_SMALL_DIR:-}"
free() { df -k "$SMALL" | awk 'NR==2 {print $4}'; }
if [ -z "$SMALL" ] || [ ! -d "$SMALL" ]; then
  echo "  SKIP needs an empty partition of 50 to 300 MB in TPM_SMALL_DIR"
else
  BIN="$SMALL/engine"; FILLER="$SMALL/filler"; echo 18190 > "$BASE/port"
  cat > "$SVC" <<EOF
#!/bin/sh
[ "\$1" != stop ] || echo stop >> "$BASE/stops"
[ ! -f "$BASE/pid" ] || kill "\$(cat "$BASE/pid")" 2>/dev/null
rm -f "$BASE/pid"
[ "\$1" != stop ] || exit 0
"$BIN" "$BASE/serve.lua" >/dev/null 2>&1 &
echo \$! > "$BASE/pid"
EOF
  cat > "$BASE/serve.lua" <<EOF
local nixio = require("nixio")
local f = io.open("$BIN", "rb"); local size = f:seek("end"); f:close()
local bad = size == tonumber((io.open("$BASE/bad"):read("*l")))
if bad and io.open("$BASE/crash") then nixio.nanosleep(1, 0); os.exit(1) end
local s = not bad and nixio.bind("127.0.0.1", 18190)
if s then s:listen(5) end
nixio.nanosleep(120, 0)
EOF
  version() { cp "$(readlink -f "$(command -v lua)")" "$1"; dd if=/dev/zero bs=1024 count="$2" 2>/dev/null >> "$1"; chmod 0755 "$1"; }
  size() { wc -c < "$1" 2>/dev/null | tr -d ' '; }
  stops() { cat "$BASE/stops" 2>/dev/null | wc -l | tr -d ' '; }
  tight() { # <KB free next to the present version> <KB of the other one>
    halt; rm -f "$BIN" "$FILLER" "$COPY" "$COPY.version" "$BASE/crash"; echo 0 > "$BASE/bad"
    version "$BIN" 12000; version "$COPY" "$2"; OLD="$(size "$BIN")"; NEW="$(size "$COPY")"
    dd if=/dev/zero of="$FILLER" bs=1024 count=$(($(free) - $1)) 2>/dev/null
    "$SVC" restart; sleep 1; rm -f "$BASE/stops"
  }
  tight 4000 13000; out="$(tool)"; rc=$?
  check "the engine is stopped first, and the change succeeds" "$rc $(size "$BIN") $(up) $(stops) $out" "0 $NEW up 1 rollback completed"
  tight 20000 13000; tool >/dev/null; rc=$?
  check "with enough space it is not stopped" "$rc $(size "$BIN") $(up) $(stops)" "0 $NEW up 0"
  for kind in crash deaf; do
    tight 4000 13000; echo "$NEW" > "$BASE/bad"; [ $kind = deaf ] || touch "$BASE/crash"
    out="$(tool)"; rc=$?
    check "a version that does not start ($kind) is undone" "$rc $(size "$BIN") $(up)" "1 $OLD up"
    check "  and reported" "$(echo "$out" | grep -c 'previous version was restored$')" "1"
  done
  tight 4000 30000; out="$(tool)"; rc=$?
  check "one that cannot fit at all: the previous one is back and runs" "$rc $(size "$BIN") $(up)" "1 $OLD up"
  check "  with the reason" "$(echo "$out" | grep -ci '^not rolled back: .*no space left.*previous version was restored$')" "1"
  tight 4000 13000; halt; "$BIN" "$BASE/serve.lua" & other=$!; sleep 1
  out="$(tool)"; rc=$?
  check "a binary that another process runs is left alone" "$rc $(size "$BIN") $(echo "$out" | grep -c "process $other still runs .*nothing was changed")" "1 $OLD 1"
  check "  and so is that process" "$(kill -0 $other 2>/dev/null && echo alive)" "alive"
  kill $other; halt; rm -f "$BIN" "$FILLER"
fi

[ ! -f "$BASE/pid" ] || kill "$(cat "$BASE/pid")" 2>/dev/null; rm -rf "${BASE:?}"
printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
