# shellcheck shell=sh
# What the suites of the "stable" mode share, on top of watchdog-fake.sh.

passed=0; failed=0
t() { if [ "$2" = "$3" ]; then passed=$((passed + 1)); else failed=$((failed + 1)); printf 'FAIL: %s\n  got:  %s\n  want: %s\n' "$1" "$2" "$3"; fi; }
yes() { name="$1"; shift; if "$@"; then passed=$((passed + 1)); else failed=$((failed + 1)); echo "FAIL: $name"; fi; }
D=/var/run/tproxy-manager.quality
STORE=/usr/libexec/tproxy-manager/watchdog-quality
key() { sed -n "s/^$1=//p"; }
test_link() { echo $(($(cat "$FAKE/uptime") + 5)) > "$FAKE/uptime"; "$WATCHDOG" test-link "$(fake_hash "$1")" > /dev/null 2>&1; }
state_of() { "$WATCHDOG" quality-status "$(fake_hash "$1")" | key "${2:-QUALITY_STATE}"; }
# "<outcome> <answered/asked> <ms> <source>" of a link, the newest first
seen() { "$WATCHDOG" quality-status "$(fake_hash "$1")" | sed -n 's/^OBSERVATION=[0-9]* //p' | tr '\n' ';'; }
explain() { "$WATCHDOG" quality-explain | key "$1"; }
events() { "$WATCHDOG" quality-explain | sed -n 's/^EVENT=[0-9]* \([A-Z_]*\).*/\1/p' | tr '\n' ' '; }
settings() { for name in window proactive margin hold adaptive preferred failback; do fake_uci "watchdog_quality_$name="; done; fake_uci "$@"; }
count() { grep -c "$1" "$CALLS"; }
note() { # <uptime> <name> <code> <ms> <urls>
  printf '%s\t%s\t%s\t%s\t%s\t\n' "$1" "$(fake_hash "$2")" "$3" "$4" "$5"; }
warm() { # <name> <ms> [count]: that many full answers of its own checks, one a minute
  warm_i="${3:-6}"; now="$(cat "$FAKE/uptime")"
  while [ "$warm_i" -gt 0 ]; do warm_i=$((warm_i - 1)); note $((now - warm_i * 60)) "$1" 200 "$2" 1/1 | "$STORE" record c up; done; }
# The rating kept next to the checks of a link is the one they give. Prints the links it is
# not so for, and how many were compared.
summaries() { DIR="$D" lua -e '
  local S, all, bad = require "tproxy_manager.watchdog_quality_store", 0, ""
  local cfg = S.config(); local short = S.ratings(cfg)
  for hash in (io.open(os.getenv("DIR") .. "/history"):read("*a")):gmatch("\n(%x+) ") do
    local a, _, b = short[hash], S.history(hash, cfg)
    all = all + 1
    for _, key in ipairs({ "state", "n", "s", "timed", "R", "C", "L", "J", "score" }) do
      local x, y = a[key], b[key]
      if x ~= y and not (type(x) == "number" and type(y) == "number" and math.abs(x - y) < 0.01) then bad = bad .. hash .. " " .. key .. " " .. tostring(x) .. "/" .. tostring(y) .. " " end
    end
  end
  print(bad .. (all > 0 and "ok" or "nothing"))'; }
