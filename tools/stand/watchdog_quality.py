#!/usr/bin/env python3
"""The "stable" mode of the Watchdog on a full guest, with real engines and real traffic.
Runs on the host inside the LAN client's network, on an image of make-image.sh:

  stand.sh inlan <name> env STAND_DIR=... python3 -B watchdog_quality.py <name> \
      --engine xray|mihomo|singbox --group failure|quality|return|quiet|killed|trial|power|full|rules|limits|flap|swap|race [--out file.json]

  failure  the working proxy dies: alone, during a check of all links, and all at once
  quality  the working proxy gets slow: change, pause, a reserve that is dead by then
  return   back to the preferred server, extra checks and their budget
  quiet    when nothing may change: no internet, everything slow, subscriptions-only, a
           trial of settings; the old mode again
  killed   the Watchdog is killed at different moments of a change
  trial    real trials of TPROXY settings while the working proxy gets slow: confirmed, undone
           by hand, by the timeout and by a power cut
  power    power cuts during a change, a reboot, a full RAM disk, no memory, a killed engine
  package  an image with the previous version and its package in --old, the new one in --new:
           update, backup and restore, the way back, one more update, removal
  full     eight times a full RAM disk; also on the previous version
  rules    when a reserve is not good enough and when it is: no history, single slow answers,
           the margin, two failures of ten; the settings of the previous version
  limits   the list without the best reserve, a change by hand, half of the addresses, a
           change that is taken back or needs a restart, everything at the same time
  flap     the best server changes thirty times, then the working one dies, twice
  swap     also on the previous version: a hundred changes by hand without a restart, how many
           new connections each of them costs
  race     also on the previous version: the time without a proxy when it dies during a check
           of 300 links; the mode in --mode
  proof    only shows that direct, A, B and C are told apart

Every group takes a guest of its own, so they run side by side. All the time the client
opens connections over IPv4 and IPv6, sends numbered datagrams and holds a connection; the
other side names the exit each came through (exits.py). Nothing in the package knows of it.
"""
import argparse, hashlib, json, os, re, socket, subprocess, sys, threading, time

import accept_flow


class Clock:
    """The clock nobody sets, also for the traffic and for the log of the checks."""
    time, sleep = staticmethod(time.monotonic), staticmethod(time.sleep)


accept_flow.time = Clock
now = time.monotonic
HERE = os.path.dirname(os.path.abspath(__file__))
SSH = ["ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=3", "root@192.168.1.1"]
WD = "/usr/bin/tproxy-manager-watchdog.sh"
LINK = {x: "ss://YWVzLTI1Ni1nY206c3RhbmQtcGFzc3dvcmQ=@203.0.113.%d:8443#Exit%%20%s" % (n, x) for x, n in (("A", 50), ("B", 51), ("C", 52))}
HASH = {x: hashlib.md5(link.encode()).hexdigest() for x, link in LINK.items()}
INTERVAL, THRESHOLD, HOLD = 4, 3, 80
PROCESS = {"xray": "/usr/bin/xray", "mihomo": "mihomo", "singbox": "sing-box"}
options = argparse.ArgumentParser()
options.add_argument("name"); options.add_argument("--engine", default="xray"); options.add_argument("--group", default="failure"); options.add_argument("--out"); options.add_argument("--binary", help="another build of the engine to put into the guest first"); options.add_argument("--mode", default="stable"); options.add_argument("--new"); options.add_argument("--old")
o = options.parse_args()
results, started = [], now()


def check(test, name, ok, got=""):
    """ok may be a list to compare with got: then it is measured once."""
    if isinstance(ok, list): ok = got == ok
    results.append({"id": test, "check": name, "ok": bool(ok), "at": round(now() - started, 1), "got": str(got)[:400]})
    print(f"  {now() - started:6.1f} [{test}] {name:<78} {'PASS' if ok else 'FAIL'}" + ("" if ok else f"  <- {str(got)[:400]}"), flush=True)
    return ok


def note(name, value):
    results.append({"measure": name, "value": value, "at": round(now() - started, 1)})
    print(f"  {now() - started:6.1f}       {name}: {value}", flush=True)


def sh(cmd, timeout=120):
    return subprocess.run(SSH + [cmd], capture_output=True, text=True, timeout=timeout).stdout.strip()


events = []  # what was done to the exits, for the timeline


def exits(*args):
    if args[0] != "log": events.append((round(now(), 1), " ".join(args)))
    return subprocess.run([HERE + "/stand.sh", "wan", o.name, "python3", "/stand/exits.py", *args], capture_output=True, text=True, timeout=30, check=True).stdout


def cable(state):
    subprocess.run([HERE + "/stand.sh", "cable", o.name, state], check=True, timeout=30)


def stand(*args):
    subprocess.run([HERE + "/stand.sh", args[0], o.name, *args[1:]], check=True, timeout=120, stdout=subprocess.DEVNULL)


def asked(t0, exit_=None):
    """Checks the other side saw since t0: [time, exit address, 1 or 2, how it was answered]."""
    rows = [r for r in json.loads(exits("log")) if r[0] >= t0]
    return [r for r in rows if exit_ is None or r[1] == "203.0.113.%d" % {"A": 50, "B": 51, "C": 52}[exit_]]


def status():
    return dict(l.split("=", 1) for l in sh(WD + " status").splitlines() if "=" in l)


def journal():
    """Decisions, the newest last: reason and the exits it was about."""
    names = {h: x for x, h in HASH.items()}
    out = []
    for line in sh("cat /var/run/tproxy-manager.quality/journal 2>/dev/null").splitlines():
        out.append((next((w for w in line.split() if re.fullmatch(r"[A-Z_]{4,}", w)), ""), [names[w] for w in re.findall(r"\b[0-9a-f]{32}\b", line) if w in names]))
    return out


def reasons():
    return [r for r, _ in journal()]


class Flow(accept_flow.Flow):
    VIA = {b"198.51.100.2": "direct", b"2001:db8:100::2": "direct"}
    for x, n in (("A", 50), ("B", 51), ("C", 52)):
        VIA[b"203.0.113.%d" % n] = VIA[b"2001:db8:f::%d" % n] = x

    def __init__(self):
        self.lost, self.sent, self.ports = [], 0, []
        super().__init__()
        threading.Thread(target=self.tcp6, daemon=True).start()

    def tcp6(self):
        while self.on:
            data = b""
            try:
                with socket.create_connection(("2001:db8:f::10", 80), 1) as s:
                    s.settimeout(1); s.sendall(b"GET / HTTP/1.1\r\nHost: direct.example\r\n\r\n")
                    while b"\n" not in data.split(b"\r\n\r\n", 1)[-1] and (got := s.recv(4096)): data += got
            except OSError: pass
            self.add("tcp6", data); time.sleep(0.1)

    def udp(self):
        """A new port every second and none twice: an engine keeps the way of a port, and the
        port itself, for minutes, and has a thousand descriptors for everything."""
        s, since, port = None, 0, 20000
        while self.on:
            if s is None or now() - since > 1:
                if s: s.close()
                s, since, port = socket.socket(socket.AF_INET, socket.SOCK_DGRAM), now(), port + 1; s.settimeout(0.7); s.bind(("", port)); self.ports.append((since, port))
            data, self.sent = b"", self.sent + 1
            number = b"n%d" % self.sent
            try:
                s.sendto(number, ("203.0.113.10", 7001))
                while not data.endswith(b" " + number): data = s.recv(4096)
            except OSError: data = b""; since = 0; self.lost.append((now(), self.sent))
            self.add("udp", data); time.sleep(0.05)

    def seen(self, t0, t1=None):
        rows = [r for r in list(self.rows) if t0 <= r[0] <= (t1 or now())]
        out = {}
        for _, _, via in rows: out[via] = out.get(via, 0) + 1
        pause = 0
        for kind in ("tcp", "udp", "tcp6"):
            good = [t0] + [r[0] for r in rows if r[1] == kind and r[2] != "blocked"] + [t1 or now()]
            pause = max([pause] + [b - a for a, b in zip(good, good[1:])])
        out["pause_ms"] = round(pause * 1000)
        out["long_errors"] = sum(t0 <= t <= (t1 or now()) for t in self.long_errors)
        return out

    def strangers(self, t0, t1, allowed):
        """The connections that left another way: when, of what kind, from which port."""
        out = {}
        for t, kind, via in list(self.rows):
            if not t0 <= t <= (t1 or now()) or via in allowed or via == "blocked": continue
            port = next((p for since, p in reversed(self.ports) if since <= t), None) if kind == "udp" else None
            key = (kind, via, port); a = out.setdefault(key, [round(t - t0, 1), 0, 0]); a[1] = round(t - t0, 1); a[2] += 1
        return out

    def refused(self, t0, t1=None):
        """The new connections that failed: when, of what kind, how long after the last change of
        the way and how long before the next one. A failure is noted when it ends."""
        out, via, moves, rows = [], None, [], list(self.rows)
        for t, kind, x in rows:
            if x in "ABC" and kind == "tcp":
                if via and x != via: moves.append(t)
                via = x
        for t, kind, x in rows:
            if x == "blocked" and t0 <= t <= (t1 or now()):
                last, coming = [m for m in moves if m <= t], [m for m in moves if m > t]
                out.append([round(t - t0, 2), kind, round(t - last[-1], 2) if last else None, round(coming[0] - t, 2) if coming else None])
        return out

    def first(self, via, t0, limit, kind="tcp"):
        """When the first new connection since t0 went through that exit."""
        while now() < t0 + limit:
            for r in list(self.rows):
                if r[0] >= t0 and r[1] == kind and r[2] == via: return r[0]
            time.sleep(0.05)
        return None


def wait(what, limit, step=1.0):
    t0 = now()
    while now() < t0 + limit:
        got = what()
        if got: return got
        time.sleep(step)
    return what()


def pid():
    return sh("pgrep -of '%s'" % PROCESS[o.engine])


def scan(times=1):
    for _ in range(times): sh(WD + " check-all >/dev/null 2>&1")


def loop(on):
    sh("/etc/init.d/tproxy-manager-watchdog " + ("restart" if on else "stop"))


def setup(**settings):
    exits("start"); time.sleep(0.5)
    for x, ms in (("A", "60"), ("B", "160"), ("C", "100")): exits("plan", x, ms)
    values = dict(check_url="http://check.example:8070/204 http://direct.example:8070/204/2", interval=INTERVAL, fail_threshold=THRESHOLD, connect_timeout=2, max_time=3,
                  selection_mode="stable", background_check_enabled=0)
    if "selection_mode" not in settings: values.update(quality_hold=HOLD, quality_margin=12)
    values.update(settings)
    sh("cat > /etc/tproxy-manager/watchdog.links <<'X'\n%s\nX\nlua /tmp/activate.lua %s >/dev/null 2>&1; rm -f /tmp/tproxy-manager-watchdog.state /tmp/tproxy-manager-watchdog-links/*.state" % ("\n".join(LINK.values()), o.engine))
    sh("; ".join("uci set tproxy-manager.main.watchdog_%s='%s'" % kv for kv in values.items()) + "; uci commit tproxy-manager; /etc/init.d/tproxy-manager-watchdog enable; uci set firewall.@defaults[0].syn_flood=0; uci commit firewall; fw4 -q reload")
    sh("%s apply-link %s" % (WD, HASH["A"]))


def exit_now(flow):
    time.sleep(2.5)
    t = now()
    rows = [r[2] for r in list(flow.rows) if r[0] >= t - 1]
    return sorted(set(rows) - {"blocked"})


def warm(flow, scans=5, samples=6):
    """A history for everyone: the reserve from full checks, the working one from the loop."""
    loop(True); t = now(); scan(scans)
    ok = wait(lambda: int(status().get("QUALITY_SAMPLES") or 0) >= samples and now() - t > 6 * INTERVAL, 120)
    s = status()
    check("Q", "after the warm-up the working proxy A has a rating", ok and s.get("QUALITY_STATE") == "ok" and s.get("QUALITY_REASON") in ("STEADY", "NO_BETTER_BACKUP"), s.get("QUALITY_STATE", "") + " " + s.get("QUALITY_REASON", ""))
    check("Q", "and the traffic goes through it", ["A"], exit_now(flow))


def clean(test, name, flow, t0, t1, allowed):
    s = flow.seen(t0, t1)
    check(test, name, s.get("direct", 0) == 0 and set(s) - {"pause_ms", "long_errors", "blocked"} <= set(allowed), (s, flow.strangers(t0, t1, allowed)))
    return s


def proof(flow):
    for x in "ABC":
        sh("%s apply-link %s" % (WD, HASH[x]))
        check("REF", "the traffic of the client leaves by %s" % x, [x], exit_now(flow))
    direct = sh("curl -s -m 3 --resolve direct.example:80:203.0.113.10 http://direct.example/")
    check("REF", "the router itself goes direct", "src=198.51.100.2" in direct, direct)
    sh("/etc/init.d/tproxy-manager stop"); got = exit_now(flow)
    check("REF", "without interception the client goes direct", got == ["direct"], got)
    sh("/etc/init.d/tproxy-manager start"); time.sleep(3)
    sh("%s apply-link %s" % (WD, HASH["A"]))
    check("REF", "and through A again with it", ["A"], exit_now(flow))


def failure(flow):
    proof(flow); warm(flow)
    print("== THE WORKING PROXY DIES =="); before = pid(); t0 = now(); exits("stop", "A")
    t = flow.first("C", t0, 60); time.sleep(2)
    check("R03", "the traffic moved to the best rated reserve C", t, flow.seen(t0))
    if t: note("ms from the death of the proxy to the first connection through the new one", round((t - t0) * 1000))
    s = clean("R03", "nothing went direct and nothing through B", flow, t0, None, "AC"); note("traffic", s)
    s = status()
    check("R03", "the change is in the journal as one after the threshold", reasons()[-1:] == ["ROTATED"], journal()[-3:])
    check("R03", "the failures did not have to wait for the pause", int(s.get("QUALITY_HOLD_LEFT") or 0) > 0, s.get("QUALITY_HOLD_LEFT"))
    note("the engine was restarted", before != pid())

    print("== THE SAME DURING A CHECK OF ALL LINKS, INSIDE THE PAUSE =="); exits("plan", "B", "160"); scan(1)
    exits("plan", "B", "1200"); running = subprocess.Popen(SSH + ["for i in 1 2 3 4 5 6; do %s check-all; done >/dev/null 2>&1" % WD])
    time.sleep(1); t0 = now(); exits("stop", "C"); t = flow.first("B", t0, 60)
    check("R03", "the traffic moved to B though the pause is not over and a check of all links is running", t and running.poll() is None, flow.seen(t0))
    if t: note("ms from the death to the first connection, with a check of all links running", round((t - t0) * 1000))
    running.wait(); exits("plan", "B", "160"); clean("R03", "nothing went direct", flow, t0, None, "BC")

    print("== ALL PROXIES DIE =="); t0 = now(); exits("stop", "B")
    got = wait(lambda: status().get("LAST_STATUS") == "ROTATE_FAILED", 60)
    check("R04", "no link works and that is what the status says", got, status().get("LAST_STATUS"))
    fails = wait(lambda: int(status().get("ROTATE_FAILS") or 0) >= 2, 90); check("R04", "the attempts are repeated less and less often", fails, status().get("ROTATE_FAILS"))
    clean("R04", "and no connection goes past the proxy", flow, t0, None, "B")
    exits("start", "A"); t0 = now(); t = flow.first("A", t0, 150)
    check("R04", "a proxy that is back gets the traffic", t, status().get("LAST_STATUS"))
    if t: note("ms from the return of the proxy to the first connection", round((t - t0) * 1000))


def quality(flow):
    warm(flow)
    print("== THE WORKING PROXY GETS SLOW =="); before = pid(); errors = len(flow.long_errors); t0 = now(); exits("plan", "A", "1000")
    t = flow.first("C", t0, 60); time.sleep(3)
    check("R06", "the traffic moved to the fast reserve C before any failure", t, (journal()[-3:], status().get("QUALITY_REASON")))
    if t: note("ms from the slowdown to the first connection through C", round((t - t0) * 1000))
    clean("R06", "nothing went direct or through B", flow, t0, None, "AC"); s = flow.seen(t0)
    check("R06", "no new connection was refused and the pause is short", s.get("blocked", 0) == 0 and s["pause_ms"] < 1000, (s, flow.refused(t0)))
    closes = o.engine == "xray" and [int(n) for n in re.findall(r"\d+", sh("xray version"))[:3]] >= [26, 12, 22]
    check("R18", "the engine was not restarted and " + ("closed the held connection itself, as this version does" if closes else "the held connection lived on"),
          pid() == before and (len(flow.long_errors) > errors) == closes, (before, pid(), flow.long_errors[errors:]))
    check("R06", "the journal names the reason", reasons()[-1:] and reasons()[-1] in ("FAILOVER", "SEVERE_LATENCY"), journal()[-3:]); changed = t or now()

    print("== THE NEW ONE GETS SLOW TOO: THE PAUSE =="); exits("plan", "A", "60"); wait(lambda: now() > changed + 8 * INTERVAL, 60); exits("plan", "C", "1000"); scan(1)
    got = wait(lambda: status().get("QUALITY_REASON") == "HOLD", HOLD); check("R06", "there is a reason to change, but the pause is not over", got, status().get("QUALITY_REASON"))
    scan(4); t = flow.first("A", now() - 1, 150) or flow.first("B", now() - 1, 1); check("R06", "the change came only after the pause", t and t - changed >= HOLD - 1, t and round(t - changed, 1))
    note("s between the two changes, with a pause of %d" % HOLD, t and round(t - changed, 1)); changed = t or now()

    print("== THE RESERVE IS DEAD BY THE TIME OF THE CHANGE =="); exits("plan", "C", "100"); exits("plan", "B", "450")
    # The slow time of C in its last checks would make B the better reserve, and rightly so.
    sh(WD + " quality-clear"); warm(flow); time.sleep(HOLD); scan(1)
    exits("stop", "C"); t0 = now(); exits("plan", "A", "1000")
    got = wait(lambda: "CANDIDATE_FAILED" in reasons()[-4:], 60)
    check("R06", "the dead reserve was found out before the change", got, journal()[-4:])
    clean("R06", "the traffic never left A or B", flow, t0, None, "AB"); s = flow.seen(t0)
    check("R06", "and was not interrupted", s.get("blocked", 0) == 0 and s["pause_ms"] < 1000, s)


def back(flow):
    sh("uci set tproxy-manager.main.watchdog_quality_preferred=%s; uci commit tproxy-manager" % HASH["A"])
    warm(flow, 14, 28); t0 = now(); exits("stop", "A"); t = flow.first("C", t0, 60)
    check("R09", "the preferred server died and C took over", t, journal()[-3:]); changed = t or now()

    print("== THREE GOOD CHECKS ARE NOT ENOUGH =="); exits("start", "A"); up = now()
    own = lambda: len({round(r[0] / 3) for r in asked(up, "A")})
    got = wait(lambda: own() >= 3, 300); check("R09", "the extra checks see that it is back", got, own()); note("s to three checks of its own", round(now() - up, 1))
    wait(lambda: now() > changed + HOLD + 2 * INTERVAL, HOLD); time.sleep(2 * INTERVAL)
    clean("R09", "its three failures still weigh too much: the traffic stays with C", flow, up, None, "C")

    print("== THE FAILURES LEAVE THE WINDOW ==")
    for _ in range(40):
        scan(1); time.sleep(INTERVAL)
        if any(r[0] > up and r[2] == "A" for r in list(flow.rows)): break
    t = flow.first("A", up, now() - up + 5); check("R09", "the preferred server has the traffic back", t, (journal()[-4:], status().get("QUALITY_REASON")))
    if t: note("s from its recovery to the return, with a check of all links every 8 s", round(t - up, 1)); note("checks of A before the return", own())
    time.sleep(3); check("R09", "the journal says why", reasons()[-1:] in (["PREFERRED_RECOVERED"], ["STEADY"]) and reasons().count("PREFERRED_RECOVERED") == 1, journal()[-3:])
    clean("R09", "nothing went direct or through B", flow, t0, None, "AC")
    print("== THE BUDGET OF THE EXTRA CHECKS =="); time.sleep(120)
    extra = [int(t) for t in re.findall(r"^slot (\d+)", sh("cat /var/run/tproxy-manager.quality/state"), re.M)]
    recent = extra and [t for t in extra if t > extra[-1] - 600]
    check("R17", "no more than six extra checks in ten minutes", 0 < len(recent) <= 6, sorted(recent)); note("extra checks at, s of the uptime", sorted(extra))
    check("R09", "one return and no other change", reasons().count("PREFERRED_RECOVERED") == 1 and exit_now(flow) == ["A"], journal()[-4:])
    check("R17", "and never two at a time", sh("ls -d /var/run/tproxy-manager.quality/extra.lock 2>/dev/null | wc -l") in ("0", "1"))


def killed(flow):
    """kill -9 at 16 moments of a change, then what the loop makes of it."""
    warm(flow, 1); loop(False); wrong, seen = [], {}
    store = "/var/run/tproxy-manager.quality/"
    for i in range(16):
        a, b = "ABC"[i % 3], "ABC"[(i + 1) % 3]
        sh("%s apply-link %s" % (WD, HASH[a]))
        # The record that quality_act() makes, and the change that it makes, cut short.
        sh("cd /; %s apply-link %s >/dev/null 2>&1 & p=$!; echo \"$p %s %s %s\" > %spending; sleep %.2f; kill -9 $p" % (WD, HASH[b], o.engine, HASH[a], HASH[b], store, 0.2 + i * 0.2))
        loop(True); time.sleep(INTERVAL + 5); loop(False); time.sleep(2.5); t = now(); via = {}
        for r in list(flow.rows):
            if r[0] >= t - 1.2 and r[2] != "blocked": via.setdefault(r[1], set()).add(r[2])
        said = {h: x for x, h in HASH.items()}.get(sh("/usr/libexec/tproxy-manager/watchdog-quality active"))
        real = set().union(*via.values()) if via else set(); seen[said] = seen.get(said, 0) + 1
        if real != {said} or said not in (a, b): wrong.append((i, a + b, {k: sorted(v) for k, v in via.items()}, said))
    check("R19", "after a kill at 16 moments the file, the engine and the traffic agree", not wrong, wrong); note("servers after the kills", seen)
    check("R19", "the journal names it", "SWITCH_INTERRUPTED" in reasons(), reasons()[-5:])
    left = sh("ls -d /tmp/tproxy-manager-watchdog-test.* /etc/xray/*.hot.* /etc/xray/*.tmp.* %spending 2>/dev/null; ps w | grep '[t]proxy-manager-watchdog-test' | grep -v 'ash -c'" % store)
    check("R19", "nothing of the killed ones stays", not left, left)


def quiet(flow):
    warm(flow); count = len(journal())
    print("== NO INTERNET =="); t0 = now(); cable("off")
    got = wait(lambda: status().get("QUALITY_REASON") == "WAN_DOWN", 90); check("R04", "the status says that the router has no internet", got, status().get("QUALITY_REASON"))
    time.sleep(20); cable("on"); t = flow.first("A", now(), 60); check("R04", "with the internet back the same server works", t, status().get("LAST_STATUS"))
    check("R04", "nothing was changed", "ROTATED" not in reasons()[count:], journal()[count:]); clean("R04", "nothing went direct", flow, t0, None, "A")
    rows = sh("grep ^%s /var/run/tproxy-manager.quality/history" % HASH["A"]); bad = len(re.findall(r":0/", rows))
    check("R04", "the outage is not held against the server", bad <= 1, bad)

    print("== SUBSCRIPTIONS ONLY, A TRIAL OF SETTINGS =="); trial = "/etc/tproxy-manager/.safe-apply/txn"
    sh("uci set tproxy-manager.main.watchdog_subscriptions_only=1; uci commit tproxy-manager"); loop(True); t0 = now(); time.sleep(4 * INTERVAL)
    clean("R13", "in the subscriptions-only mode nothing is changed", flow, t0, None, "A")
    sh("uci set tproxy-manager.main.watchdog_subscriptions_only=0; uci commit tproxy-manager; mkdir -p %s; echo pending > %s/stage" % (trial, trial)); loop(True)
    scan(4); time.sleep(3 * INTERVAL); exits("plan", "A", "1000"); t0 = now(); time.sleep(7 * INTERVAL)
    check("R14", "a trial of settings is in the way", status().get("QUALITY_REASON") == "TRIAL_ACTIVE", status().get("QUALITY_REASON"))
    clean("R14", "and the slow server is kept during it", flow, t0, None, "A"); sh("rm -r " + trial); t = flow.first("C", now(), 60)
    check("R14", "with the trial over it is left", t, (journal()[-3:], status().get("QUALITY_REASON")))

    print("== EVERYTHING IS SLOW =="); exits("plan", "A", "60"); scan(6); wait(lambda: status().get("QUALITY_REASON") in ("STEADY", "NO_BETTER_BACKUP"), 60); time.sleep(6 * INTERVAL)
    count = len(journal()); t0 = now()
    for x in "ABC": exits("plan", x, "1000")
    scan(4); got = wait(lambda: "COMMON_DEGRADATION" in reasons()[count:], 60)
    check("Q04", "a slowdown of all is not the fault of one", got, (journal()[count:], status().get("QUALITY_REASON")))
    time.sleep(HOLD - 40); clean("Q04", "and nothing is changed", flow, t0, None, "C")
    for x, ms in (("A", "60"), ("B", "160"), ("C", "100")): exits("plan", x, ms)

    print("== THE OLD MODE AGAIN =="); sh("uci set tproxy-manager.main.watchdog_selection_mode=ordered; uci commit tproxy-manager"); loop(True); time.sleep(2 * INTERVAL)
    check("UI05", "the history is gone from the memory", sh("ls -d /var/run/tproxy-manager.quality 2>/dev/null") == "")
    check("UI05", "status says off", status().get("QUALITY_STATE") == "off"); active = exit_now(flow)
    check("UI05", "the traffic goes on as before", len(active) == 1 and active[0] in "ABC", active); t0 = now(); exits("stop", *active); t = wait(lambda: any(r[0] > t0 + 2 and r[2] in "ABC" and r[2] != active[0] for r in list(flow.rows)), 60)
    check("UI05", "and the old rotation works", t)


def agree(flow):
    """[the exits of the traffic, the exit the package names]: they must be the same one."""
    said = {h: x for x, h in HASH.items()}.get(sh("/usr/libexec/tproxy-manager/watchdog-quality active"))
    got = exit_now(flow)
    return got == [said], got, said


LOCKS = "ls -d /tmp/tproxy-manager-watchdog*.lock /var/run/tproxy-manager.quality/*.lock /var/run/tproxy-manager.quality/pending /tmp/tproxy-manager-watchdog-test.* 2>/dev/null"


CONFIGS = "cd /etc; md5sum xray/*.json mihomo/*.yaml mihomo/tproxy-manager.d/* sing-box/*.json sing-box/tproxy-manager.d/* tproxy-manager/watchdog.links config/tproxy-manager 2>/dev/null"


def trial(flow):
    cli = "/usr/libexec/tproxy-manager/safe-apply "
    stage = lambda: sh(cli + "status").split("\n")[0].replace("stage=", "")
    table = lambda: sh("nft list tables | grep -oE 'tp_[a-z]+' | sort | tr '\\n' ' '").strip()

    def begin(name):
        """As the page does it; a check of the Watchdog may be running, then once more."""
        for _ in range(20):
            got = sh("""lua -e 'local M = require "tproxy_manager.safe_apply"; local t, code, why = M.prepare({ set = { nft_table = "%s", fwmark_tcp = "0x10", fwmark_udp = "0x20" } })
                if t then local ok, c = M.start(t.id); print(ok and t.id or c) else print(code, why) end'""" % name)
            if re.fullmatch(r"\w{8,}", got): break
            time.sleep(1)
        check("R14", "the trial has begun", wait(lambda: stage() == "pending", 30, 0.3), (got, stage())); return got

    def slow(a, b, name, end):
        """a gets slow during a trial of the table; what ends it; then a is left for b."""
        for x, ms in ((a, "60"), (b, "100")): exits("plan", x, ms)
        wait(lambda: int(status().get("QUALITY_HOLD_LEFT") or 0) == 0 and status().get("QUALITY_REASON") in ("STEADY", "NO_BETTER_BACKUP"), HOLD + 60); scan(5); time.sleep(6 * INTERVAL)
        ident = begin(name); t0 = now(); exits("plan", a, "1000"); time.sleep(6 * INTERVAL)
        check("R14", "the status says that a trial is in the way", status().get("QUALITY_REASON") == "TRIAL_ACTIVE", status().get("QUALITY_REASON"))
        clean("R14", "the slow server is kept", flow, t0, None, a); end(ident); t1 = now()
        t = flow.first(b, t1 - 1, HOLD); check("R14", "after it the slow server is left", t, (journal()[-3:], status().get("QUALITY_REASON")))
        clean("R14", "nothing went direct meanwhile", flow, t0, None, a + b); return t

    warm(flow)
    def confirm(ident): sh(cli + "confirm " + ident); check("R14", "confirmed: the new table stays", wait(lambda: stage() == "idle", 30, 0.3) and table() == "tp_c", (stage(), table()))
    def undo(ident): sh(cli + "rollback"); check("R14", "undone: the table before it is back", stage() == "idle" and table() == "tp_c", (stage(), table()))
    def late(ident): check("R14", "nobody answered: undone by itself", wait(lambda: stage() == "idle", 110, 0.5) and table() == "tp_c", (stage(), table()))
    print("== CONFIRMED =="); slow("A", "C", "tp_c", confirm)
    print("== UNDONE BY HAND =="); slow("C", "A", "tp_d", undo)
    print("== UNDONE BY THE TIMEOUT =="); slow("A", "C", "tp_d", late)
    print("== A POWER CUT DURING THE TRIAL =="); exits("plan", "C", "60"); before = agree(flow); begin("tp_d"); stand("crash"); stand("boot")
    check("R14", "after the boot the table before the trial is back", wait(lambda: table() == "tp_c" and stage() == "idle", 60), (stage(), table())); time.sleep(10); t0 = now()
    check("R14", "the same server, in the file and in the traffic", agree(flow) == before, (before, agree(flow)))
    s = status(); check("R14", "the history begins anew", s.get("QUALITY_STATE") in ("few", "none") or int(s.get("QUALITY_SAMPLES") or 0) < 8, s.get("QUALITY_STATE"))
    time.sleep(6 * INTERVAL); clean("R14", "nothing is changed for what was seen before", flow, t0, None, "C"); check("R14", "no lock is left", wait(lambda: sh(LOCKS) == "", 20, 0.5), sh(LOCKS))


def full_disk(flow, configs, rounds=1):
    """No byte is left in /tmp for six checks; the files of the engines and of the package
    stay. OpenWrt itself may not live through it: procd dies and the router starts again."""
    def ask(cmd):
        # A router that goes down right now does not close the connection.
        try: return sh(cmd, 10)
        except subprocess.TimeoutExpired: return ""
    boot = lambda: ask("cat /proc/sys/kernel/random/boot_id")
    wrong, again = [], 0
    for i in range(rounds):
        # A change of the server is on the flash half a minute later: without this a guest that
        # starts again may have the server before that one.
        sh("sync"); before, kept, was, t0 = agree(flow), sh(configs), boot(), now()
        def restarted():
            if boot() == was: return False
            wait(boot, 90); wait(lambda: exit_now(flow) == before[1], 60); return True
        full = sh("cat /dev/zero > /tmp/fill 2>/dev/null; df /tmp | tail -n1"); time.sleep(6 * INTERVAL)
        wait(lambda: ask("rm -f /tmp/fill; ls /tmp/fill 2>/dev/null || echo free") == "free", 90); t1 = now()
        down = restarted()
        if not down: clean("Q07", "the traffic goes on as before", flow, t0, t1, before[1])
        # It may also go down a few seconds after the room is there again: the next round would
        # take a router that is starting for the one before the full disk.
        time.sleep(3 * INTERVAL); down = down or restarted(); again += down
        after = wait(lambda: ask(configs), 30) or ""; there = agree(flow)
        if not kept or after != kept or not before[0] or not there[0]: wrong.append((i, sorted(set(after.split("\n")) ^ set(kept.split("\n"))), before, there))
    check("Q07", "a full RAM disk: no configuration is lost or changed", not wrong, (full, wrong)); note("times the system itself started again, of %d" % rounds, again)


def full(flow): warm(flow); full_disk(flow, CONFIGS, 8)


def power(flow):
    warm(flow); store, wrong, times = "/var/run/tproxy-manager.quality/", [], []
    configs = CONFIGS
    print("== NOTHING OF THE HISTORY ON THE FLASH =="); sh("touch /tmp/mark"); scan(2); time.sleep(10 * INTERVAL)
    wrote = sh("find /overlay/upper -type f -newer /tmp/mark"); check("Q08", "two checks of all links and ten scheduled ones wrote no file on it", wrote == "", wrote)

    print("== POWER CUTS DURING A CHANGE ==")
    for i, moment in enumerate((0.3, 0.8, 1.6, 3.0)):
        a, b = "ABC"[i % 3], "ABC"[(i + 1) % 3]; loop(False); sh("%s apply-link %s; sync" % (WD, HASH[a]))
        subprocess.Popen(SSH + ["cd /; mkdir -p -m 700 %s; echo \"$$ %s %s %s\" > %spending; exec %s apply-link %s >/dev/null 2>&1" % (store, o.engine, HASH[a], HASH[b], store, WD, HASH[b])], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(moment); stand("crash"); t0 = now(); stand("boot"); t = wait(lambda: next((r[0] for r in list(flow.rows) if r[0] > t0 and r[2] in (a, b)), None), 90, 0.2); times.append(t and round(t - t0, 1))
        time.sleep(2 * INTERVAL + 2); got = agree(flow); wait(lambda: sh(LOCKS) == "", 20, 0.5); left = sh(LOCKS)
        if not got[0] or got[2] not in (a, b) or left: wrong.append((moment, a + b, got, left))
    check("R19", "after a power cut at four moments the file, the engine and the traffic agree", not wrong, wrong); note("s from the power on to the first connection through a proxy", times)

    print("== A REBOOT =="); wait(lambda: status().get("QUALITY_STATE") == "ok", 60); before = agree(flow); kept = sh(configs); sh("reboot", 20); time.sleep(6)
    wait(lambda: float(sh("cut -d' ' -f1 /proc/uptime") or 1e9) < 60, 90); t0 = now(); via = before[1][0]; t = flow.first(via, t0, 60); time.sleep(12); up = float(sh("cut -d' ' -f1 /proc/uptime"))
    check("Q08", "the same server, in the file and in the traffic", t and agree(flow) == before and sh(configs) == kept, (before, agree(flow)))
    ages = [int(x) for x in re.findall(r"^OBSERVATION=(\d+)", sh(WD + " quality-status"), re.M)]
    check("Q08", "only what was seen since then is in the history", ages and max(ages) < up, (ages, up)); check("Q08", "and no old decision", not [r for r in reasons() if r not in ("COLD_START", "STEADY", "NO_BETTER_BACKUP", "FAILED_CHECK", "UNCERTAIN_ACTIVE")], reasons())

    print("== NO ROOM FOR THE HISTORY =="); sh(WD + " quality-clear; mount -t tmpfs -o size=4k,mode=700 none " + store); time.sleep(3 * INTERVAL); t0 = now(); exits("stop", via)
    t = wait(lambda: any(r[0] > t0 and r[2] in "ABC" and r[2] != via for r in list(flow.rows)), 60); check("Q07", "a dead server is left all the same", t, status().get("LAST_STATUS"))
    clean("Q07", "nothing went direct", flow, t0, None, "ABC"); got = agree(flow); check("Q07", "the file and the traffic agree", got[0], got); note("what the status says", {k: v for k, v in status().items() if k.startswith("QUALITY")})
    sh("umount " + store); exits("start", via); check("Q07", "with room the history goes on", wait(lambda: status().get("QUALITY_STATE") == "ok", 90), status().get("QUALITY_STATE"))

    print("== THE RAM DISK IS FULL =="); before, t0 = agree(flow), now(); full_disk(flow, configs)
    check("Q07", "with room again the checks are kept", wait(lambda: status().get("QUALITY_STATE") == "ok" and status().get("LAST_STATUS") == "OK", 90), (status().get("QUALITY_STATE"), status().get("LAST_STATUS")))
    t0 = now(); via = before[1][0]; exits("stop", via); t = wait(lambda: any(r[0] > t0 and r[2] in "ABC" and r[2] != via for r in list(flow.rows)), 60); check("Q07", "and the rotation works", t, status().get("LAST_STATUS")); exits("start", via); time.sleep(5)

    print("== NO MEMORY =="); t0 = now(); mine = sh("pgrep -of 'watchdog.sh ru[n]'")
    # Six megabytes are left for a while, then the kernel is told that there are none and
    # kills the largest process, which is the engine or something the Watchdog has started.
    sh("""(echo 1000 > /proc/self/oom_score_adj; exec lua -e 'local t = {} local function left() return tonumber(io.open("/proc/meminfo"):read("*a"):match("MemAvailable:%s+(%d+)")) end
        while left() > 6000 do t[#t + 1] = ("x"):rep(1048576 + #t) end os.execute("sleep 20")') > /dev/null 2>&1 &"""); time.sleep(12); sh("cd /; echo 1 > /proc/sys/kernel/sysrq"); note("KiB available", sh("awk '/MemAvailable/ { print $2 }' /proc/meminfo"))
    for _ in range(3): sh("echo f > /proc/sysrq-trigger"); time.sleep(INTERVAL)
    note("killed", sh("dmesg | sed -n 's/.*Killed process [0-9]* (\\([^)]*\\)).*/\\1/p'").split())
    note("times the kernel ran out of memory", sh("dmesg | grep -ci 'out of memory'")); time.sleep(3 * INTERVAL); got = agree(flow)
    check("R19", "the Watchdog is the same process or a new one", sh("pgrep -of 'watchdog.sh ru[n]'") != "", mine); check("R19", "the file and the traffic agree", got[0], got); clean("R19", "nothing went direct", flow, t0, None, "ABC")
    check("R19", "the history can be read", wait(lambda: status().get("QUALITY_STATE") == "ok", 60), status().get("QUALITY_STATE"))

    print("== A KILLED ENGINE, A KILLED WATCHDOG =="); before = agree(flow); count = len(journal()); t0 = now(); sh("kill -9 $(pgrep -of '%s')" % PROCESS[o.engine]); t = flow.first(before[1][0], t0 + 0.5, 60); time.sleep(6 * INTERVAL)
    check("R19", "the engine is back with the same server", t and agree(flow) == before, (before, agree(flow))); note("s without the engine", t and round(t - t0, 1))
    check("R19", "and nobody left it for that", not {"FAILOVER", "SEVERE_LATENCY", "ROTATED"} & {r for r, _ in journal()[count:]}, journal()[count:]); samples = int(status().get("QUALITY_SAMPLES") or 0)
    sh("kill -9 $(pgrep -of 'watchdog.sh ru[n]')"); check("R19", "a killed Watchdog comes back and goes on with the history", wait(lambda: sh("pgrep -of 'watchdog.sh ru[n]'"), 30) and wait(lambda: int(status().get("QUALITY_SAMPLES") or 0) > samples or samples >= 30, 60), (samples, status().get("QUALITY_SAMPLES")))
    time.sleep(8); check("R19", "no lock is left", wait(lambda: sh(LOCKS) == "", 20, 0.5), sh(LOCKS)); clean("R19", "nothing went direct", flow, t0, None, "ABC")


def moves(flow, t0, via, t1=None):
    """The exits the new connections went over to since t0."""
    out = []
    for t, kind, x in list(flow.rows):
        if t0 <= t <= (t1 or now()) and kind == "tcp" and x != "blocked" and x != via: via = x; out.append(x)
    return out


def timeline(flow):
    """[second, exit, new connections] of the whole run; quality-chart.py draws it."""
    seen = {}
    for t, kind, x in list(flow.rows):
        if kind == "tcp": seen[int(t), x] = seen.get((int(t), x), 0) + 1
    return [[t, x, n] for (t, x), n in sorted(seen.items())]


def fresh(flow, **plans):
    """The working proxy A, a history for everyone and no pause any more."""
    exits("start"); [exits("plan", x, plans.get(x, ms)) for x, ms in (("A", "60"), ("B", "160"), ("C", "100"))]
    sh("cat > /etc/tproxy-manager/watchdog.links <<'X'\n%s\nX" % "\n".join(LINK.values())); time.sleep(1)
    wait(lambda: sh("%s apply-link %s >/dev/null 2>&1; echo $?" % (WD, HASH["A"])) == "0", 40); sh(WD + " quality-clear"); warm(flow)
    wait(lambda: status().get("QUALITY_HOLD_LEFT") == "0", 90)


def told(reason):
    """The last line of the journal; it comes after the change is confirmed, so after the traffic."""
    return wait(lambda: reasons()[-1:] == [reason], 10, 0.5)


def option(**values):
    sh("; ".join("uci set tproxy-manager.main.watchdog_%s='%s'" % kv for kv in values.items()) + "; uci commit tproxy-manager"); loop(True)


def rules(flow):
    print("== NO HISTORY =="); loop(True); sh(WD + " quality-clear"); t0 = now(); exits("stop", "A"); t = flow.first("B", t0, 60)
    check("R02", "nothing is known: the next one in the list has the traffic", t and "C" not in flow.seen(t0), (flow.seen(t0), journal()[-3:]))
    clean("R02", "nothing went direct", flow, t0, None, "AB")

    print("== ONE SLOW ANSWER, TWO SLOW ANSWERS =="); fresh(flow); count = len(journal()); t0 = now(); exits("plan", "A", *"60 1000 60 60 1000 1000 60".split()); time.sleep(11 * INTERVAL)
    slow = [r[3] for r in asked(t0, "A") if r[2] == 1].count("1000"); check("R05", "three slow answers, never three in a row: nothing is changed", slow == 3 and moves(flow, t0, "A") == [], (slow, moves(flow, t0, "A"), journal()[count:]))
    check("R05", "and the series is over", status().get("QUALITY_REASON") in ("STEADY", "NO_BETTER_BACKUP") and sh(WD + " quality-explain | sed -n 's/^SLOW_CHECKS=//p'") == "0", status().get("QUALITY_REASON"))

    print("== BETTER, BUT NOT BY ENOUGH =="); fresh(flow, C="20"); t0 = now(); exits("plan", "A", "450"); got = wait(lambda: status().get("QUALITY_REASON") == "NO_BETTER_BACKUP", 60); time.sleep(4 * INTERVAL)
    better = dict(l.split("=", 1) for l in sh(WD + " quality-explain").splitlines() if "=" in l); why = {k: better.get(k) for k in ("SCORE", "BEST_SCORE", "MARGIN")}; note("points", why)
    check("R07", "the reserve is better by less than the margin of 12: nothing is changed", got and moves(flow, t0, "A") == [] and 5 <= float(why["BEST_SCORE"] or 0) - float(why["SCORE"] or 0) < 12, (why, journal()[-3:]))
    t0 = now(); option(quality_margin=5); t = flow.first("C", t0, 60); check("R07", "with a margin of 5 it has the traffic, and not for a severe slowdown", t and told("FAILOVER"), journal()[-3:]); option(quality_margin=12)
    clean("R07", "nothing went direct or through B", flow, t0, None, "AC")

    print("== EIGHT ANSWERS OF TEN =="); fresh(flow); t0 = now(); exits("plan", "A", *"60 60 60 drop 60 drop 60".split()); t = flow.first("C", t0, 80)
    drops = [r[3] for r in asked(t0, "A") if r[2] == 1].count("drop"); check("R08", "two single failures of the last ten checks: it is left without the threshold", t and drops == 2 and told("FAILOVER"), (drops, journal()[-4:]))
    s = clean("R08", "nothing went direct or through B", flow, t0, None, "AC"); check("R08", "and no new connection was refused", s.get("blocked", 0) == 0, s)

    print("== THE SETTINGS OF THE VERSION BEFORE =="); exits("plan", "A", "60"); option(selection_mode="fastest", quality_proactive=0); via = exit_now(flow); t0 = now(); time.sleep(10 * INTERVAL); rows = asked(t0)
    own = [r for r in rows if len(via) == 1 and r in asked(t0, via[0])]
    check("R01", "only the scheduled checks of the working proxy, one a time", len(rows) == len(own) and 18 <= len(rows) <= 22, (len(rows), len(own))); check("R01", "and no history", sh("ls -d /var/run/tproxy-manager.quality 2>/dev/null") == "" and status().get("QUALITY_STATE") == "off")


def limits(flow):
    print("== THE BEST RESERVE LEFT THE LIST =="); fresh(flow); sh("sed -i '/%20C$/d' /etc/tproxy-manager/watchdog.links"); t0 = now(); exits("plan", "A", "1000"); t = flow.first("B", t0, 80)
    check("R10", "the next one is taken", t and moves(flow, t0, "A") == ["B"], (moves(flow, t0, "A"), journal()[-3:])); clean("R10", "nothing went direct or through C", flow, t0, None, "AB")

    print("== A CHANGE BY HAND DURING THE PAUSE =="); sh("cat > /etc/tproxy-manager/watchdog.links <<'X'\n%s\nX\nuci set tproxy-manager.main.watchdog_quality_preferred=%s; uci commit tproxy-manager" % ("\n".join(LINK.values()), HASH["A"]))
    left = wait(lambda: int(status().get("QUALITY_HOLD_LEFT") or 0), 10, 0.5); time.sleep(6)
    left = left and int(status().get("QUALITY_HOLD_LEFT") or 0); t0 = now(); done = wait(lambda: sh("%s apply-link %s >/dev/null 2>&1; echo $?" % (WD, HASH["C"])) == "0", 20); s = status()
    check("R12", "it is made", done and flow.first("C", t0, 10), left); check("R12", "and the pause begins anew", 0 < left < int(s.get("QUALITY_HOLD_LEFT") or 0) and int(s["QUALITY_HOLD_LEFT"]) >= 50, (left, s.get("QUALITY_HOLD_LEFT")))
    check("R12", "the preferred server is still the same", sh("uci get tproxy-manager.main.watchdog_quality_preferred") == HASH["A"] and s.get("PREFERRED_AVAILABLE") == "1", s.get("PREFERRED_AVAILABLE")); sh("uci delete tproxy-manager.main.watchdog_quality_preferred; uci commit tproxy-manager")

    print("== HALF OF THE ADDRESSES =="); fresh(flow, C="20/drop"); t0 = now(); exits("stop", "A"); t = flow.first("B", t0, 60)
    check("R11", "a full answer goes before a faster half", t and moves(flow, t0, "A") == ["B"], (moves(flow, t0, "A"), journal()[-3:]))
    t0 = now(); exits("stop", "B"); t = flow.first("C", t0, 60); check("R11", "and the half is better than nothing", t, (moves(flow, t0, "B"), status().get("LAST_STATUS"))); clean("R11", "nothing went direct", flow, t0, None, "BC")

    print("== THE CHECK OF THE RESERVE PASSES, THE TRAFFIC DOES NOT =="); fresh(flow); before = pid(); t0 = now(); exits("plan", "A", "1000"); exits("plan", "C", "100", "drop")
    got = wait(lambda: "SWITCH_REVERTED" in reasons()[-4:], 80); check("R16", "the change is taken back", got and exit_now(flow) == ["A"] and agree(flow)[0], (journal()[-4:], agree(flow)))
    check("R16", "without a restart, and nobody calls it a change", pid() == before and status().get("LAST_STATUS") == "OK", (before, pid(), status().get("LAST_STATUS"))); s = clean("R16", "nothing went direct or through B", flow, t0, None, "AC"); check("R16", "no new connection was refused", s.get("blocked", 0) == 0, s)

    print("== THE SETTINGS CHANGE WHILE THE RESERVE IS BEING CHECKED =="); log = "/tmp/tproxy-manager-watchdog.log"
    for what, values in (("a longer pause", "quality_hold=3600"), ("another file of the profile", None)):
        fresh(flow); key = "watchdog_outbound_file" if o.engine == "xray" else o.engine + "_profile_managed_file"; was = sh("uci -q get tproxy-manager.main." + key)
        change = "uci set tproxy-manager.main." + ("watchdog_" + values if values else key + "=/etc/other.json"); before, t0 = pid(), now()
        hook = subprocess.Popen(SSH + ["n=$(grep -c 'смена сервера' %s); while [ $(grep -c 'смена сервера' %s) = $n ]; do sleep 0.1; done; %s; uci commit tproxy-manager" % (log, log, change)]); exits("plan", "A", "1000")
        got = wait(lambda: "SWITCH_CANCELLED" in reasons()[-4:], 80); hook.kill(); time.sleep(2 * INTERVAL)
        check("R15", what + ": the change is called off", got and moves(flow, t0, "A") == [] and pid() == before, (journal()[-4:], moves(flow, t0, "A"))); clean("R15", "the traffic stayed with A", flow, t0, None, "A")
        sh("uci set tproxy-manager.main.watchdog_quality_hold=60; %s; uci commit tproxy-manager" % ("uci set tproxy-manager.main.%s='%s'" % (key, was) if was else "uci -q delete tproxy-manager.main." + key)); loop(True)

    print("== THE CHANGE IS MADE BUT NOT CONFIRMED =="); fresh(flow); q = "/usr/libexec/tproxy-manager/watchdog-quality"; before = pid(); t0 = now()
    sh("mv %s /tmp/quality; cat > %s <<'X'\n#!/bin/sh\n[ \"$1 $#\" != 'verify 2' ] || exit 1\nexec /tmp/quality \"$@\"\nX\nchmod +x %s" % (q, q, q)); exits("plan", "A", "1000")
    got = wait(lambda: "SWITCH_UNCONFIRMED" in reasons()[-4:], 80); sh("mv /tmp/quality " + q)
    check("R16", "the traffic is with the old server again", got and exit_now(flow) == ["A"] and agree(flow)[0], (journal()[-4:], agree(flow))); check("R16", "without a restart, and no copies are left", pid() == before and sh("ls /etc/xray /etc/mihomo /etc/sing-box /etc/sing-box/tproxy-manager.d 2>/dev/null | grep '\\.hot\\.'") == "", (before, pid()))
    s = clean("R16", "nothing went direct or through B", flow, t0, None, "AC"); check("R16", "it had been changed", s.get("C", 0) > 0, s)

    print("== ONLY WITH A RESTART =="); option(hot_switch=0); fresh(flow); before = pid(); t0 = now(); exits("plan", "A", "1000"); got = wait(lambda: "SWITCH_NEEDS_RESTART" in reasons()[-4:], 80); time.sleep(2 * INTERVAL)
    check("R16", "a working server is not left for that", got and moves(flow, t0, "A") == [] and pid() == before, (journal()[-4:], moves(flow, t0, "A"))); t0 = now(); exits("stop", "A"); t = flow.first("C", t0, 60); check("R18", "a dead one is, with a restart", t and pid() != before, (before, pid()))
    clean("R18", "nothing went direct", flow, t0, None, "AC"); option(hot_switch=1)

    print("== EVERYTHING AT ONCE =="); fresh(flow); t0 = now(); exits("plan", "A", "1000")
    busy = [subprocess.Popen(SSH + ["i=0; while [ $i -lt %d ]; do %s >/dev/null 2>&1; i=$((i + 1)); %s; done" % job], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for job in ((12, WD + " check-all", "sleep 1"), (25, "%s test-link %s" % (WD, HASH["B"]), "sleep 1"),
            (8, "%s apply-link %s" % (WD, HASH["B"]), "sleep 3; %s apply-link %s >/dev/null 2>&1; sleep 2" % (WD, HASH["C"])), (40, WD + " quality-explain", WD + " status >/dev/null; sleep 1"), (15, "lua /usr/bin/tproxy-manager-subscriptions.lua sync-links", "sleep 2"))]
    ended = wait(lambda: all(b.poll() is not None for b in busy), 150); check("R15", "checks, changes by hand, the page and the subscriptions at the same time come to their end", ended, [b.poll() for b in busy]); [b.kill() for b in busy if b.poll() is None]
    exits("plan", "A", "60"); time.sleep(2 * INTERVAL); check("R15", "no lock is left", wait(lambda: sh(LOCKS) == "", 20, 0.5), sh(LOCKS)); got = agree(flow); check("R15", "the file and the traffic agree", got[0], got)
    clean("R15", "nothing went direct", flow, t0, None, "ABC"); left = sh("grep -oE '%20[ABC]$' /etc/tproxy-manager/watchdog.links").split(); check("R15", "the list is as before", ["%20A", "%20B", "%20C"], left)


LIVE = {"xray": "/etc/xray/04_outbounds.json", "mihomo": "/etc/mihomo/tproxy-manager-proxies.yaml", "singbox": "/etc/sing-box/tproxy-manager.d/04-outbounds-managed.json"}


def halfway(flow):
    """The engine has taken the new server, and then its file cannot be written."""
    live, switch, state = LIVE[o.engine], "/usr/libexec/tproxy-manager/hot-switch", lambda: status().get("LAST_STATUS")
    applied = lambda: sh("sed -n 's/^LAST_APPLIED_HASH=//p' /tmp/tproxy-manager-watchdog.state") == HASH["A"]
    left = lambda: sh("ls -d %s.hot* /tmp/tproxy-manager-hot.* 2>/dev/null" % live)
    sh("cat > /tmp/fault.lua <<'X'\n%s\nX" % open(HERE + "/../../tests/lib/hot-switch-fault.lua").read())

    print("== THE FILE CANNOT BE REPLACED =="); fresh(flow); before, was, t0 = pid(), sh("md5sum < " + live), now()
    # A mount point: files are created next to it, and a rename over it is refused.
    check("R16", "the file is a mount point", sh("mount --bind %s %s && echo ok" % (live, live)) == "ok"); exits("plan", "A", "1000")
    want = "SWITCH_NEEDS_RESTART" if o.engine == "mihomo" else "SWITCH_REVERTED"  # Mihomo is asked after the file
    got = wait(lambda: want in reasons()[-4:], 80); time.sleep(3)
    check("R16", "the traffic, the file and the state have the old server", got and exit_now(flow) == ["A"] and agree(flow)[0] and applied() and sh("md5sum < " + live) == was, (journal()[-4:], agree(flow), applied()))
    check("R16", "without a restart, the server is not called dead, nothing is left", pid() == before and state() == "OK" and left() == "", (before, pid(), state(), left()))
    s = clean("R16", "nothing went direct or through B", flow, t0, None, "AC"); log = sh("grep 'смена без' /tmp/tproxy-manager-watchdog.log | tail -n 1"); note("the log", log)
    # A few milliseconds: the traffic does not always notice.
    check("R16", "the engine was not asked" if o.engine == "mihomo" else "the engine had the new server and was given the old one", ("возвращён прежний сервер" in log) == (o.engine != "mihomo") and (o.engine != "mihomo" or s.get("C", 0) == 0), (log, s))
    sh("umount " + live); exits("plan", "A", "60"); t0 = now()
    check("R16", "the file can be written again: the next change works without a restart", sh("%s apply-link %s >/dev/null 2>&1; echo $?" % (WD, HASH["C"])) == "0" and flow.first("C", t0, 10) and pid() == before, (pid(), journal()[-3:]))

    for fault, restart, title in (("write", False, "THE CHANGE FAILS HALFWAY"), ("both", True, "AND THE API DOES NOT TAKE IT BACK")):
        print("== %s ==" % title); fresh(flow); before, was, t0 = pid(), sh("md5sum < " + live), now()
        sh("mv %s /tmp/hot-switch; cat > %s <<'X'\n#!/bin/sh\nexport LUA_INIT=@/tmp/fault.lua TPM_FAULT=%s TPM_FAULT_LIVE=%s\nexec /tmp/hot-switch \"$@\"\nX\nchmod +x %s" % (switch, switch, fault, live, switch)); exits("plan", "A", "1000")
        got = wait(lambda: "SWITCH_REVERTED" in reasons()[-4:], 80); time.sleep(3); sh("mv /tmp/hot-switch " + switch)
        check("R16", "the traffic, the file and the state have the old server", got and exit_now(flow) == ["A"] and agree(flow)[0] and applied() and sh("md5sum < " + live) == was, (journal()[-4:], agree(flow), applied()))
        check("R16", ("with" if restart else "without") + " a restart, nothing is left", (pid() != before) == restart and state() == "OK" and left() == "", (before, pid(), state(), left())); clean("R16", "nothing went direct or through B", flow, t0, None, "AC")
        exits("plan", "A", "60")
    if o.engine != "xray": return

    # Xray has no call that replaces a server. From before the removal until after the adding
    # /tmp takes no new file, for real: its limit of files is what it holds. The adding is let
    # through, or Xray once gets a call that it refuses instead, about an inbound that is not
    # there. A refused outbound would not do: in 26.11.9 it can become the default one.
    sh("""cat > /usr/sbin/xray <<'X'
#!/bin/sh
room() { mount -o "remount,nr_inodes=$1" /tmp; }
case "$1 $2" in
  "api rmo") [ -e /root/all ] || lua -e 'print(require("nixio.fs").statvfs("/tmp").files)' > /root/all
    room "$(lua -e 'local s = require("nixio.fs").statvfs("/tmp"); print(s.files - s.ffree)')"; ( : > /tmp/one-more ) 2>/dev/null || echo full >> /root/full
    /usr/bin/xray "$@"; rc=$?; sleep 1; room "$(cat /root/all)"; exit $rc ;;
  "api ado") if [ -e /root/noadd ]; then rm /root/noadd; exec /usr/bin/xray api rmi "$3" nobody; fi ;;
esac
exec /usr/bin/xray "$@"
X
""")
    for noadd, title in ((False, "NO NEW FILE IN /tmp AFTER THE REMOVAL"), (True, "NOR THEN, AND THE NEW SERVER IS NOT ADDED")):
        print("== %s ==" % title); fresh(flow); sh("rm -f /root/full; %s /root/noadd; chmod +x /usr/sbin/xray" % ("touch" if noadd else "rm -f")); before, t0 = pid(), now(); exits("plan", "A", "1000")
        got = wait(lambda: ("SWITCH_REVERTED" if noadd else "SEVERE_LATENCY") in reasons()[-4:], 80); time.sleep(3); full, via = sh("wc -l < /root/full"), "A" if noadd else "C"; sh("chmod -x /usr/sbin/xray; mount -o remount,nr_inodes=$(cat /root/all) /tmp")
        check("R16", "/tmp had no room for a file", full == ("2" if noadd else "1"), full)
        check("R16", "the traffic and the file have the " + ("old" if noadd else "new") + " server", got and exit_now(flow) == [via] and agree(flow)[0], (journal()[-4:], agree(flow)))
        check("R16", "without a restart, nothing is left", pid() == before and left() == "", (before, pid(), left())); clean("R16", "nothing went direct or through B", flow, t0, None, "AC"); exits("plan", "A", "60")
    sh("rm -f /usr/sbin/xray /root/full /root/all")


def flap(flow):
    warm(flow); t0 = now(); count = len(journal())
    for i in range(30):
        exits("plan", "AC"[i % 2], "1000"); exits("plan", "CA"[i % 2], "60"); scan(1); time.sleep(3 * INTERVAL)
    t1 = now(); via, moves = "A", []
    for t, kind, x in list(flow.rows):
        if t0 <= t <= t1 and kind == "tcp" and x in "ABC" and x != via: via = x; moves.append((round(t - t0, 1), x))
    gaps = [round(b[0] - a[0], 1) for a, b in zip(moves, moves[1:])]; note("changes in %d s, thirty changes of the best server, a pause of %d" % (t1 - t0, HOLD), moves)
    check("R07", "never two changes within the pause", all(g >= HOLD - 2 for g in gaps) and 1 <= len(moves) <= (t1 - t0) / HOLD + 1, (moves, gaps))
    got = {x for x, _ in journal()[count:]} - {"STEADY", "HOLD", "NO_BETTER_BACKUP", "COLD_START", "STALE", "DEGRADED", "COMMON_DEGRADATION"}
    check("R07", "each of them has a reason of its own", got <= {"FAILOVER", "SEVERE_LATENCY", "CANDIDATE_FAILED", "SWITCH_CANCELLED"} and got, got)
    s = clean("R07", "nothing went direct", flow, t0, t1, "ABC"); check("R07", "no new connection was refused", s.get("blocked", 0) == 0, (s, flow.refused(t0, t1)))
    for x, ms in (("A", "60"), ("B", "160"), ("C", "100")): exits("plan", x, ms)
    for n in ("once", "and once more, inside the pause"):
        via = exit_now(flow)[0]; t0 = now(); exits("stop", via); t = wait(lambda: next((r[0] for r in list(flow.rows) if r[0] > t0 and r[2] in "ABC" and r[2] != via), None), 60, 0.2)
        check("R07", "the working server dies %s: it is left at the threshold" % n, t and t - t0 < INTERVAL * THRESHOLD + 18, t and round(t - t0, 1)); note("s from the death to the first connection", t and round(t - t0, 1)); exits("start", via); time.sleep(6)


def swap(flow):
    """What a change without a restart costs the new connections."""
    lost, n, before = [], 0, pid(); time.sleep(5); t0 = now()
    while n < 100:
        rc = sh("%s apply-link %s >/dev/null 2>&1; echo $?" % (WD, HASH["CA"[n % 2]])); n += 1
        if rc != "0": note("the change by hand was refused", rc)
        time.sleep(0.5)
    t1 = now(); s = clean("R18", "a hundred changes by hand: nothing went direct or through B", flow, t0, t1, "AC"); lost = flow.refused(t0, t1)
    check("R18", "without one restart", pid() == before, (before, pid())); note("changes seen in the traffic", len(moves(flow, t0, None, t1)))
    note("new connections, all and failed", (sum(t0 <= r[0] <= t1 for r in list(flow.rows)), len(lost))); note("the failed ones: s, kind, s after a change, s before the next", lost[:40]); note("traffic", s)


def race(flow):
    """The clock runs from the death of the exit to the first connection through another one."""
    many = "\n".join("ss://YWVzLTI1Ni1nY206c3RhbmQtcGFzc3dvcmQ=@203.0.113.51:8443#Many%%20%d" % i for i in range(300))
    subprocess.run(SSH + ["cat >> /etc/tproxy-manager/watchdog.links"], input=many + "\n", text=True, check=True, timeout=60)
    loop(True); scan(1); took, during = [], 0
    for i in range(10):
        exits("start", "A"); wait(lambda: sh("%s apply-link %s >/dev/null 2>&1; echo $?" % (WD, HASH["A"])) == "0" and exit_now(flow) == ["A"], 60, 1); time.sleep(i % 4)
        running = subprocess.Popen(SSH + ["(while :; do %s check-all; sleep 1; done) >/dev/null 2>&1 & sleep 40; kill $!; %s status >/dev/null" % (WD, WD)]); time.sleep(2); t0 = now(); exits("stop", "A")
        t = wait(lambda: next((r[0] for r in list(flow.rows) if r[0] > t0 and r[2] in ("B", "C")), None), 90, 0.1); during += running.poll() is None
        took.append(t and round((t - t0) * 1000)); running.wait(); wait(lambda: sh("ls -d /tmp/tproxy-manager-watchdog-scan.lock 2>/dev/null") == "", 60)
        clean("R17", "round %d: nothing went direct" % (i + 1), flow, t0, None, "ABC")
    check("R17", "every time another server took over, while the check of all links was running", all(took) and during == 10, (took, during)); note("ms from the death to the first connection, mode %s" % o.mode, took)
    note("ms of one check of a link by itself", [int(x) for x in sh("for i in 1 2 3 4 5 6 7 8 9 10; do a=$(cut -d' ' -f1 /proc/uptime | tr -d .); %s test-link %s >/dev/null 2>&1; b=$(cut -d' ' -f1 /proc/uptime | tr -d .); echo $(((b - a) * 10)); done" % (WD, HASH["C"])).split()])


def install(path, *flags):
    """The code of the package manager; its words are in /tmp/up.log."""
    name = "/tmp/" + os.path.basename(path)
    subprocess.run([HERE + "/stand.sh", "put", o.name, path, name], check=True, capture_output=True, timeout=60)
    return sh(("opkg install %s %s" % (" ".join(flags), name) if name.endswith("ipk") else "apk add --allow-untrusted --no-network " + name) + " >/tmp/up.log 2>&1; echo $?", 300)


def package(flow):
    """Starts with the previous version in the guest: update, backup, way back, update, removal."""
    files = "cd /etc; md5sum xray/*.json mihomo/*.yaml mihomo/tproxy-manager.d/* sing-box/*.json sing-box/tproxy-manager.d/* tproxy-manager/watchdog* tproxy-manager/tproxy-manager.* 2>/dev/null"
    options = lambda: dict(l.split("=", 1) for l in sh("uci show tproxy-manager").splitlines() if "=" in l)
    changed = lambda a, b: {k: (a.get(k), b.get(k)) for k in set(a) | set(b) if a.get(k) != b.get(k)}
    version = lambda: sh("cat /usr/lib/opkg/info/tproxy-manager.control /lib/apk/db/installed 2>/dev/null | grep -A3 -E '^(Package: |P:)tproxy-manager$' | grep -E '^(Version|V):' | sed 's/.*://; s/ //g'")
    store = "ls -d /var/run/tproxy-manager.quality 2>/dev/null"

    print("== UPDATE =="); loop(True); time.sleep(3 * INTERVAL); old, before, kept = version(), options(), sh(files); t0 = now()
    sh("(cd /; %s check-all >/dev/null 2>&1 </dev/null &)" % WD); time.sleep(0.5)
    check("UI05", "the update during a check of all links", install(o.new) == "0", sh("tail -5 /tmp/up.log")); time.sleep(3 * INTERVAL)
    after = options(); new = version(); check("UI05", "the version is another one", new and new != old, (old, new))
    diff = changed(before, after); added = {k.split("watchdog_")[-1]: v[1] for k, v in diff.items() if v[0] is None}
    check("UI05", "no setting is changed, the new ones have their defaults", len(diff) == len(added) and added == {"quality_window": "'30'", "quality_proactive": "'0'", "quality_margin": "'12'", "quality_hold": "'600'", "quality_adaptive": "'0'", "quality_failback": "'0'"}, diff)
    check("UI05", "the files of the user are as before", sh(files) == kept)
    check("UI05", "the old mode goes on, without a history", status().get("QUALITY_STATE") == "off" and sh(store) == "", status().get("QUALITY_STATE"))
    check("UI05", "the Watchdog runs", sh("pgrep -f '[t]proxy-manager-watchdog.sh' | wc -l") != "0"); clean("UI05", "the traffic stayed with A", flow, t0, None, "A")

    print("== BACKUP =="); sh("uci set tproxy-manager.main.watchdog_selection_mode=stable; uci set tproxy-manager.main.watchdog_quality_window=40; uci set tproxy-manager.main.watchdog_quality_preferred=%s; uci set tproxy-manager.main.watchdog_quality_failback=1; uci commit tproxy-manager" % HASH["A"])
    warm(flow, 3); mine, kept, server = options(), sh(files), sh(WD + " status | grep '^ACTIVE'"); t0 = now()
    path = sh("lua -e 'print(require(\"tproxy_manager.backup\").export())'").splitlines()[-1].split("\t")[0]; sh("cp %s /tmp/mine.tar.gz; mkdir /tmp/look; tar xzf /tmp/mine.tar.gz -C /tmp/look" % path)
    names = sh("cd /tmp/look; find . -type f"); check("UI05", "the archive has the new settings", sh("grep -rl watchdog_quality_window /tmp/look") != "", names)
    check("UI05", "and neither the history nor temporary files", not re.search(r"quality|\.lock|\.tmp|/tmp/|/var/", names) and sh("grep -rlE 'tpmq1|OBSERVATION' /tmp/look") == "", names)
    sh("uci set tproxy-manager.main.watchdog_selection_mode=random; uci delete tproxy-manager.main.watchdog_quality_preferred; uci set tproxy-manager.main.watchdog_quality_window=10; uci set tproxy-manager.main.watchdog_quality_failback=0; uci commit tproxy-manager"); loop(True); time.sleep(INTERVAL)
    got = sh("""lua -e 'local b = require("tproxy_manager.backup"); local token, e = b.extract_pending("/tmp/mine.tar.gz"); print(token and b.apply(token), e)'""", 200); time.sleep(3 * INTERVAL)
    check("UI05", "the restore", got.startswith("true"), got); check("UI05", "brings the settings of the mode back", changed(mine, options()) == {}, changed(mine, options()))
    check("UI05", "and the files", sh(files) == kept); check("UI05", "the mode works again", wait(lambda: status().get("QUALITY_STATE") in ("few", "ok"), 60), status().get("QUALITY_STATE"))
    check("UI05", "the same server", sh(WD + " status | grep '^ACTIVE'") == server, server); clean("UI05", "nothing went past the proxy", flow, t0, None, "A")

    print("== THE PREVIOUS VERSION AGAIN, AND ONE MORE UPDATE =="); mine = options(); t0 = now()
    check("UI05", "the way back", install(o.old, "--force-downgrade") == "0" and version() == old, (version(), sh("tail -5 /tmp/up.log"))); time.sleep(3 * INTERVAL)
    check("UI05", "it keeps the settings it does not know", changed(mine, options()) == {}, changed(mine, options()))
    check("UI05", "and the server", exit_now(flow) == ["A"], exit_now(flow)); exits("stop", "A"); t = wait(lambda: any(r[0] > t0 and r[2] in "BC" for r in list(flow.rows)), 90)
    check("UI05", "with the mode it does not know it still leaves a dead server", t, sh("tail -5 /tmp/tproxy-manager-watchdog.log")); exits("start", "A"); sh("%s apply-link %s" % (WD, HASH["A"]))
    check("UI05", "the second update", install(o.new) == "0" and version() == new, (version(), sh("tail -5 /tmp/up.log"))); time.sleep(3 * INTERVAL)
    check("UI05", "the settings are the same", changed(mine, options()) == {}, changed(mine, options())); check("UI05", "the mode works at once", wait(lambda: status().get("QUALITY_STATE") in ("few", "ok"), 60), status().get("QUALITY_STATE"))
    clean("UI05", "nothing went direct all this time", flow, t0, None, "ABC")

    print("== REMOVAL =="); kept = sh(files)
    out = sh(("opkg remove tproxy-manager" if o.new.endswith("ipk") else "apk del tproxy-manager") + " >/tmp/rm.log 2>&1; echo $?", 300)
    check("UI05", "the package is removed", out == "0" and sh("ls /usr/bin/tproxy-manager-watchdog.sh 2>/dev/null") == "", sh("tail -5 /tmp/rm.log"))
    # procd gives the loop five seconds to finish, as it did in the previous version.
    left = store + "; pgrep -af '[t]proxy-manager' | grep -v 'ash -c'; ls /etc/rc.d | grep tproxy-manager"; wait(lambda: sh(left) == "", 12)
    check("UI05", "with the history, the processes and the autostart", sh(left) == "", sh(left))
    check("UI05", "the links and the files of the engine stay", "watchdog.links" in sh(files) and set(l for l in kept.splitlines() if "outbound" in l or "watchdog.links" in l) <= set(sh(files).splitlines()), changed(dict(l.split("  ")[::-1] for l in kept.splitlines()), dict(l.split("  ")[::-1] for l in sh(files).splitlines())))


GROUPS = {"package": (package, {"selection_mode": "ordered"}), "proof": (proof, {}), "failure": (failure, {}), "quality": (quality, {"quality_proactive": 1}),
          "return": (back, {"quality_failback": 1, "quality_adaptive": 1}), "quiet": (quiet, {"quality_proactive": 1}), "killed": (killed, {"quality_proactive": 1}), "full": (full, {"selection_mode": o.mode}), "flap": (flap, {"quality_proactive": 1}), "swap": (swap, {"selection_mode": o.mode}), "rules": (rules, {"quality_proactive": 1, "quality_hold": 60}), "limits": (limits, {"quality_proactive": 1, "quality_hold": 60}), "halfway": (halfway, {"quality_proactive": 1, "quality_hold": 60}), "race": (race, {"selection_mode": o.mode}), "trial": (trial, {"quality_proactive": 1}), "power": (power, {"quality_proactive": 1})}
run, settings = GROUPS[o.group]
if o.binary:
    subprocess.run([HERE + "/stand.sh", "put", o.name, o.binary, "/tmp/engine"], check=True, capture_output=True, timeout=120)
    sh("f=$(command -v %s); /etc/init.d/tproxy-manager-watchdog stop; /etc/init.d/xray stop; cat /tmp/engine > $f && rm /tmp/engine; sync" % {"singbox": "sing-box"}.get(o.engine, o.engine))
print("== %s, %s, %s ==" % (sh(". /etc/openwrt_release; echo $DISTRIB_RELEASE"), o.engine, o.group), flush=True)
sh("cat > /tmp/activate.lua <<'X'\n%s\nX" % open(HERE + "/activate.lua").read())
setup(**settings)
flow = Flow()
try:
    run(flow)
except Exception as e:
    check("RUN", "the scenario came to its end", False, repr(e))
finally:
    flow.on = False
    if o.out:
        extra = {"history": sh("cat /var/run/tproxy-manager.quality/history").splitlines(), "state": sh("cat /var/run/tproxy-manager.quality/state; cat /proc/loadavg; grep MemAvailable /proc/meminfo").splitlines(), "journal": sh("cat /var/run/tproxy-manager.quality/journal 2>/dev/null").splitlines(), "log": sh("grep -vE 'проверка: proxy|команда запуска|^(removing|adding):|^.}$|^$|is deprecated' /tmp/tproxy-manager-watchdog.log | tail -n 300").splitlines(),
                 "system": sh("logread | grep -iE 'oom|killed|crash|procd|sing-box|xray|mihomo|panic' | tail -n 60").splitlines(), "asked": [r for r in asked(0) if r[0] > now() - 300][-400:], "timeline": timeline(flow), "events": events, "clock": [now(), float(sh("cut -d' ' -f1 /proc/uptime") or 0)], "lost_datagrams": len(flow.lost), "datagrams": flow.sent}
        json.dump({"engine": o.engine, "group": o.group, "results": results, **extra}, open(o.out, "w"), ensure_ascii=False, indent=1)
failed = [r for r in results if r.get("ok") is False]
print("\n%d passed, %d failed" % (sum(r.get("ok") is True for r in results), len(failed)))
sys.exit(1 if failed else 0)
