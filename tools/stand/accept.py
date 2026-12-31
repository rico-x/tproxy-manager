#!/usr/bin/env python3
"""Acceptance of the trial apply on a full guest. Runs on the host inside the LAN client's
network: stand.sh inlan <name> python3 accept.py <name> <group> [out.json]

  core    scenarios 1-7: every OpenWrt version with every engine
  faults  scenarios 9-14 and 16: every OpenWrt version
  package upgrade from the previous version (start it on an image of that version), the
          way back by hand and removal of the package, both during a trial
  record  the record of a trial, or the settings, cannot be written: the way back works
  foreign tables, rules and routes of someone else under the names TPROXY is told to use
  foreign-back, foreign-late   their route comes into our previous table during a trial, which
          is then undone by hand or by the timeout
  foreign-owners   rules and routes of someone else that look like ours, a lost record
  foreign-faults   a crash, many trials, a race, a conflict on the way back
  foreign-package  the same through an update and a removal; start it on an image of 26.12.27
          with the package in STAND_PKG and the next one in STAND_PKG2
  udp     a port of the new rules where the engine does not take TCP or UDP

While a scenario runs, the client keeps opening connections and holds a long one, so a
gap in interception or a leak past the proxy is counted. "console" below is ssh.
"""
import collections, html.parser, http.client, json, os, re, socket, subprocess, sys, threading, time, urllib.parse

from accept_flow import Flow

HOST, NAME, GROUP = "192.168.1.1", sys.argv[1], sys.argv[2]
STAND = os.path.join(os.path.dirname(os.path.abspath(__file__)), "stand.sh")
SSH = ["ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=3", "root@" + HOST]
PAGE, TRIAL = "/cgi-bin/luci/admin/network/tproxy_manager", "/cgi-bin/luci/admin/network/tproxy_manager_trial"
CLI, TXN, RAM = "/usr/libexec/tproxy-manager/safe-apply", "/etc/tproxy-manager/.safe-apply/txn", "/var/run/tproxy-manager.safe-apply"
PKG = os.environ.get("STAND_PKG", "")
results = []


def check(n, name, ok, got=""):
    results.append({"scenario": n, "check": name, "ok": bool(ok), "got": "" if ok else str(got)[:300]})
    print(f"  [{n}] {name:<74} {'PASS' if ok else 'FAIL'}" + ("" if ok else f"  <- {str(got)[:300]}"), flush=True)


def sh(cmd, timeout=120):
    return subprocess.run(SSH + [cmd], capture_output=True, text=True, timeout=timeout).stdout.strip()


class Form(html.parser.HTMLParser):
    def __init__(self, text):
        super().__init__(); self.f, self.area, self.sel = {}, None, None; self.feed(text)

    def handle_starttag(self, tag, attrs):
        a = dict(attrs); n = a.get("name")
        if tag == "input" and n and (a.get("type") not in ("checkbox", "radio", "submit", "button") or a.get("type") == "checkbox" and "checked" in a):
            self.f[n] = a.get("value") or ""
        elif tag == "textarea" and n: self.area = n; self.f[n] = ""
        elif tag == "select": self.sel = n
        elif tag == "option" and self.sel and ("selected" in a or self.sel not in self.f): self.f[self.sel] = a.get("value") or ""

    def handle_endtag(self, tag):
        if tag == "textarea": self.area = None
        if tag == "select": self.sel = None

    def handle_data(self, d):
        if self.area: self.f[self.area] += d


class Luci:
    def __init__(self): self.cookie = ""; self.login()

    def req(self, method, path, body=None, cookie=True):
        c = http.client.HTTPConnection(HOST, timeout=60)
        h = {"Cookie": self.cookie} if cookie else {}
        if body is not None: h["Content-Type"] = "application/x-www-form-urlencoded"; body = urllib.parse.urlencode(body)
        c.request(method, path, body, h); r = c.getresponse(); data = r.read().decode("utf-8", "replace")
        return r, data

    def login(self):
        r, _ = self.req("POST", "/cgi-bin/luci/", {"luci_username": "root", "luci_password": ""}, False)
        self.cookie = "; ".join(v.split(";")[0] for k, v in r.getheaders() if k.lower() == "set-cookie")

    def form(self, query=""):
        text = self.req("GET", PAGE + "?tab=tproxy" + query)[1]
        f = Form(text).f; self.token = f.get("token", "")
        return f, text

    def submit(self, button, changes=None, drop=(), query=""):
        """What a browser sends for the page with these fields changed."""
        f, _ = self.form(query)
        for k in drop: f.pop(k, None)
        f.update(changes or {}); f[button] = "1"
        r, text = self.req("POST", PAGE + "?tab=tproxy", f)
        if r.status in (301, 302, 303): text = self.req("GET", r.getheader("Location"))[1]
        return text

    def state(self): return json.loads(self.req("GET", TRIAL)[1])

    def act(self, action, ident, token=None):
        r, text = self.req("POST", TRIAL, {"ajax": "1", "_trial": f"{action}:{ident}", "token": self.token if token is None else token})
        return json.loads(text) if r.status == 200 else {"status": r.status}

    def prepare(self, changes=None, **kw):
        text = self.submit("_trial_prepare", changes, **kw)
        m = re.search(r"value='start:(\w+)'", text)
        return (m.group(1), text) if m else (None, errors(text))

    def trial(self, changes=None, **kw):
        ident, text = self.prepare(changes, **kw)
        if not ident: return None, text
        self.act("start", ident)
        return ident, self.wait("pending")

    def wait(self, *stages, seconds=60):
        till = time.time() + seconds; s = {}
        while time.time() < till:
            try:
                s = self.state()
                if s["stage"] in stages: return s
            except (OSError, ValueError): pass
            time.sleep(0.2)
        return s


def errors(text): return " ".join(re.findall(r"<div class='msg err'>(.*?)</div>", text, re.S))
def main(k): return sh(f"uci -q get tproxy-manager.main.{k}")
def net():
    """Rules and routes. The order of the tables says only which was created last."""
    tables = sh("nft -s list ruleset").split("\ntable ")
    return "\n".join(sorted(t.replace("table ", "", 1).strip() for t in tables)) .replace("inet ", "table inet ") + "\n" + sh("ip rule; ip -6 rule; ip route show table all | grep -E 'table [0-9]' | sort; ip -6 route show table all | grep -E 'table [0-9]' | sort")
def differs(was):
    a, b = collections.Counter(was.split("\n")), collections.Counter(net().split("\n"))
    return [f"+{l}" for l in (b - a).elements()][:9] + [f"-{l}" for l in (a - b).elements()][:9]
def disk(): return sh("cd /etc; ls -l config/tproxy-manager tproxy-manager/tproxy-manager.* | awk '{print $1,$5,$NF}'; md5sum config/tproxy-manager tproxy-manager/tproxy-manager.*")
def left_over(): return sh(f"ls -d {TXN} {RAM}/base {RAM}/candidate /etc/tproxy-manager/.safe-apply/new 2>/dev/null; pgrep -f '[s]afe-apply run'; ubus call service list '{{\"name\":\"tproxy-manager-safe-apply\"}}' | grep -o command; find /etc /tmp -name '*.tpm-new' -o -name '.tpm-run*' | head")
def stand(cmd): subprocess.run([STAND, cmd, NAME], check=True, capture_output=True, timeout=120)
def no_leak(w): return w["direct"] == 0 and w["blocked"] == 0
def cli_wait(stage, seconds=60):
    till = time.time() + seconds; got = ""
    while time.time() < till:
        got = sh(CLI + " status")
        if f"stage={stage}" in got: return got
        time.sleep(0.3)
    return got


def core(ui, flow):
    engine = main("proxy_engine"); info = {"engine": engine}
    t0 = time.time(); time.sleep(6); info["quiet"] = flow.since(t0)
    check(0, "all traffic goes through the proxy to begin with", flow.since(time.time() - 1)["proxy"] > 5, flow.since(time.time() - 1))
    sh("nft add table inet foreign; nft add chain inet foreign c '{ type filter hook input priority 5; }'; ip rule add fwmark 0x99 table 300; ip route add 192.0.2.0/24 dev lo table 300")
    A_net, A_disk = net(), disk()

    # 5: a candidate that does not pass changes nothing at all
    t0 = time.time()
    bad = {"list": {"uniedit_text": "tcp:99999\n"}, "mark": {"tpx_fwmark_tcp": "0x3"}, "port": {"tpx_port": "61999"},
           "table of someone else": {"tpx_nft_table": "foreign"}, "routing table of someone else": {"tpx_rttab_tcp": "300"}}
    for what, fields in bad.items():
        ident, text = ui.prepare(fields)
        check(5, f"refused: wrong {what}", not ident and text, text)
    sh("uci set tproxy-manager.main.ifaces='br-lan nope0'; uci commit tproxy-manager")
    ident, text = ui.prepare({"tpx_nft_table": "tp_c"})
    check(5, "refused: an interface that is not there", not ident and "nope0" in text, text)
    sh("uci set tproxy-manager.main.ifaces='br-lan'; uci commit tproxy-manager")
    w = flow.since(t0); info["refused"] = w
    check(5, "no gap, no leak, same rules, same files", no_leak(w) and net() == A_net and disk() == A_disk, w)
    check(5, "nothing waits to be applied", sh("ls /var/run/tproxy-manager.state.pending 2>/dev/null") == "" and left_over() == "", left_over())

    # 1: save without applying
    text = ui.submit("_save_tproxy_main", {"tpx_nft_table": "tp_b"})
    check(1, "saved, the rules stay", main("nft_table") == "tp_b" and net() == A_net, errors(text))
    check(1, "the page says so, no timer runs", "class='msg trial'" in ui.form()[1] and left_over() == "", left_over())
    sh("ACTION=ifup INTERFACE=lan /sbin/hotplug-call iface; sleep 6")
    check(1, "an interface event does not apply it either", "tp_b" not in net())

    # 3: A in the rules, B on the disk, C on trial
    B_disk = disk(); t0 = time.time()
    ident, s = ui.trial({"tpx_nft_table": "tp_c", "tpx_fwmark_tcp": "0x10", "tpx_fwmark_udp": "0x20"})
    check(3, "C is on trial", s and s.get("stage") == "pending" and "table inet tp_c" in net(), s)
    time.sleep(1.5); w = flow.since(t0); info["apply"] = w
    check(3, "applied without a gap or a leak", no_leak(w), w)
    t0 = time.time(); ui.act("rollback", ident); ui.wait("idle"); info["rollback_s"] = round(time.time() - t0, 1)
    time.sleep(1); w = flow.since(t0); info["rollback"] = w
    check(3, "rolled back without a gap or a leak", no_leak(w), w)
    check(3, "disk is B to the byte, the rules are A", disk() == B_disk and net() == A_net, disk())
    check(3, "nothing is left", left_over() == "", left_over())

    # 1, continued: B, already saved, is not "nothing to do"
    ident, s = ui.trial()
    check(1, "the saved settings can be applied later", s and s.get("stage") == "pending" and "table inet tp_b" in net(), s)
    ui.act("rollback", ident); ui.wait("idle")
    ui.submit("_save_tproxy_main", {"tpx_nft_table": "tp_mgr"})
    check(1, "and back to A", net() == A_net and "class='msg trial'" not in ui.form()[1])

    # 6: everything at once
    ident, s = ui.trial({"tpx_nft_table": "tp_all", "tpx_fwmark_tcp": "0x10", "tpx_fwmark_udp": "0x20", "tpx_rttab_tcp": "210", "tpx_rttab_udp": "211",
                         "tpx_split": "1", "tpx_port_tcp": "61219", "tpx_port_udp": "61219", "tpx_port_mode": "only",
                         "tpx_ports_file": "/etc/tproxy-manager/new.ports", "uniedit_text": "tcp:80\nudp:7001\n"}, drop=("tpx_ipv6_enabled",))
    now = net()
    check(6, "all new objects are there", s and s.get("stage") == "pending" and all(x in now for x in ("table inet tp_all", "lookup 210", "lookup 211")), s)
    check(6, "none of the old ones", "tp_mgr" not in now and "lookup 100" not in now and "lookup 101" not in now)
    time.sleep(1); check(6, "the listed ports go through the proxy", no_leak(flow.since(time.time() - 1)), flow.since(time.time() - 1))
    check(6, "a port that is not listed goes directly", "direct" in sh_probe(8080), sh_probe(8080))
    ui.act("rollback", ident); ui.wait("idle")
    check(6, "the network and the files are as before", net() == A_net and main("ports_file") != "/etc/tproxy-manager/new.ports", main("ports_file"))
    check(6, "the list of the trial is gone, foreign rules are not", sh("ls /etc/tproxy-manager/new.ports 2>/dev/null") == "" and "table inet foreign" in net() and "lookup 300" in net())

    # 4: a valid candidate that sends the client past the proxy; LuCI is out of reach; real 90 s
    before = disk(); deadline_from = time.time()
    ident, s = ui.trial({"tpx_src_mode": "bypass", "list_file": "/etc/tproxy-manager/tproxy-manager.src4.bypass", "uniedit_text": "192.168.1.100\n"},
                        query="&tpx_src_mode=bypass&list_file=/etc/tproxy-manager/tproxy-manager.src4.bypass")
    up0 = float(sh("cat /proc/uptime").split()[0]); left = s.get("left", 0) if s else 0
    time.sleep(2); check(4, "the client really loses its route", flow.since(time.time() - 1)["proxy"] == 0 and s and s["stage"] == "pending", s)
    sh("nft add rule inet foreign c tcp dport '{ 80, 443 }' iifname br-lan drop")
    pend = float(sh(f"cat {RAM}/deadline")) - 90
    sh("cat > /tmp/watch.lua <<'W'\nlocal n=require'nixio'\nwhile true do local f=io.open('%s/stage'); local s=f and f:read('*l') or ''; if f then f:close() end\nif not s:match('^pending') then local u=io.open('/proc/uptime'):read('*n'); local o=io.open('/tmp/began','w'); o:write(u); o:close(); break end n.nanosleep(0,50000000) end\nW\nlua /tmp/watch.lua >/dev/null 2>&1 &" % TXN)
    cli_wait("idle", 110)
    began = sh("cat /tmp/began"); began = float(began) - pend if began else -1
    info["rollback_began_after_s"] = round(began, 1); info["restored_after_s"] = round(float(sh("cat /proc/uptime").split()[0]) - pend, 1)
    check(4, "rollback began between 90 and 95 s", 89.9 <= began <= 95, began)
    sh("nft flush chain inet foreign c")
    time.sleep(1.5); w = flow.since(time.time() - 1)
    check(4, "traffic, files and rules are back", w["direct"] == 0 and w["proxy"] > 5 and disk() == before and net() == A_net, w)
    check(4, "LuCI works and tells why", "msg err" in ui.state()["html"], ui.state())

    # 7: off stays off
    enabled = sh("/etc/init.d/tproxy-manager enabled; echo $?")
    sh("/etc/init.d/tproxy-manager stop"); off = net()
    ident, s = ui.trial({"tpx_nft_table": "tp_c"})
    check(7, "from off: on trial", s and s.get("stage") == "pending" and "tp_c" in net(), s)
    ui.act("rollback", ident); ui.wait("idle")
    check(7, "back to off, autostart as before", net() == off and sh("/etc/init.d/tproxy-manager enabled; echo $?") == enabled)
    sh("/etc/init.d/tproxy-manager start")
    service = {"xray": "xray", "mihomo": "tproxy-manager-mihomo", "singbox": "tproxy-manager-sing-box"}[engine]
    sh(f"/etc/init.d/{service} stop; sleep 2")
    ident, s = ui.trial({"tpx_nft_table": "tp_c"})
    check(7, "the engine is off: said, not started", s and s.get("stage") == "pending" and "not checked" in s["html"] and "running" not in sh(f"/etc/init.d/{service} status").replace("not running", ""), s)
    ui.act("rollback", ident); ui.wait("idle"); sh(f"/etc/init.d/{service} start; sleep 3")
    sh("ip link set eth1 down")
    ident, s = ui.trial({"tpx_nft_table": "tp_c"})
    check(7, "no WAN: the trial works", s and s.get("stage") == "pending", s)
    ui.act("rollback", ident); ui.wait("idle"); sh("ip link set eth1 up; sleep 1; ifup wan; sleep 3")
    check(7, "and is undone", main("nft_table") == "tp_mgr" and "table inet tp_mgr" in net())

    # 2: confirmed stays, past the old deadline and a reboot
    ident, s = ui.trial({"tpx_nft_table": "tp_keep"}); r = ui.act("confirm", ident)
    check(2, "confirmed", r.get("error") is None and r["stage"] in ("idle", "confirmed"), r)
    time.sleep(93)
    check(2, "no late rollback", main("nft_table") == "tp_keep" and "table inet tp_keep" in net() and left_over() == "", left_over())
    sh("sync; reboot"); time.sleep(5); stand("crash"); stand("boot"); time.sleep(12)
    w = flow.since(time.time() - 1)
    check(2, "stays after a reboot, autostart works", main("nft_table") == "tp_keep" and "table inet tp_keep" in net() and w["proxy"] > 5 and w["direct"] == 0, w)
    return info


def sh_probe(port):
    with socket.create_connection(("203.0.113.10", port), 3) as s:
        s.settimeout(3); s.sendall(b"GET / HTTP/1.1\r\nHost: direct.example\r\n\r\n"); d = b""
        while b"src=" not in d: d += s.recv(4096)
    return Flow.VIA.get(d.split(b"src=")[1].split()[0], "?")


# Wrappers of nft, ip and mv on the guest: fail or hang while /tmp/fault says so.
WRAP = r'''
for p in nft ip; do r=$(command -v $p); [ -e $r.real ] && continue; cp -a $(readlink -f $r) $r.real; rm $r
cat > $r <<W
#!/bin/sh
f=\$(cat /tmp/fault 2>/dev/null)
back="grep -qs rolling /etc/tproxy-manager/.safe-apply/txn/stage /var/run/tproxy-manager.safe-apply/decided"
case "$p \$*" in
  "nft -f"*|"nft --file"*) case "\$f" in nft) exit 1 ;; nfthang) sleep 40 ;; nftslow) sleep 4 ;; baseslow) grep -q "tp_mgr" "\$2" && [ -d /etc/tproxy-manager/.safe-apply/txn ] && sleep 6 ;; nftbase) grep -Eq "^(create )?table inet tp_mgr [{]" "\$2" && \$back && exit 1 ;; basehang) \$back && sleep 40 ;; esac ;;
  "ip "*"rule add"*) [ "\$f" != rule ] || exit 1 ;;
esac
exec $r.real "\$@"
W
chmod +x $r; done
cat > /usr/sbin/mv <<'W'
#!/bin/sh
case "$(cat /tmp/fault 2>/dev/null) $*" in state*tproxy-manager.state*) grep -q applying /etc/tproxy-manager/.safe-apply/txn/stage 2>/dev/null && exit 1 ;; esac
exec /bin/mv "$@"
W
chmod +x /usr/sbin/mv
# A power cut may follow.
sync
'''


def faults(ui, flow):
    info = {}; C = {"tpx_nft_table": "tp_c", "tpx_fwmark_tcp": "0x10", "tpx_fwmark_udp": "0x20"}
    A_net, A_disk = net(), disk()
    same = lambda: net() == A_net and disk() == A_disk

    # 16: twenty trials in a row
    count = "ps w | grep -v '\\]$' | wc -l; ls -A /tmp /etc/tproxy-manager /var/run /var/lock/tproxy-manager | wc -l; nft -s list ruleset | wc -l; ip rule | wc -l"
    ident, _ = ui.trial(C); ui.act("rollback", ident); ui.wait("idle"); time.sleep(1); base = sh(count).split()
    t0 = time.time(); times, marks = [], []
    for i in range(20):
        t = time.time(); ident, s = ui.trial(C); times.append(time.time() - t); u = time.time(); ui.act("rollback", ident); ui.wait("idle"); marks.append((t, u, time.time()))
    time.sleep(1); now = sh(count).split(); w = flow.since(t0); info["cycles"] = w; info["cycles"]["switches"] = 40
    for r in flow.rows:  # when, within its cycle, was the lost attempt made
        if r[2] == "blocked" and r[0] > t0: info["cycles"].setdefault("lost_at", []).append([(i, round(r[0] - 1.05 - a, 2), round(b - a, 2), round(c - a, 2)) for i, (a, b, c) in enumerate(marks) if a - .2 <= r[0] - 1.05 <= c + .2] or round(r[0] - 1.05 - t0, 2))
    info["apply_s_p50"] = round(sorted(times)[10], 2)
    check(16, "20 trials leave nothing behind", all(int(b) - int(a) <= 1 for a, b in zip(base, now)) and same() and left_over() == "", (base, now, left_over()))
    check(16, "and never stop traffic or let it past the proxy", w["direct"] == 0 and w["blocked"] == 0, w)

    if os.environ.get("ONLY") == "cycles": return info

    # 12: requests
    ident, _ = ui.prepare(C)
    r = [None, None]
    def go(i): r[i] = ui.act("start", ident)
    th = [threading.Thread(target=go, args=(i,)) for i in (0, 1)]; [t.start() for t in th]; [t.join() for t in th]
    check(12, "a double click starts one trial", ui.wait("pending")["stage"] == "pending" and sh("pgrep -f '[s]afe-apply run' | wc -l") == "1", r)
    check(12, "GET changes nothing", ui.req("GET", f"{TRIAL}?_trial=confirm:{ident}&token={ui.token}")[0].status == 200 and ui.state()["stage"] == "pending")
    check(12, "wrong token", ui.act("confirm", ident, "0" * 32).get("status") == 403)
    check(12, "no session", ui.req("POST", TRIAL, {"_trial": f"confirm:{ident}", "token": ui.token}, False)[0].status == 403 and ui.state()["stage"] == "pending")
    check(12, "another id", ui.act("confirm", "f" * 32).get("error") and ui.state()["stage"] == "pending")
    left = ui.state()["left"]; d = sh("date +%s"); sh(f"date -s @{int(d) + 7200}"); s = ui.state(); sh(f"date -s @{int(d) + 2}")
    check(12, "a jump of the clock does not move the deadline", left - 4 <= s["left"] <= left and s["stage"] == "pending", (left, s["left"]))
    # 13, meanwhile
    for name, cmd, want in (("refresh keeps the trial", "/usr/bin/tproxy-manager.sh -q refresh; nft list tables | grep -c tp_c", "1"),
                            ("rotation is refused", "tproxy-manager-watchdog.sh test-rotate >/dev/null 2>&1; echo $?", "1"),
                            ("start, stop, restart are refused", "for c in start stop restart; do /etc/init.d/tproxy-manager $c >/dev/null 2>&1; echo $?; done | tr -d '\\n'", "333"),
                            ("a restore of a backup is refused", "lua -e 'print(select(2, require\"tproxy_manager.backup\".apply((\"a\"):rep(32))))' | grep -c 'trial of TPROXY settings'", "1"),
                            ("a version change is refused", "lua -e 'print((require\"tproxy_manager.engine_service\".change({label=\"x\"},function() return true,\"done\" end)))'", "false")):
        got = sh(cmd); check(13, name, got == want, got)
    text = ui.submit("_uniedit_save", {"uniedit_text": "tcp:1\n"}); check(13, "saving a list is refused", errors(text) and ui.state()["stage"] == "pending", errors(text))
    # 10: the web server and the executor die; the time is not extended
    dead = sh(f"cat {RAM}/deadline")
    sh("/etc/init.d/uhttpd restart; /etc/init.d/rpcd restart; kill -9 $(cut -d' ' -f1 %s/runner); sleep 3" % RAM); ui.login(); ui.form()
    check(10, "a killed executor comes back with the same deadline", sh("pgrep -f '[s]afe-apply run' | wc -l") == "1" and sh(f"cat {RAM}/deadline") == dead)
    # 12: confirm right at the end
    while float(sh("cat /proc/uptime").split()[0]) < float(dead) - 0.3: time.sleep(0.05)
    answers = []
    while time.time() and len(answers) < 12:
        answers.append(ui.act("confirm", ident).get("error")); time.sleep(0.05)
    ui.wait("idle"); time.sleep(1)
    kept = main("nft_table") == "tp_c"
    check(12, "confirm at the deadline: one outcome, disk and rules agree", kept == ("table inet tp_c" in net()) and (kept or same()), (kept, answers[:3]))
    info["boundary"] = "confirmed" if kept else "rolled back"
    if kept: i2, _ = ui.trial({"tpx_nft_table": "tp_mgr", "tpx_fwmark_tcp": "0x1", "tpx_fwmark_udp": "0x2"}); ui.act("confirm", i2); ui.wait("idle"); A_disk = disk()
    check(13, "afterwards everything works again", (rc := sh("/usr/bin/tproxy-manager.sh -q restart 2>&1; echo $?").split("\n")[-1]) == "0" and net() == A_net, (rc, [l for l in net().split("\n") if l not in A_net.split("\n")][:6], [l for l in A_net.split("\n") if l not in net().split("\n")][:6]))

    # 9: faults
    sh(WRAP)
    for fault, stage in (("nft", "commit of nft"), ("rule", "ip rule"), ("state", "writing of the state")):
        sh(f"echo {fault} > /tmp/fault"); t0 = time.time()
        ident, text = ui.prepare(C); ui.act("start", ident or "0"); s = ui.wait("idle", "rollback_incomplete", "pending")
        sh("rm -f /tmp/fault")
        check(9, f"{stage} fails: undone and said", s["stage"] == "idle" and "msg err" in s["html"] and same(), (text if not ident else "", s, main("nft_table")))
        time.sleep(0.5); w = flow.since(t0); check(9, f"{stage} fails: no leak", w["direct"] == 0, w)
    sh("dd if=/dev/zero of=/etc/fill bs=1k count=$(df -k /etc | awk 'END{print $4 - 40}') 2>/dev/null; sync")
    ident, text = ui.prepare(C); check(9, "no space: refused before any change", not ident and text, text)
    text = ui.submit("_save_tproxy_main", C); check(9, "no space: a save is refused too", errors(text), errors(text)); sh("rm -f /etc/fill; sync")
    check(9, "and nothing has changed", same() and left_over() == "", left_over())
    # 10: death while applying
    sh("echo nfthang > /tmp/fault"); ident, _ = ui.prepare(C); ui.act("start", ident); ui.wait("applying"); time.sleep(1)
    sh(f"kill -9 $(cut -d' ' -f1 {RAM}/runner); rm -f /tmp/fault"); t0 = time.time(); ui.wait("idle"); info["crash_applying_restored_s"] = round(time.time() - t0, 1)
    time.sleep(1); check(10, "killed while applying: undone by the next executor", same() and left_over() == "", (left_over(), main("nft_table")))

    # 14: the way back is broken, then repaired
    ident, _ = ui.trial(C); sh(f"cp {TXN}/1.before /tmp/b; echo x > {TXN}/1.before")
    ui.act("rollback", ident); s = ui.wait("rollback_incomplete", "idle")
    check(14, "a damaged copy: said, kept", s["stage"] == "rollback_incomplete" and "damaged" in s["html"] and main("nft_table") == "tp_c", s)
    check(14, "new trials are refused", not ui.prepare(C)[0])
    sh(f"cat /tmp/b > {TXN}/1.before; {CLI} rollback"); check(14, "repaired and repeated from the console", same() and left_over() == "", (sh(CLI + " status"), left_over()))
    ident, _ = ui.trial(C); sh("echo nftbase > /tmp/fault"); ui.act("rollback", ident); s = ui.wait("rollback_incomplete", "idle", seconds=90)
    sh("rm -f /tmp/fault"); check(14, "the old rules cannot be built: said", s["stage"] == "rollback_incomplete", s)
    ui.act("rollback", ident); s = ui.wait("idle"); check(14, "repeated from LuCI", s["stage"] == "idle" and same(), s)

    # 11: power cuts
    def cut(name, kept=False):
        nonlocal ui, A_disk
        want = disk() if kept else A_disk
        stand("crash"); stand("boot"); time.sleep(10); ui = Luci(); ui.form()
        ok = disk() == want and ("table inet tp_c" in net()) == kept
        early = sh("logread | grep -n 'unfinished change' | head -1 | cut -d: -f1"); start = sh("logread | grep -n 'S99tproxy-manager' | head -1 | cut -d: -f1")
        check(11, f"{name}: {'kept' if kept else 'the previous settings, and only they, are started'}", ok and left_over() == "", (main("nft_table"), left_over(), sh(CLI + " status")))
        return early, start
    ui.prepare(C); cut("prepared")
    sh("echo nfthang > /tmp/fault"); ident, _ = ui.prepare(C); ui.act("start", ident); ui.wait("applying"); time.sleep(1.5)
    check(11, "the files are already new when the power goes", main("nft_table") == "tp_c"); early, start = cut("applying, after the files")
    check(11, "undone before the start of the rules", early and start and int(early) < int(start), (early, start))
    ident, _ = ui.trial(C); early, start = cut("pending"); check(11, "undone before the start of the rules", early and start and int(early) < int(start), (early, start))
    ident, _ = ui.trial(C); sh("echo basehang > /tmp/fault"); ui.act("rollback", ident); ui.wait("rolling_back"); time.sleep(1); cut("rolling back")
    ident, _ = ui.trial(C); sh(f"kill -STOP $(cut -d' ' -f1 {RAM}/runner)"); r = ui.act("confirm", ident)
    check(11, "confirmed, not cleaned up yet", sh(f"cat {TXN}/stage").startswith("confirmed"), r); cut("confirmed", True)
    ident, _ = ui.trial({"tpx_nft_table": "tp_mgr", "tpx_fwmark_tcp": "0x1", "tpx_fwmark_udp": "0x2"}); ui.act("confirm", ident); ui.wait("idle"); time.sleep(1); A_disk = disk()

    # 16: the package is installed again while a trial runs, then removed
    pkg = "/tmp/" + os.path.basename(PKG)
    subprocess.run([STAND, "put", NAME, PKG, pkg], check=True, capture_output=True, timeout=60)
    install = f"opkg install {pkg}" if pkg.endswith("ipk") else f"apk add --allow-untrusted --no-network {pkg}"
    old = sh("cat /usr/lib/opkg/info/tproxy-manager.control /lib/apk/db/installed 2>/dev/null | grep -A3 -E '^(Package: |P:)tproxy-manager$' | grep -E '^(Version|V):'")
    ident, _ = ui.trial(C); out = sh(f"{install} >/tmp/up.log 2>&1; echo $?")
    new = sh("cat /usr/lib/opkg/info/tproxy-manager.control /lib/apk/db/installed 2>/dev/null | grep -A3 -E '^(Package: |P:)tproxy-manager$' | grep -E '^(Version|V):'")
    check(16, "the next version is installed", out == "0" and new and new != old, (out, old, new, sh("tail -3 /tmp/up.log")))
    check(16, "an upgrade ends the trial first", main("nft_table") == "tp_mgr" and "tp_c" not in net() and left_over() == "", (out, sh("tail -3 /tmp/up.log"), sh(CLI + " status")))
    return info


def install():
    pkg = "/tmp/" + os.path.basename(PKG)
    subprocess.run([STAND, "put", NAME, PKG, pkg], check=True, capture_output=True, timeout=60)
    return sh((f"opkg install {pkg}" if pkg.endswith("ipk") else f"apk add --allow-untrusted --no-network {pkg}") + " >/tmp/up.log 2>&1; echo $?")


def package(ui, flow):
    info = {}; C = {"tpx_nft_table": "tp_c", "tpx_fwmark_tcp": "0x10", "tpx_fwmark_udp": "0x20"}
    # What belongs to the user. New options with their defaults may be added to the settings.
    keep = "cd /etc; md5sum xray/*.json mihomo/*.yaml mihomo/tproxy-manager.d/* sing-box/*.json sing-box/tproxy-manager.d/* tproxy-manager/watchdog* tproxy-manager/tproxy-manager.* 2>/dev/null"
    before, settings, links = sh(keep), set(sh("uci show tproxy-manager").split("\n")), sh("grep -c :// /etc/tproxy-manager/watchdog.links")
    old_net = net(); t0 = time.time()
    check(16, "upgrade from the previous version", install() == "0", sh("tail -5 /tmp/up.log")); time.sleep(3)
    w = flow.since(t0); info["upgrade"] = w
    check(16, "links, profiles, engines' files and lists are as before", sh(keep) == before and int(links) > 0, links)
    check(16, "no setting is lost or changed", settings <= set(sh("uci show tproxy-manager").split("\n")), settings - set(sh("uci show tproxy-manager").split("\n")))
    # 26.12.27 and older did not mark what they made; the marks are the only thing to change.
    # Versions with resource routing also refuse IPv6 while the engine is down, by two rules at the end of the chain.
    refuse6 = lambda s: re.findall(r"^\s*ip6 nexthdr (?:tcp|udp) meta mark \S+ reject with .*$", s, re.M)
    plain = lambda s: [l.replace(" proto 221", "").rstrip() for l in s.split("\n") if "TPROXY rules of tproxy-manager" not in l and not refuse6(l)]
    now = net()
    if refuse6(now) != refuse6(old_net): check(16, "new are only the two rules that refuse IPv6 while the engine is down", len(refuse6(now)) == 2 and not refuse6(old_net), refuse6(now))
    check(16, "the same rules, on and at boot", plain(now) == plain(old_net) and sh("/etc/init.d/tproxy-manager enabled; echo $?") == "0", [l for l in plain(now) + plain(old_net) if (l in plain(now)) != (l in plain(old_net))][:6])
    check(16, "and all of them are marked as ours", "TPROXY rules of tproxy-manager" in now and all("proto 221" in l for l in now.split("\n") if "lookup 100" in l or "lookup 101" in l or "local default dev lo" in l), [l for l in now.split("\n") if "lookup" in l or "local default" in l])
    check(16, "the recovery at boot is on, before the network", sh("ls /etc/rc.d | grep tproxy-manager-recover") == "S12tproxy-manager-recover" and "S20network" in sh("ls /etc/rc.d"), sh("ls /etc/rc.d"))
    ui = Luci(); ident, s = ui.trial(C); check(16, "a trial works right after the upgrade", s and s.get("stage") == "pending", (ident, s))
    # by hand, as docs/tproxy-doc.md says
    sh(f"/etc/init.d/tproxy-manager-recover stop; ubus call service delete '{{\"name\":\"tproxy-manager-safe-apply\"}}'; kill $(pgrep -f '[s]afe-apply run'); chmod -x {CLI}")
    sh("cp /etc/tproxy-manager/.safe-apply/txn/1.before /etc/config/tproxy-manager; rm -rf /etc/tproxy-manager/.safe-apply/txn; /etc/init.d/tproxy-manager restart")
    time.sleep(1); check(14, "the way back by hand", main("nft_table") == "tp_mgr" and "table inet tp_mgr" in net() and flow.since(time.time() - .8)["proxy"] > 3, net()[:300])
    sh(f"chmod +x {CLI}; rm -rf {RAM}; /etc/init.d/tproxy-manager restart")
    # removal during a trial
    ident, s = ui.trial(C); check(16, "one more trial", s and s.get("stage") == "pending", (ident, s))
    out = sh(("opkg remove tproxy-manager" if PKG.endswith("ipk") else "apk del tproxy-manager") + " >/tmp/rm.log 2>&1; echo $?")
    left = net()
    check(16, "the package is removed", out == "0" and sh("ls /usr/bin/tproxy-manager.sh 2>/dev/null") == "", sh("tail -5 /tmp/rm.log"))
    check(16, "no rules, no processes, no autostart are left", "tp_" not in left and "lookup 10" not in left and not sh("pgrep -f '[t]proxy-manager'") and "tproxy-manager" not in sh("ls /etc/rc.d"), (left[:200], sh("ls /etc/rc.d | grep tproxy"), sh("pgrep -af '[t]proxy-manager'")))
    kept = "/etc/config/tproxy-manager"
    check(16, "the settings that stay are the previous ones", "tp_c" not in sh(f"cat {kept} {kept}.* {kept}-opkg 2>/dev/null") and sh(f"ls {TXN} 2>/dev/null") == "", sh(f"ls -la /etc/config | grep tproxy; ls {TXN}"))
    return info


# The temporary file of the trial's record cannot be created. An empty directory would not
# do, the code removes it; so it is a mount point, found again by its name to take away
# only this one, wherever the record has been moved meanwhile.
def block_record():
    sh(f"mkdir -p {TXN}/stage.tpm-new && mount -t tmpfs tpm-fault {TXN}/stage.tpm-new")
    return sh("grep -c ^tpm-fault /proc/mounts") == "1"
def free_record(): sh("sed -n 's/^tpm-fault \\([^ ]*\\) .*/\\1/p' /proc/mounts | while read m; do umount \"$m\"; rmdir \"$m\"; done")
def uptime(): return float(sh("cut -d' ' -f1 /proc/uptime"))
def when_gone(table):
    """In the guest: the uptime at which this table was no longer there."""
    sh("rm -f /tmp/gone; cat > /tmp/gone.lua <<'W'\nlocal n=require'nixio'\nwhile os.execute('nft list table inet %s >/dev/null 2>&1')==0 do n.nanosleep(0,100000000) end\n"
       "local u=io.open('/proc/uptime'):read('*n'); local o=io.open('/tmp/gone','w'); o:write(u); o:close()\nW\nlua /tmp/gone.lua >/dev/null 2>&1 &" % table)


def record(ui, flow):
    """P0-1: the way back does not depend on writing the record of the trial."""
    info = {}
    A_net = net()
    # C sends the client past the proxy, so the traffic itself shows when A is back.
    C = {"tpx_nft_table": "tp_c", "tpx_src_mode": "bypass", "list_file": "/etc/tproxy-manager/tproxy-manager.src4.bypass", "uniedit_text": "192.168.1.100\n"}
    Q = "&tpx_src_mode=bypass&list_file=/etc/tproxy-manager/tproxy-manager.src4.bypass"
    sh("touch /etc/tproxy-manager/tproxy-manager.src4.bypass; chmod 600 /etc/tproxy-manager/tproxy-manager.src4.bypass")
    ui.submit("_save_tproxy_main", {"tpx_nft_table": "tp_b"}); B_disk = disk()
    same = lambda: net() == A_net and disk() == B_disk
    proxied = lambda: (time.sleep(1.2), flow.since(time.time() - 1))[1]
    check("P0-1", "A works, B is on the disk", net() == A_net and main("nft_table") == "tp_b")

    try:
        # The whole time to confirm, and the fault is there until the end.
        ident, s = ui.trial(C, query=Q); check("P0-1a", "C is on trial", s and s.get("stage") == "pending" and "table inet tp_c" in net(), s)
        pend = float(sh(f"cat {RAM}/deadline")) - 90; to_host = time.time() - uptime()
        check("P0-1a", "the record cannot be written from now on", block_record()); when_gone("tp_c")
        while uptime() < pend + 97.3 and not sh("cat /tmp/gone 2>/dev/null"): time.sleep(0.3)
        time.sleep(1.5); gone = sh("cat /tmp/gone 2>/dev/null"); state = sh(CLI + " status").replace("\n", " ")
        back = [r[0] - to_host - pend for r in flow.rows if r[2] == "proxy" and r[0] - to_host > pend + 5]
        info["net_restored_s"] = round(float(gone) - pend, 1) if gone else None; info["proxy_again_s"] = round(back[0], 1) if back else None
        info["seen_at_s"], info["seen"] = round(uptime() - pend, 1), re.sub(r"id=\w+ ?", "", state)
        check("P0-1a", "nobody confirmed: the network is A between 90 and 95 s", gone and 89.9 <= float(gone) - pend <= 95, f"after {info['seen_at_s']} s: {info['seen']}, tp_c {'gone' if gone else 'still there'}")
        check("P0-1a", "the traffic goes through the proxy again by then", back and back[0] <= 95.5, info["proxy_again_s"])
        check("P0-1a", "a confirmation is refused after that", ui.act("confirm", ident).get("error") and main("nft_table") == "tp_b", main("nft_table"))
        check("P0-1a", "network A, disk B while the fault is still there", same() and proxied()["direct"] == 0, (main("nft_table"), state))
        info["fault_lifted_s"] = round(uptime() - pend, 1); free_record()
        s = ui.wait("idle", "rollback_incomplete"); check("P0-1a", "it is over, and the page says why", s["stage"] == "idle" and "msg err" in s["html"], s); time.sleep(1)
        check("P0-1a", "nothing is left", same() and left_over() == "", left_over())

        # By hand, before the deadline.
        ident, _ = ui.trial(C, query=Q); block_record(); t0 = time.time(); r = ui.act("rollback", ident)
        s = ui.wait("idle", "rollback_incomplete", seconds=15); info["by_hand_s"] = round(time.time() - t0, 1)
        check("P0-1b", "undone at once by hand", s["stage"] == "idle" and same(), (r.get("error"), s["stage"], main("nft_table")))
        check("P0-1b", "LuCI and the console agree", f"stage={s['stage']}" in sh(CLI + " status"), sh(CLI + " status"))
        free_record(); sh(CLI + " rollback"); ui.wait("idle"); time.sleep(1); check("P0-1b", "nothing is left", same() and left_over() == "", left_over())

        # What cannot be recorded is not confirmed; when it can, it is.
        ident, _ = ui.trial(C, query=Q); block_record(); r = ui.act("confirm", ident)
        check("P0-1c", "a confirmation that cannot be recorded is not one", r.get("error") and not sh(f"cat {TXN}/stage").startswith("confirmed") and ui.state()["stage"] == "pending", r)
        free_record(); r = ui.act("confirm", ident); ui.wait("idle"); time.sleep(1)
        check("P0-1c", "and can be repeated", not r.get("error") and main("nft_table") == "tp_c" and "table inet tp_c" in net(), r)
        ident, _ = ui.trial(dict(C, tpx_nft_table="tp_mgr", tpx_src_mode="off", uniedit_text=""), query=Q); ui.act("confirm", ident); ui.wait("idle"); time.sleep(1)
        ui.submit("_save_tproxy_main", {"tpx_nft_table": "tp_b"}); B_disk = disk()
        check("P0-1c", "back to A and B", net() == A_net, net()[:200])

        # applying -> pending
        sh(WRAP); sh("echo nftslow > /tmp/fault"); ident, _ = ui.prepare(C, query=Q); ui.act("start", ident); ui.wait("applying"); time.sleep(.5); block_record(); sh("rm -f /tmp/fault")
        t0 = time.time(); s = ui.wait("idle", "rollback_incomplete", seconds=25); info["unrecorded_pending_s"] = round(time.time() - t0, 1)
        check("P0-1d", "a trial that cannot be recorded is undone at once", s["stage"] == "idle" and same(), (s["stage"], main("nft_table"), sh(CLI + " status")))
        free_record(); sh(CLI + " rollback"); ui.wait("idle"); time.sleep(1); check("P0-1d", "nothing is left", same() and left_over() == "", left_over())

        # The executor dies after the decision; the decision stays.
        ident, _ = ui.trial(C, query=Q); block_record(); sh("echo baseslow > /tmp/fault"); ui.act("rollback", ident); time.sleep(1.5)
        sh(f"kill -9 $(cut -d' ' -f1 {RAM}/runner)"); r = ui.act("confirm", ident); sh("rm -f /tmp/fault")
        s = ui.wait("idle", "rollback_incomplete", seconds=25)
        check("P0-1e", "killed after the decision: undone by the next executor, not confirmed", r.get("error") and s["stage"] == "idle" and same(), (r.get("error"), s["stage"], main("nft_table")))
        free_record(); sh(CLI + " rollback"); ui.wait("idle"); time.sleep(1)

        # A power cut after the decision: B before the rules are started.
        ident, _ = ui.trial(C, query=Q); block_record(); sh("echo baseslow > /tmp/fault"); ui.act("rollback", ident); time.sleep(1)
        stand("crash"); stand("boot"); time.sleep(10); ui = Luci(); ui.form()
        early = sh("logread | grep -n 'unfinished change' | head -1 | cut -d: -f1"); start = sh("logread | grep -n 'S99tproxy-manager' | head -1 | cut -d: -f1")
        check("P0-1f", "a power cut: B is on the disk and in the rules", disk() == B_disk and "table inet tp_b" in net() and "tp_c" not in net(), (main("nft_table"), sh(CLI + " status")))
        check("P0-1f", "undone before the start of the rules", early and start and int(early) < int(start), (early, start))
        ui.submit("_save_tproxy_main", {"tpx_nft_table": "tp_mgr"}); sh("/etc/init.d/tproxy-manager restart"); ui.submit("_save_tproxy_main", {"tpx_nft_table": "tp_b"})
        check("P0-1f", "A and B again", net() == A_net and disk() == B_disk)

        # The settings themselves cannot be written: the network comes back from memory.
        ident, _ = ui.trial(C, query=Q); sh("sync; mount -o remount,ro /overlay"); r = ui.act("rollback", ident)
        s = ui.wait("idle", "rollback_incomplete", seconds=40)
        check("P0-1g", "a read-only flash: network A anyway", net() == A_net and proxied()["direct"] == 0, (r.get("error"), s["stage"]))
        check("P0-1g", "it is said that the files are not back, the copies stay", s["stage"] == "rollback_incomplete" and main("nft_table") == "tp_c" and sh(f"ls {TXN}/1.before"), s)
        check("P0-1g", "the console says the same", "stage=rollback_incomplete" in sh(CLI + " status") and "errors=" in sh(CLI + " status"), sh(CLI + " status"))
        sh("ACTION=ifup INTERFACE=lan /sbin/hotplug-call iface; /etc/init.d/tproxy-manager restart >/dev/null 2>&1; sleep 3")
        check("P0-1g", "neither an event nor a restart brings C back", net() == A_net)
        busy = lambda: int(sh("cat /proc/loadavg").split("/")[1].split()[1])
        a = busy(); time.sleep(10); check("P0-1g", "and nothing keeps trying in a loop", busy() - a < 60, busy() - a)
        sh("mount -o remount,rw /overlay"); ui.act("rollback", ident); s = ui.wait("idle", seconds=30); time.sleep(1)
        check("P0-1g", "writable again: the retry finishes it", s["stage"] == "idle" and same() and left_over() == "", (s, left_over()))
    finally:
        free_record(); sh("rm -f /tmp/fault; mount -o remount,rw /overlay")
    return info


STRANGER = "nft -f - <<'N'\ntable inet %s {\n  set keep { type ipv4_addr; elements = { 192.0.2.1, 192.0.2.2 }; }\n  chain control { type filter hook input priority 5; policy accept; ip saddr @keep counter accept; }\n}\nN"
def stranger(name): sh(STRANGER % name); got = sh(f"nft -s list table inet {name}"); assert "control" in got, "no foreign table on the stand"; return got


def foreign(ui, flow):
    """P0-2: tables, rules and routes that someone else has made stay as they are."""
    info = {}
    # Always there: a rule and routes of both families that have nothing to do with TPROXY.
    sh("for f in -4 -6; do ip $f rule add fwmark 0x99/0xff lookup 300 priority 500; done; ip route add 192.0.2.0/24 dev lo table 300; ip -6 route add 2001:db8:99::/64 dev lo table 300")
    A_net, A_disk = net(), disk(); quiet = time.time()
    live = lambda name: sh(f"nft -s list table inet {name} 2>&1")
    ok = lambda t0: (time.sleep(1.2), flow.since(t0))[1]
    # The evidence for the report: what the others had before and after.
    routes = lambda: sh("ip rule | grep 'lookup 300'; ip -6 rule | grep 'lookup 300'; ip route show table 300; ip -6 route show table 300")
    seen = lambda name: {"table": live(name), "rules and routes": routes()}

    # a: saved without applying, then a stop
    want = stranger("strangers"); info["saved, then stopped"] = {"before": seen("strangers")}
    ident, text = ui.prepare({"tpx_nft_table": "strangers"}); check("P0-2a", "a trial with the name of a foreign table is refused", not ident and "strangers" in str(text), text)
    text = ui.submit("_save_tproxy_main", {"tpx_nft_table": "strangers"})
    check("P0-2a", "so is saving it", main("nft_table") != "strangers" and "strangers" in errors(text), f"saved as nft_table={main('nft_table')}")
    text = ui.submit("_save_tproxy_main", {"tpx_rttab_tcp": "300"}); check("P0-2a", "and saving a routing table in use", main("rttab_tcp") != "300" and errors(text), f"saved as rttab_tcp={main('rttab_tcp')}")
    ui.submit("_save_tproxy_main", {"tpx_rttab_tcp": "100"})
    check("P0-2a", "nothing has changed", live("strangers") == want and no_leak(ok(quiet)) and disk() == A_disk, (flow.since(quiet), main("nft_table")))
    # by hand, past every check of LuCI
    sh("uci set tproxy-manager.main.nft_table=strangers; uci commit tproxy-manager")
    rc = sh("/etc/init.d/tproxy-manager restart >/tmp/r.log 2>&1; echo $?"); t0 = time.time()
    check("P0-2a", "a restart with such settings is refused, the old rules work on", rc != "0" and "table inet tp_mgr" in net() and no_leak(ok(t0)), (rc, sh("tail -2 /tmp/r.log")))
    check("P0-2a", "the foreign table is the same", live("strangers") == want, live("strangers")[:200])
    for i in ("stop", "a second stop"):
        sh("/etc/init.d/tproxy-manager stop")
        check("P0-2a", f"{i} takes away only our own", live("strangers") == want and "tp_mgr" not in net() and "lookup 300" in net() and "lookup 100" not in net(), live("strangers")[:200])
    info["saved, then stopped"]["after"] = seen("strangers")
    rc = sh("/etc/init.d/tproxy-manager start >/dev/null 2>&1; echo $?"); check("P0-2a", "a start is refused too", rc != "0" and live("strangers") == want and "lookup 100" not in net(), (rc, live("strangers")[:120]))
    # the same at boot: the firewall makes the foreign table first
    if live("strangers") != want: want = stranger("strangers")
    sh("mkdir -p /usr/share/nftables.d/ruleset-post; { echo 'table inet strangers { }'; echo 'delete table inet strangers'; nft list table inet strangers; } > /usr/share/nftables.d/ruleset-post/strangers.nft; /etc/init.d/tproxy-manager enable; sync"); booted = sh("nft -s list table inet strangers")
    stand("crash"); stand("boot"); time.sleep(10)
    check("P0-2a", "and at boot", live("strangers") == booted and "lookup 100" not in net(), live("strangers")[:200])
    sh("rm -f /usr/share/nftables.d/ruleset-post/strangers.nft; nft delete table inet strangers; uci set tproxy-manager.main.nft_table=tp_mgr; uci commit tproxy-manager; /etc/init.d/tproxy-manager start")
    sh("for f in -4 -6; do ip $f rule add fwmark 0x99/0xff lookup 300 priority 500; done; ip route add 192.0.2.0/24 dev lo table 300; ip -6 route add 2001:db8:99::/64 dev lo table 300")
    ui = Luci(); ui.form(); time.sleep(2); check("P0-2a", "with a free name it starts again", net() == A_net, differs(A_net))

    # b: the table appears between the preview and the start
    def between(tag, what, fields, make, look, unmake):
        ident, text = ui.prepare(fields); check(tag, f"{what}: the preview is fine", ident, text)
        sh(make); want = sh(look); before = net(); t0 = time.time()
        ui.act("start", ident or "0"); s = ui.wait("idle", "pending", "rollback_incomplete", seconds=40); at_start = sh(look)
        if s["stage"] == "pending": ui.act("rollback", ident); ui.wait("idle", "rollback_incomplete")
        info[f"{what} between the preview and the start"] = {"before": want, "after the start": at_start, "after the rollback": sh(look)}
        check(tag, f"{what}: refused, and said", s["stage"] == "idle" and "msg err" in s["html"], s["stage"])
        check(tag, f"{what}: untouched by the start and by the rollback", at_start == want == sh(look), (at_start[:150], sh(look)[:150]))
        check(tag, f"{what}: our rules as before, no gap, no leak", net() == before and disk() == A_disk and no_leak(ok(t0)), (flow.since(t0), [l for l in before.split("\n") if l not in net().split("\n")][:5]))
        if ui.state()["stage"] != "idle": sh(CLI + " rollback; " + CLI + " discard")
        sh(unmake); time.sleep(.5)
    between("P0-2b", "a table", {"tpx_nft_table": "tp_c"}, STRANGER % "tp_c", "nft -s list table inet tp_c 2>&1", "nft delete table inet tp_c")
    if net() != A_net: sh("/etc/init.d/tproxy-manager restart")
    M = {"tpx_nft_table": "tp_c", "tpx_fwmark_tcp": "0x10", "tpx_fwmark_udp": "0x20", "tpx_rttab_tcp": "210", "tpx_rttab_udp": "211"}
    both = "; ip -4 route show table 210; ip -6 route show table 210; ip -4 rule; ip -6 rule"
    for fam, dst in (("-4", "198.18.77.0/24"), ("-6", "2001:db8:77::/64")):
        between("P0-2c", f"a route in the table ({fam})", M, f"ip {fam} route add {dst} dev lo table 210", "true" + both, f"ip {fam} route del {dst} dev lo table 210")
        between("P0-2c", f"the same policy rule ({fam})", M, f"ip {fam} rule add fwmark 0x10/0x10 lookup 210 priority 10000", "true" + both, f"ip {fam} rule del fwmark 0x10/0x10 lookup 210 priority 10000")
    for bad in ("0", "253", "254", "255"):
        ident, text = ui.prepare({"tpx_rttab_tcp": bad}); check("P0-2c", f"the system table {bad} is refused", not ident, text)
        if ident: ui.act("cancel", ident)

    # d: foreign entries that come into our tables during a trial stay when ours go
    adds = "for f in -4 -6; do ip $f rule add fwmark 0x10/0x10 iif br-lan lookup 210 priority 10000; done; ip route add 198.18.77.0/24 dev lo table 210; ip -6 route add 2001:db8:77::/64 dev lo table 210"
    dels = "for f in -4 -6; do ip $f rule del fwmark 0x10/0x10 iif br-lan lookup 210 priority 10000; done; ip route flush table 210; ip -6 route flush table 210"
    theirs = "ip -4 rule | grep iif; ip -6 rule | grep iif; ip -4 route show table 210 | grep -v ^local; ip -6 route show table 210 | grep -v ^local"
    for how in ("rollback", "timeout"):
        ident, s = ui.trial(M); check("P0-2d", f"{how}: on trial", s and s.get("stage") == "pending", s)
        sh(adds); want = sh(theirs); other = stranger("tp_other")
        if how == "rollback": ui.act("rollback", ident)
        s = ui.wait("idle", "rollback_incomplete", seconds=100)
        check("P0-2d", f"{how}: ours are gone, theirs stay", s["stage"] == "idle" and sh(theirs) == want and live("tp_other") == other and "tp_c" not in net() and "local default" not in sh("ip route show table 210; ip -6 route show table 210"), (s["stage"], sh(theirs), want))
        sh(dels + "; nft delete table inet tp_other"); time.sleep(.5); check("P0-2d", f"{how}: otherwise as before", net() == A_net and disk() == A_disk, [l for l in net().split("\n") if l not in A_net.split("\n")][:5])

    # e: what is ours still goes and comes without a gap
    t0 = time.time(); ident, s = ui.trial({"tpx_nft_table": "tp_new"}); ui.act("confirm", ident); ui.wait("idle")
    check("P0-2e", "our own table is renamed", "table inet tp_new" in net() and "tp_mgr" not in net() and no_leak(ok(t0)), flow.since(t0))
    ident, s = ui.trial({"tpx_nft_table": "tp_mgr"}); ui.act("confirm", ident); ui.wait("idle"); time.sleep(1); check("P0-2e", "and back", net() == A_net and no_leak(flow.since(t0)), flow.since(t0))
    sh("/etc/init.d/tproxy-manager stop"); off = net(); ident, s = ui.trial({"tpx_nft_table": "tp_c"}); check("P0-2e", "from off: on trial", s and s.get("stage") == "pending" and "tp_c" in net(), s)
    ui.act("rollback", ident); ui.wait("idle"); check("P0-2e", "back to off", net() == off)
    ident, _ = ui.prepare({"tpx_nft_table": "tp_c"}); want = stranger("tp_c"); ui.act("start", ident); s = ui.wait("idle", "pending", "rollback_incomplete")
    if s["stage"] == "pending": ui.act("rollback", ident); ui.wait("idle", "rollback_incomplete")
    check("P0-2e", "from off, the name taken meanwhile: refused, untouched", s["stage"] == "idle" and live("tp_c") == want and "lookup 100" not in net(), (s["stage"], live("tp_c")[:120]))
    # our table is gone and someone else has one of the same name
    sh("nft delete table inet tp_c; /etc/init.d/tproxy-manager start; nft delete table inet tp_mgr"); want = stranger("tp_mgr")
    for c in ("refresh", "restart", "stop", "stop"):
        sh(f"/usr/bin/tproxy-manager.sh -q {c}"); check("P0-2e", f"{c}: a foreign table under our recorded name stays", live("tp_mgr") == want, live("tp_mgr")[:150])
    sh("nft delete table inet tp_mgr; /etc/init.d/tproxy-manager start"); time.sleep(1); check("P0-2e", "and everything works again", net() == A_net and flow.since(time.time() - .8)["proxy"] > 3)
    return info


def probe():
    """What the LAN client gets: {"udp4-7001": "proxy", ...}. The exit code says nothing."""
    out = subprocess.run([sys.executable, "-I", os.path.join(os.path.dirname(STAND), "probe.py"), "2"], capture_output=True, text=True, timeout=60).stdout
    return dict(line.split(None, 1) for line in out.strip().split("\n"))


# A second interception port of the engine: <port> <network> <address>. No port: as it was.
SPLIT = r"""
e=$(uci -q get tproxy-manager.main.proxy_engine); p="$1" n="$2" a="$3"
case "$e" in
mihomo) f=/etc/mihomo/tproxy-manager.d/02-inbounds.yaml s=tproxy-manager-mihomo ;;
singbox) f=/etc/sing-box/tproxy-manager.d/02-inbounds.json s=tproxy-manager-sing-box ;;
*) f=/etc/xray/03_split.json s=xray ;; esac
[ "$s" = xray ] || [ -f /root/inbounds.orig ] || cp $f /root/inbounds.orig
if [ "$s" = xray ]; then rm -f $f; else cat /root/inbounds.orig > $f; fi
[ -z "$p" ] || case "$e" in
mihomo) awk -v p="$p" -v a="$a" '{print} /udp: true/{print "  - name: tproxy-two\n    type: tproxy\n    listen: \"" a "\"\n    port: " p "\n    udp: true"}' /root/inbounds.orig > $f ;;
singbox) awk -v p="$p" -v n="$n" -v a="$a" '{print} /"inbounds": \[/{print "    { \"type\": \"tproxy\", \"tag\": \"tproxy-two\", \"listen\": \"" a "\", \"listen_port\": " p ", \"network\": \"" n "\" },"}' /root/inbounds.orig > $f ;;
*) echo "{ \"inbounds\": [ { \"tag\": \"tproxy-two\", \"listen\": \"$a\", \"port\": $p, \"protocol\": \"dokodemo-door\", \"settings\": { \"network\": \"$n\", \"followRedirect\": true }, \"streamSettings\": { \"sockopt\": { \"tproxy\": \"tproxy\" } } } ] }" > $f ;;
esac
/etc/init.d/$s restart >/dev/null 2>&1
for i in $(seq 40); do grep -qi ':EF23 ' /proc/net/tcp6 && { [ -z "$p" ] || cat /proc/net/$n /proc/net/${n}6 | grep -qi ":$(printf %04X $p) "; } && break; sleep 1; done
"""
def second_port(port="", proto="udp", addr="::"): sh(f"cat > /tmp/split.sh <<'S'\n{SPLIT}\nS\nsh /tmp/split.sh '{port}' '{proto}' '{addr}'; sleep 1")


def udp(ui, flow):
    """P1-1: what the new rules would send to a port where the engine does not take it."""
    info = {"engine": main("proxy_engine"), "probe": {}}; probes = info["probe"]
    all_proxy = {k: "ok" if k == "dns" else "proxy" for k in ("dns", "tcp4-80", "tcp4-443", "tcp4-7000", "tcp6-80", "udp4-7001", "udp4-443", "udp6-7001")}
    sh("printf 'tcp:20001\\nudp:20002\\n' > /etc/tproxy-manager/tproxy-manager.ports; rm -f /etc/tproxy-manager/t.ports; /etc/init.d/tproxy-manager restart; sleep 1")
    A_net, A_disk = net(), disk()
    split = lambda t, u, **kw: dict({"tpx_split": "1", "tpx_port_tcp": str(t), "tpx_port_udp": str(u)}, **kw)
    probes["before"] = probe(); check("P1-1", "TCP and UDP of both families go through the proxy", probes["before"] == all_proxy, probes["before"])

    def refused(tag, what, fields, *words, **kw):
        t0 = time.time(); ident, text = ui.prepare(fields, **kw); got = {}
        if ident:  # what the old version lets the user keep
            ui.act("start", ident); s = ui.wait("pending", "idle", "rollback_incomplete")
            got = {"stage": s["stage"], "probe": {k: v for k, v in probe().items() if v != all_proxy[k]}}
            r = ui.act("confirm", ident); s = ui.wait("idle"); got["confirm"] = r.get("error") or sh(CLI + " status | grep last")
            probes[what] = got
        check(tag, f"{what}: refused before any change", not ident, got)
        check(tag, f"{what}: the protocol and the port are named", not ident and all(w in text for w in words), text if not ident else "")
        if net() != A_net:
            i2, _ = ui.trial({"tpx_port": "61219", "tpx_port_mode": "bypass", "tpx_ports_file": "/etc/tproxy-manager/tproxy-manager.ports", "uniedit_text": "tcp:20001\nudp:20002\n"}, drop=("tpx_split",), query="&tpx_ports_file=/etc/tproxy-manager/tproxy-manager.ports"); ui.act("confirm", i2 or "0"); ui.wait("idle"); time.sleep(1)
        else: check(tag, f"{what}: no gap, no leak, nothing written", no_leak(flow.since(t0)) and disk() == A_disk, flow.since(t0))
        probes["after " + what] = probe(); check(tag, f"{what}: everything works on", probes["after " + what] == all_proxy, probes["after " + what])
    refused("P1-1a", "only UDP is broken", split(61219, 61991), "UDP", "61991")
    refused("P1-1b", "only TCP is broken", split(61992, 61219), "TCP", "61992")
    refused("P1-1b", "a common port nobody listens on", {"tpx_port": "61993"}, "61993")
    sh("cat > /tmp/take.lua <<'L'\nlocal n=require'nixio'; local s=n.socket('inet6','dgram'); assert(s:bind('::',61991)); n.nanosleep(60)\nL\nlua /tmp/take.lua >/dev/null 2>&1 & sleep 1")
    refused("P1-1b", "another program has the UDP port", split(61219, 61991), "UDP", "61991"); sh("kill $(pgrep -f '[t]ake.lua')")

    # one protocol only
    def one(tag, what, lines, ports, want):
        ident, s = ui.trial(split(*ports, tpx_port_mode="only", tpx_ports_file="/etc/tproxy-manager/t.ports", uniedit_text=lines), query="&tpx_ports_file=/etc/tproxy-manager/t.ports")
        got = probes[what] = probe() if ident else {}
        check(tag, f"{what}: accepted, the other port is not asked for", s and isinstance(s, dict) and s.get("stage") == "pending" and got == want, (s if not ident else s.get("stage"), {k: v for k, v in got.items() if v != want[k]}))
        if ident: ui.act("rollback", ident); ui.wait("idle")
        check(tag, f"{what}: and undone", net() == A_net and disk() == A_disk)
    direct = {k: "ok" if k == "dns" else "direct" for k in all_proxy}
    one("P1-1c", "only TCP 80 and 443 listed", "tcp:80\ntcp:443\n", (61219, 61991), dict(direct, **{"tcp4-80": "proxy", "tcp4-443": "proxy", "tcp6-80": "proxy"}))
    one("P1-1c", "only UDP 7001 listed", "udp:7001\n", (61992, 61219), dict(direct, **{"udp4-7001": "proxy", "udp6-7001": "proxy"}))

    # two ports that work, then one of them is lost
    second_port(61991, "udp"); ident, s = ui.trial(split(61219, 61991)); probes["two ports"] = probe()
    check("P1-1d", "different working ports: all goes through the proxy", s and isinstance(s, dict) and s.get("stage") == "pending" and probes["two ports"] == all_proxy, (s, probes["two ports"]))
    r = ui.act("confirm", ident or "0"); ui.wait("idle"); time.sleep(1); check("P1-1d", "and can be confirmed", not r.get("error") and main("tproxy_port_udp") == "61991", r)
    ident, _ = ui.trial({"tpx_port": "61219"}, drop=("tpx_split",)); ui.act("confirm", ident or "0"); ui.wait("idle"); time.sleep(1); A_disk = disk(); check("P1-1d", "back to the common port", net() == A_net)
    ident, s = ui.trial(split(61219, 61991)); t0 = time.time(); second_port(); lost = time.time()
    r = ui.act("confirm", ident or "0"); s = ui.wait("idle", "rollback_incomplete", seconds=20); info["lost_listener_back_s"] = round(time.time() - t0, 1)
    check("P1-1e", "the UDP listener is lost during the trial: not confirmed", r.get("error") and main("tproxy_port_udp") != "61991", (r.get("error"), sh(CLI + " status | grep last")))
    check("P1-1e", "undone by itself, at once", s["stage"] == "idle" and time.time() - lost < 12 and net() == A_net and disk() == A_disk, s)
    check("P1-1e", "and the page names it", "61991" in ui.state()["html"] and "UDP" in ui.state()["html"], ui.state()["html"])
    if net() != A_net: i2, _ = ui.trial({"tpx_port": "61219"}, drop=("tpx_split",)); ui.act("confirm", i2 or "0"); ui.wait("idle"); time.sleep(1); A_disk = disk()
    probes["after the loss"] = probe(); check("P1-1e", "everything works", probes["after the loss"] == all_proxy, probes["after the loss"])

    # address families
    second_port(61991, "udp", "127.0.0.1")
    refused("P1-1f", "UDP listens for IPv4 only", split(61219, 61991), "UDP", "61991", "IPv6")
    ident, s = ui.trial(split(61219, 61991), drop=("tpx_ipv6_enabled",)); got = probes["IPv4 only"] = probe()
    check("P1-1f", "without IPv6 that is enough", s and isinstance(s, dict) and s.get("stage") == "pending" and got == dict(all_proxy, **{"tcp6-80": "direct", "udp6-7001": "direct"}), (s, got))
    ui.act("rollback", ident or "0"); ui.wait("idle"); second_port()

    # an engine that was off before is not a failure; one that dies is
    service = {"xray": "xray", "mihomo": "tproxy-manager-mihomo", "singbox": "tproxy-manager-sing-box"}[info["engine"]]
    sh(f"/etc/init.d/{service} stop; sleep 2"); ident, s = ui.trial(split(61219, 61991))
    check("P1-1g", "the engine was off: said, not started", s and isinstance(s, dict) and s.get("stage") == "pending" and "not checked" in s["html"] and not sh(f"ubus call service list '{{\"name\":\"{service}\"}}' | grep pid"), s)
    ui.act("rollback", ident or "0"); ui.wait("idle"); sh(f"/etc/init.d/{service} start"); second_port()
    ident, s = ui.trial({"tpx_nft_table": "tp_c"}); sh(f"/etc/init.d/{service} stop"); r = ui.act("confirm", ident); s = ui.wait("idle", "rollback_incomplete", seconds=20)
    check("P1-1g", "a running engine stops during the trial: not confirmed, undone", r.get("error") and s["stage"] == "idle" and main("nft_table") == "tp_mgr", (r.get("error"), s["stage"], main("nft_table")))
    sh(f"/etc/init.d/{service} start"); second_port(); sh("rm -f /root/inbounds.orig")
    probes["at the end"] = probe(); check("P1-1", "everything works at the end", probes["at the end"] == all_proxy and net() == A_net, probes["at the end"])
    return info


# --- P0-2f..s: routes and rules of someone else that look like ours ---

ANY = {"-4": "0.0.0.0/0", "-6": "::/0"}
BOTH = ("-4", "-6")
ALL_PROXY = {k: "ok" if k == "dns" else "proxy" for k in ("dns", "tcp4-80", "tcp4-443", "tcp4-7000", "tcp6-80", "udp4-7001", "udp4-443", "udp6-7001")}
SNAP = ("ip -N -4 rule show", "ip -N -6 rule show", "ip -N -4 route show table all", "ip -N -6 route show table all", "nft -s list ruleset")
OTHER = {"tpx_nft_table": "tp_tmp", "tpx_rttab_tcp": "210", "tpx_rttab_udp": "211"}
def snap(): return {c: sh(c) for c in SNAP}
def moved(a):
    """What is not as in that snapshot. The time to live of a route learnt from outside is no change."""
    b = snap(); cut = lambda t: [re.sub(r" expires \S+", "", l) for l in t.split("\n")]
    return [f"+{l}" for c in a for l in cut(b[c]) if l not in cut(a[c])][:6] + [f"-{l}" for c in a for l in cut(a[c]) if l not in cut(b[c])][:6] + [c for c in a if len(cut(a[c])) != len(cut(b[c]))]
def rt(f, t): return sh(f"ip -N {f} route show table {t} 2>/dev/null")
def lines(f, word): return sh(f"ip -N {f} rule show | grep -F -- '{word}'")
def on(s): return isinstance(s, dict) and s.get("stage") == "pending"
def script(c): return sh(f"/usr/bin/tproxy-manager.sh -q {c} >/tmp/r.log 2>&1; echo $?")
def service(c): return sh(f"/etc/init.d/tproxy-manager {c} >/tmp/r.log 2>&1; echo $?")
def proxied(): p = probe(); return True if p == ALL_PROXY else {k: v for k, v in p.items() if v != ALL_PROXY[k]}


def theirs(tag, what, cmd, look, word):
    """Something of someone else is made. If it is not there, the test would prove nothing."""
    rc = sh(cmd + "; echo $?").split("\n")[-1]; got = sh(look)
    check(tag, f"{what}: is really there", rc == "0" and word in got, (rc, got)); return got


# Programs whose work can be stopped or overtaken: /tmp/hook.<name> runs before the real one, $R.
HOOK = r'''
for p in nft ip; do r=$(command -v $p); [ -e $r.real ] && continue; cp -a $(readlink -f $r) $r.real; rm $r
printf '#!/bin/sh\nR=%s.real\n[ ! -f /tmp/hook.%s ] || . /tmp/hook.%s\nexec $R "$@"\n' $r $p $p > $r; chmod +x $r; done
[ -e /usr/sbin/mv ] || { printf '#!/bin/sh\nR=/bin/mv\n[ ! -f /tmp/hook.mv ] || . /tmp/hook.mv\nexec $R "$@"\n' > /usr/sbin/mv; chmod +x /usr/sbin/mv; }
sync
'''
def hook(prog, body): sh(f"rm -f /tmp/raced /tmp/hung; cat > /tmp/hook.{prog} <<'H'\n{body}\nH")
def unhook(): sh("rm -f /tmp/hook.*")


def bare(A_net, tag):
    """The state every scenario starts from, whatever the one before it has left."""
    unhook()
    sh("/etc/init.d/tproxy-manager stop; for f in -4 -6; do ip -N $f rule show | awk '$1+0 > 0 && $1+0 < 32766 { print $1+0 }' | while read p; do ip $f rule del priority $p; done; "
       "for t in 100 101 210 211 220 300 390 391 392; do ip $f route flush table $t; done; done; rm -f /var/run/tproxy-manager.state* /var/run/tproxy-manager.owned; /etc/init.d/tproxy-manager start")
    if net() != A_net: check(tag, "the stand is as it was for the next scenario", False, differs(A_net))


def came_back(ui, flow, tag, how, fams, info):
    """Repro A: their route comes into the table our settings have used until the trial."""
    A_net, A_disk = net(), disk(); name = " and ".join(fams); log = info[f"{how}, {name}"] = {}
    check(tag, f"{name}: all traffic goes through the proxy to begin with", proxied() is True, proxied()); log["0 before"] = snap(); t0 = time.time()
    ident, s = ui.trial(OTHER); check(tag, f"{name}: on trial with other tables", on(s), s)
    check(tag, f"{name}: the previous table is empty", all(rt(f, 100) == "" for f in BOTH), [rt(f, 100) for f in BOTH])
    want = {f: theirs(tag, f"their route {f} in table 100", f"ip {f} route add local {ANY[f]} dev lo table 100", f"ip -N {f} route show table 100", "default dev lo") for f in fams}
    now = lambda: {f: rt(f, 100) for f in fams}
    check(tag, f"{name}: it has no mark of ours", not any("proto" in v for v in want.values()), want); log["1 on trial, their route added"] = snap()
    if how == "by hand": ui.act("rollback", ident)
    s = ui.wait("idle", "rollback_incomplete", seconds=110); time.sleep(1.2); log["2 after the rollback"] = snap(); log["status"] = re.sub(r"id=\w+", "id=", sh(CLI + " status")); log["traffic"] = probe()
    check(tag, f"{name}: rolled back", s["stage"] == "idle" and disk() == A_disk, s)
    check(tag, f"{name}: their route is not changed by the rollback", now() == want, now())
    w = flow.since(t0); check(tag, f"{name}: the old path works, nothing went past the proxy", proxied() is True and no_leak(w), (proxied(), w))
    check(tag, f"{name}: nothing of the trial is left", "lookup 21" not in net() and "tp_tmp" not in net() and not any(rt(f, t) for f in BOTH for t in (210, 211)), differs(A_net))
    for c in ("restart", "reapply", "restart"):
        rc = script(c); check(tag, f"{name}: {c} works, theirs is the same", rc == "0" and now() == want and proxied() is True, (rc, now(), sh("tail -n2 /tmp/r.log")))
    ident, s = ui.trial(OTHER); check(tag, f"{name}: one more trial leaves it alone", on(s) and now() == want, (now(), s)); ui.act("rollback", ident or "0"); s = ui.wait("idle", "rollback_incomplete")
    check(tag, f"{name}: and one more rollback", s["stage"] == "idle" and now() == want and proxied() is True, (s["stage"], now()))
    for c in ("stop", "a second stop"):
        service("stop"); log[f"3 after {c}"] = snap(); check(tag, f"{name}: {c} does not take it away", now() == want, now())
    check(tag, f"{name}: ours are gone", "lookup 10" not in net() and "tp_" not in net(), differs(A_net))
    rc = service("start"); check(tag, f"{name}: a start uses it as it is", rc == "0" and now() == want and proxied() is True, (rc, now(), sh("tail -n2 /tmp/r.log")))
    service("stop"); check(tag, f"{name}: and leaves it again", now() == want, now()); log["4 after start and stop"] = snap()
    for f in fams: sh(f"ip {f} route del local {ANY[f]} dev lo table 100")
    service("start"); check(tag, f"{name}: without it all is ours again", net() == A_net and proxied() is True, differs(A_net))
    bare(A_net, tag)


def foreign_back(ui, flow):
    info = {}
    for fams in (("-4",), ("-6",), BOTH): came_back(ui, flow, "P0-2f", "by hand", fams, info)
    return info
def foreign_late(ui, flow):
    info = {}
    for fams in (("-4",), ("-6",)): came_back(ui, flow, "P0-2g", "timeout", fams, info)
    return info


# Things with protocol 221 that have nothing to do with our settings.
R = "ip -N -4 rule show | grep 'lookup 390'; ip -N -6 rule show | grep 'lookup 390'"; W = "ip -N -4 route show table 390; ip -N -6 route show table 390"
ALONE = "; ".join(f"ip {f} rule add fwmark 0x800/0x800 lookup 390 priority 509 protocol 221; ip {f} route add local {ANY[f]} dev lo table 390 proto 221; ip {f} rule add fwmark 0x1/0xf lookup 392 priority 20001 protocol 221" for f in BOTH)


def foreign_owners(ui, flow):
    info = {}; A_net, A_disk = net(), disk()

    # h, i: protocol 221 in a table and with a mark that were never in our settings
    for f in BOTH:
        theirs("P0-2i", f"their rule {f}", f"ip {f} rule add fwmark 0x800/0x800 lookup 390 priority 509 protocol 221", f"ip -N {f} rule show | grep 'lookup 390'", "509:")
        theirs("P0-2h", f"their route {f}", f"ip {f} route add local {ANY[f]} dev lo table 390 proto 221", f"ip -N {f} route show table 390", "proto 221")
    rules, routes = sh(R), sh(W); log = info["protocol 221 elsewhere"] = {"before": snap()}
    def still(when):
        check("P0-2i", f"{when}: their rules are the same", sh(R) == rules, sh(R)); check("P0-2h", f"{when}: their routes are the same", sh(W) == routes, sh(W))
    rc = service("restart"); log["after a restart"] = snap(); check("P0-2i", "restart ends well", rc == "0", rc); still("restart")
    for c in ("reapply", "refresh"): script(c); still(c)
    sh("ip addr add 192.168.55.1/24 dev br-lan"); script("refresh"); still("refresh with a new address"); sh("ip addr del 192.168.55.1/24 dev br-lan"); script("refresh")
    ident, s = ui.trial(OTHER); still("on trial"); ui.act("rollback", ident or "0"); s = ui.wait("idle", "rollback_incomplete"); still("rollback"); check("P0-2i", "the rollback ends well", s["stage"] == "idle", s)
    ident, s = ui.trial({"tpx_nft_table": "tp_tmp"}); ui.act("confirm", ident or "0"); ui.wait("idle"); still("confirmed")
    ident, s = ui.trial({"tpx_nft_table": "tp_mgr"}); ui.act("confirm", ident or "0"); ui.wait("idle"); still("confirmed again")
    for c in ("stop", "stop", "start"): service(c); still(c)
    log["after a stop and a start"] = snap(); check("P0-2i", "the traffic goes through the proxy", proxied() is True, proxied()); bare(A_net, "P0-2i")

    # j: the same mark with another mask
    masks = [f"ip {f} rule add fwmark 0x1/0xff lookup 100 priority 10000 protocol 221; ip {f} rule add fwmark 0x1/0xf lookup 392 priority 20001 protocol 221" for f in BOTH]
    look = "ip -N -4 rule show | grep -E '0x1/0xff? '; ip -N -6 rule show | grep -E '0x1/0xff? '"
    want = theirs("P0-2j", "their rules with other masks", "; ".join(masks), look, "0x1/0xff lookup 100"); log = info["other masks"] = {"before": snap()}
    check("P0-2j", "all four of them", len(want.split("\n")) == 4, want)
    for c in ("restart", "stop", "start"): rc = service(c); check("P0-2j", f"{c}: theirs are the same", rc == "0" and sh(look) == want, (rc, sh(look)))
    ident, s = ui.trial(dict(OTHER, tpx_fwmark_tcp="0x10", tpx_fwmark_udp="0x20")); check("P0-2j", "a trial with other marks: theirs are the same", on(s) and sh(look) == want, sh(look))
    ui.act("rollback", ident or "0"); s = ui.wait("idle", "rollback_incomplete"); check("P0-2j", "the rollback too", s["stage"] == "idle" and sh(look) == want and proxied() is True, (s["stage"], sh(look)))
    service("stop"); log["after a stop"] = snap(); check("P0-2j", "after a stop only theirs are left", sh(look) == want and "0x1/0x1" not in net(), net()[-600:]); bare(A_net, "P0-2j")

    # k: the same priority, mark and table, one more condition, and it comes first in the kernel's list
    for proto in ("", " protocol 221"):
        kind = "with protocol 221" if proto else "without a protocol"; look = "ip -N -4 rule show | grep 'iif lo'; ip -N -6 rule show | grep 'iif lo'"
        service("stop"); want = theirs("P0-2k", f"their narrower rules {kind}", "; ".join(f"ip {f} rule add iif lo fwmark 0x1/0x1 lookup 100 priority 10000{proto}" for f in BOTH), look, "iif lo")
        log = info[f"the same priority, {kind}"] = {"before": snap()}
        rc = service("start"); check("P0-2k", f"{kind}: a start next to them", rc == "0" and sh(look) == want and proxied() is True, (rc, sh(look)))
        rc = service("restart"); check("P0-2k", f"{kind}: a restart", rc == "0" and sh(look) == want, sh(look))
        # The kernel would remove the first rule that fits, theirs. Ours stays then, and a trial that cannot take it away is undone.
        ident, s = ui.trial(dict(OTHER, tpx_fwmark_tcp="0x10", tpx_fwmark_udp="0x20")); check("P0-2k", f"{kind}: a trial that takes ours away" + (" is undone and says why" if proto else ""), (s["stage"] == "idle" and "msg err" in s["html"] and "0x1 100 10000" in s["html"] if proto else on(s)) and sh(look) == want, (s, sh(look)))
        ui.act("rollback", ident or "0"); s = ui.wait("idle", "rollback_incomplete"); check("P0-2k", f"{kind}: the rollback", s["stage"] == "idle" and sh(look) == want and proxied() is True, (s, sh(look)))
        service("stop"); log["after a stop"] = snap(); check("P0-2k", f"{kind}: a stop", sh(look) == want, sh(look))
        sh("; ".join(f"ip {f} rule del iif lo priority 10000" for f in BOTH)); service("stop"); check("P0-2k", f"{kind}: when they are gone, a stop leaves nothing of ours", "lookup 10" not in net(), net()[-400:]); service("start"); check("P0-2k", f"{kind}: as it was", net() == A_net, differs(A_net))
    bare(A_net, "P0-2k")

    # l: one table for TCP and UDP
    shared = {"tpx_rttab_tcp": "220", "tpx_rttab_udp": "220"}
    ident, s = ui.trial(shared); ui.act("confirm", ident or "0"); ui.wait("idle"); time.sleep(1); S_net = net(); S_disk = disk()
    check("P0-2l", "one table for both: one route, two rules", len(rt("-4", 220).split("\n")) == 1 and len(lines("-4", "lookup 220").split("\n")) == 2 and proxied() is True, (rt("-4", 220), lines("-4", "lookup 220")))
    t0 = time.time(); ident, s = ui.trial({"tpx_rttab_udp": "211"}); check("P0-2l", "UDP moves to another table: the route stays for TCP", on(s) and all("default dev lo" in rt(f, 220) for f in BOTH) and proxied() is True, (rt("-4", 220), proxied()))
    ui.act("rollback", ident or "0"); ui.wait("idle", "rollback_incomplete"); check("P0-2l", "and comes back", net() == S_net and no_leak(flow.since(t0)), differs(S_net))
    ident, s = ui.trial({"tpx_rttab_tcp": "210", "tpx_rttab_udp": "211"}); look = "ip -N -4 route show table 220; ip -N -6 route show table 220"
    want = theirs("P0-2l", "their routes in the shared table", "; ".join(f"ip {f} route add local {ANY[f]} dev lo table 220" for f in BOTH), look, "default dev lo")
    ui.act("rollback", ident or "0"); s = ui.wait("idle", "rollback_incomplete"); check("P0-2l", "the rollback uses them for both and does not take them", s["stage"] == "idle" and sh(look) == want and proxied() is True, (s["stage"], sh(look)))
    ident, s = ui.trial({"tpx_rttab_udp": "211"}); check("P0-2l", "UDP moves away: theirs is the same", on(s) and sh(look) == want and proxied() is True, sh(look)); ui.act("rollback", ident or "0"); ui.wait("idle", "rollback_incomplete")
    service("stop"); check("P0-2l", "a stop leaves them", sh(look) == want, sh(look)); sh("ip route flush table 220; ip -6 route flush table 220"); service("start"); check("P0-2l", "without them all is ours again", net() == S_net and disk() == S_disk, differs(S_net))
    ident, s = ui.trial({"tpx_rttab_tcp": "100", "tpx_rttab_udp": "101"}); ui.act("confirm", ident or "0"); ui.wait("idle"); time.sleep(1); check("P0-2l", "back to two tables", net() == A_net, differs(A_net)); A_disk = disk(); bare(A_net, "P0-2l")

    # m: no record of what we have made, or a damaged one
    look = R + "; " + W + "; ip -N -4 rule show | grep 'lookup 392'; ip -N -6 rule show | grep 'lookup 392'"; every = "/var/run/tproxy-manager.state /var/run/tproxy-manager.state.recovery /var/run/tproxy-manager.owned"
    for what, spoil in (("the state is gone", "rm -f /var/run/tproxy-manager.state"), ("every record is gone", f"rm -f {every}"),
                        ("the records are garbage", f"for f in {every}; do [ ! -f $f ] || dd if=/dev/urandom bs=300 count=1 of=$f 2>/dev/null; done"),
                        ("the records are cut short", f"for f in {every}; do [ ! -f $f ] || {{ head -c 25 $f > /tmp/cut; cat /tmp/cut > $f; }}; done")):
        want = theirs("P0-2m", f"{what}: things with protocol 221 that are not ours", ALONE, look, "lookup 392"); extra = differs(A_net)
        sh(spoil); rc = service("restart"); check("P0-2m", f"{what}: a restart works and leaves them", rc == "0" and sh(look) == want and proxied() is True, (rc, sh(look), sh("tail -n2 /tmp/r.log")))
        check("P0-2m", f"{what}: nothing is there twice", len(lines("-4", "lookup 100").split("\n")) == 1 and len(rt("-4", 100).split("\n")) == 1, (lines("-4", "lookup 100"), rt("-4", 100)))
        sh(spoil); service("stop"); check("P0-2m", f"{what}: a stop leaves them", sh(look) == want and "table inet tp_mgr" not in net(), sh(look))
        info[f"{what}: left after a stop"] = sh("ip -N -4 rule show; ip -N -6 rule show; ip -N -4 route show table 100; ip -N -6 route show table 100")
        for i in range(3): service("start"); sh(spoil); service("stop")
        service("start"); check("P0-2m", f"{what}: repeated starts and stops do not pile up", differs(A_net) == extra and proxied() is True, (proxied(), extra, differs(A_net))); bare(A_net, "P0-2m")
    return info


def foreign_faults(ui, flow):
    info = {}; sh(HOOK); A_net, A_disk = net(), disk()

    # n: killed in the middle; their route comes before the next start
    C = "uci set tproxy-manager.main.nft_table=tp_c; uci set tproxy-manager.main.fwmark_tcp=0x10; uci set tproxy-manager.main.fwmark_udp=0x20; uci set tproxy-manager.main.rttab_tcp=210; uci set tproxy-manager.main.rttab_udp=211; uci commit tproxy-manager"
    back = "cp /tmp/A.conf /etc/config/tproxy-manager"; sh("cp /etc/config/tproxy-manager /tmp/A.conf")
    hang = "%s) $R \"$@\"; : > /tmp/hung; sleep 100; exit 1 ;;"
    points = (("a rule has been added", "ip", 'case "$*" in ' + hang % '*"rule add"*"0x10/"*' + " esac", False), ("a route has been added", "ip", 'case "$*" in ' + hang % '*"-6 route add"*"table 210"*' + " esac", False),
              ("everything is replaced, the state is not written", "mv", 'case "$*" in *tproxy-manager.state*) : > /tmp/hung; sleep 100; exit 1 ;; esac', True))
    for point, prog, body, swapped in points:
        for after in ("start", "stop"):
            what = f"killed when {point}, then {after}"; sh(C); hook(prog, body)
            sh("setsid sh -c 'echo $$ > /tmp/crash; exec /usr/bin/tproxy-manager.sh -q start' >/dev/null 2>&1 </dev/null & for i in $(seq 30); do [ -f /tmp/hung ] && break; sleep 1; done; kill -9 -$(cat /tmp/crash)")
            hung = sh("ls /tmp/hung 2>/dev/null"); unhook(); sh(back); T = 100 if swapped else 390; look = f"ip -N -4 route show table {T}; ip -N -6 route show table {T}"
            check("P0-2n", f"{what}: it was in the middle", hung and "lookup 210" in net(), differs(A_net))
            want = theirs("P0-2n", f"{what}: their routes in table {T}", "; ".join(f"ip {f} route add local {ANY[f]} dev lo table {T}" + ("" if swapped else " proto 221") for f in BOTH), look, "default dev lo")
            rc = service(after); left = net()
            check("P0-2n", f"{what}: nothing of the broken start is left", rc == "0" and "tp_c" not in left and "lookup 21" not in left and not any(rt(f, t) for f in BOTH for t in (210, 211)), (rc, differs(A_net)))
            check("P0-2n", f"{what}: theirs are the same", sh(look) == want, sh(look))
            if after == "start": check("P0-2n", f"{what}: it works", "table inet tp_mgr" in left and proxied() is True, proxied()); service("stop"); check("P0-2n", f"{what}: a stop leaves theirs", sh(look) == want and "lookup 10" not in net(), sh(look))
            bare(A_net, "P0-2n")
    # the same in a trial, and the executor is killed
    ident, _ = ui.prepare(OTHER); hook("mv", points[2][2]); ui.act("start", ident or "0"); sh("for i in $(seq 30); do [ -f /tmp/hung ] && break; sleep 1; done"); look = "ip -N -4 route show table 100; ip -N -6 route show table 100"
    want = theirs("P0-2n", "killed on trial: their routes in the previous table", "; ".join(f"ip {f} route add local {ANY[f]} dev lo table 100" for f in BOTH), look, "default dev lo")
    unhook(); sh(f"kill -9 $(cut -d' ' -f1 {RAM}/runner)"); s = ui.wait("idle", "rollback_incomplete", seconds=40); time.sleep(1)
    check("P0-2n", "killed on trial: undone by the next executor, theirs are the same", s["stage"] == "idle" and sh(look) == want and proxied() is True and "tp_tmp" not in net() and disk() == A_disk, (s["stage"], sh(look), sh(CLI + " status"))); bare(A_net, "P0-2n")

    # p: again and again, with things of others around
    sh(ALONE); ident, s = ui.trial(OTHER); sh("; ".join(f"ip {f} route add local {ANY[f]} dev lo table 100" for f in BOTH)); ui.act("rollback", ident or "0"); ui.wait("idle", "rollback_incomplete")
    first, t0 = snap(), time.time(); look = look + "; " + R + "; " + W; want = sh(look)
    for i in range(10): ident, s = ui.trial(OTHER); ui.act("rollback", ident or "0"); ui.wait("idle", "rollback_incomplete")
    check("P0-2p", "ten more trials: exactly the same objects", not moved(first) and sh(look) == want, moved(first))
    w = flow.since(t0); check("P0-2p", "and no gap or leak", no_leak(w), w)
    for i in range(10): script("restart")
    check("P0-2p", "ten restarts: the same", not moved(first), moved(first))
    for i in range(5): service("stop"); service("start")
    check("P0-2p", "five stops and starts: the same", not moved(first) and proxied() is True, moved(first))
    service("stop"); check("P0-2p", "after a stop only theirs are left", sh(look) == want and "tp_" not in net() and "lookup 10" not in net(), sh(look)); info["after many trials and a stop"] = snap(); bare(A_net, "P0-2p")

    # r: it appears between our check and our command
    M = dict(OTHER, tpx_fwmark_tcp="0x10", tpx_fwmark_udp="0x20")
    for f in BOTH:
        for what, when, cmd, look, word, fits in (
                ("an equal route", '*"%s route "[ar]*" local "*"table 210"*' % f, f"route add local {ANY[f]} dev lo table 210", f"ip -N {f} route show table 210", "default dev lo", True),
                ("an equal route with protocol 221", '*"%s route "[ar]*" local "*"table 210"*' % f, f"route add local {ANY[f]} dev lo table 210 proto 221", f"ip -N {f} route show table 210", "proto 221", True),
                ("an equal rule with protocol 221", '*"%s rule add"*"0x10/"*' % f, "rule add fwmark 0x10/0x10 lookup 210 priority 10000 protocol 221", f"ip -N {f} rule show | grep 0x10/0x10", "proto 221", True),
                ("a route that leads elsewhere", '*"%s route "[ar]*" local "*"table 210"*' % f, "route add unreachable default table 210", f"ip -N {f} route show table 210", "7 default", False)):
            what = f"{what} ({f})"; ident, _ = ui.prepare(M); t0 = time.time(); hook("ip", f'case "$*" in {when}) [ -f /tmp/raced ] || {{ $R {f} {cmd} && : > /tmp/raced; {look.replace("ip -N", "$R -N", 1)} > /tmp/theirs; }} ;; esac')
            ui.act("start", ident or "0"); s = ui.wait("pending", "idle", "rollback_incomplete"); want = sh("cat /tmp/theirs"); ran = sh("ls /tmp/raced 2>/dev/null"); unhook()
            check("P0-2r", f"{what}: came in between", ran and word in want, want)
            if fits: check("P0-2r", f"{what}: used as it is or refused, not changed", s["stage"] in ("pending", "idle") and sh(look) == want and proxied() is True, (s["stage"], sh(look), proxied()))
            else: check("P0-2r", f"{what}: the trial is undone and says so", s["stage"] == "idle" and "msg err" in s["html"] and sh(look) == want, (s, sh(look)))
            if s["stage"] == "pending": ui.act("rollback", ident); s = ui.wait("idle", "rollback_incomplete")
            time.sleep(1); info[f"{what} in between"] = {"theirs": want, "after the rollback": sh(look)}
            check("P0-2r", f"{what}: it outlives the rollback", s["stage"] == "idle" and sh(look) == want, (s["stage"], sh(look)))
            w = info[f"{what} in between"]["traffic"] = flow.since(t0)
            check("P0-2r", f"{what}: no leak, the settings are as before", no_leak(w) and disk() == A_disk, w); bare(A_net, "P0-2r")
        ident, s = ui.trial(OTHER); hook("ip", f'case "$*" in *"{f} route "[ar]*" local "*"table 100"*) [ -f /tmp/raced ] || {{ $R {f} route add local {ANY[f]} dev lo table 100 && : > /tmp/raced; $R -N {f} route show table 100 > /tmp/theirs; }} ;; esac')
        ui.act("rollback", ident or "0"); s = ui.wait("idle", "rollback_incomplete"); want = sh("cat /tmp/theirs"); ran = sh("ls /tmp/raced 2>/dev/null"); unhook()
        check("P0-2r", f"during the rollback ({f}): came in between", ran and "default dev lo" in want, want)
        check("P0-2r", f"during the rollback ({f}): used, not taken over", s["stage"] == "idle" and rt(f, 100) == want and proxied() is True, (s["stage"], rt(f, 100)))
        service("stop"); check("P0-2r", f"during the rollback ({f}): and outlives a stop", rt(f, 100) == want, rt(f, 100)); bare(A_net, "P0-2r")

    # s: what came into the previous table leads elsewhere, or a rule takes our packets
    for f in BOTH:
        for what, cmd in (("a route that leads nowhere", "route add unreachable default table 100"), ("a route to another interface", "route add default dev br-lan metric 5 table 100"), ("a route to one network", f"route add {'192.0.2.0/24' if f == '-4' else '2001:db8:99::/64'} dev lo table 100")):
            what = f"{what} ({f})"; ident, s = ui.trial(OTHER); t0 = time.time(); want = theirs("P0-2s", what, f"ip {f} {cmd}", f"ip -N {f} route show table 100", "default" if "default" in cmd else "dev lo"); ui.act("rollback", ident or "0"); s = ui.wait("idle", "rollback_incomplete"); time.sleep(1.2)
            info[f"conflict: {what}"] = {"theirs": want, "after the rollback": snap(), "status": re.sub(r"id=\w+", "id=", sh(CLI + " status")), "traffic": probe()}
            check("P0-2s", f"{what}: theirs is the same", rt(f, 100).split("\n")[0] == want if "network" not in what else want in rt(f, 100), rt(f, 100)); check("P0-2s", f"{what}: all traffic goes through the proxy", proxied() is True and no_leak(flow.since(t0)), (s["stage"], proxied()))
            check("P0-2s", f"{what}: the page says what is not as before", "100" in s["html"] and "msg err" in s["html"], s)
            check("P0-2s", f"{what}: the settings are as before", disk() == A_disk, main("rttab_tcp"))
            service("stop"); check("P0-2s", f"{what}: a stop takes only ours", rt(f, 100) == want and "tp_" not in net() and "lookup" not in "\n".join(l for l in net().split("\n") if "fwmark" in l), (rt(f, 100), net()[-300:]))
            if ui.state()["stage"] != "idle": sh(f"{CLI} rollback; {CLI} discard")
            bare(A_net, "P0-2s")
        ident, s = ui.trial(M); look = f"ip -N {f} rule show | grep 'lookup 300'"; want = theirs("P0-2s", f"their rule for our mark ({f})", f"ip {f} rule add fwmark 0x1/0xff lookup 300 priority 90; ip {f} route add unreachable default table 300", look, "lookup 300")
        ui.act("rollback", ident or "0"); s = ui.wait("idle", "rollback_incomplete"); info[f"conflict: their rule for our mark ({f})"] = {"status": re.sub(r"id=\w+", "id=", sh(CLI + " status")), "page": s, "after": snap()}
        check("P0-2s", f"their rule for our mark ({f}): said that the way back is not complete", s["stage"] == "rollback_incomplete" and "0x1" in s["html"], s); check("P0-2s", f"their rule for our mark ({f}): it is the same", sh(look) == want and "table inet tp_mgr" in net() and "tp_tmp" not in net(), sh(look))
        sh(f"ip {f} rule del priority 90; ip {f} route flush table 300"); ui.act("rollback", ident or "0"); s = ui.wait("idle", seconds=40); check("P0-2s", f"their rule for our mark ({f}): when it is gone, a retry finishes", s["stage"] == "idle" and net() == A_net and disk() == A_disk and proxied() is True, (s["stage"], differs(A_net)))
        if s["stage"] != "idle": sh(f"{CLI} discard")
        bare(A_net, "P0-2s")
    return info


def foreign_package(ui, flow):
    """Start it on an image of a version that did not mark its objects (26.12.27)."""
    info = {}; A_net = net(); had = "proto 221" in A_net; check("P0-2o", "the old version has no marks", not had, A_net[-300:])
    # The settings have moved to other tables; their routes are in the ones that were ours.
    sh("uci set tproxy-manager.main.rttab_tcp=210; uci set tproxy-manager.main.rttab_udp=211; uci commit tproxy-manager; /etc/init.d/tproxy-manager restart")
    check("P0-2o", "the old version works with tables 210 and 211", proxied() is True and "lookup 210" in net() and not rt("-4", 100), (proxied(), rt("-4", 100)))
    make = "; ".join(f"ip {f} route add local {ANY[f]} dev lo table 100; ip {f} rule add fwmark 0x1/0xff lookup 100 priority 20000; ip {f} rule add fwmark 0x800/0x800 lookup 390 priority 509 protocol 221; ip {f} route add local {ANY[f]} dev lo table 390 proto 221" for f in BOTH)
    look = "for f in -4 -6; do ip -N $f rule show | grep -E 'lookup (100|390)'; for t in 100 390; do ip -N $f route show table $t; done; done"
    want = theirs("P0-2o", "their routes in the old tables and things with protocol 221", make + "; true", look, "lookup 390"); check("P0-2o", "all eight of them", len(want.split("\n")) == 8, want)
    other = stranger("strangers"); info["before the update"] = snap()
    same = lambda: sh(look) == want and sh("nft -s list table inet strangers") == other
    ours = lambda n: [l for f in BOTH for l in lines(f, f"lookup {n}").split("\n") + rt(f, n).split("\n") if l]
    check("P0-2o", "the update is installed", install() == "0", sh("tail -4 /tmp/up.log")); time.sleep(3); info["after the update"] = snap()
    check("P0-2o", "theirs are the same", same(), sh(look)); check("P0-2o", "ours are taken over, each only once", all(len(ours(t)) == 4 and all("proto 221" in l for l in ours(t)) for t in (210, 211)), ours(210))
    check("P0-2o", "the traffic goes through the proxy", proxied() is True, proxied())
    ui = Luci(); ident, s = ui.trial({"tpx_rttab_tcp": "220", "tpx_rttab_udp": "221"}); ui.act("rollback", ident or "0"); s = ui.wait("idle", "rollback_incomplete"); check("P0-2o", "a trial and a rollback after that", s["stage"] == "idle" and same() and proxied() is True and not ours(220), (s["stage"], ours(220)))
    if os.environ.get("STAND_PKG2"):
        global PKG
        PKG = os.environ["STAND_PKG2"]; now = net(); check("P0-2o", "one more update", install() == "0", sh("tail -4 /tmp/up.log")); time.sleep(3); check("P0-2o", "changes nothing", net() == now and same(), differs(now))
    # a state of the old version that is not true any more: its route has gone and theirs is there
    service("stop"); check("P0-2o", "a stop takes only ours", same() and not ours(210) and not ours(211), (sh(look), ours(210)))
    sh("mkdir -p /var/run; printf 'NFT_TABLE=tp_mgr\\nFWMARK_TCP=0x1\\nFWMARK_UDP=0x2\\nRTTAB_TCP=100\\nRTTAB_UDP=101\\nRULE_PRIO_TCP=10000\\nRULE_PRIO_UDP=10001\\nIPV6_ENABLED=1\\n' > /var/run/tproxy-manager.state"); rc = service("start")
    check("P0-2o", "an old record that names their table proves nothing: a start", rc == "0" and same() and proxied() is True, (rc, sh(look)))
    sh("sed -i '/^MARKED\\|^OWN/d; s/^RTTAB_TCP=.*/RTTAB_TCP=100/' /var/run/tproxy-manager.state"); service("stop"); check("P0-2o", "and a stop", same(), sh(look)); service("start")

    out = sh(("opkg remove tproxy-manager" if PKG.endswith("ipk") else "apk del tproxy-manager") + " >/tmp/rm.log 2>&1; echo $?"); info["after the removal"] = snap(); left = net()
    check("P0-2q", "the package is removed", out == "0" and sh("ls /usr/bin/tproxy-manager.sh 2>/dev/null") == "", sh("tail -5 /tmp/rm.log"))
    check("P0-2q", "theirs are the same", same(), sh(look)); check("P0-2q", "nothing of ours is left", "tp_mgr" not in left and "lookup 21" not in left and not ours(210) and not ours(211) and not rt("-4", 101), left[-400:])
    return info


if __name__ == "__main__":
    # The firewall of OpenWrt drops new connections over 25 a second, those to the proxy too.
    # The control traffic together with the requests of the test goes over that.
    sh("uci set firewall.@defaults[0].syn_flood=0; uci commit firewall; fw4 -q reload; nft delete chain inet fw4 syn_flood 2>/dev/null; sleep 1")
    ui, flow = Luci(), Flow()
    ui.form(); t = time.time()
    try:
        info = {"core": core, "faults": faults, "package": package, "record": record, "foreign": foreign, "udp": udp,
                "foreign-back": foreign_back, "foreign-late": foreign_late, "foreign-owners": foreign_owners, "foreign-faults": foreign_faults, "foreign-package": foreign_package}[GROUP](ui, flow)
    except Exception as e:
        import traceback; traceback.print_exc(); check("-", "the run ended early", False, repr(e)); info = {}
    bad = sum(not r["ok"] for r in results)
    print(json.dumps(info)); print(f"\n{len(results) - bad} passed, {bad} failed, {time.time() - t:.0f} s")
    if len(sys.argv) > 3: json.dump({"guest": NAME, "group": GROUP, "info": info, "results": results}, open(sys.argv[3], "w"), indent=1)
    sys.exit(1 if bad else 0)
