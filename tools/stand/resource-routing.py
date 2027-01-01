#!/usr/bin/env python3
"""resource-routing.py <guest> [--only R02,R12] [--csv file]

Scenarios of resource routing on a running guest (stand.sh up with
STAND_INTERNET=resource_net.py). Every verdict comes from the far side: what the server saw and
what was on the WAN wire, not from what the router says about itself. A case that expects
something wrong on purpose must fail, and is reported as PASS only when it does.
"""
import argparse, csv, json, os, re, subprocess, sys, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
ap = argparse.ArgumentParser()
ap.add_argument("guest"); ap.add_argument("--only", default=""); ap.add_argument("--csv", default="")
A = ap.parse_args()
ROWS = []
PROXY = ("203.0.113.50", "2001:db8:f::50")
LIB = "/usr/libexec/tproxy-manager/"


def stand(*args, data=None, check=False, wait=120):
    p = subprocess.run([HERE + "/stand.sh", args[0], A.guest, *args[1:]], input=data, capture_output=True, text=True, timeout=wait)
    if check and p.returncode:
        raise RuntimeError("%s: %s" % (args[:2], (p.stderr or p.stdout)[-400:]))
    return p.stdout


def ssh(cmd, data=None, check=False, wait=120):
    return stand("ssh", cmd, data=data if data is not None else "", check=check, wait=wait)


def control(method, path, value=None):
    code = "import sys,urllib.request as u; print(u.urlopen(u.Request('http://198.51.100.1:8099'+sys.argv[2],method=sys.argv[1],data=sys.stdin.buffer.read() or None)).read().decode())"
    return subprocess.run(["docker", "exec", "-i", "tpm-stand-wan-" + A.guest, "python3", "-I", "-c", code, method, path],
                          input=json.dumps(value) if value is not None else "", capture_output=True, text=True, timeout=30).stdout


def rows(what, after=0):
    return [json.loads(x) for x in control("GET", "/%s?after=%d" % (what, after)).splitlines() if x]


def ask(requests, client="lan"):
    p = subprocess.run(["docker", "exec", "-i", "tpm-stand-%s-%s" % (client, A.guest), "python3", "-I", "/stand/resource_client.py"],
                       input=json.dumps(requests), capture_output=True, text=True, timeout=120)
    return [json.loads(x) for x in p.stdout.splitlines()]


def first(request, limit=60, every=0.1):
    """When the first of the requests worked that a LAN client makes one after another."""
    p = subprocess.run(["docker", "exec", "-i", "tpm-stand-lan-" + A.guest, "python3", "-I", "/stand/resource_client.py", "first"],
                       input=json.dumps(dict(request, every=every, limit=limit)), capture_output=True, text=True, timeout=limit + 30)
    return float(p.stdout.strip() or 0) or None


class Watch:
    """What reached the servers and the wire since it was made."""
    def __init__(self):
        self.wire0, self.log0 = len(rows("wire")), len(rows("log"))

    def wire(self, *addrs):
        return [r for r in rows("wire", self.wire0) if r["dst"] in addrs]

    def leaks(self, name):
        """Requests for the name that came from the router itself."""
        return [r for r in rows("log", self.log0) if r["kind"] in ("request", "udp", "hello") and r.get("name") == name and r.get("way") != "remote"]


def say(rid, case, ok, detail=""):
    ROWS.append((rid, case, "PASS" if ok else "FAIL", detail))
    print("  %-4s %-72s %s%s" % (rid, case, "PASS" if ok else "FAIL", "" if ok else "  <- " + str(detail)[:900]), flush=True)
    return ok


def v6(n):
    return "2001:db8:f:1::%x" % n


def v4(n):
    return "203.0.113.%d" % n


def outcome(r):
    return r["way"] if r["ok"] else "refused"


# ---------------------------------------------------------------- the router

INBOUNDS = {"inbounds": [
    {"tag": "socks", "listen": "127.0.0.1", "port": 10808, "protocol": "socks", "settings": {"auth": "noauth", "udp": True}},
    {"tag": "redirect", "listen": "::", "port": 61219, "protocol": "dokodemo-door", "settings": {"network": "tcp", "followRedirect": True},
     "streamSettings": {"sockopt": {"tproxy": "tproxy"}}, "sniffing": {"enabled": True, "destOverride": ["http", "tls"]}},
    {"tag": "tproxy", "listen": "::", "port": 61219, "protocol": "dokodemo-door", "settings": {"network": "udp", "followRedirect": True},
     "streamSettings": {"sockopt": {"tproxy": "tproxy"}}, "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]}}]}
IN = ["redirect", "tproxy"]
ROUTING = {"routing": {"rules": [
    {"type": "field", "inboundTag": IN, "domain": ["full:y.example"], "outboundTag": "block"},
    {"type": "field", "inboundTag": IN, "domain": ["full:z.example"], "outboundTag": "direct"},
    {"type": "field", "inboundTag": IN, "outboundTag": "proxy"}]}}
SPLIT = "--payload=tls_client_hello --lua-desync=multisplit:pos=1,midsld"
DISORDER = "--payload=tls_client_hello --lua-desync=multidisorder:pos=1,midsld"


def config(**change):
    c = {"version": 1, "enabled": True, "rev": 1, "next": 50, "devices": [], "lists": [
        {"id": "l1", "name": "Protected", "entries": ["secret.example", v4(80), v6(80)]},
        {"id": "l2", "name": "Media", "entries": [v4(65), v6(65)], "dedicated": [v4(65), v6(65)]},
        {"id": "l3", "name": "CDN", "entries": ["cdn.media.example"]},
        {"id": "l4", "name": "Files", "entries": ["files.example"]},
        {"id": "l5", "name": "API", "entries": ["api.example"]}],
        "profiles": [{"id": "p1", "name": "Split", "tcp": True, "args": SPLIT}, {"id": "p2", "name": "Disorder", "tcp": True, "args": DISORDER}],
        "policies": [
        {"id": "r1", "name": "Protected by proxy", "list": "l1", "mode": "proxy"},
        {"id": "r2", "name": "Media early", "list": "l2", "mode": "zapret", "profile": "p1", "early": True, "unblocked": True},
        {"id": "r3", "name": "CDN", "list": "l3", "mode": "zapret", "profile": "p2"},
        {"id": "r4", "name": "Files", "list": "l4", "mode": "direct"},
        {"id": "r5", "name": "API", "list": "l5", "mode": "zapret_proxy", "profile": "p1"}]}
    c.update(change)
    return c


def put(path, value):
    ssh("cat > %s" % path, data=value if isinstance(value, str) else json.dumps(value))


def status():
    return dict(x.split("=", 1) for x in ssh(LIB + "safe-apply status").splitlines() if "=" in x)


def settle(*stages, wait=60):
    end = time.time() + wait
    while time.time() < end:
        s = status()
        if s.get("stage") in stages:
            return s
        time.sleep(0.4)
    return status()


def apply(c, confirm=True):
    """Returns (what the command said, the state after it)."""
    put("/tmp/rr.json", c)
    said = ssh(LIB + "resources apply /tmp/rr.json 2>&1; true")
    trial = next((x[3:] for x in said.splitlines() if x.startswith("id=")), None)
    if not trial:
        return said, None
    s = settle("pending", "idle")
    if confirm and s.get("stage") == "pending":
        ssh(LIB + "safe-apply confirm " + trial)
        s = settle("idle")
    return said, s


def trust():
    """The router believes the certificate of the stand's resources, as it does a real one."""
    pem = subprocess.run(["docker", "exec", "tpm-stand-wan-" + A.guest, "cat", "/tmp/stand.crt"], capture_output=True, text=True).stdout
    ssh("grep -q '# stand' /etc/ssl/certs/ca-certificates.crt || { echo '# stand'; cat; } >> /etc/ssl/certs/ca-certificates.crt", data=pem)


def ensure():
    """The usual settings, applied and confirmed."""
    trust()
    if ssh(LIB + "resources status").startswith("on") and getattr(ensure, "done", False):
        return
    said, s = apply(config())
    if "error: nothing" not in said and (not s or not s.get("last", "").startswith("confirmed")):
        raise RuntimeError("not applied: %s %s" % (said[-300:], s))
    ensure.done = True


# ---------------------------------------------------------------- scenarios

WAYS = [("media.example", 65, "split"), ("cdn.media.example", 66, "disorder"), ("files.example", 67, "direct"), ("api.example", 68, "split"),
        ("secret.example", 60, "remote"), ("shared-a.example", 60, "remote"), ("protected.example", 80, "remote"), ("x.example", 70, "remote"),
        ("y.example", 71, "refused"), ("z.example", 72, "direct")]


def r02():
    ensure()
    w = Watch()
    got = ask([dict(id="%s %d" % (n, f), name=n, addr=(v4 if f == 4 else v6)(a), wait=4) for n, a, _ in WAYS for f in (4, 6)])
    have = {r["id"]: r for r in got}
    for name, _, want in WAYS:
        for f in (4, 6):
            r = have["%s %d" % (name, f)]
            say("R02", "%s over IPv%d: %s" % (name, f, want), outcome(r) == want, "%s %s" % (outcome(r), r["error"]))
    say("R02", "protected resources were never on the wire", not w.wire(v4(80), v6(80)) and not w.leaks("secret.example"), w.wire(v4(80), v6(80)))
    # The same judgement with a wrong expectation has to say no.
    wrong = [n for n, _, want in WAYS if outcome(have[n + " 4"]) == {"split": "direct", "disorder": "split", "direct": "remote", "remote": "direct", "refused": "direct"}[want]]
    say("R02", "a wrong expectation is noticed for every way", not wrong, wrong)


def down():
    """The engine is stopped or restarts: nobody answers in the place of an intercepted address."""
    trust()
    code = """import json, socket, ssl, sys, time
def one(fam, a, p, udp):
    s = socket.socket(fam, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM); s.settimeout(1.5)
    try:
        s.connect((a, p))
        if udp: s.send(b"\\x12\\x34\\x01\\0\\0\\x01\\0\\0\\0\\0\\0\\0\\x07openwrt\\x03lan\\0\\0\\x01\\0\\x01")
        if p == 443 and not udp: s = ssl._create_unverified_context().wrap_socket(s, server_hostname="other.example")
        if p in (80, 443) and not udp: s.sendall(b"GET /cgi-bin/luci/ HTTP/1.0\\r\\nHost: other.example\\r\\n\\r\\n")
        d = s.recv(400)
        return "router" if b"403 Forbidden" in d or b"dropbear" in d or udp and p == 53 else "server"
    except ConnectionRefusedError: return "refused"
    except socket.timeout: return "silence"
    except OSError: return "broken"
    finally: s.close()
four, six, seconds = sys.argv[1], sys.argv[2], float(sys.argv[3])
end, out = time.time() + seconds, {}
while True:
    for fam, a in ((socket.AF_INET6, six),) + (((socket.AF_INET, four),) if not seconds else ()):
        for p, udp in ((443, 0), (80, 0), (22, 0), (8443, 0), (53, 1), (443, 1)):
            if seconds and udp: continue
            out.setdefault("%s %s %d" % (4 if fam == socket.AF_INET else 6, "udp" if udp else "tcp", p), []).append(one(fam, a, p, udp))
    if time.time() >= end: break
    time.sleep(0.1)
print(json.dumps(out))"""
    def client(seconds=0):
        p = subprocess.Popen(["docker", "exec", "-i", "tpm-stand-lan-" + A.guest, "python3", "-I", "-c", code, v4(20), v6(20), str(seconds)], stdout=subprocess.PIPE, text=True)
        return lambda: json.loads(p.communicate(timeout=90)[0])
    ports = ssh("uci -q get tproxy-manager.main.ports_file || echo /etc/tproxy-manager/tproxy-manager.ports").strip()
    ssh("cp /etc/config/tproxy-manager /tmp/keep.cfg; cp %s /tmp/keep.ports" % ports)
    try:
        for mode, text in (("bypass", ""), ("only", "tcp:1-65535\nudp:1-65535\n")):
            put(ports, text)
            ssh("uci set tproxy-manager.main.ipv6_enabled=1; uci set tproxy-manager.main.port_mode=%s; uci commit tproxy-manager; /etc/init.d/tproxy-manager restart" % mode)
            w = Watch(); ssh("/etc/init.d/xray stop; sleep 1"); got = client()()
            say("DOWN", "%s: the engine is stopped, IPv6 is refused at once" % mode, all(v == ["refused"] for k, v in got.items() if k[0] == "6"), got)
            say("DOWN", "%s: over IPv4 nobody answers either" % mode, all(v[0] in ("silence", "refused") for k, v in got.items() if k[0] == "4"), got)
            say("DOWN", "%s: and nothing goes past the proxy" % mode, not w.wire(v4(20), v6(20)), w.wire(v4(20), v6(20)))
            ssh("/etc/init.d/xray start; sleep 2"); got = client()()
            say("DOWN", "%s: with the engine every port works" % mode, all(got[k] == ["server"] for k in ("4 tcp 443", "6 tcp 443", "4 tcp 80", "6 tcp 80", "6 tcp 22")), got)
        w, end = Watch(), client(12)
        for _ in range(8):
            ssh("/etc/init.d/xray restart; sleep 2")
        got = [x for v in end().values() for x in v]
        say("DOWN", "three restarts under requests: %d answers of the servers, none of the router" % got.count("server"), got[-1] == "server" and got.count("server") >= 10 and "refused" in got and "router" not in got and not w.wire(v6(20)), got)
    finally:
        ssh("cp /tmp/keep.cfg /etc/config/tproxy-manager; cp /tmp/keep.ports %s; rm -f /tmp/keep.*; /etc/init.d/xray start; /etc/init.d/tproxy-manager restart; sleep 1" % ports)


def r09():
    ensure()
    w = Watch()
    got = {r["id"]: r for r in ask([
        dict(id="hidden", name=None, addr=v4(60), wait=4), dict(id="hidden6", name=None, addr=v6(60), wait=4),
        dict(id="shared", name="shared-a.example", addr=v4(60)), dict(id="secret", name="secret.example", addr=v4(60)),
        # a name of a list at the address of another resource, as after a wrong DNS answer
        dict(id="liar", name="secret.example", addr=v4(67)), dict(id="liar early", name="files.example", addr=v4(80)),
        dict(id="unknown", name=None, addr=v4(67), port=7000, kind="tcp"), dict(id="udp", name=None, addr=v4(60), port=7001, kind="udp")])}
    for key, text in (("hidden", "no name at a shared address goes to the proxy"), ("hidden6", "the same over IPv6"), ("shared", "a neighbour at the shared address"),
                      ("secret", "the protected name at the shared address"), ("liar", "the protected name at an address of a direct resource"),
                      ("liar early", "another name at a protected address")):
        say("R09", text + ": remote", outcome(got[key]) == "remote", "%s %s" % (outcome(got[key]), got[key]["error"]))
    # An engine waits for a name for a fraction of a second only.
    late = {r["id"]: r for r in ask([dict(id=n, name=n, addr=v4(a), pause=1.5) for n, a in (("secret.example", 60), ("files.example", 67), ("cdn.media.example", 66))])}
    say("R09", "a client that is late with its hello: the protected name is remote", outcome(late["secret.example"]) == "remote", late["secret.example"])
    say("R09", "a client that is late with its hello: the others do not go directly", all(outcome(r) == "remote" for r in late.values()), late)
    for key, text in (("unknown", "an unknown protocol"), ("udp", "unknown UDP")):
        say("R09", text + " comes out of the proxy", got[key]["ok"] and got[key]["src"] in PROXY, got[key])
    say("R09", "nothing went to the shared address past the proxy", not w.wire(v4(60), v6(60)), w.wire(v4(60), v6(60)))


def r12():
    ensure()
    pids = ssh("pidof nfqws2").split()
    say("R12", "two handlers are running", len(pids) == 2, pids)
    batch = [dict(id=n, name=n, addr=v4(a), wait=3) for n, a in (("media.example", 65), ("cdn.media.example", 66), ("secret.example", 60), ("files.example", 67))]
    # procd would bring them back at once: hold them stopped, then kill them for good.
    ssh("/etc/init.d/tproxy-manager-resources running; for p in $(pidof nfqws2); do kill -STOP $p; done")
    w = Watch()
    got = {r["id"]: outcome(r) for r in ask(batch)}
    ssh("for p in $(pidof nfqws2); do kill -CONT $p; done")
    say("R12", "handlers that hang: strict resources are refused", got["media.example"] == got["cdn.media.example"] == "refused", got)
    say("R12", "handlers that hang: the others work", got["secret.example"] == "remote" and got["files.example"] == "direct", got)
    ssh("ubus call service delete '{\"name\":\"tproxy-manager-resources\"}'; sleep 1")
    w = Watch()
    got = {r["id"]: outcome(r) for r in ask(batch)}
    say("R12", "no handlers at all: strict resources are refused", got["media.example"] == got["cdn.media.example"] == "refused", got)
    say("R12", "no handlers: not one hello reached the resource", not [r for r in rows("log", w.log0) if r["kind"] == "request" and r["name"] in ("media.example", "cdn.media.example")])
    ssh("/etc/init.d/tproxy-manager-resources start; sleep 2")
    got = {r["id"]: outcome(r) for r in ask(batch)}
    say("R12", "started again: everything is as before", got["media.example"] == "split" and got["cdn.media.example"] == "disorder", got)
    # The proxy is gone: protected resources wait, they do not go out.
    ssh("/etc/init.d/xray stop; sleep 1")
    w = Watch()
    got = {r["id"]: outcome(r) for r in ask(batch + [dict(id="early", name="media.example", addr=v4(65)), dict(id="p", name="protected.example", addr=v4(80), wait=3),
                                                 dict(id="p6", name="protected.example", addr=v6(80), wait=3)])}
    say("R12", "Xray is stopped: protected resources are refused", got["secret.example"] == got["p"] == got["p6"] == "refused", got)
    say("R12", "Xray is stopped: the early rule goes on", got["early"] == "split", got)
    say("R12", "Xray is stopped: nothing left for the protected addresses", not w.wire(v4(80), v6(80), v4(60)), w.wire(v4(80), v6(80), v4(60)))
    ssh("/etc/init.d/xray start; sleep 2")


class Pressure(threading.Thread):
    """Asks for protected resources all the time while something happens."""
    def __init__(self):
        super().__init__(daemon=True)
        self.end, self.seen, self.w = False, [], Watch()

    def run(self):
        while not self.end:
            self.seen += ask([dict(id=n, name=n, addr=a, wait=1.5) for n, a in (("secret.example", v4(60)), ("protected.example", v4(80)), ("protected.example", v6(80)))])
            time.sleep(0.1)

    def finish(self):
        self.end = True; self.join()
        ways = {}
        for r in self.seen:
            ways[outcome(r)] = ways.get(outcome(r), 0) + 1
        self.odd = [r for r in self.seen if r["ok"] and r["way"] != "remote"]
        return ways, self.w.wire(v4(60), v4(80), v6(80))


def fingerprint():
    return ssh("cat /etc/config/tproxy-manager /etc/tproxy-manager/resources.json /etc/tproxy-manager/resources/* /etc/xray/* 2>/dev/null | md5sum; "
               "nft list table inet tp_mgr | sed 's/packets [0-9]* bytes [0-9]*//' | md5sum; nft list table inet tproxy_mgr_res 2>/dev/null | sed 's/packets [0-9]* bytes [0-9]*//' | md5sum; pidof nfqws2 | wc -w")


def r13():
    ensure()
    before = fingerprint()
    other = config()
    other["policies"][3]["mode"] = "proxy"          # files: from direct to the proxy
    p = Pressure(); p.start()
    said, s = apply(other, confirm=False)
    say("R13", "a trial is waiting for the answer", s and s.get("stage") == "pending", (said[-200:], s))
    got = ask([dict(id="f", name="files.example", addr=v4(67))])[0]
    say("R13", "the trial works: files go to the proxy", outcome(got) == "remote", got)
    ssh(LIB + "safe-apply rollback"); s = settle("idle")
    say("R13", "refused by the user: the earlier generation is back", fingerprint() == before, s)
    got = ask([dict(id="f", name="files.example", addr=v4(67))])[0]
    say("R13", "and works: files go directly", outcome(got) == "direct", got)
    said, s = apply(other)
    say("R13", "confirmed: it stays", s and s.get("last", "").startswith("confirmed"), (said[-300:], s))
    ways, wire = p.finish()
    say("R13", "protected resources stayed inside, only right answers (%s)" % ways, not wire and not p.odd and ways.get("remote", 0) > 5, (wire[:3], p.odd))
    after = fingerprint()
    p = Pressure(); p.start()
    said, s = apply(config(enabled=False), confirm=False)
    say("R13", "switching off is a trial as well", s and s.get("stage") == "pending", (said[-200:], s))
    say("R13", "off: no table, no handlers", "tproxy_mgr_res" not in ssh("nft list tables") and not ssh("pidof nfqws2").strip())
    ssh(LIB + "safe-apply rollback"); settle("idle")
    say("R13", "the refusal of that brings everything back", fingerprint() == after)
    ways, wire = p.finish()
    say("R13", "nothing left while it was switched off and on, only right answers (%s)" % ways, not wire and not p.odd, (wire[:3], p.odd))
    ensure.done = False


def r13_many():
    """Settings changed again and again while a connection of each generation is open."""
    ensure()
    held, bad = [], []
    for n in range(7):
        held.append(subprocess.Popen(["docker", "exec", "tpm-stand-lan-" + A.guest, "python3", "-I", "-c",
            "import socket,time\ns=socket.create_connection(('%s',7000),5)\nfor _ in range(90): s.sendall(b'x'); s.recv(99); time.sleep(1)" % v4(65)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        time.sleep(0.5)
        c = config(); c["policies"][3]["mode"] = "proxy" if n % 2 == 0 else "direct"
        said, s = apply(c)
        if not s or not s.get("last", "").startswith("confirmed"):
            bad.append((n, said[-200:], s)); continue
        got = {r["id"]: outcome(r) for r in ask([dict(id="files.example", name="files.example", addr=v4(67)), dict(id="media.example", name="media.example", addr=v4(65))])}
        if got != {"files.example": "remote" if n % 2 == 0 else "direct", "media.example": "split"}:
            bad.append((n, got))
    say("R13", "seven changes in a row, each with an open connection", not bad, bad)
    say("R13", "the generations went round", ssh(LIB + "resources status | sed -n 's/^generation=//p'").strip() in "01234", "")
    for h in held:
        h.kill()
    ssh("true"); subprocess.run(["docker", "exec", "tpm-stand-lan-" + A.guest, "pkill", "-f", "create_connection"], capture_output=True)
    ensure.done = False


def r14():
    """What the rules are made from changes under them."""
    ensure()
    # The user forbids one more name in the config of Xray and applies that.
    more = json.loads(json.dumps(ROUTING)); more["routing"]["rules"].insert(0, {"type": "field", "inboundTag": IN, "domain": ["full:files.example"], "outboundTag": "block"})
    put("/etc/xray/05_routing.json", more)
    said = ssh(LIB + "engine-apply xray 2>&1; true"); time.sleep(1)
    got = {r["id"]: outcome(r) for r in ask([dict(id=n, name=n, addr=v4(a), wait=3) for n, a in (("files.example", 67), ("cdn.media.example", 66), ("secret.example", 60))])}
    say("R14", "a new ban of the user wins over a rule at once", got == {"files.example": "refused", "cdn.media.example": "disorder", "secret.example": "remote"}, (said, got))
    # A ban after a permission cannot be kept: the config is refused, what worked goes on.
    late = json.loads(json.dumps(ROUTING)); late["routing"]["rules"].insert(2, {"type": "field", "inboundTag": IN, "domain": ["full:x.example"], "outboundTag": "block"})
    put("/etc/xray/05_routing.json", late)
    said = ssh(LIB + "engine-apply xray 2>&1; true")
    say("R14", "a config that would break the order is refused with the reason", "config_rejected" in said and "resource routing" in said, said)
    put("/etc/xray/05_routing.json", ROUTING); ssh(LIB + "engine-apply xray"); time.sleep(1)
    say("R14", "the engine cannot be changed under the rules", "false\tresources" in ssh("lua -e 'print((function() local a,b=require(\"tproxy_manager.engines\").activate(require(\"uci\").cursor(),\"tproxy-manager\",\"mihomo\"); return tostring(a)..\"\\t\"..tostring(b) end)())' 2>&1"))
    # The rules of TPROXY are built anew by the firewall and by hand.
    ssh("/etc/init.d/firewall restart; /etc/init.d/tproxy-manager restart; sleep 1", wait=60)
    got = {r["id"]: outcome(r) for r in ask([dict(id=n, name=n, addr=v4(a), wait=3) for n, a in (("media.example", 65), ("files.example", 67), ("protected.example", 80))])}
    say("R14", "after a restart of the firewall and of TPROXY", got == {"media.example": "split", "files.example": "direct", "protected.example": "remote"}, got)
    # The user stops TPROXY: that is a decision, nothing is held back.
    ssh("/etc/init.d/tproxy-manager stop")
    got = ask([dict(id="p", name="protected.example", addr=v4(80), wait=3)])[0]
    say("R14", "TPROXY stopped by the user: everything goes directly, as before", outcome(got) == "direct", got)
    ssh("/etc/init.d/tproxy-manager start; sleep 1")
    got = ask([dict(id="p", name="protected.example", addr=v4(80), wait=3)])[0]
    say("R14", "started again: protected as before", outcome(got) == "remote", got)


def boot(pressure=True):
    p = Pressure() if pressure else None
    if p: p.start()
    ssh("sync"); stand("crash"); stand("boot", wait=200)
    end = time.time() + 60
    while time.time() < end and not ssh("pidof xray").strip():
        time.sleep(1)
    time.sleep(6)
    return p


def r13_boot():
    """The power goes, first with confirmed settings and then in the middle of a trial."""
    ensure()
    before = fingerprint()
    ways, wire = boot().finish()
    say("R13", "power loss: nothing protected left during the start (%s)" % ways, not wire, wire[:3])
    say("R13", "power loss: the same generation works", fingerprint() == before)
    other = config(); other["policies"][3]["mode"] = "proxy"
    said, s = apply(other, confirm=False)
    say("R13", "a trial is waiting", s and s.get("stage") == "pending", (said[-200:], s))
    ways, wire = boot().finish()
    say("R13", "power loss in a trial: nothing protected left (%s)" % ways, not wire, wire[:3])
    say("R13", "power loss in a trial: the confirmed generation is back", fingerprint() == before, status())
    got = {r["id"]: outcome(r) for r in ask([dict(id=n, name=n, addr=v4(a), wait=3) for n, a in (("media.example", 65), ("files.example", 67), ("protected.example", 80))])}
    say("R13", "and works", got == {"media.example": "split", "files.example": "direct", "protected.example": "remote"}, got)


# ---------------------------------------------------------------- traffic, checks, the reserve

def ram(name):
    try:
        return json.loads(ssh("cat /var/run/tproxy-manager-resources/%s 2>/dev/null; true" % name) or "null")
    except ValueError:
        return None


def until(test, wait=30, step=0.5):
    end = time.time() + wait
    while time.time() < end:
        got = test()
        if got:
            return got
        time.sleep(step)
    return test()


def way(name, n, **more):
    return outcome(ask([dict(id=name, name=name, addr=v4(n), wait=4, **more)])[0])


def r15():
    """Traffic is counted as the client's side sees it: files of a known size over each way."""
    said, s = apply(config(stats=True, names=True)); ensure.done = False
    say("R15", "counting is switched on by a trial", s and s.get("last", "").startswith("confirmed"), (said[-300:], s))
    until(lambda: ram("stats.json"), 20)
    lines = ["table inet count {"] + ["counter %s%d { }" % (k, n) for n in (65, 67, 70) for k in ("up", "down")]
    lines += ["chain pre {", "type filter hook prerouting priority -350;"] + ["iifname br-lan ip daddr %s tcp dport 443 counter name up%d" % (v4(n), n) for n in (65, 67, 70)] + ["}"]
    lines += ["chain post {", "type filter hook postrouting priority 350;"] + ["oifname br-lan ip saddr %s tcp sport 443 counter name down%d" % (v4(n), n) for n in (65, 67, 70)] + ["}", "}"]
    ssh("nft delete table inet count 2>/dev/null; nft -f -", data="\n".join(lines) + "\n", check=True)
    size = 16 << 20
    got = ask([dict(id="%s%d" % (n, i), name=n, addr=v4(a), path="/blob/%d" % size, wait=40) for n, a in (("media.example", 65), ("files.example", 67), ("x.example", 70)) for i in range(4)])
    say("R15", "twelve files of 16 MiB came whole", all(r["ok"] and r["body"] >= size for r in got), [(r["id"], r["ok"], r["body"], r["error"]) for r in got])
    small = [r for _ in range(5) for r in ask([dict(id=str(i), name="files.example", addr=v4(67), wait=5) for i in range(20)])]
    say("R15", "a hundred small answers", sum(r["ok"] for r in small) == 100, len(small))
    time.sleep(17)
    st = ram("stats.json")
    kernel = {k: int(b) for k, b in re.findall(r"counter (\w+) \{\s*packets \d+ bytes (\d+)", ssh("nft list counters table inet count"))}
    for name, n, w in (("media.example", 65, "zapret"), ("files.example", 67, "direct"), ("x.example", 70, "proxy")):
        # An address decided on the router has no name there.
        r = [x for x in st["hour"]["rows"] if x["name"] in (name, v4(n)) and x["way"] == w]
        up, down = sum(x["up"] for x in r), sum(x["down"] for x in r)
        off = max(abs(up / kernel["up%d" % n] - 1), abs(down / kernel["down%d" % n] - 1))
        say("R15", "%s: %s, %.1f MiB, %.2f%% from the kernel's counter" % (name, w, down / 2**20, off * 100), down > size * 4 and off <= 0.02, (r, kernel))
    say("R15", "nothing is counted twice or without a name", st["hour"]["total"]["unknown"]["down"] < 1000, st["hour"]["total"])
    say("R15", "the client's address and the rule are there", any(x["client"] == "192.168.1.100" and x["rule"] == "r4" for x in st["hour"]["rows"]), st["hour"]["rows"][:3])
    ssh("nft delete table inet count")
    # R16
    before = st["hour"]["total"]["proxy"]["down"]
    ssh("/etc/init.d/tproxy-manager-resources restart"); time.sleep(1)
    st = until(lambda: ram("stats.json"), 25)
    say("R16", "after a restart the window is not whole and starts from nothing", st and not st["hour"]["whole"] and st["seconds"] < 60 and st["hour"]["total"]["proxy"]["down"] < before, st and st["hour"]["total"])
    ssh("echo '{\"act\":\"clear\"}' > /var/run/tproxy-manager-resources/ask/c")
    say("R16", "cleared by the user", until(lambda: (ram("stats.json") or {}).get("seconds", 99) < 15 and not ram("stats.json")["hour"]["rows"], 20))
    said, s = apply(config())
    say("R16", "switched off: no file, no reader of the log", until(lambda: ram("stats.json") is None and not ssh("pgrep -f '[l]ogread -f -e xray'; true").strip(), 15))


class Names:
    """Exact names, zones and the life of an address from the DNS. Everything is judged by the way a
    new LAN connection took. Whether Xray was gone past is told by a counter of the kernel's
    forwarding path: what TPROXY takes never comes there."""
    SUB, TOP = "www.shared-a.example", "shared-a.example"

    def __init__(self, protected, keep=False):
        self.protected = protected      # with the "proxy only" rule and the ban of the usual settings, or without
        if not keep: apply(config(enabled=False)); self.routing(None)
        lines = ["table inet proof {"] + ["counter f%d_%d { }" % (f, n) for f in (4, 6) for n in range(60, 74)] + ["chain f {", "type filter hook forward priority -200;"]
        lines += ["iifname br-lan %s daddr %s tcp dport 443 tcp flags & (syn | ack) == syn counter name f%d_%d" % ("ip" if f == 4 else "ip6", (v4 if f == 4 else v6)(n), f, n) for f in (4, 6) for n in range(60, 74)]
        ssh("nft delete table inet proof 2>/dev/null; nft -f -", data="\n".join(lines + ["}", "}"]) + "\n", check=True)
        ensure.done = False

    def routing(self, ban):
        rules = [r for r in ROUTING["routing"]["rules"] if self.protected or r["outboundTag"] != "block"]
        if ban: rules.insert(0, {"type": "field", "inboundTag": IN, "domain": [ban], "outboundTag": "block"})
        put("/etc/xray/05_routing.json", {"routing": {"rules": rules}}); ssh(LIB + "engine-apply xray >/dev/null 2>&1; sleep 1")

    def settings(self, entries, pool=70, bits=32, strict=(), confirm=True, more=(), mode="direct"):
        c = config()
        if not self.protected: c["policies"] = c["policies"][1:]
        if strict:
            c["lists"][0]["entries"] += list(strict)
        c["lists"].append({"id": "l6", "name": "By name", "entries": entries, "dedicated": ["%s/%d" % (v4(pool), bits), "%s/%d" % (v6(pool), 96 + bits)], "dns": True})
        own = [{"id": "r6", "name": "By name", "list": "l6", "mode": mode, "early": True, **({"unblocked": True} if confirm else {}), **({"profile": "p1"} if mode != "direct" else {})}] + [p for _, p in more]
        # Rules by names come first as well: without protected names these are at the top.
        c["policies"] = c["policies"] + own if self.protected else own + c["policies"]
        c["lists"] += [l for l, _ in more]
        return c

    def start(self, c, zone):
        """An empty cache, empty sets, the settings confirmed. Returns whether they were taken."""
        control("PUT", "/reset"); control("PUT", "/dns", zone)
        apply(config(enabled=False)); said, s = apply(c); ssh("/etc/init.d/dnsmasq restart; sleep 1")
        self.said = said
        return bool(s and s.get("last", "").startswith("confirmed"))

    # The sleep of OpenWrt knows whole seconds only, so the waiting is done here.
    def look(self, name): said = ssh("nslookup %s 127.0.0.1 2>&1; true" % name); time.sleep(0.3); return said
    def held(self, *ns): t = ssh("for f in 4 6; do nft list set inet tp_mgr res_l6_dns$f 2>/dev/null; done; true"); return any(a in t for n in ns for a in (re.search(re.escape(v4(n)) + r"\b", t) and v4(n) or "-", v6(n))) if ns else t
    def way(self, name, n, f=4):
        """The way, and "early" when the connection did not come to Xray."""
        count = lambda: int(re.search(r"packets (\d+)", ssh("nft list counter inet proof f%d_%d" % (f, n))).group(1))
        was = count(); got = outcome(ask([dict(id="n", name=name, addr=(v4 if f == 4 else v6)(n), wait=4)])[0])
        return got + (" early" if count() > was else "")

    def close(self):
        ssh("nft delete table inet proof"); control("PUT", "/reset"); apply(config(enabled=False)); put("/etc/xray/05_routing.json", ROUTING); ssh(LIB + "engine-apply xray >/dev/null 2>&1; sleep 1"); ensure.done = False


def at(n, ttl=60): return {"A": [v4(n)], "AAAA": [v6(n)], "ttl": ttl}


def names_exact(k, tag):
    """An exact name says nothing about what is under it."""
    SUB, TOP = k.SUB, k.TOP
    for strict in ((False, True) if k.protected else (False,)):
        what = tag + (", the name under it must use the proxy" if strict else "")
        ok = k.start(k.settings([TOP], strict=[SUB] if strict else []), {SUB: at(70, 1), TOP: at(72, 1)})
        first = [k.way(SUB, 70, f) for f in (4, 6)], k.held(70)
        p = Pressure2(k, SUB, 70) if strict else None
        said = k.look(SUB); got = [k.way(SUB, 70, f) for f in (4, 6)]; held = k.held(70)
        say("N01", what + ": before any answer the name under an exact one goes to the proxy", ok and first == (["remote"] * 2, False), (k.said[-300:], first))
        say("N01", what + ": after its own answer too, over IPv4 and IPv6", v4(70) in said and got == ["remote"] * 2 and not held, (got, k.held()[-600:]))
        apply(config()) if k.protected else apply(config(enabled=False))
        say("N01", what + ": and with the rule taken away", k.way(SUB, 70) == "remote")
        if p: say("N01", what + ": not one packet of it went past the proxy all the time (%s)" % p.finish(), not p.wire, p.wire[:3])


class Pressure2(threading.Thread):
    """Asks for one protected name at an address all the time while something happens."""
    def __init__(self, k, name, n):
        super().__init__(daemon=True); self.name_, self.n, self.end, self.seen, self.w = name, n, False, [], Watch(); self.start()
    def run(self):
        while not self.end:
            self.seen += [outcome(r) for r in ask([dict(id="p", name=self.name_, addr=a, wait=1.5) for a in (v4(self.n), v6(self.n))])]; time.sleep(0.1)
    def finish(self):
        self.end = True; self.join()
        self.wire = [r for r in self.w.leaks(self.name_)] + [r for r in self.w.wire(v4(self.n), v6(self.n))]
        return {x: self.seen.count(x) for x in sorted(set(self.seen))}


def names_banned(k, tag):
    SUB, TOP = k.SUB, k.TOP
    for ban, entries, zone, asked in (("full:" + SUB, [TOP], {SUB: at(70, 1), TOP: at(72, 1)}, [SUB]), ("full:" + SUB, [TOP], {SUB: at(70), TOP: at(70)}, [TOP]),
                                      ("full:" + SUB, ["domain:" + TOP], {SUB: at(70), TOP: at(70)}, [TOP, SUB]), ("full:other.example", [TOP], {"other.example": at(70), TOP: at(70)}, [TOP])):
        name = "other.example" if "other" in ban else SUB
        apply(config(enabled=False)); k.routing(ban); ok = k.start(k.settings(entries), zone)
        for n in asked: k.look(n)
        got = [k.way(name, 70, f) for f in (4, 6)]
        say("N02", "%s: %s banned in Xray, the rule for %s, asked for %s: refused" % (tag, ban, entries[0], ", ".join(asked)), got == ["refused"] * 2, (ok, k.said[-300:], got))
        if ok: say("N02", "%s: ... and what the rule is about goes directly" % tag, k.way(TOP, 70).startswith("direct"), k.held()[-300:])
    apply(config(enabled=False)); k.routing(None)


def names_zone(k, tag):
    SUB, TOP = k.SUB, k.TOP
    ok = k.start(k.settings(["domain:" + TOP]), {SUB: at(70), TOP: at(72)})
    first = k.way(SUB, 70); k.look(SUB); got = [k.way(SUB, 70, f) for f in (4, 6)]
    say("N03", tag + ": a zone covers the names under it", ok and first.startswith("direct") and all(g.startswith("direct") for g in got), (k.said[-300:], first, got))
    say("N03", tag + ": the first connection was decided in Xray, " + ("the next ones too, some names are protected" if k.protected else "the next ones before it"),
        first == "direct" and got == (["direct"] * 2 if k.protected else ["direct early"] * 2), (first, got, k.held()[-500:]))
    if k.protected:
        ok = k.start(k.settings(["domain:" + TOP], strict=[SUB]), {SUB: at(70), TOP: at(70), "mail." + TOP: at(70)})
        p = Pressure2(k, SUB, 70); k.look(TOP); k.look(SUB)
        got = [k.way(SUB, 70, f) for f in (4, 6)], k.way(TOP, 70), k.way("mail." + TOP, 70)
        say("N03", tag + ": a protected name in the zone goes to the proxy, its neighbours directly", ok and got == (["remote"] * 2, "direct", "direct"), (k.said[-300:], got))
        say("N03", tag + ": and not one packet of it went past the proxy (%s)" % p.finish(), not [x for x in p.seen if x not in ("remote", "refused")] and not p.w.leaks(SUB), p.w.leaks(SUB)[:3])


def names_geosite(k, tag):
    """An exact name out of a GEO file is as exact as one written by hand."""
    def varint(n): return bytes([n & 127 | 128]) + varint(n >> 7) if n > 127 else bytes([n])
    def part(n, data): return bytes([n * 8 + 2]) + varint(len(data)) + data
    dat = part(1, part(1, b"STAND") + part(2, b"\x08\x03" + part(2, k.TOP.encode())) + part(2, b"\x08\x02" + part(2, b"zone.example")))
    ssh("cp /usr/share/xray/geosite.dat /tmp/geosite.keep 2>/dev/null; cat > /tmp/g.hex; python3 -V >/dev/null 2>&1; lua -e 'local t=io.read(\"*a\"):gsub(\"%s\",\"\"); io.write((t:gsub(\"..\",function(x) return string.char(tonumber(x,16)) end)))' < /tmp/g.hex > /usr/share/xray/geosite.dat", data=dat.hex())
    try:
        ok = k.start(k.settings(["geosite:stand"]), {k.SUB: at(70), k.TOP: at(72), "a.zone.example": at(70)})
        k.look(k.SUB); got = [k.way(k.SUB, 70, f) for f in (4, 6)], k.held(70)
        say("N04", tag + ": the name under an exact one of a category goes to the proxy", ok and got == (["remote"] * 2, False), (k.said[-300:], got))
        ok = k.start(k.settings(["geosite:stand"]), {"a.zone.example": at(70)})
        k.look("a.zone.example"); got = k.way("a.zone.example", 70)
        say("N04", tag + ": a zone of the category covers the names under it", ok and got == ("direct" if k.protected else "direct early"), (k.said[-300:], got))
    finally:
        apply(config(enabled=False)); ssh("if [ -e /tmp/geosite.keep ]; then mv /tmp/geosite.keep /usr/share/xray/geosite.dat; else rm -f /usr/share/xray/geosite.dat; fi; rm -f /tmp/g.hex")


def names_shared(k, tag):
    """Two names at one address."""
    SUB, TOP = k.SUB, k.TOP
    for order in ((TOP, SUB), (SUB, TOP)):
        k.start(k.settings([TOP]), {SUB: at(70), TOP: at(70)})
        for n in order: k.look(n)
        got = [k.way(n, 70, f) for n in (SUB, TOP) for f in (4, 6)]
        say("N05", "%s: a common address, asked for %s: each name goes its way" % (tag, " then ".join(order)), got == ["remote"] * 2 + ["direct"] * 2, (got, k.held()[-300:]))
    if not k.protected: return
    for confirm in (True, False):
        for name, strict in ((SUB, [SUB]), ("secret.example", [])):
            ok = k.start(k.settings([TOP], strict=strict, confirm=confirm), {name: at(70), TOP: at(70)})
            k.look(TOP); got = [k.way(name, 70, f) for f in (4, 6)]
            say("N05", "%s: %s must use the proxy, only its neighbour was asked for%s: remote" % (tag, name, "" if confirm else ", nothing confirmed"), got == ["remote"] * 2, (ok, k.said[-200:], got))


def names_life(k, tag):
    """An address is let out as long as the answer that gave it is valid."""
    SUB, early = k.SUB, "direct" if k.protected else "direct early"
    zone = ["domain:" + k.TOP]
    ok = k.start(k.settings(zone, bits=31), {SUB: at(70, 1), "x.example": at(60)})
    k.look(SUB); time.sleep(0.2)
    control("PUT", "/dns", {SUB: at(71, 2)}); time.sleep(4); said = k.look(SUB); gone, new = not k.held(70), k.way(SUB, 71)
    say("N06", tag + ": the address changed, the old one is taken out", ok and v4(71) in said and v4(70) not in said and gone, (k.said[-300:], k.held()[-600:]))
    say("N06", tag + ": the new address works", new == early, new)
    got = [k.way("x.example", 70, f) for f in (4, 6)]
    say("N06", tag + ": another name at the old address goes to the proxy", got == ["remote"] * 2, got)
    # Nobody asks again.
    k.start(k.settings(zone, bits=31), {SUB: at(70, 4)}); k.look(SUB); first = k.way(SUB, 70); time.sleep(6)
    # The other name first: for the own one the engine asks the DNS by itself.
    got = k.held(70), k.way("x.example", 70), k.way(SUB, 70)
    say("N07", tag + ": works while the answer is valid", first == early, first)
    say("N07", tag + ": the answer has run out and nobody asked again", got == (False, "remote", "direct"), (got, k.held()[-400:]))
    k.start(k.settings(zone, bits=31), {SUB: at(70, 0)}); k.look(SUB); got = k.held(70), k.way(SUB, 70), k.way("x.example", 70)
    say("N08", tag + ": an answer that must not be kept (TTL 0) lets nothing out", got == (False, "direct", "remote"), got)
    k.start(k.settings(zone, bits=31), {SUB: {"CNAME": "edge.example", "ttl": 3}, "edge.example": at(70, 600)}); k.look(SUB); first = k.way(SUB, 70); time.sleep(5)
    got = k.held(70), k.way("x.example", 70)
    say("N08", tag + ": a name with another one behind it (CNAME) lives as long as the shorter answer", first == early and got == (False, "remote"), (first, got, k.held()[-400:]))
    k.start(k.settings(zone, bits=31), {SUB: at(70, 600)}); k.look(SUB); first = k.way(SUB, 70)
    control("PUT", "/dns", {SUB: None}); ssh("/etc/init.d/dnsmasq restart; sleep 1"); said = k.look(SUB); got = k.held(70), k.way("x.example", 70)
    say("N08", tag + ": the name does not exist any more", first == early and v4(70) not in said and got == (False, "remote"), (first, got, k.held()[-400:]))
    k.start(k.settings(zone, bits=31), {SUB: at(72)}); k.look(SUB); got = k.held(72), k.way(SUB, 72), k.way("x.example", 72)
    say("N08", tag + ": an address outside of the dedicated networks", got == (False, "direct", "remote"), got)


def names_grounds(k, tag):
    """Several reasons for one address, and what takes them away."""
    one, two, early = "a.shared-a.example", "b.shared-a.example", "direct" if k.protected else "direct early"
    zone = ["domain:" + k.TOP]
    both = {"A": [v4(70), v4(71)], "AAAA": [v6(70), v6(71)], "ttl": 60}
    k.start(k.settings(zone, bits=31), {one: both}); k.look(one); got = [k.way(one, n, f) for n in (70, 71) for f in (4, 6)]
    say("N09", tag + ": several addresses of one name", got == [early] * 4, got)
    k.start(k.settings(zone, bits=31), {one: at(70, 60), two: at(70, 2)}); k.look(one); k.look(two); time.sleep(4); got = k.way(one, 70)
    control("PUT", "/dns", {two: at(71, 60)}); k.look(two); got = got, k.way(one, 70), k.way(two, 71)
    say("N09", tag + ": two names at one address: the end of one leaves the other", got == (early,) * 3, (got, k.held()[-400:]))
    k.start(k.settings(zone, bits=31), {one: at(70, 3)}); k.look(one); time.sleep(2); ssh("/etc/init.d/dnsmasq restart; sleep 1"); k.look(one); time.sleep(1.2); got = k.way(one, 70)
    say("N09", tag + ": asked again in time: it goes on", got == early, (got, k.held()[-400:]))
    k.start(k.settings(zone + [v4(71), v6(71)], bits=31), {one: at(71, 1), two: at(70, 1)}); k.look(one); time.sleep(3); got = k.way(one, 71), k.way("x.example", 70)
    say("N09", tag + ": an address written in the list does not depend on the DNS", got == ("direct early", "remote"), got)
    other = ({"id": "l7", "name": "Second", "entries": ["z.example"], "dedicated": ["%s/31" % v4(70), "%s/127" % v6(70)], "dns": True},
             {"id": "r7", "name": "Second", "list": "l7", "mode": "zapret", "profile": "p1", "early": True, "unblocked": True})
    k.start(k.settings(zone, bits=31, more=[other]), {one: at(70), "z.example": at(71)}); k.look(one); k.look("z.example"); got = k.way(one, 70), k.way("z.example", 71)
    say("N09", tag + ": two lists, each with its own address", got == (early, early.replace("direct", "split")), (got, k.held()[-400:]))
    # What was let out goes on, a new connection is another thing.
    k.start(k.settings(zone, bits=31), {one: at(70, 3)}); k.look(one); k.way(one, 70)
    code = "import socket,time\ns=socket.create_connection(('%s',7000),5); a=s.recv(99).split()[0]\nfor i in range(16): s.sendall(b'x'); assert s.recv(99); time.sleep(0.5)\nprint(a.decode())" % v4(70)
    live = subprocess.Popen(["docker", "exec", "tpm-stand-lan-" + A.guest, "python3", "-I", "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(6); got = k.held(70), k.way("x.example", 70); out, err = live.communicate(timeout=30)
    say("N10", tag + ": a connection that is open goes on after its answer has run out", live.returncode == 0 and (k.protected or out.strip() == "src=198.51.100.2"), (out, err[-300:]))
    say("N10", tag + ": and a new one of another name does not follow it", got == (False, "remote"), got)


def names_events(k, tag):
    """Restarts, a refused trial, the rule switched off."""
    SUB, early = k.SUB, "direct" if k.protected else "direct early"
    c = k.settings(["domain:" + k.TOP], bits=31); k.start(c, {SUB: at(70, 600)}); k.look(SUB); first = k.way(SUB, 70)
    ssh("/etc/init.d/dnsmasq restart; sleep 1"); got = k.way(SUB, 70), k.way("x.example", 71)
    say("N11", tag + ": the DNS server was restarted, the answer is still valid", (first, *got) == (early, early, "remote"), (first, got))
    ssh("/etc/init.d/firewall restart; /etc/init.d/tproxy-manager restart; sleep 1", wait=60); mid = k.way(SUB, 70); k.look(SUB); got = mid.startswith("direct"), k.way(SUB, 70)
    say("N11", tag + ": TPROXY was built anew: safe at once, early after the next answer", got == (True, early), (mid, got))
    # A trial with the exact name only, refused by the user: what each of them let out goes with it.
    before = fingerprint_plain(); exact = k.settings([k.TOP], bits=31); said, s = apply(exact, confirm=False); k.look(SUB); got = k.held(70), k.way(SUB, 70)
    say("N12", tag + ": a trial with the exact name alone: the name under it goes to the proxy at once", s and s.get("stage") == "pending" and got == (False, "remote"), (said[-200:], got))
    ssh(LIB + "safe-apply rollback"); settle("idle"); mid = k.way("x.example", 71), k.way(SUB, 70).startswith("direct"); k.look(SUB); got = k.way(SUB, 70)
    say("N12", tag + ": refused: the zone works as before", fingerprint_plain() == before and (mid, got) == (("remote", True), early), (mid, got))
    off = json.loads(json.dumps(c)); next(p for p in off["policies"] if p["id"] == "r6")["on"] = False; said, s = apply(off); k.look(SUB); got = k.held(70), [k.way(SUB, 70, f) for f in (4, 6)]
    say("N12", tag + ": the rule is switched off: the usual way", s and got == (False, ["remote"] * 2), (said[-200:], got))
    apply(config(enabled=False)); left = ssh("ls /tmp/dnsmasq.*.d/ /etc/tproxy-manager/resources /var/run/tproxy-manager-resources 2>/dev/null; pgrep -af '[r]esource-names'; nft list tables; true")
    say("N12", tag + ": switched off as a whole: nothing of it is left", "resource" not in left.replace("/etc/tproxy-manager/resources:", "").replace("/var/run/tproxy-manager-resources:", "") and "tproxy_mgr_res" not in left and k.way(SUB, 70) == "remote", left)


def names_missed(k, tag):
    """An answer the reader did not hear, and one that lasts a second less than the last. With
    protected names the reader does not run, there is nothing to check."""
    SUB, early = k.SUB, "direct early"
    pid = lambda: ssh("pgrep -f '[r]esource-names' || true").strip()
    k.start(k.settings(["domain:" + k.TOP], bits=31), {SUB: at(70, 600)}); k.look(SUB); first = k.way(SUB, 70); time.sleep(3)
    # It stands still while the name moves, then it is killed: the record it left tells of the old address.
    was = pid(); ssh("kill -STOP %s" % was); control("PUT", "/dns", {SUB: at(71, 600)}); ssh("/etc/init.d/dnsmasq restart; sleep 1"); said = k.look(SUB); ssh("kill -9 %s" % was)
    new = until(lambda: pid() not in ("", was) and pid(), 15); time.sleep(1.5); got = k.held(70), [k.way("x.example", 70, f) for f in (4, 6)]
    say("N13", tag + ": the reader starts again: an address its record knows is not let out", first == early and v4(71) in said and new and got == (False, ["remote"] * 2), (first, was, new, got, k.held()[-400:]))
    k.look(SUB); got = k.held(70), k.way(SUB, 71)
    say("N13", tag + ": the next answer lets the right one out", got == (False, early), (got, k.held()[-400:]))
    # It heard the new address and is started again, before and after that is on record.
    record = lambda: ssh("cat /var/run/tproxy-manager-resources/names")
    for wait in (False, True):
        k.start(k.settings([SUB], bits=31), {SUB: at(70, 600)}); k.look(SUB); first = k.way(SUB, 70), bool(until(lambda: "cb007146" in record(), 10, 0.1))
        control("PUT", "/dns", {SUB: at(71, 600)}); ssh("kill -HUP $(pidof dnsmasq)"); time.sleep(0.1); k.look(SUB); was = pid()
        if wait: first += k.held(71), k.held(70), bool(until(lambda: "seen 4 cb007147" in record(), 10, 0.2))
        ssh("kill -9 %s" % was); new = until(lambda: pid() not in ("", was) and pid(), 15); time.sleep(1.5)
        got = "pid %s" % new in record().split("\n"), k.held(70), [k.way("x.example", 70, f) for f in (4, 6)]
        say("N13", tag + ": the address changed, the reader is started again %s the record is written: the old one stays out" % ("after" if wait else "before"), first in ((early, True), (early, True, True, False, True)) and got == (True, False, ["remote"] * 2), (first, was, new, got, k.held()[-400:]))
    # No cache, so that each question gets the time of the zone. A LAN client connects all the time.
    ssh("uci set dhcp.@dnsmasq[0].cachesize=0; uci commit dhcp; /etc/init.d/dnsmasq restart; sleep 1")
    code = "import socket,time\nend=time.time()+3.5\nwhile time.time()<end:\n t=time.time()\n try: s=socket.create_connection(('%s',7000),2); a=s.recv(99).split()[0].decode(); s.close()\n except OSError as e: a=type(e).__name__\n print(t,a,flush=True); time.sleep(0.03)" % v4(70)
    late, seen, was_out = [], 0, 0
    for ttl in (2, 2, 2, 2, 2, 2, 3, 3):
        control("PUT", "/dns", {SUB: at(70, ttl)}); time.sleep(2.5)
        live = subprocess.Popen(["docker", "exec", "tpm-stand-lan-" + A.guest, "python3", "-I", "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True); time.sleep(0.4)
        ssh("nslookup %s 127.0.0.1 >/dev/null 2>&1" % SUB); control("PUT", "/dns", {SUB: at(70, 1)}); ssh("nslookup %s 127.0.0.1 >/dev/null 2>&1" % SUB); asked = time.time()
        out = [l.split() for l in live.communicate(timeout=30)[0].splitlines()]
        seen += len(out); was_out += sum(a == "src=198.51.100.2" for _, a in out); late += [round(float(t) - asked, 2) for t, a in out if a == "src=198.51.100.2" and float(t) > asked + 1.05]
    say("N14", tag + ": two or three seconds, then one: nobody goes directly after that second", seen > 60 and was_out and not late, "%d connections, %d directly, too late, s after the answer: %s" % (seen, was_out, late))
    ssh("uci -q delete dhcp.@dnsmasq[0].cachesize; uci commit dhcp; /etc/init.d/dnsmasq restart; sleep 1")


def fingerprint_plain():
    return ssh("cat /etc/config/tproxy-manager /etc/tproxy-manager/resources.json /etc/tproxy-manager/resources/* /etc/xray/* 2>/dev/null | md5sum")


def r08():
    """Names before TPROXY: the addresses come from the answers of the router's DNS."""
    trust(); server = lambda: ssh("pidof dnsmasq; uci show dhcp | md5sum; ls /tmp/dnsmasq.*.d 2>/dev/null; true"); was = server()
    # The usual settings: a protected name and a ban by name come first.
    c = config(); c["lists"].append({"id": "l6", "name": "By name", "entries": ["x.example", "domain:z.example"], "dedicated": ["%s/31" % v4(70), "%s/127" % v6(70)], "dns": True})
    c["policies"].append({"id": "r6", "name": "By name", "list": "l6", "mode": "direct", "early": True, "unblocked": True})
    banned = json.loads(json.dumps(c)); banned["lists"][-1]["entries"] = ["y.example"]; before = fingerprint_plain(); said, s = apply(banned)
    say("R08", "a name the config of Xray blocks cannot be let out before it, nothing has changed", s is None and "blocks" in said and before == fingerprint_plain(), said[-300:])
    said, s = apply(c); ensure.done = False
    say("R08", "names that must use the proxy come first: applied, with the reason why the engine decides", s and s.get("last", "").startswith("confirmed") and "not used before TPROXY" in said, (said[-600:], s))
    k = Names(True, keep=True)
    k.look("x.example"); got = k.way("x.example", 70), k.held(70), k.way("secret.example", 70), k.way("y.example", 71)
    say("R08", "the engine decides by the name also after the answer", got == ("direct", False, "remote", "refused"), got)
    say("R08", "the DNS server: the same process, the same settings", server() == was, server()); k.close()
    # Nothing that goes by names comes first.
    k = Names(False)
    try:
        ok = k.start(k.settings(["x.example", "domain:z.example"], bits=31), {}); first = k.held(70), k.way("x.example", 70)
        say("R08", "nothing asked yet: decided in the engine by the name", ok and first == (False, "direct"), (k.said[-300:], first))
        k.look("x.example"); held = k.held()
        say("R08", "an answer: both families are in the sets", v4(70) in held and v6(70) in held, held[-600:])
        got = [k.way("x.example", 70, f) for f in (4, 6)]
        say("R08", "now decided before TPROXY, the engine does not see it", got == ["direct early"] * 2, got)
        left = [float(m[0] or 0) * 60 + float(m[1] or 0) for m in re.findall(r"expires (?:(\d+)m)?(?:(\d+)s)?", held)]
        say("R08", "for no longer than the answer is valid (60 s)", len(left) == 2 and all(0 < x <= 60 for x in left) and "h" not in "".join(re.findall(r"expires (\S+)", held)), held[-600:])
        control("PUT", "/dns", {"x.example": at(60, 1)}); ssh("/etc/init.d/dnsmasq restart; sleep 1"); k.look("x.example"); got = k.held(60), k.held(70), k.way("shared-a.example", 60), k.way("secret.example", 60), k.way("y.example", 70)
        say("R08", "an answer outside of the dedicated networks lets nothing out", got == (False, False, "remote", "remote", "remote"), got)
        control("PUT", "/dns", {"x.example": {"CNAME": "z.example", "ttl": 1}}); ssh("/etc/init.d/dnsmasq restart; sleep 1"); k.look("x.example"); got = k.held(72), k.way("cdn.media.example", 66), k.way("z.example", 72)
        say("R08", "a CNAME out of them neither", got == (False, "disorder", "direct"), got)
    finally: k.close()
    said, s = apply(config()); say("R08", "switched off: the settings of the DNS server are as before", s and server().split("\n", 1)[1] == was.split("\n", 1)[1], server())


def names(part, protected):
    def run():
        trust(); k = Names(protected)
        try: part(k, "with protected names" if protected else "nothing protected")
        finally: k.close()
    return run


def recover(**more):
    c = config(probes=True, comeback=True, **more)
    c["policies"][4].update(test=True, comeback=True, check={"url": "https://api.example/", "status": 200, "marker": "api.example"})
    return c


def r21():
    """The handler goes away and comes back."""
    said, s = apply(recover()); ensure.done = False
    say("R21", "a rule with checks is applied", s and s.get("last", "").startswith("confirmed"), (said[-300:], s))
    say("R21", "through its profile", way("api.example", 68) == "split")
    w = Watch()
    # procd starts it again at once: hold it stopped by taking the program away.
    ssh("mv /opt/zapret2/nfq2/nfqws2 /opt/zapret2/nfq2/nfqws2.off; kill $(pgrep -f 'comment=tpm-resources-1 ')")
    begin = time.time()
    got = until(lambda: way("api.example", 68) == "remote", 20, 0.1)
    say("R21", "no handler: new connections use the reserve after %.1f s" % (time.time() - begin), got and time.time() - begin < 8, ram("state.json"))
    say("R21", "a rule without a reserve is refused", way("media.example", 65) == "refused")
    bare = w.leaks("api.example")
    say("R21", "nothing of both went out unprocessed", all(r["way"] == "split" for r in bare) and all(r["way"] == "split" for r in w.leaks("media.example")), bare[:3])
    st = until(lambda: (ram("state.json") or {}).get("rules", {}).get("r5", {}).get("way") == "reserve", 15)
    say("R21", "and the page is told", st, ram("state.json"))
    # Xray forgets the reserve with its process, whoever has ended it.
    for name, how in (("restarted by its service", "/etc/init.d/xray restart"), ("killed", "kill -9 $(pidof xray)")):
        old = ssh("pidof xray").strip(); ssh(how); new = until(lambda: (lambda p: p if p and p != old else None)(ssh("pidof xray").strip()), 30, 0.2); begin = time.time()
        got = until(lambda: way("api.example", 68) == "remote", 20, 0.2); took = time.time() - begin
        say("R21", "Xray is %s: the reserve works again after %.1f s" % (name, took), new and got and took < 10, (old, new, ram("state.json")))
    ssh("mv /opt/zapret2/nfq2/nfqws2.off /opt/zapret2/nfq2/nfqws2")
    ssh("/etc/init.d/tproxy-manager-resources start")
    begin = time.time()
    got = until(lambda: way("api.example", 68) == "split", 40, 0.5)
    say("R21", "the handler is back: the profile again after %.0f s" % (time.time() - begin), got, ram("state.json"))


def last(rule, after, wait=70):
    return until(lambda: (lambda r: r if r and r.get("at", 0) >= after else None)(ram("last/" + rule)), wait)


def job(ident, url, marker, order, wait=70, **more):
    """A check the user asks for; returns how it ended."""
    ssh("rm -f /var/run/tproxy-manager-resources/last/" + ident)
    q = dict(act="test", id=ident, check={"url": url, "status": 200, "marker": marker}, order=order, **more)
    ssh("cat > /var/run/tproxy-manager-resources/ask/q.new && mv /var/run/tproxy-manager-resources/ask/q.new /var/run/tproxy-manager-resources/ask/q", data=json.dumps(q))
    return until(lambda: ram("last/" + ident), wait) or {"outcome": "nothing", "log": []}


def r18():
    """Which way works: the four answers, on resources that let only some requests in."""
    trust()
    c = config(); c["profiles"].append({"id": "p3", "name": "Other", "tcp": True, "args": "--payload=tls_client_hello --lua-desync=multisplit:pos=2"})
    said, s = apply(c); ensure.done = False
    say("R18", "applied", s and s.get("last", "").startswith("confirmed"), (said[-300:], s))
    control("PUT", "/gate", {"z.example": "disorder", "y.example": "none"})
    control("PUT", "/mode", {"api.example": "status:503"})
    w = Watch()
    try:
        got = job("t1", "https://x.example/", "x.example", ["p1", "p2"], direct=True)
        say("R18", "works without anything: said so, no profile is tried", got["outcome"] == "direct" and [r["way"] for r in got["log"]] == ["proxy", "direct", "direct"], got)
        got = job("t2", "https://z.example/", "z.example", ["p1", "p2"], direct=True)
        say("R18", "one profile helps: two connections of its own prove it", got["outcome"] == "profile" and got["profile"] == "p2" and [r["way"] for r in got["log"]][-2:] == ["p2", "p2"], got)
        got = job("t3", "https://y.example/", "y.example", ["p1", "p2"], direct=True)
        say("R18", "none helps", got["outcome"] == "none", got)
        got = job("t4", "https://api.example/", "api.example", ["p1"], direct=True)
        say("R18", "the resource does not work through the proxy either: nothing is said", got["outcome"] == "control" and len(got["log"]) == 1, got)
        control("PUT", "/mode", {"api.example": "wrong"})
        got = job("t5", "https://api.example/", "resource=api", ["p1"], direct=True)
        say("R18", "a page of an error with the right status is no success", got["outcome"] == "control" and got["why"] == "other", got)
        control("PUT", "/mode", {"api.example": ""})
        # R20
        begin = len(w.leaks("secret.example"))
        got = job("t6", "https://secret.example/", "secret", ["p1", "p2"], direct=True)
        say("R20", "a resource of a rule only through the proxy is never asked", got.get("why") == "protected" and len(w.leaks("secret.example")) == begin, got)
        got = job("t7", "https://z.example/", "z.example", ["p1", "p2"])
        say("R20", "without a permission nothing goes out unprocessed", got["outcome"] == "profile" and "direct" not in [r["way"] for r in got["log"]], got)
        control("PUT", "/mode", {"x.example": "redirect:http://192.168.1.1/cgi-bin/luci/"})
        got = job("t8", "https://x.example/", "LuCI", ["p1"], direct=True)
        say("R20", "a redirection to the router is not followed", got["outcome"] == "control" and got["log"][0]["code"] == 302, got)
        control("PUT", "/mode", {"x.example": ""})
        got = job("t9", "http://192.168.1.1/", "LuCI", ["p1"], direct=True)
        say("R20", "the router itself is not asked", got.get("why") == "closed_address", got)
        got = job("t10", "https://z.example/", "z.example", ["p3"])
        say("R19", "a profile that is not in use is tried with a handler of its own", got["outcome"] in ("none", "profile") and got["log"][-1]["way"] == "p3" and got["log"][-1]["verdict"] != "internal", got)
        say("R20", "nothing of the checks stays", "tproxy_mgr_probe" not in ssh("nft list tables") and not ssh("pgrep -f '[r]esources-probe'; true").strip() and not ssh("ls -d /var/run/tproxy-manager-resources/probe 2>/dev/null; true").strip())
        # A click upon a click.
        ssh("for i in 1 2 3 4 5; do echo '%s' > /var/run/tproxy-manager-resources/ask/a$i; done" % json.dumps(dict(act="test", id="t11", check={"url": "https://z.example/", "status": 200, "marker": "z.example"}, order=["p1", "p2"])))
        before = len([r for r in rows("log", w.log0) if r.get("name") == "z.example"])
        time.sleep(12)
        after = len([r for r in rows("log", w.log0) if r.get("name") == "z.example" and r["kind"] == "request"])
        say("R20", "five clicks at once are one task", ram("last/t11") is not None and after - before <= 12, (before, after))
    finally:
        control("PUT", "/reset")


def r22():
    """The resource stops working through the profile and works through the reserve."""
    def failing(on):
        control("PUT", "/gate", {"api.example": "direct" if on else None})
    trust(); c = recover(); said, s = apply(c); ensure.done = False
    try:
        # The clock of the real thing: the first check comes within five and a half minutes.
        first = until(lambda: ram("last/r5"), 340, 3)
        say("R22", "a check by itself, two connections at most", first and first["outcome"] == "ok" and first["requests"] == 1, first)
        failing(True)
        begin = time.time()
        got = until(lambda: ram("state.json")["rules"]["r5"]["way"] == "reserve", 360, 2)
        say("R22", "two failures ten seconds apart: the reserve, after %.0f s" % (time.time() - begin), got, ram("state.json"))
        say("R22", "new connections go through the proxy and work", way("api.example", 68) == "remote")
        failing(False)
        begin = time.time()
        got = until(lambda: ram("state.json")["rules"]["r5"]["way"] == "profile", 460, 3)
        took = time.time() - begin
        say("R22", "it works again: two successes a minute apart, back after %.0f s" % took, got and took >= 300, ram("state.json"))
        say("R22", "new connections go through the profile", way("api.example", 68) == "split")
    finally:
        control("PUT", "/reset")


def second(cmd):
    """A command in the network of the second client, or of the first."""
    def run(client, text):
        pid = subprocess.run(["docker", "inspect", "-f", "{{.State.Pid}}", "tpm-stand-%s-%s" % (client, A.guest)], capture_output=True, text=True).stdout.strip()
        return subprocess.run(["sudo", "nsenter", "-t", pid, "-n", "sh", "-c", text], capture_output=True, text=True, timeout=30).stdout
    return run(*cmd)


def r05():
    """Two clients and one resource: a permission belongs to a device."""
    mac = re.search(r"link/ether (\S+)", second(("lan", "ip link show eth0"))).group(1)
    c = config(devices=[{"id": "d1", "name": "Laptop", "macs": [mac]}, {"id": "d2", "name": "Box", "addresses": ["192.168.1.101", "2001:db8:1::101"]}])
    c["lists"] += [{"id": "l6", "name": "X", "entries": ["x.example"]}]
    c["policies"] += [{"id": "r6", "name": "X for the laptop", "list": "l6", "device": "d1", "mode": "direct"}, {"id": "r7", "name": "X for the box", "list": "l6", "device": "d2", "mode": "zapret", "profile": "p2"}]
    said, s = apply(c); ensure.done = False
    say("R05", "applied", s and s.get("last", "").startswith("confirmed"), (said[-300:], s))
    def both(**more):
        out, both_ = {}, []
        batch = [dict(id="%d" % f, name="x.example", addr=(v4 if f == 4 else v6)(70), wait=4, count=25) for f in (4, 6)]
        def one(client):
            for r in ask(batch, client):
                out.setdefault(client + r["id"], set()).add(outcome(r))
        both_ = [threading.Thread(target=one, args=(x,)) for x in ("lan", "lan2")]
        [t.start() for t in both_]; [t.join() for t in both_]
        return out
    got = both()
    say("R05", "at the same moment: one directly, the other with its profile, IPv4 and IPv6", got == {"lan4": {"direct"}, "lan6": {"direct"}, "lan24": {"disorder"}, "lan26": {"disorder"}}, got)
    try:
        # The leases change hands: 100 goes to the second client, the first gets 150.
        second(("lan", "ip addr add 192.168.1.150/24 dev eth0; ip addr del 192.168.1.100/24 dev eth0; ip route replace default via 192.168.1.1; ip -6 addr add 2001:db8:1::150/64 dev eth0 nodad; ip -6 addr del 2001:db8:1::100/64 dev eth0; ip -6 route replace default via 2001:db8:1::1"))
        second(("lan2", "ip addr add 192.168.1.100/24 dev eth0; ip addr del 192.168.1.101/24 dev eth0; ip route replace default via 192.168.1.1; ip -6 addr add 2001:db8:1::100/64 dev eth0 nodad; ip -6 addr del 2001:db8:1::101/64 dev eth0; ip -6 route replace default via 2001:db8:1::1"))
        end = time.time() + 40
        while time.time() < end and subprocess.run([HERE + "/stand.sh", "ssh", A.guest, "true"], capture_output=True, stdin=subprocess.DEVNULL).returncode:
            time.sleep(1)
        # A real client announces its new address, these two do not.
        ssh("ip neigh flush dev br-lan"); time.sleep(1)
        got = both()
        say("R05", "the address of the laptop at another client: its permission did not go with it", got["lan24"] == got["lan26"] == {"remote"}, got)
        say("R05", "the laptop keeps it at a new address", got["lan4"] == got["lan6"] == {"direct"}, got)
    finally:
        second(("lan2", "ip addr add 192.168.1.101/24 dev eth0; ip addr del 192.168.1.100/24 dev eth0; ip route replace default via 192.168.1.1; ip -6 addr add 2001:db8:1::101/64 dev eth0 nodad; ip -6 addr del 2001:db8:1::100/64 dev eth0; ip -6 route replace default via 2001:db8:1::1"))
        second(("lan", "ip addr add 192.168.1.100/24 dev eth0; ip addr del 192.168.1.150/24 dev eth0; ip route replace default via 192.168.1.1; ip -6 addr add 2001:db8:1::100/64 dev eth0 nodad; ip -6 addr del 2001:db8:1::150/64 dev eth0; ip -6 route replace default via 2001:db8:1::1"))
        end = time.time() + 40
        while time.time() < end and subprocess.run([HERE + "/stand.sh", "ssh", A.guest, "true"], capture_output=True, stdin=subprocess.DEVNULL).returncode:
            time.sleep(1)
        ssh("ip neigh flush dev br-lan")


def r07():
    """Networks decided before TPROXY: both ends of each belong, the neighbours do not."""
    c = config(); c["lists"].append({"id": "l6", "name": "Nets", "entries": ["203.0.113.84/30", "203.0.113.90", "2001:db8:f:1::54/126", "2001:db8:f:1::5a"], "dedicated": ["*"]})
    c["policies"].append({"id": "r6", "name": "Nets", "list": "l6", "mode": "direct", "early": True, "unblocked": True})
    said, s = apply(c); ensure.done = False
    say("R07", "applied", s and s.get("last", "").startswith("confirmed"), (said[-300:], s))
    inside, outside = (84, 85, 86, 87, 90), (83, 88, 89, 91)
    ssh("logread -c 2>/dev/null; true"); begin = len(ssh("logread | grep 'accepted' ; true").splitlines())
    got = {(r["addr"], r["n"]): outcome(r) for r in ask([dict(id="n", name="other.example", addr=f(n), wait=4, count=10) for f in (v4, v6) for n in inside + outside])}
    last_ = lambda a: int(a.split(".")[-1]) if "." in a else int(a.split(":")[-1], 16)
    bad = {k: v for k, v in got.items() if v != ("direct" if last_(k[0]) in inside else "remote")}
    say("R07", "ten connections to each of 18 addresses, IPv4 and IPv6", len(got) == 180 and not bad, list(bad.items())[:5])
    seen = [x for x in ssh("logread | grep accepted; true").splitlines()[begin:] if re.search(r"203\.0\.113\.(8[4-7]|90):443|:5[4-7a]\]:443", x)]
    say("R07", "the local engine saw none of the early ones", not seen, seen[:2])


def r11():
    """UDP and QUIC, and what cannot be done says so."""
    quic = lambda name, n: dict(id=name, name=name, addr=n, port=443, kind="udp", data=initial(name), wait=6)
    c = config(); c["profiles"].append({"id": "p3", "name": "QUIC", "udp": True, "args": "--payload=quic_initial --lua-desync=fake:blob=fake_default_quic:repeats=2"})
    c["lists"] += [{"id": "l6", "name": "Q", "entries": ["x.example"]}, {"id": "l7", "name": "E", "entries": [v4(90), v6(90)], "dedicated": ["*"]}]
    c["policies"] = c["policies"][:1] + [{"id": "r6", "name": "Q", "list": "l6", "proto": "udp", "mode": "zapret", "profile": "p3"}, {"id": "r7", "name": "E", "list": "l7", "proto": "udp", "mode": "zapret", "profile": "p3", "early": True, "unblocked": True}] + c["policies"][1:4]
    said, s = apply(c); ensure.done = False
    say("R11", "applied", s and s.get("last", "").startswith("confirmed"), (said[-300:], s))
    got = {(r["id"], r["addr"]): outcome(r) for r in ask([quic("x.example", f(70)) for f in (v4, v6)] + [quic("n.example", f(90)) for f in (v4, v6)] + [quic("secret.example", f(60)) for f in (v4, v6)] + [quic("media.example", f(65)) for f in (v4, v6)])}
    say("R11", "QUIC by name: its own profile, IPv4 and IPv6", got[("x.example", v4(70))] == got[("x.example", v6(70))] == "fake", got)
    say("R11", "QUIC by address before TPROXY: its own profile", got[("n.example", v4(90))] == got[("n.example", v6(90))] == "fake", got)
    say("R11", "QUIC of a protected name: the proxy", got[("secret.example", v4(60))] == got[("secret.example", v6(60))] == "remote", got)
    say("R11", "QUIC of a rule whose profile is for TCP only: refused, not let out", got[("media.example", v4(65))] == got[("media.example", v6(65))] == "refused", got)
    say("R11", "TCP to the same resource is not touched", way("x.example", 70) == "remote")
    before = ssh("uci show firewall | md5sum; uci show dhcp | md5sum; uci show network | md5sum")
    ssh("uci set firewall.@defaults[0].flow_offloading=1; uci commit firewall")
    try:
        c["rev"] = 99
        c["policies"][1]["name"] = "Q2"
        said, s = apply(c)
        say("R11", "flow offloading: a rule before TPROXY is refused with the reason", s is None and "offload" in said, (said[-300:], s))
        for p in c["policies"]:
            if p.get("early"): p.pop("early"); p.pop("unblocked")
        said, s = apply(c)
        say("R11", "the same rules in the engine are taken", s and s.get("last", "").startswith("confirmed"), (said[-300:], s))
        say("R11", "and work with it", way("cdn.media.example", 66) == "disorder" and way("secret.example", 60) == "remote")
    finally:
        ssh("uci -q delete firewall.@defaults[0].flow_offloading; uci commit firewall")
    say("R11", "no setting of the router was changed", before == ssh("uci show firewall | md5sum; uci show dhcp | md5sum; uci show network | md5sum"))


def act(action, **q):
    """What the page sends, without the page."""
    return json.loads(ssh("cat > /tmp/act.lua; lua /tmp/act.lua", data="""
local jsonc = require "luci.jsonc"
print(jsonc.stringify((require("tproxy_manager.resource_view").act("%s", nil, jsonc.parse([==[%s]==]), function(s) return s end))))
""" % (action, json.dumps(q))) or "null")


def r19():
    """A success with one resource puts the profile first for others and proves nothing for them."""
    trust(); said, s = apply(config()); ensure.done = False
    ssh("rm -f /etc/tproxy-manager/resources-notes.json")
    control("PUT", "/gate", {"x.example": "disorder", "z.example": "disorder", "y.example": "none", "files.example": "disorder"})
    def check(name):
        time.sleep(1.1)
        got = act("test", url="https://%s/" % name, status="200", marker=name, agreed="1")
        return until(lambda: ram("last/" + got["id"]), 70, 0.5) if got.get("id") else got
    try:
        clean = check("files.example")
        say("R19", "a clean catalogue: profile after profile", clean.get("profile") == "p2" and "p1" in [r["way"] for r in clean["log"]], clean)
        got = check("z.example")
        say("R19", "another resource: the proved profile is tried first, %d requests instead of %d" % (got["requests"], clean["requests"]), got.get("profile") == "p2" and got["log"][1]["way"] == "p2" and got["requests"] < clean["requests"], got)
        got = check("y.example")
        say("R19", "a resource it does not help: not taken for a success", got["outcome"] == "none" and got["log"][1]["way"] == "p2", got)
        notes = json.loads(ssh("cat /etc/tproxy-manager/resources-notes.json"))
        say("R19", "remembered for the two only, with the line and the program", sorted(k["name"] for k in notes["known"]) == ["files.example", "z.example"] and all(k["line"] and k["program"] for k in notes["known"]), notes)
        ssh("sed -i 's/\"line\":\"[^\"]*\"/\"line\":\"other\"/g' /etc/tproxy-manager/resources-notes.json")
        got = check("z.example")
        say("R19", "a success on another line is checked again", got.get("profile") == "p2" and [r["way"] for r in got["log"]][-2:] == ["p2", "p2"], got)
        got = act("test", url="https://z.example/", status="200", marker="z")
        say("R19", "without the consent nothing is asked", got.get("errors"), got)
    finally:
        control("PUT", "/reset"); ssh("rm -f /etc/tproxy-manager/resources-notes.json")


def r24():
    """A check is going on while other things happen."""
    trust(); said, s = apply(recover()); ensure.done = False
    slow = dict(act="test", id="t90", check={"url": "https://z.example/", "status": 200, "marker": "z.example"}, order=["p1", "p2"])
    def start(ident):
        control("PUT", "/gate", {"z.example": "hang:none"})
        ssh("rm -f /var/run/tproxy-manager-resources/last/%s; echo '%s' > /var/run/tproxy-manager-resources/ask/a" % (ident, json.dumps(dict(slow, id=ident))))
        return until(lambda: (ram("state.json") or {}).get("probe") == ident, 15, 0.3)
    try:
        say("R24", "a long check is going on", start("t90"), ram("state.json"))
        other = recover(); other["policies"][3]["mode"] = "proxy"
        begin = time.time(); said, s = apply(other); took = time.time() - begin
        say("R24", "new settings do not wait for it (%.0f s)" % took, s and s.get("last", "").startswith("confirmed") and took < 25, (said[-300:], s))
        got = until(lambda: ram("last/t90"), 20)
        say("R24", "its result is not used", got and got["outcome"] == "cancelled", got)
        say("R24", "nothing of it stays", until(lambda: "tproxy_mgr_probe" not in ssh("nft list tables") and not ssh("pgrep -f '[r]esources-probe'; true").strip(), 10))
        start("t91"); begin = time.time()
        said = ssh(LIB + "engine-apply xray 2>&1; true"); took = time.time() - begin
        say("R24", "neither does a new config of the engine (%.0f s)" % took, took < 15 and way("files.example", 67) == "remote", said)
        until(lambda: not (ram("state.json") or {}).get("probe"), 20)
        start("t92"); begin = time.time()
        got = act("way", name="r5", way="reserve")
        got = until(lambda: way("api.example", 68) == "remote", 10, 0.2)
        say("R24", "the reserve by hand does not either (%.1f s)" % (time.time() - begin), got and time.time() - begin < 5, ram("state.json"))
        ssh("echo '%s' > /var/run/tproxy-manager-resources/ask/b" % json.dumps(dict(slow, id="t94")))
        got = until(lambda: ram("last/t94"), 6)
        say("R24", "another check at the same time is told so", got and got.get("why") == "running", got)
        until(lambda: not (ram("state.json") or {}).get("probe"), 30)
        start("t93"); ssh("/etc/init.d/xray stop")
        got = until(lambda: ram("last/t93"), 80, 1)
        say("R24", "the engine stops during a check: no verdict about the resource", got and got["outcome"] in ("control", "unsure", "cancelled", "none") and "profile" != got["outcome"], got)
        ssh("/etc/init.d/xray start; sleep 2")
    finally:
        control("PUT", "/reset")


class Tunnel:
    """Bytes between the router and the proxy server, counted on the side of the server."""
    def __init__(self):
        self.pid = subprocess.run(["docker", "inspect", "-f", "{{.State.Pid}}", "tpm-stand-wan-" + A.guest], capture_output=True, text=True).stdout.strip()
        self.close()
        self.nft("-f", "-", data="table inet far { counter up { } \n counter down { } \n chain i { type filter hook input priority 0; ip daddr 203.0.113.50 tcp dport 8443 counter name up; \n }\n chain o { type filter hook output priority 0; ip saddr 203.0.113.50 tcp sport 8443 counter name down; \n } \n }\n")

    def nft(self, *args, data=""):
        return subprocess.run(["sudo", "nsenter", "-t", self.pid, "-n", "nft", *args], input=data, capture_output=True, text=True, timeout=30).stdout

    def bytes(self):
        return sum(int(x) for x in re.findall(r"bytes (\d+)", self.nft("list", "counters", "table", "inet", "far")))

    def close(self):
        self.nft("delete", "table", "inet", "far")


def r30():
    """What leaves the remote tunnel, at the same content."""
    size = 16 << 20
    files = [("media.example", 65)] * 3 + [("cdn.media.example", 66)] * 3 + [("files.example", 67)] + [("secret.example", 60)] * 3
    want = ["split"] * 3 + ["disorder"] * 3 + ["direct"] + ["remote"] * 3
    all_proxy = config(); [p.update(mode="proxy") or p.pop("early", 0) or p.pop("unblocked", 0) or p.pop("profile", 0) for p in all_proxy["policies"]]
    none = config(); [p.update(mode="direct") or p.pop("profile", 0) for p in none["policies"][1:]]
    far = Tunnel()
    def run(c):
        said, s = apply(c)
        if not s or not s.get("last", "").startswith("confirmed"): raise RuntimeError(said[-300:])
        time.sleep(1); w = Watch(); begin = far.bytes()
        got = ask([dict(id=str(i), name=n, addr=v4(a), path="/blob/%d" % size, wait=60, sum=True) for i, (n, a) in enumerate(files)])
        time.sleep(1); used = far.bytes() - begin
        served = {}
        for r in rows("log", w.log0):
            if r["kind"] == "request": served.setdefault(r["name"], []).append(r["way"])
        whole = all(r["ok"] and r["body"] == size for r in got) and len({r["sha"] for r in got}) == 1
        bad = [(r["name"], r["ok"], r["body"], r["error"], r["ms"]) for r in got if not r["ok"] or r["body"] != size]
        if bad: print("    not whole:", bad, flush=True)
        return used, whole, sorted(sum(served.values(), []))
    ensure.done = False; total = [0, 0]; pairs = []
    try:
        for i in range(5):
            order = ((0, all_proxy), (1, config())) if i % 2 == 0 else ((1, config()), (0, all_proxy))
            res = {k: run(c) for k, c in order}
            ok = res[0][1] and res[1][1] and res[0][2] == ["remote"] * 10 and res[1][2] == sorted(want)
            save = 100 * (1 - res[1][0] / res[0][0]); total[0] += res[0][0]; total[1] += res[1][0]; pairs.append(save)
            say("R30", "pair %d: %.1f and %.1f MiB, %.1f%% less, the files are whole" % (i + 1, res[0][0] / 2**20, res[1][0] / 2**20, save), ok and save >= 60, res)
        save = 100 * (1 - total[1] / total[0])
        say("R30", "all together: %.1f%% less" % save, save >= 65, pairs)
        used, whole, ways = run(none)
        say("R30", "the same resources without processing: the way alone, %.1f MiB" % (used / 2**20), whole and ways.count("direct") == 7 and ways.count("remote") == 3, ways)
        # R31
        base = run(all_proxy); again = run(all_proxy); off = 100 * abs(again[0] / base[0] - 1)
        say("R31", "everything through the proxy: %.2f%% of difference, no saving" % off, off <= 5 and again[1], (base, again))
        control("PUT", "/mode", {"files.example": "short"})
        used, whole, _ = run(config())
        say("R31", "a file that broke off makes the run void", not whole, whole)
    finally:
        far.close(); control("PUT", "/reset")


def r32():
    """Switched off in the middle of a check and of the reserve, then started anew."""
    trust(); said, s = apply(recover(stats=True, names=True)); ensure.done = False
    act("way", name="r5", way="reserve")
    say("R32", "a rule is on its reserve", until(lambda: way("api.example", 68) == "remote", 10))
    control("PUT", "/gate", {"z.example": "hang:none"})
    ssh("echo '%s' > /var/run/tproxy-manager-resources/ask/a" % json.dumps(dict(act="test", id="t95", check={"url": "https://z.example/", "status": 200, "marker": "z.example"}, order=["p1"])))
    until(lambda: (ram("state.json") or {}).get("probe") == "t95", 15, 0.3)
    c = recover(); c["enabled"] = False
    said, s = apply(c); control("PUT", "/reset")
    say("R32", "switched off", s and s.get("last", "").startswith("confirmed"), (said[-300:], s))
    def left():
        return ssh("""nft list ruleset | grep -c 'res_\\|tproxy_mgr_res\\|tproxy_mgr_probe\\|tpm-res'; pgrep -f '[r]esources watch|[r]esources job|[t]pm-resources|[l]ogread -f -e' | wc -l
            grep -c . /proc/net/netfilter/nfnetlink_queue; ls /etc/xray | grep -c resources; pgrep -f '[r]esource-names' | grep -c .; ls /etc/tproxy-manager/resources 2>/dev/null | wc -l""").split()
    say("R32", "no rules, processes, queues, names or files of it", until(lambda: left() == ["0"] * 6, 15), left())
    names = ("media.example", 65), ("cdn.media.example", 66), ("files.example", 67), ("api.example", 68), ("secret.example", 60), ("protected.example", 80)
    say("R32", "everything goes as without it", all(way(n, a) == "remote" for n, a in names) and way("z.example", 72) == "direct" and way("y.example", 71) == "refused")
    boot(False)
    say("R32", "after a new start nothing of it comes back", left() == ["0"] * 6 and way("media.example", 65) == "remote", left())
    say("R32", "the settings are kept", '"api.example"' in ssh("cat /etc/tproxy-manager/resources.json"))


def initial(name):
    """A client Initial of QUIC v1 (RFC 9001) with a hello for the name, hex."""
    import hmac, hashlib, struct
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    def expand(key, label, n):
        info = struct.pack(">HB", n, 6 + len(label)) + b"tls13 " + label + b"\0"
        return hmac.new(key, info + b"\1", hashlib.sha256).digest()[:n]
    def vec(n, data): return len(data).to_bytes(n, "big") + data
    dcid = os.urandom(8)
    secret = expand(hmac.new(bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"), dcid, hashlib.sha256).digest(), b"client in", 32)
    key, iv, hp = expand(secret, b"quic key", 16), expand(secret, b"quic iv", 12), expand(secret, b"quic hp", 16)
    ext = lambda t, d: struct.pack(">H", t) + vec(2, d)
    exts = ext(0, vec(2, b"\0" + vec(2, name.encode()))) + ext(10, vec(2, b"\0\x1d")) + ext(13, vec(2, b"\4\3")) + ext(16, vec(2, vec(1, b"h3"))) + ext(43, vec(1, b"\3\4")) \
        + ext(51, vec(2, b"\0\x1d" + vec(2, os.urandom(32)))) + ext(57, b"\1\2\x47\xd0")
    hello = b"\1" + vec(3, b"\3\3" + os.urandom(32) + b"\0" + vec(2, b"\x13\1") + b"\1\0" + vec(2, exts))
    plain = b"\6\0" + struct.pack(">H", 0x4000 | len(hello)) + hello
    plain += bytes(1162 - len(plain))
    head = b"\xc3\0\0\0\1" + vec(1, dcid) + b"\0\0" + struct.pack(">H", 0x4000 | (4 + len(plain) + 16)) + b"\0\0\0\0"
    body = AESGCM(key).encrypt(iv, plain, head)
    mask = Cipher(algorithms.AES(hp), modes.ECB()).encryptor().update(body[:16])
    packet = bytearray(head + body); packet[0] ^= mask[0] & 15
    for i in range(4): packet[len(head) - 4 + i] ^= mask[1 + i]
    return bytes(packet).hex()


def queues():
    """How many packets each queue was given."""
    return {int(f[0]): int(f[7]) for f in (x.split() for x in ssh("cat /proc/net/netfilter/nfnetlink_queue").splitlines()) if len(f) > 7}


def r10():
    """Two profiles, plain resources and the strategy of the Watchdog's working link, each with its own packets."""
    apply(config(enabled=False)); ensure.done = False
    keep = ssh("cat /etc/xray/04_outbounds.json")
    lane = ". " + LIB + "watchdog/dpi_lane.sh; head -n 1 /etc/tproxy-manager/watchdog.links > /tmp/one; lane_numbers /tmp/one && echo $LANE_M $LANE_G $LANE_QUEUE $LANE_ASIDE || echo why $LANE_WHY"
    try:
        ssh("uci set tproxy-manager.main.watchdog_dpi_enabled=1; uci commit tproxy-manager")
        got = ssh(lane).split()
        say("R10", "numbers for the strategy of the link", got and got[0] != "why", got)
        m, g, q, a = map(int, got)
        put("/etc/tproxy-manager/dpi-live", "11de6e5bb939fc5e52a50053f016aa10 %d %d %d %d %s\n" % (m, g, q, a, SPLIT))
        out = json.loads(keep); out["outbounds"][0]["streamSettings"]["sockopt"] = {"mark": m + a}
        put("/etc/xray/04_outbounds.json", out)
        ssh("/etc/init.d/tproxy-manager-dpi start; /etc/init.d/xray restart; sleep 2")
        live = ssh("cat /etc/tproxy-manager/dpi-live; nft -s list table inet tpm_dpi_live")
        said, s = apply(config())
        say("R10", "the rules are applied beside it", s and s.get("last", "").startswith("confirmed"), (said[-300:], s))
        mine = json.loads(ssh("cat /etc/tproxy-manager/resources/applied.json"))["numbers"]["queues"]
        say("R10", "queues of their own", len({q, *mine}) == 3 and set(queues()) == {q, *mine}, (q, mine, queues()))
        for name, n, want, to in (("media.example", 65, "split", mine[0]), ("cdn.media.example", 66, "disorder", mine[1]), ("files.example", 67, "direct", None), ("secret.example", 60, "remote", q)):
            time.sleep(1); was = queues(); got = way(name, n); now = queues()
            moved = [k for k in now if now[k] != was.get(k)]
            say("R10", "%s: %s, packets in %s" % (name, want, "queue %d only" % to if to else "no queue"), got == want and moved == ([to] if to else []), (got, was, now))
        say("R10", "the strategy of the link was not touched", live == ssh("cat /etc/tproxy-manager/dpi-live; nft -s list table inet tpm_dpi_live"))
        again = ssh(lane).split()
        say("R10", "a check of links finds numbers beside the rules", again and again[0] != "why" and int(again[2]) not in {q, *mine}, again)
        apply(config(enabled=False))
        say("R10", "switched off: the strategy goes on", set(queues()) == {q} and way("secret.example", 60) == "remote", queues())
    finally:
        put("/etc/xray/04_outbounds.json", keep)
        ssh("/etc/init.d/tproxy-manager-dpi stop; rm -f /etc/tproxy-manager/dpi-live; uci set tproxy-manager.main.watchdog_dpi_enabled=0; uci commit tproxy-manager; /etc/init.d/xray restart; sleep 2")


SERVICE = {"xray": "xray", "mihomo": "tproxy-manager-mihomo", "singbox": "tproxy-manager-sing-box"}


def activate(name):
    return ssh("lua -e 'local a,b=require(\"tproxy_manager.engines\").activate(require(\"uci\").cursor(),\"tproxy-manager\",\"%s\"); print(tostring(a),tostring(b))'; sleep 4" % name)


def by_address(**more):
    """What every engine can have: rules by address before TPROXY."""
    c = config(**more)
    c["lists"].append({"id": "l6", "name": "Direct", "entries": [v4(67), v6(67)], "dedicated": ["*"]})
    c["policies"] = [c["policies"][1], {"id": "r6", "name": "Direct", "list": "l6", "mode": "direct", "early": True, "unblocked": True}]
    return c


def everything():
    """Files, rules and processes: a refusal leaves all of it alone."""
    return ssh("cat /etc/config/* /etc/tproxy-manager/resources.json /etc/tproxy-manager/resources/* /etc/xray/* /etc/mihomo/*.yaml /etc/sing-box/*.json 2>/dev/null | md5sum; nft -s list ruleset | md5sum; "
               "ip rule | md5sum; ip -6 rule | md5sum; ls /etc/tproxy-manager/resources 2>/dev/null; pidof nfqws2 xray mihomo sing-box; pgrep -f '[r]esource-names'; pidof dnsmasq")


def engine(name):
    """What the other engines can have, and what they cannot is said before anything changes."""
    def run():
        apply(config(enabled=False)); ensure.done = False; said = activate(name); svc = SERVICE[name]
        try:
            ways = lambda: {(n, f): outcome(ask([dict(id="q", name=n, addr=(v4 if f == 4 else v6)(a), wait=4)])[0]) for n, a in (("media.example", 65), ("files.example", 67), ("x.example", 70), ("y.example", 71)) for f in (4, 6)}
            quic = lambda n: outcome(ask([dict(id=n, name=n, addr=v4(90), port=443, kind="udp", data=initial(n), wait=6)])[0])
            was = ways(); say("R11", name + ": works without rules, everything through the proxy", set(was.values()) == {"remote"}, (said, was, ssh("logread | tail -5")))
            plain = everything()
            nets = {"id": "l7", "name": "Nets", "entries": [v4(68), v6(68)], "dedicated": ["*"]}
            named = {"id": "l8", "name": "Names", "entries": ["domain:files.example"], "dedicated": [v4(67)], "dns": True}
            for what, more in (("the proxy only, by address", {"mode": "proxy"}), ("the way by itself with the proxy in reserve", {"mode": "zapret_proxy", "profile": "p1", "early": True, "unblocked": True}),
                               ("processing after TPROXY", {"mode": "zapret", "profile": "p1"}), ("directly after TPROXY", {"mode": "direct"}),
                               ("directly by name", {"mode": "direct", "list": "l4"}), ("addresses from the DNS", {"mode": "direct", "list": "l8", "early": True, "unblocked": True})):
                c = by_address(); c["lists"] += [nets, named]; c["policies"].append({"id": "r9", "name": "Not here", "list": "l7", **more})
                said, s = apply(c)
                say("R11", "%s: %s: refused with the reason, nothing changes" % (name, what), s is None and "Xray" in said and everything() == plain, (said[-300:], s))
            c = by_address(stats=True); c["profiles"].append({"id": "p3", "name": "QUIC", "udp": True, "args": "--payload=quic_initial --lua-desync=fake:blob=fake_default_quic:repeats=2"})
            c["lists"].append({"id": "l9", "name": "QUIC", "entries": [v4(90)], "dedicated": ["*"]}); c["policies"].append({"id": "r9", "name": "QUIC", "list": "l9", "proto": "udp", "mode": "zapret", "profile": "p3", "early": True, "unblocked": True})
            said, s = apply(c, confirm=False)
            say("R13", name + ": a trial is waiting for the answer and works", s and s.get("stage") == "pending" and way("media.example", 65) == "split", (said[-300:], s))
            s = settle("idle", wait=200)
            say("R13", name + ": nobody confirmed it: everything is back", s.get("last", "").startswith("expired") or s.get("last", "").startswith("rolled") and everything() == plain and ways() == was, s)
            said, s = apply(c)
            say("R11", name + ": rules by address before TPROXY are applied", s and s.get("last", "").startswith("confirmed"), (said[-300:], s))
            got = ways(); want = {(n, f): w for n, w in (("media.example", "split"), ("files.example", "direct"), ("x.example", "remote"), ("y.example", "remote")) for f in (4, 6)}
            say("R11", name + ": processed, direct and remote, IPv4 and IPv6", got == want, got)
            # Mihomo hands the proxy the name instead of the address, so TCP asks for a name the server knows.
            say("R11", name + ": QUIC by address has its own profile, TCP there goes to the proxy", (lambda g: g == ("fake", "remote"))(got := (quic("n.example"), way("x.example", 90))), got)
            st = until(lambda: (lambda t: t and t["hour"]["total"]["zapret"]["down"] > 0 and t["hour"]["total"]["direct"]["down"] > 0 and t["hour"]["total"]["unknown"]["down"] > 0 and t)(ram("stats.json")), 30)
            say("R15", name + ": what the router decides is counted by ways, the rest as not known", bool(st), ram("stats.json"))
            # The service may be starting anew at this very moment: until none is left.
            ssh("mv /opt/zapret2/nfq2/nfqws2 /opt/zapret2/nfq2/nfqws2.off; for i in 1 2 3; do kill $(pgrep -f 'comment=tpm-resources-1 ') 2>/dev/null; sleep 1; done")
            got = way("media.example", 65), way("files.example", 67)
            say("R12", name + ": no handler, the strict rule is refused", got == ("refused", "direct"), (got, ssh("ps w | grep [n]fqws2; cat /proc/net/netfilter/nfnetlink_queue"), ram("state.json")))
            ssh("mv /opt/zapret2/nfq2/nfqws2.off /opt/zapret2/nfq2/nfqws2; /etc/init.d/tproxy-manager-resources restart; sleep 2; /etc/init.d/%s stop; sleep 1" % svc)
            say("R12", name + ": the engine is stopped, the early rules go on", way("media.example", 65) == "split" and way("x.example", 70) == "refused")
            ssh("/etc/init.d/%s start; sleep 3" % svc)
            mac = re.search(r"link/ether (\S+)", second(("lan", "ip link show eth0"))).group(1)
            c = by_address(devices=[{"id": "d1", "name": "Laptop", "macs": [mac]}, {"id": "d2", "name": "Box", "addresses": ["192.168.1.101", "2001:db8:1::101"]}]); c["lists"].append({"id": "l7", "name": "X", "entries": [v4(70), v6(70)], "dedicated": ["*"]})
            c["policies"] += [{"id": "r7", "name": "Laptop", "list": "l7", "device": "d1", "mode": "direct", "early": True, "unblocked": True}, {"id": "r8", "name": "Box", "list": "l7", "device": "d2", "mode": "zapret", "profile": "p2", "early": True, "unblocked": True}]
            said, s = apply(c); batch = [dict(id="%d" % f, name="x.example", addr=(v4 if f == 4 else v6)(70), wait=4, count=10) for f in (4, 6)]
            got = {(who, r["id"]): outcome(r) for who in ("lan", "lan2") for r in ask(batch, who)}
            say("R05", name + ": two clients and one address, each has its own way", s and s.get("last", "").startswith("confirmed") and got == {("lan", "4"): "direct", ("lan", "6"): "direct", ("lan2", "4"): "disorder", ("lan2", "6"): "disorder"}, (said[-300:], got))
            said, s = apply(dict(c, enabled=False)); left = ssh("nft list tables; pgrep -af '[n]fqws2|[r]esources watch|[r]esource-names'; ls /etc/tproxy-manager/resources 2>/dev/null")
            say("R32", name + ": switched off: the ways of before, no table and no process of it", ways() == was and "tproxy_mgr_res" not in left and "nfqws2" not in left and "resource" not in left, (said[-200:], left))
        finally:
            apply(config(enabled=False)); activate("xray")
            say("R11", "back to Xray", way("x.example", 70) == "remote")
    return run


class Flow(threading.Thread):
    """What a LAN client asks for all the time: which way it went and which server let it out."""
    WANT = {"secret.example": (60, "remote"), "files.example": (67, "direct"), "media.example": (65, "split")}

    def __init__(self, names=WANT):
        super().__init__(daemon=True); self.names, self.end, self.seen, self.w = names, False, [], Watch(); self.start()

    def run(self):
        while not self.end:
            t = time.time()
            self.seen += [(t, r["name"], outcome(r), r.get("src")) for r in ask([dict(id=n, name=n, addr=v4(a), wait=1.5) for n, (a, _) in self.names.items()])]

    def finish(self):
        self.end = True; self.join(); out = {}
        for _, n, w, _ in self.seen: out.setdefault(n, {}).setdefault(w, 0); out[n][w] += 1
        return out


def emergency(mode="ordered", plain=False):
    """The server dies, with nothing else to do and while a long check goes on: the Watchdog does
    not wait for it. plain: the same without resource routing, for a version that has none."""
    def run():
        rid = {"ordered": "R24W", "stable": "R24S"}[mode]
        if not plain:
            trust(); said, s = apply(recover()); say(rid, "the settings are confirmed", s and s.get("last", "").startswith("confirmed"), (said[-300:], s))
        ensure.done = False
        keep = ssh("cat /etc/tproxy-manager/watchdog.links; cp /etc/config/tproxy-manager /tmp/uci.keep; cp /etc/xray/04_outbounds.json /tmp/04.keep").strip() + "\n"
        subprocess.run(["docker", "exec", "tpm-stand-wan-" + A.guest, "sh", "-c", "sed 's/203.0.113.50/203.0.113.51/g; s/f::50/f::51/' /stand/proxy-exit.json > /tmp/e51.json; cp /stand/proxy-exit.json /tmp/e50.json"])
        def exits(n, on):
            # [e]: the shell that asks must not find itself.
            subprocess.run(["docker", "exec", *(["-d"] if on else []), "tpm-stand-wan-" + A.guest, "sh", "-c", "exec /engines/xray run -c /tmp/e%d.json" % n if on else "pkill -f '[x]ray run -c .*e%d.json'; pkill -f '[x]ray run -c /stand/proxy-exit.json'; true" % n])
        exits(50, False); exits(50, True); exits(51, True)
        link = "ss://YWVzLTI1Ni1nY206c3RhbmQtcGFzc3dvcmQ=@203.0.113.%d:8443#S%d\n"
        put("/etc/tproxy-manager/watchdog.links", link % (50, 50) + link % (51, 51))
        ssh("for x in enable_watchdog=1 watchdog_selection_mode=%s watchdog_quality_proactive=%d watchdog_interval=4 watchdog_fail_threshold=2 watchdog_connect_timeout=2 watchdog_max_time=3; do uci set tproxy-manager.main.$x; done; uci commit tproxy-manager; : > /tmp/tproxy-manager-watchdog.log; /etc/init.d/tproxy-manager-watchdog enable; /etc/init.d/tproxy-manager-watchdog restart" % (mode, mode == "stable"))
        # The first server costs another time than the second one: they are asked in turn.
        took, held = {True: {50: [], 51: []}, False: {50: [], 51: []}}, []
        using = lambda: int(json.loads(ssh("cat /etc/xray/04_outbounds.json"))["outbounds"][0]["settings"]["servers"][0]["address"].split(".")[-1])
        try:
            time.sleep(12); alive, wrong_exit, pids, started = {50, 51}, [], [], []
            flow = Flow() if not plain else None; main_pid = lambda: ssh("ubus call service list '{\"name\":\"xray\"}' | jsonfilter -e '@.xray.instances.*.pid'").strip(); before = main_pid()
            for i in range(16):
                busy = not plain and i // 2 % 2 == 1; n = using()
                for k in (50, 51):
                    if k not in alive: exits(k, True); alive.add(k)
                time.sleep(9)
                control("PUT", "/gate", {"z.example": "hang:none"})
                if busy:
                    # The check is on its way before the server dies and is asked for anew when it ends
                    # before the threshold. A name the Watchdog holds is tried again.
                    ident = "t%d" % (60 + i)
                    for _ in range(12):
                        ssh("echo '%s' > /tmp/wd.ask; cp /tmp/wd.ask /var/run/tproxy-manager-resources/ask/a" % json.dumps(dict(act="test", id=ident, check={"url": "https://z.example/", "status": 200, "marker": "z.example"}, order=["p1", "p2"])))
                        if until(lambda: (ram("state.json") or {}).get("probe") == ident, 5, 0.2): break
                ssh("logread -f -e 'tproxy' > /tmp/wd.log & echo $! > /tmp/wd.pid; sleep 0.2"); base = float(ssh("cut -d' ' -f1 /proc/uptime")) - time.time()
                exits(n, False); alive.discard(n)
                ssh("(while ! grep -q '=2/2' /tmp/wd.log; do sleep 0.1 2>/dev/null || sleep 1; [ ! -e /tmp/wd.ask ] || kill -0 $(cat /var/run/tproxy-manager-resources/job) || cp /tmp/wd.ask /var/run/tproxy-manager-resources/ask/a; done; cut -d' ' -f1 /proc/uptime > /tmp/wd.at; kill -0 $(cat /var/run/tproxy-manager-resources/job) && cat /var/run/tproxy-manager-resources/state.json > /tmp/wd.state) >/dev/null 2>&1 &")
                got = first(dict(id="x", name="x.example", addr=v4(70), wait=1))
                if busy: held.append(('"%s"' % ident) in ssh("cat /tmp/wd.state 2>/dev/null; true")); ssh("echo '{\"act\":\"cancel\"}' > /var/run/tproxy-manager-resources/ask/a")
                at = float(ssh("cat /tmp/wd.at 2>/dev/null").strip() or 0) - base
                took[busy][n].append(round(got - at, 2) if got else None); ssh("kill $(cat /tmp/wd.pid); rm -f /tmp/wd.*; true")
                pids.append(main_pid()); started.append(float(ssh("cut -d' ' -f22 /proc/%s/stat" % pids[-1]) or 0) / 100 - base); r = ask([dict(id="x", name="x.example", addr=v4(70), wait=3)])[0]
                if not r["ok"] or r["src"] != "203.0.113.%d" % (101 - n): wrong_exit.append((n, r["src"], r["error"]))
                time.sleep(2)
            changes = ssh("grep -c 'сервер сменён\\|=2/2' /tmp/tproxy-manager-watchdog.log; grep -c 'режим stable' /tmp/tproxy-manager-watchdog.log; uci get tproxy-manager.main.watchdog_selection_mode; true").split()
            say(rid, "the Watchdog works in the mode %s" % mode, changes[-1] == mode and (int(changes[1]) > 0) == (mode == "stable"), changes)
            say(rid, "sixteen servers died in turn, each time the other one took over", not wrong_exit, wrong_exit)
            hot = "@tproxy-manager-xray" in ssh("cat /etc/xray/04_outbounds.json"); starts = sum(a != b for a, b in zip([before] + pids, pids))
            # A dead server's connections have to be closed. An Xray that does not do it when the server is removed is started anew, see hot-switch.
            closes = ssh("lua -e 'print(require(\"tproxy_manager.xray_outbound\").removal_closes((io.popen(\"xray version\"):read(\"*l\") or \"\"):match(\"%d+%.%d+%.%d+\")))'").strip() == "true"
            say(rid, "Xray was started anew at %d of 16 changes, this version %s" % (starts, "closes the connections of a removed server" if closes else "does not close the connections of a removed server"), hot and (starts <= 1 if closes else starts == 16), (hot, closes, before, pids))
            for k in (50, 51):
                if k not in alive: exits(k, True)
            time.sleep(1); n, pid = using(), main_pid(); other = (link % ((101 - n,) * 2)).strip()
            said = ssh("/usr/bin/tproxy-manager-watchdog.sh apply-link $(printf %%s '%s' | md5sum | cut -d' ' -f1) 2>&1 | tail -3" % other)
            r = ask([dict(id="x", name="x.example", addr=v4(70), wait=4)])[0]
            say(rid, "a server changed by hand: the other exit, the same Xray", hot and pid == main_pid() and r["ok"] and r["src"] == "203.0.113.%d" % (101 - n), (n, r, said))
            for k in (50, 51):
                idle, during = took[False][k], took[True][k]
                if plain: say(rid, "server %d dies, from the threshold to a working request: %s s" % (k, idle), None not in idle and all(x < 30 for x in idle), took); continue
                fine = None not in idle + during and len(idle) == len(during) == 4
                say(rid, "server %d dies, from the threshold to a working request: %s s, during a check %s s" % (k, idle, during), fine and sum(during) / 4 - sum(idle) / 4 <= 1 and all(x < 30 for x in idle + during), took)
            if plain: return
            say(rid, "the long check was really going on when the threshold was reached", held == [True] * 8, held)
            time.sleep(5); ways = flow.finish(); last = flow.seen[-3:]
            for name, (_, want) in Flow.WANT.items():
                # Without a server there is no way through it. The other ways lose a request only where Xray
                # itself was started anew: that is said with the time, and it is never another way.
                gaps = [round(min((x[0] - t for t in started), key=abs), 2) for x in flow.seen if x[1] == name and x[2] == "refused"] if want != "remote" else []
                if gaps: print("       refused, s from the nearest start of Xray:", gaps, flush=True)
                fine = set(ways[name]) <= {want, "refused"} and all(-2 <= g <= 1 for g in gaps) and len(gaps) <= starts
                say(rid, "%s all the time: %s" % (name, ways[name]), fine and ways[name].get(want, 0) > 20, (gaps, [x for x in flow.seen if x[1] == name and x[2] not in (want, "refused")][:5]))
            say(rid, "after it all is as it should be", [x[2] for x in last] == ["remote", "direct", "split"], last)
            both = {x[3] for x in flow.seen if x[1] == "secret.example" and x[2] == "remote"}
            say(rid, "the protected one went through both servers and never past them", both == {"203.0.113.50", "203.0.113.51"} and not flow.w.leaks("secret.example") and not flow.w.wire(v4(60)), (both, flow.w.leaks("secret.example")[:3]))
        finally:
            control("PUT", "/reset"); put("/etc/tproxy-manager/watchdog.links", keep)
            exits(51, False); exits(50, False); exits(50, True)
            ssh("/etc/init.d/tproxy-manager-watchdog stop; /etc/init.d/tproxy-manager-watchdog disable; cp /tmp/uci.keep /etc/config/tproxy-manager; cp /tmp/04.keep /etc/xray/04_outbounds.json; /etc/init.d/xray restart; sleep 2")
    return run


def packages(name="xray"):
    """R01 and R28: from the version before to this one and back. Needs PKG_OLD and PKG_NEW, files,
    and a guest with the version before on it, without the working tree."""
    xray = name == "xray"; usual = config if xray else by_address
    if not xray: activate(name)
    old, new = os.environ["PKG_OLD"], os.environ["PKG_NEW"]
    ext = new.rsplit(".", 1)[1]
    def install(path, force=""):
        subprocess.run([HERE + "/stand.sh", "put", A.guest, path, "/tmp/p." + ext], check=True)
        cmd = "opkg install %s /tmp/p.ipk" % force if ext == "ipk" else "apk add --allow-untrusted %s /tmp/p.apk" % force
        said = ssh(cmd + " 2>&1; echo rc=$?; rm -f /tmp/p.*", wait=200); time.sleep(3)
        return said
    # Two lines are new in TPROXY itself: IPv6 is refused while the engine is down.
    ours = re.compile(r"[ \t]+ip6 nexthdr (tcp|udp) meta mark \S+ reject with [^\n]*\n")
    plain = lambda: ours.sub("", ssh("""nft -s list ruleset; ip rule; ip -6 rule; ls /etc/xray /etc/mihomo /etc/sing-box /etc/tproxy-manager; md5sum /etc/xray/* /etc/mihomo/*.yaml /etc/sing-box/*.json /etc/config/* /etc/tproxy-manager/tproxy-manager.*; cat /etc/crontabs/root 2>/dev/null
        for p in /proc/[0-9]*; do tr '\\0' ' ' < $p/cmdline 2>/dev/null; echo; done | grep -v 'hotplug\\|safe-apply run\\|dropbear\\|ash -c\\|^sh \\|^$\\|udhcp\\|odhcp\\|sleep\\|dnsmasq\\|tr \\|^sort \\|md5sum\\|grep' | sort; ls /tmp/dnsmasq.*.d"""))
    names = ("media.example", 65), ("cdn.media.example", 66), ("files.example", 67), ("secret.example", 60), ("y.example", 71), ("z.example", 72)
    ways = lambda: [way(n, a) for n, a in names]
    # Taking an engine into use starts the Watchdog, whose check is a request of its own.
    if not xray: ssh("/etc/init.d/tproxy-manager-watchdog stop; /etc/init.d/tproxy-manager-watchdog disable; for i in 1 2 3 4 5 6 7 8 9 10; do pgrep -f 'watchdog.sh ru[n]' >/dev/null || break; sleep 1; done")
    begin = lambda: ssh("/etc/init.d/%s enable; /etc/init.d/%s start; sleep 3; /etc/init.d/tproxy-manager enable; /etc/init.d/tproxy-manager start; sleep 1" % ((SERVICE[name],) * 2))
    if not xray and ext == "ipk":
        # For opkg a forced installation is a removal first, and the services of these engines are of the package.
        said = install(old, "--force-reinstall"); off = ways(); begin()
    trust(); before, was = plain(), ways()
    say("R01", "the version before: everything through the proxy but what its config says", was == (["remote"] * 4 + ["refused", "direct"] if xray else ["remote"] * 6), was)
    said = install(new)
    say("R28", "updated to this version", "rc=0" in said, said[-400:])
    now = plain()
    say("R01", "without settings: the same rules, processes, files and ways", now == before and ways() == was, [x for x in now.splitlines() if x not in before.splitlines()][:6] + ["--"] + [x for x in before.splitlines() if x not in now.splitlines()][:6])
    dns = len(rows("log")); time.sleep(20)
    asked = [r for r in rows("log")[dns:] if "ntp" not in (r.get("name") or "")]
    say("R01", "without settings: no request by itself in 20 s, but for the clock of OpenWrt", not asked, asked[:3])
    ensure.done = False; said, s = apply(usual(stats=True, names=True))
    want = ["split", "disorder", "direct", "remote", "refused", "direct"] if xray else ["split", "remote", "direct", "remote", "remote", "remote"]
    say("R28", "rules applied", s and s.get("last", "").startswith("confirmed") and ways() == want, (said[-300:], s))
    put("/etc/tproxy-manager/resources-notes.json", {"known": [{"name": "marker.example", "args": SPLIT}]})
    said = install(new, "--force-reinstall")
    if ext == "ipk":
        # For opkg this is a removal and a new installation: the rules go with the first.
        page = ssh("lua -e 'print(require(\"luci.jsonc\").stringify(require(\"tproxy_manager.resource_view\").state(function(s) return s end).notes))' 2>&1")
        say("R28", "installed again by force: the settings are kept, the page says to apply them", "rc=0" in said and ways() == (was if xray else off) and "Apply them" in page, (said[-300:], page))
        if not xray: say("R28", "installed again by force: the engine is off as after the same with the version before", off == ["direct"] * 6, off); begin()
        apply(usual(stats=True, names=True))
    say("R28", "installed again: the rules work on", "rc=0" in said and ways() == want, said[-300:])
    got = ssh("lua -e 'local r = require(\"tproxy_manager.backup\").export(); print(type(r) == \"table\" and (r.path or r.archive) or r)'").strip()
    files = ssh("tar tzf '%s'; mkdir -p /tmp/bk; tar xzf '%s' -C /tmp/bk; grep -rl 'marker.example\\|\"sessions\"\\|tpm-res-' /tmp/bk; rm -r /tmp/bk" % (got, got))
    say("R28", "the backup has the settings, but no traffic, notes or generated files", "resources.json" in files and "/tmp/bk" not in files and "notes" not in files and "applied.json" not in files, (got, files))
    # Another set of rules is at work when the archive comes back.
    ssh("cp '%s' /tmp/mine.tar.gz; cp /etc/tproxy-manager/resources.json /tmp/kept.json" % got); fewer = usual(); fewer["policies"] = fewer["policies"][-1:] if not xray else fewer["policies"][:2]; said, s = apply(fewer); between = ways()
    back = ssh("""lua -e 'local b = require("tproxy_manager.backup"); local token, e = b.extract_pending("/tmp/mine.tar.gz"); print(token and b.apply(token), e)'; sleep 6""", wait=200)
    same = ssh("lua -e 'local j = require(\"luci.jsonc\"); local function r(p) local c = j.parse(io.open(p):read(\"*a\")); return j.stringify({ c.lists, c.policies, c.profiles, c.devices }) end; print(r(\"/etc/tproxy-manager/resources.json\") == r(\"/tmp/kept.json\"))'").strip()
    say("R28", "restored from the archive: the settings are those of the archive, the ways do not change before a trial", between != want and back.startswith("true") and same == "true" and ways() == between, (between, back[-300:], same, ways()))
    said, s = apply(usual(stats=True, names=True)); say("R28", "the restored rules applied: their ways again", ways() == want, (said[-300:], s))
    said, s = apply(usual(enabled=False)); after = plain()
    rest = [x for x in after.splitlines() if x not in before.splitlines() and "resources" not in x]
    say("R28", "switched off: as before it was ever used", ways() == was and not rest, rest)
    said = install(old, "--force-downgrade" if ext == "ipk" else "")
    say("R28", "back to the version before", "rc=0" in said and ways() == was and "resource" not in ssh("ls /etc/init.d /usr/libexec/tproxy-manager"), said[-400:])
    said = install(new); said, s = apply(usual())
    say("R28", "updated again, the settings are still there and can be applied", ways() == want, (said[-300:], s))
    said = ssh(("opkg remove tproxy-manager" if ext == "ipk" else "apk del tproxy-manager") + " 2>&1; echo rc=$?", wait=200); time.sleep(3)
    left = ssh("nft list tables; pgrep -af '[n]fqws2|[r]esources watch|[r]esource-names|[l]ogread -f'; ls /etc/xray /etc/tproxy-manager /tmp/dnsmasq.*.d /var/run; pidof %s >/dev/null && echo alive" % name.replace("singbox", "sing-box"))
    say("R28", "removed: nothing of it works on, %s, the settings are kept" % ("Xray runs" if xray else "the engine has stopped with its service"), "rc=0" in said and "tproxy_mgr" not in left and "nfqws2" not in left and "resources_tail" not in left and "manager-resources" not in left and "resource-names" not in left and ("alive" in left) == xray and "resources.json" in left, (said[-300:], left))
    say("R28", "removed: the router is a plain one", ways()[:4] == ["direct"] * 4)


def large(groups=100, domains=10000, nets=5000, **more):
    """The usual rules and many more that nothing of the test matches."""
    c = config(**more)
    for g in range(groups - len(c["policies"])):
        c["lists"].append({"id": "l%d" % (100 + g), "name": "Group %d" % g, "entries":
            ["domain:h%d.g%d.invalid" % (i, g) for i in range(domains // (groups - 5))] + ["10.%d.%d.%d/30" % (100 + g % 100, i // 64, i % 64 * 4) for i in range(nets // (groups - 5))]})
        c["policies"].append({"id": "r%d" % (100 + g), "name": "Group %d" % g, "list": "l%d" % (100 + g), "mode": ("direct", "zapret", "proxy")[g % 3], **({"profile": "p%d" % (1 + g % 2)} if g % 3 == 1 else {})})
    c["next"] = 1000
    return c


def pct(v, q):
    v = sorted(v); return v[min(len(v) - 1, int(q * (len(v) - 1) + 0.5))]


def speed(name, n):
    """MiB/s of a file, three times, and ms of a hundred short requests one after another."""
    f = [r["body"] / 2**20 / (r["ms"] / 1000) for r in (ask([dict(id="f", name=name, addr=v4(n), path="/blob/%d" % (128 << 20), wait=60)])[0] for _ in range(3))]
    code = """
import json,socket,ssl,sys,time
c=ssl.create_default_context(); c.check_hostname=False; c.verify_mode=ssl.CERT_NONE; out=[]
for i in range(110):
    t=time.perf_counter(); s=c.wrap_socket(socket.create_connection((sys.argv[2],443),5),server_hostname=sys.argv[1]); s.sendall(b"GET / HTTP/1.1\\r\\nHost: x\\r\\nConnection: close\\r\\n\\r\\n"); s.recv(100); out.append((time.perf_counter()-t)*1000); s.close()
print(json.dumps(out[10:]))"""
    ms = json.loads(stand("lan", "python3", "-I", "-c", code, name, v4(n)))
    return sorted(f)[1], ms


def performance():
    """10.2: 100 groups, 10 000 names and 5 000 networks against none."""
    trust(); ensure.done = False; apply(config(enabled=False))
    ways = [("x.example", 70), ("files.example", 67), ("cdn.media.example", 66), ("media.example", 65)]
    size = len(json.dumps(large()))
    plain, full = {"x.example": ([], [])}, {n: ([], []) for n, _ in ways}
    for i in range(3):
        apply(config(enabled=False)); f, ms = speed("x.example", 70); plain["x.example"][0].append(f); plain["x.example"][1].extend(ms)
        begin = time.time(); said, s = apply(large(stats=True, names=True)); took = time.time() - begin
        if not s or not s.get("last", "").startswith("confirmed"): return say("PERF", "applied", False, said[-600:])
        for n, a in ways[:1] if i else ways:
            f, ms = speed(n, a); full[n][0].append(f); full[n][1].extend(ms)
    base, now = plain["x.example"], full["x.example"]
    a, b, p, q = pct(base[0], .5), pct(now[0], .5), pct(base[1], .95), pct(now[1], .95)
    say("PERF", "an unchanged way: %.0f and %.0f MiB/s, p95 of a request %.1f and %.1f ms" % (a, b, p, q), b >= 0.9 * a and q - p <= max(10, 0.1 * p), (base[0], now[0]))
    for n, _ in ways[1:]: print("    %s: %.0f MiB/s, p95 %.1f ms" % (n, full[n][0][0], pct(full[n][1], .95)))
    print("    trial of %d KiB of settings: %.1f s" % (size // 1024, took))
    print("    " + ssh("""echo sets: $(nft list table inet tproxy_mgr_res | wc -c) bytes of text; echo xray RSS $(awk '/VmRSS/{print $2}' /proc/$(pidof xray)/status) KiB; echo supervisor $(awk '/VmRSS/{print $2}' /proc/$(pgrep -of '[r]esources watch')/status) KiB; grep MemAvail /proc/meminfo""").replace("\n", "; "))
    put("/tmp/rr.json", large())
    got = ssh("""cat > /tmp/pv.lua; lua /tmp/pv.lua; rm /tmp/pv.lua""", data="""
local nixio, view, jsonc = require "nixio", require "tproxy_manager.resource_view", require "luci.jsonc"
local text = io.open("/tmp/rr.json"):read("*a"); local out = {}
local function now() local s, us = nixio.gettimeofday(); return s + us / 1e6 end
local same = function(s) return s end
local rev = require("tproxy_manager.resource_build").load().rev
for _, what in ipairs({ "why", "check" }) do
  local n = what == "check" and 6 or 25
  for i = 1, n do local c = jsonc.parse(text); c.rev = rev; local t = now(); local r = view.act(what, c, { name = "h5.g3.invalid", address = "203.0.113.70", source = "192.168.1.100", proto = "tcp" }, same); io.write(what, " ", (now() - t) * 1000, " ", r.errors and jsonc.stringify(r.errors):sub(1, 200) or "ok", "\\n") end
end
for l in io.lines("/proc/self/status") do if l:match("VmHWM") then print(l) end end
""")
    t = {k: [float(x.split()[1]) for x in got.splitlines() if x.startswith(k)] for k in ("why", "check")}
    fine = "[" not in got and "VmHWM" in got and len(t["why"]) == 25 and len(t["check"]) == 6
    say("PERF", "the forecast for 100 rules: p50 %.0f, p95 %.0f ms" % (pct(t["why"] or [9e9], .5), pct(t["why"] or [9e9], .95)), fine and pct(t["why"], .95) <= 500, got[-500:])
    print("    check of the settings with Xray and nft: p50 %.0f ms; %s" % (pct(t["check"] or [0], .5), got.splitlines()[-1:]))
    apply(config(enabled=False))


def quiet():
    """300 s of rest with everything on but the checks."""
    said, s = apply(large(stats=True, names=True)); ensure.done = False
    look = lambda: ssh("sync; awk '/^cpu /{print ($2+$3+$4+$6+$7+$8)*10}' /proc/stat; awk '$3==\"vda\"{print $10}' /proc/diskstats; touch /tmp/mark")
    def rest(sec):
        time.sleep(15); a = look().split(); time.sleep(sec); wrote = ssh("find /overlay/upper -type f -newer /tmp/mark").split(); b = look().split()
        return (int(b[0]) - int(a[0])) / sec / 10, int(b[1]) - int(a[1]), wrote
    on = rest(300); apply(config(enabled=False)); off = rest(120)
    say("IDLE", "300 s of rest: %.2f%% of a processor, without it %.2f%%" % (on[0], off[0]), on[0] - off[0] <= 1, (on, off))
    say("IDLE", "nothing is written to the flash", not on[2], on)


class Lookups(threading.Thread):
    """LAN clients that ask the DNS of the router all the time, over UDP as any client does."""
    def __init__(self, names, rate=20):
        super().__init__(daemon=True); self.names, self.rate, self.end, self.sent, self.bad = names, rate, False, 0, 0; self.start()
    def run(self):
        i = 0
        while not self.end:
            q = [self.names[(i + k) % len(self.names)] for k in range(self.rate)]; i += self.rate; t = time.time()
            data = ["123401000001000000000000" + "".join("%02x%s" % (len(l), l.encode().hex()) for l in n.split(".")) + "0000010001" for n in q]
            code = "import socket,sys\nfor d in sys.stdin.read().split():\n s=socket.socket(2,2); s.settimeout(2); s.sendto(bytes.fromhex(d),('192.168.1.1',53))\n try: print(s.recv(4096)[7])\n except Exception: print(-1)\n s.close()"
            out = subprocess.run(["docker", "exec", "-i", "tpm-stand-lan-" + A.guest, "python3", "-I", "-c", code], input="\n".join(data), capture_output=True, text=True).stdout.split()
            self.sent += len(q); self.bad += len(q) - sum(x not in ("-1", "0") for x in out); time.sleep(max(0, 1 - (time.time() - t)))


def soak(answers=False):
    """SOAK minutes (60) with 200 groups, traffic and checks; then the same windows are compared.
    answers: nothing goes by names first, so addresses of 3000 names are taken from the DNS."""
    trust(); minutes, every = int(os.environ.get("SOAK", 60)), int(os.environ.get("WINDOW", 600)); c = large(200, stats=True, names=True, probes=True, comeback=True); asking = None
    if answers:
        # A rule "only through the proxy" by names anywhere leaves the names to the engine.
        for p in c["policies"]: p["mode"] = "direct" if p["mode"] == "proxy" else p["mode"]
        c["policies"][0]["on"] = False; put("/etc/xray/05_routing.json", {"routing": {"rules": ROUTING["routing"]["rules"][1:]}}); ssh(LIB + "engine-apply xray >/dev/null 2>&1; sleep 1")
        c["lists"].append({"id": "l900", "name": "By name", "entries": ["domain:dyn.example"], "dedicated": ["203.0.113.70/31"], "dns": True})
        c["policies"].insert(0, {"id": "r900", "name": "By name", "list": "l900", "mode": "direct", "early": True, "unblocked": True})
        zone = {"h%d.dyn.example" % i: {"A": [v4(70 + i % 2)], "ttl": 5 + i % 60} for i in range(3000)}; control("PUT", "/dns", zone)
    c["policies"][4].update(test=True, comeback=True, check={"url": "https://api.example/", "status": 200, "marker": "api.example"})
    said, s = apply(c); ensure.done = False
    say("SOAK", "applied", s and s.get("last", "").startswith("confirmed"), said[-300:])
    if ROWS[-1][2] != "PASS": return
    if answers:
        asking = Lookups(sorted(zone)); time.sleep(10); seen = ssh("pgrep -f '[r]esource-names' | wc -l; nft list set inet tp_mgr res_l900_dns4 | grep -c expires").split()
        say("SOAK", "the answers are read and let addresses out", seen and int(seen[0]) == 1 and int(seen[-1]) > 0, seen)
    # x.example has an address of the network that is declared to belong to dyn.example only.
    ways = [w for w in WAYS if w[0] != "y.example" and not (answers and w[0] == "x.example")] + ([("h0.dyn.example", 70, "direct"), ("h1.dyn.example", 71, "direct")] if answers else [])
    def look():
        out = ssh("""for p in $(pgrep -f '[r]esources watch|[r]esource-names|[l]ogread -f -e|[t]pm-resources'); do awk '/^Private/{s+=$2} END{print "mem", s}' /proc/$p/smaps_rollup 2>/dev/null || awk '/^RssAnon/{print "mem", $2}' /proc/$p/status; done
          echo tmp $(du -sk /var/run/tproxy-manager-resources /tmp 2>/dev/null | awk '{s+=$1} END{print s}'); echo procs $(ls -d /proc/[0-9]* | wc -l); echo avail $(awk '/MemAvail/{print $2}' /proc/meminfo); echo oom $(dmesg | grep -c 'Out of memory'); echo xray $(pidof xray)
          p=$(pgrep -f '[r]esource-names' | head -1); [ -z "$p" ] || { awk '{print "names_cpu", $14 + $15}' /proc/$p/stat; awk '/^RssAnon/{print "names_mem", $2}' /proc/$p/status; echo elements $(nft list set inet tp_mgr res_l900_dns4 | grep -o '203.0.113[^,}]*' | wc -l); }""")
        v = {}
        for x in out.splitlines():
            k, n = x.split(None, 1); v[k] = v.get(k, 0) + int(n)
        return v
    end, sent, bad, windows, nxt, other = time.time() + minutes * 60, 0, 0, [], time.time() + every, {}
    base = look()
    while time.time() < end:
        got = ask([dict(id="s", name=n, addr=v4(a), wait=8, count=8) for n, a, _ in ways])
        want = {n: w for n, _, w in ways}
        sent += len(got); wrong = [r for r in got if outcome(r) != want[r["name"]]]; bad += len(wrong)
        for r in wrong: other[r["name"] + " " + outcome(r)] = other.get(r["name"] + " " + outcome(r), 0) + 1
        if time.time() >= nxt: windows.append(look()); nxt += every; print("    %d sessions, %d wrong, %s" % (sent, bad, windows[-1]), flush=True)
        time.sleep(1)
    if asking:
        asking.end = True; asking.join(); base_cpu = windows[0] if windows else base
        say("SOAK", "%d questions to the DNS of the router were answered" % asking.sent, asking.sent > 600 * minutes and asking.bad == 0, asking.bad)
    time.sleep(120); last = look()
    say("SOAK", "%d sessions, every one went its way" % sent, sent >= 10000 * minutes / 60 and bad == 0, other)
    if len(windows) > 1:
        grow = windows[-1]["mem"] + windows[-1]["tmp"] - windows[1 if len(windows) > 2 else 0]["mem"] - windows[1 if len(windows) > 2 else 0]["tmp"]
        say("SOAK", "own memory and files after the warm-up: %+d KiB" % grow, grow <= 4096, windows)
    if asking:
        used = (windows[-1]["names_cpu"] - base_cpu["names_cpu"]) / 100 / (every * max(1, len(windows) - 1)) if len(windows) > 1 else 0
        say("SOAK", "the process that reads the answers: %.2f%% of a processor, %d KiB of its own memory, %d addresses let out" % (used * 100, windows[-1]["names_mem"] if windows else 0, windows[-1]["elements"] if windows else 0), used < 0.05 and "names_cpu" in last, (windows, last))
        control("PUT", "/reset"); put("/etc/xray/05_routing.json", ROUTING)
    say("SOAK", "no process was lost, no memory ran out, Xray was not restarted", last["oom"] == 0 and last["xray"] == base["xray"] and last["procs"] <= base["procs"] + 5, (base, last))


def small():
    """A router of 128 MiB: what does not fit is refused before anything changes."""
    names = ("media.example", 65), ("files.example", 67), ("secret.example", 60)
    trust(); said, s = apply(config()); ensure.done = False
    print("    the usual rules: %s; %s" % (s and s.get("last"), said[-200:].strip()), ssh("grep MemAvail /proc/meminfo").strip())
    before, was = ssh("cat /etc/tproxy-manager/resources/applied.json 2>/dev/null | md5sum; nft -s list ruleset | md5sum"), [way(*n) for n in names]
    ssh("mkdir -p /tmp/eat; mount -t tmpfs -o size=120m none /tmp/eat; a=$(awk '/MemAvail/{print int($2/1024)}' /proc/meminfo); dd if=/dev/zero of=/tmp/eat/x bs=1M count=$((a - 14)) 2>/dev/null")
    try:
        said, s = apply(large())
        say("LOW", "no memory: refused with the reason", s is None and "memory" in said, (said[-300:], s))
        say("LOW", "what worked works on", before == ssh("cat /etc/tproxy-manager/resources/applied.json 2>/dev/null | md5sum; nft -s list ruleset | md5sum") and was == [way(*n) for n in names], was)
    finally:
        ssh("umount /tmp/eat; rmdir /tmp/eat")
    big = config(); big["lists"][0]["entries"] = ["h%d.invalid" % i for i in range(200000)]
    said, s = apply(big)
    say("LOW", "more than the limits allow: refused", s is None and "error" in said, said[-200:])
    say("LOW", "the router is alive, nothing was killed", "0" == ssh("dmesg | grep -c 'Out of memory'; true").strip() and was == [way(*n) for n in names])


def geodata():
    """A GEO file of the rules: its category works, and a new file without it does not replace the old one."""
    def tag(n, data): return bytes([n * 8 + 2]) + varint(len(data)) + data
    def varint(n): return bytes([n & 127 | 128]) + varint(n >> 7) if n > 127 else bytes([n])
    def dat(*names): return b"".join(tag(1, tag(1, c.encode()) + b"".join(tag(2, b"\x08\x02" + tag(2, d.encode())) for d in ds)) for c, ds in names)
    filler = ["f%d.invalid" % i for i in range(200)]
    G = "/usr/libexec/tproxy-manager/geo-fetch http://198.51.100.1:8099/file /usr/share/xray/geosite.dat 2>&1; echo rc=$?"
    def serve(data): control("PUT", "/file", {"hex": data.hex()})
    trust(); ssh("cp /usr/share/xray/geosite.dat /tmp/geosite.keep 2>/dev/null; true"); ensure.done = False
    try:
        serve(dat(("STAND", ["media.example"]), ("OTHER", filler))); first = ssh(G)
        c = config(); c["lists"][0]["entries"] = ["geosite:stand"]
        said, s = apply(c); got = [way("media.example", 65), way("x.example", 70)]
        say("R03", "a category of a GEO file decides", "rc=0" in first and got == ["split", "remote"], (first, said[-300:], got))
        serve(dat(("OTHER", filler))); second = ssh(G); same = ssh("strings /usr/share/xray/geosite.dat | grep -c STAND || grep -c STAND /usr/share/xray/geosite.dat").strip()
        say("R03", "a new file without the category is refused with the reason, the old one stays", "rc=1" in second and "resource routing" in second and same != "0" and way("media.example", 65) == "split", (second, same))
        serve(dat(("STAND", ["media.example"]), ("OTHER", filler + ["g.invalid"]))); third = ssh(G)
        say("R03", "a new file with the category is accepted", "rc=0" in third and way("media.example", 65) == "split", third)
    finally:
        apply(config(enabled=False)); ssh("if [ -e /tmp/geosite.keep ]; then mv /tmp/geosite.keep /usr/share/xray/geosite.dat; else rm -f /usr/share/xray/geosite.dat; fi")


LONG = ("R24WB", "R24SB", "PKG", "PKGM", "PKGS", "PERF", "IDLE", "SOAK", "SOAKN", "LOW")
# ---------------------------------------------------------------- saved and working, switching off, parts that are lost

def lua(text):
    return ssh("cat > /tmp/x.lua; lua /tmp/x.lua 2>&1; true", data=text, wait=200).strip()


def quic(name, n):
    return outcome(ask([dict(id=name, name=name, addr=v4(n), port=443, kind="udp", data=initial(name), wait=6)])[0])


def tproxy_trial(text):
    """A trial of the page TPROXY: one list and one setting. Returns its number, the page and the state."""
    said = lua("""
local M, view = require "tproxy_manager.safe_apply", require "tproxy_manager.safe_apply_view"
local path = require("uci").cursor():get("tproxy-manager", "main", "bypass_v4_file") or "/etc/tproxy-manager/tproxy-manager.v4"
local t, code, why = M.prepare({ set = { log_enabled = "0" }, list = { key = "bypass_v4_file", path = path, text = [[%s]] } })
if not t then print("refused " .. tostring(code) .. " " .. tostring(type(why) == "table" and require("tproxy_manager.resource_build").refused(why) or why)); return end
local same = function(s) return s end
print("id=" .. t.id); print(path); print("page=" .. view.inner({ stage = "prepared", id = t.id }, same, same):gsub("%%s+", " "))
print("again=" .. table.concat(M.prepared().lists, " ") .. " " .. tostring(M.prepared().copy))
print(M.start(t.id))""" % text)
    ident = re.search(r"^id=(\S+)", said, re.M)
    return (ident.group(1), said, settle("pending", "idle")) if ident else (None, said, status())


def f11():
    """P1-1, P2-2: an archive with other rules is restored, then only TPROXY is changed."""
    ensure()
    path = ssh("uci -q get tproxy-manager.main.bypass_v4_file || echo /etc/tproxy-manager/tproxy-manager.v4").strip()
    other = config(); other["policies"][3]["mode"] = "proxy"; other["policies"][3]["name"] = "Files of the archive"
    apply(other); apply(other)
    got = ssh("lua -e 'local r = require(\"tproxy_manager.backup\").export(); print(type(r) == \"table\" and (r.path or r.archive) or r)'").strip()
    ssh("cp '%s' /tmp/b.tar.gz" % got); apply(config()); apply(config()); apply(config())
    back = ssh("""lua -e 'local b = require("tproxy_manager.backup"); local token, e = b.extract_pending("/tmp/b.tar.gz"); print(token and b.apply(token), e)'; sleep 5""", wait=200)
    ssh("chmod 640 /etc/tproxy-manager/resources.json")
    saved = lambda: ssh("ls -ln /etc/tproxy-manager/resources.json | cut -c1-10; md5sum < /etc/tproxy-manager/resources.json")
    active = lambda: ssh("md5sum < /etc/tproxy-manager/resources/applied.json")
    ways = lambda: (way("files.example", 67), quic("files.example", 67), way("media.example", 65), way("protected.example", 80))
    A_WAYS, b, a, was = ("direct", "direct", "split", "remote"), saved(), active(), ssh("md5sum < %s" % path)
    say("F11", "restored from an archive: other rules are saved, the earlier ones work", back.startswith("true") and "Files of the archive" in ssh("cat /etc/tproxy-manager/resources.json") and ways() == A_WAYS, (back, ways()))
    for i, how in enumerate(("confirmed", "undone by hand", "not confirmed in time", "the power goes")):
        text = "10.0.0.0/8\n192.0.2.0/2%d\n" % (4 + i)
        ident, said, s = tproxy_trial(text)
        say("F11", how + ": the page shows the list, also read anew, and nothing of the archive's rules", ident and path in said.split("page=")[1].split("again=")[0] and "again=%s nil" % path in said and "Files of the archive" not in said, said[-1200:])
        say("F11", how + ": on trial the working rules work on", s.get("stage") == "pending" and ways() == A_WAYS and saved() == b, (s, ways()))
        if how == "confirmed": ssh(LIB + "safe-apply confirm " + ident); s = settle("idle")
        elif how == "undone by hand": ssh(LIB + "safe-apply rollback"); s = settle("idle")
        elif how == "not confirmed in time": s = settle("idle", wait=200)
        else: boot(False); s = settle("idle")
        kept = ssh("cat " + path) == text
        say("F11", how + ": bytes, revision and mode of the archive's rules are the same", saved() == b, saved())
        say("F11", how + ": the list %s, the rules work on" % ("stays" if how == "confirmed" else "is as before"), (kept if how == "confirmed" else ssh("md5sum < %s" % path) == was) and ways() == A_WAYS and (how == "confirmed" or active() == a), (s, ways()))
        if how == "confirmed": was, a = ssh("md5sum < %s" % path), active()
    ssh("cp /etc/tproxy-manager/resources/applied.json /tmp/a.json; echo '{ damaged' > /etc/tproxy-manager/resources/applied.json"); every = everything()
    ident, said, s = tproxy_trial("10.0.0.0/8\n")
    say("F11", "what works cannot be read: refused, nothing is written", not ident and "refused" in said and everything() == every, (said[-500:], s))
    ssh("cp /tmp/a.json /etc/tproxy-manager/resources/applied.json; rm -f /tmp/a.json /tmp/b.tar.gz")
    ssh("cp /etc/tproxy-manager/resources.json /tmp/rr.json"); said = ssh(LIB + "resources apply /tmp/rr.json 2>&1; true"); ident = re.search(r"^id=(\S+)", said, re.M)
    s = settle("pending", "idle"); ssh(LIB + "safe-apply confirm " + (ident.group(1) if ident else "0")); s = settle("idle")
    say("F11", "the archive's rules applied by the user: they work", s.get("last", "").startswith("confirmed") and ways() == ("remote", "remote", "split", "remote"), (said[-300:], s, ways()))
    ensure.done = False


def f12_refusals(c, ways, ON, OFF, left, saved):
    """What does not end is not called switched off, and settings that are not saved are not lost."""
    FILE, S = "/etc/tproxy-manager/resources.json", "/etc/init.d/tproxy-manager-resources"
    again = lambda want: until(lambda: (lambda g: g if g == want else None)(ways()), 30, 1) or ways()
    def remove():
        said = ssh(LIB + "resources remove 2>&1; echo rc=$?", wait=60); ident = re.search(r"^id=(\S+)", said, re.M)
        return said, ident and ident.group(1)
    confirm = lambda ident: ssh(LIB + "safe-apply confirm %s 2>&1; echo rc=$?" % (ident or 0))
    said, s = apply(c); ensure.done = False; got = again(ON)
    say("F12", "before the refusals: the rules work", got == ON, (said[-300:], s, got))
    stub = "cp %s /root/svc; sed -i '2i [ \"$action\" != %%s ] || { echo no luck; exit 1; }' %s" % (S, S); real = "cp /root/svc %s" % S
    orphan = ("sh -c 'cmd=$(tr \"\\000\" \" \" < /proc/$(pidof nfqws2 | cut -d\" \" -f1)/cmdline | sed \"s/tpm-resources-[0-9]*/tpm-resources-99/; s/--qnum=[0-9]*/--qnum=64999/\"); (trap \"\" HUP; exec $cmd) >/dev/null 2>&1 </dev/null & echo $! > /tmp/orphan'")
    for name, fault, back, word in (
            ("the service does not stop", stub % "stop", real, "no luck"), ("the autostart stays", stub % "disable", real, "left_autostart"),
            ("the table is not deleted", "N=$(command -v nft); mv $N $N.real; printf '#!/bin/sh\\n[ \"$1 $2 $3 $4\" != \"delete table inet tproxy_mgr_res\" ] || { echo no luck >&2; exit 1; }\\nexec %s.real \"$@\"\\n' $N > $N; chmod 755 $N", "N=$(command -v nft); mv $N.real $N", "left_table"),
            ("a handler of ours goes on", orphan, "kill -9 $(cat /tmp/orphan)", "left_handler 64999")):
        kept = ssh("md5sum " + FILE); ssh(fault); said, ident = remove(); s = settle("idle", "rollback_incomplete", wait=100)
        ssh(back); why = ssh("cat /etc/tproxy-manager/safe-apply/last* 2>/dev/null; %ssafe-apply status" % LIB)
        say("F12", name + ": no success, the reason is said", ident and s.get("stage") == "idle" and s.get("last", "").startswith("rolled_back") and "resources" in s.get("last", "") and s.get("notes", ""), (said[-300:], s, why[-600:]))
        got = again(ON); say("F12", name + ": undone, new TCP and UDP go by the rules as before", got == ON and ssh("md5sum " + FILE) == kept and ssh("ls /etc/rc.d | grep -c S..tproxy-manager-resources").strip() == "1", (got, word))
    # The way back needs the service: without it nothing is called restored, and it can be tried again.
    for command, word in (("enable", "will not start with the router"), ("start", "service did not start")):
        for how in ("rolled back", "the router starts anew"):
            name = "%s fails, %s" % (command, how); said, ident = remove(); settle("pending", "idle"); ssh(stub % command)
            if how == "rolled back": ssh(LIB + "safe-apply rollback", wait=200)
            else: boot(False); until(lambda: ssh("nft list tables").find("tp_mgr") >= 0, 40, 1)
            s = settle("rollback_incomplete", wait=100); kept = ssh("[ -s /etc/tproxy-manager/.safe-apply/txn/manifest ] && echo kept").strip(); safe = way("protected.example", 80)
            say("F12", name + ": the return is not complete, the copies stay, TPROXY works", s.get("stage") == "rollback_incomplete" and word in s.get("errors", "") and kept and safe == "remote", (said[-200:], s, kept, safe))
            ssh(real); again_said = ssh(LIB + "safe-apply rollback 2>&1; echo rc=$?", wait=200); s = settle("idle"); got = again(ON); link = ssh("ls /etc/rc.d | grep -c S..tproxy-manager-resources").strip()
            say("F12", name + ": tried again without the fault: everything works", "rc=0" in again_said and s.get("last", "").startswith("rolled_back") and got == ON and link == "1", (again_said[-300:], s, got, link))
    # The settings cannot be put back in the start of the router: a directory is in the place of a file. TPROXY is refused.
    said, ident = remove(); settle("pending", "idle"); ssh("rm %s; mkdir %s" % (FILE, FILE)); boot(False); s = settle("rollback_incomplete", wait=60)
    ssh("until pidof xray >/dev/null; do sleep 1; done; sleep 5"); off = ssh("nft list tables").find("tp_mgr") < 0
    say("F12", "the settings are not back, the router starts anew: the copies stay, TPROXY is refused", s.get("stage") == "rollback_incomplete" and off, (said[-200:], s, off))
    ssh("rmdir " + FILE); again_said = ssh(LIB + "safe-apply rollback 2>&1; echo rc=$?", wait=200); s = settle("idle"); got, safe = again(ON), way("protected.example", 80)
    say("F12", "the settings are not back: tried again without the fault: TPROXY and the rules work", "rc=0" in again_said and s.get("last") == "rolled_back retry" and got == ON and safe == "remote", (again_said[-300:], s, got, safe))
    # The start of the router does not wait for the process that uses the reserve, but nothing is over without it.
    P = "/usr/libexec/tproxy-manager/resources"; stub = "cp %s /root/prog; sed -i '2i if arg[1] == \"watch\" then %%s end' %s" % (P, P); real = "cp /root/prog %s" % P
    has = lambda: ssh("[ -s /etc/tproxy-manager/.safe-apply/txn/manifest ] && echo kept").strip()
    for name, fault, late in (("the watcher starts late", 'os.execute("sleep 45")', True), ("the watcher does not start", "os.exit(1)", False)):
        said, ident = remove(); settle("pending", "idle"); ssh(stub % fault); boot(False); until(lambda: ssh("nft list tables").find("tp_mgr") >= 0, 40, 1)
        s, kept, gone, safe = status(), has(), ssh(P + " status"), way("protected.example", 80)
        say("F12", name + ", the router starts anew: not over, the copies stay, TPROXY works", s.get("stage") in ("rolling_back", "rollback_incomplete") and kept and "missing=watch" in gone and safe == "remote", (said[-200:], s, kept, gone, safe))
        if not late:
            s = settle("rollback_incomplete", wait=150); kept = has()
            say("F12", name + ": the return is not complete, the reason is said", s.get("stage") == "rollback_incomplete" and "does not run" in s.get("errors", "") and kept, (s, kept))
            ssh(real); again_said = ssh(LIB + "safe-apply rollback 2>&1; echo rc=$?", wait=200)
        s = settle("idle", wait=150); got = again(ON); gone = ssh(P + " status"); ssh(real)
        say("F12", name + (": complete by itself" if late else ": tried again without the fault: complete"), s.get("last") == "rolled_back boot" and not has() and gone.rstrip().endswith("missing=") and got == ON, (s, gone, got))
    ssh("kill -STOP $(pidof nfqws2)"); said, ident = remove(); s = settle("pending", "idle"); got = ways()
    say("F12", "handlers that hang are waited for: on trial, nothing is left", s.get("stage") == "pending" and got == OFF and not left(), (said[-300:], s, got, left()))
    ssh("nft add table inet tproxy_mgr_res"); refused = confirm(ident)
    say("F12", "the table is there again before the answer: not confirmed", "rc=0" not in refused and status().get("stage") == "pending", refused)
    ssh("nft delete table inet tproxy_mgr_res"); boot(False); got = again(ON); s = status()
    say("F12", "the router starts anew before the answer: the rules work again", got == ON and s.get("stage") == "idle", (got, s))
    # The settings that are saved are gone; what works is the only copy.
    had = saved()["lists"]
    ssh("rm " + FILE); said, ident = remove(); s = settle("pending", "idle"); got = ways()
    say("F12", "no saved settings, the console: on trial", ident and s.get("stage") == "pending" and got == OFF and not left(), (said[-300:], s, got, left()))
    ssh(LIB + "safe-apply rollback"); settle("idle"); got = again(ON)
    say("F12", "no saved settings: undone, there is no file again and the rules work", got == ON and "no" in ssh("[ -e %s ] || echo no" % FILE), got)
    said, ident = remove(); settle("pending", "idle"); refused = confirm(ident); s = settle("idle"); got = ways(); now = saved()
    say("F12", "no saved settings: confirmed, the lists that worked are saved, switched off, revision 1", "rc=0" in refused and s.get("last", "").startswith("confirmed") and got == OFF and not left() and now["lists"] == had and now["rev"] == 1 and now["enabled"] is False, (said[-300:], refused, s, got, now.get("rev")))
    said, ident = remove(); say("F12", "removed once more: nothing to do, nothing is changed", said.startswith("off") and "rc=0" in said and not ident and saved() == now, said[-300:])
    # Others are saved than those that work.
    said, s = apply(c); other = saved(); other["rev"] = 9; other["lists"][3]["entries"] = ["full:other.example"]; put(FILE, other)
    said, ident = remove(); s = settle("pending", "idle"); refused = confirm(ident); s = settle("idle"); now = saved(); got = ways()
    say("F12", "others are saved: they stay, switched off, with the next revision", "rc=0" in refused and now["rev"] == 10 and now["enabled"] is False and now["lists"] == other["lists"] and got == OFF, (said[-300:], refused, now.get("rev"), got, now["lists"][3], other["lists"][3]))


def f12():
    """P1-2: switched off after a restart of the router, when no mark of Xray is left."""
    def on():
        c = config(); c["lists"].append({"id": "l6", "name": "Early", "entries": [v4(70), v6(70)], "dedicated": ["*"]})
        c["policies"].append({"id": "r6", "name": "Early", "list": "l6", "mode": "direct", "early": True, "unblocked": True}); return c
    ways = lambda: (way("files.example", 67), quic("files.example", 67), way("api.example", 68), way("x.example", 70), quic("x.example", 70), way("media.example", 65), way("z.example", 72))
    ON, OFF = ("direct", "direct", "split", "direct", "direct", "split", "direct"), ("remote",) * 6 + ("direct",)
    # A rule with a reserve waits for its handler to work for ten seconds.
    def started(want): boot(False); return until(lambda: (lambda g: g if g == want else None)(ways()), 30, 1) or ways()
    left = lambda: ssh("nft list tables | grep tproxy_mgr_res; nft list ruleset | grep -i 'queue\\|res_'; pidof nfqws2; pgrep -af '[r]esources watch|[r]esource-names'; ls -d /etc/tproxy-manager/resources/* /etc/xray/zy-* 2>/dev/null; true").strip()
    page = """local v, safe = require("tproxy_manager.resource_view"), require("tproxy_manager.safe_apply")
local c = require("tproxy_manager.resource_build").load(); c.enabled = false
local r = v.act("prepare", c, {}, function(s) return s end); local t = r.ready and safe.prepared(); print(require("luci.jsonc").stringify(r)); if t then print("id=" .. t.id); safe.start(t.id) end"""
    saved = lambda: json.loads(ssh("cat /etc/tproxy-manager/resources.json"))
    lists = lambda: saved()["lists"]
    trust()
    f12_refusals(on(), ways, ON, OFF, left, saved)
    for how in ("the page", "the console", "a switching off that was not confirmed", "the removal of the package with a config Xray refuses", "the removal of the package"):
        said, s = apply(on()); ensure.done = False; had = lists()
        got = started(ON)
        say("F12", how + ": after a restart the rules work", got == ON, (said[-300:], s, got))
        if how.startswith("the removal"):
            broken = "refuses" in how
            if broken: put("/etc/xray/09_broken.json", "{ damaged")
            if broken: said = ssh("/etc/init.d/tproxy-manager stop; %sresources purge 2>&1; echo rc=$?" % LIB, wait=200)
            else: said = ssh("if command -v apk >/dev/null; then apk del tproxy-manager; else opkg remove tproxy-manager; fi 2>&1; echo rc=$?", wait=200)
            time.sleep(3)
            if broken:
                say("F12", how + ": no success, the reason is said, the rest is taken away", "rc=1" in said and "Xray" in said and not left(), (said[-500:], left()))
                ssh("rm /etc/xray/09_broken.json; %sresources purge; /etc/init.d/tproxy-manager start; sleep 2" % LIB); got = ways()
                say("F12", how + ": a second time without the fault: everything is as before the rules", got == OFF, got)
                continue
            # Without the interception Xray is asked directly, through its own port.
            got = ways(); inside = ssh("curl -s -m 5 -k --socks5-hostname 127.0.0.1:10808 --connect-to ::%s:443 https://files.example/ | head -c 300; pidof xray >/dev/null && echo alive" % v4(67))
            say("F12", how + ": a plain router, Xray goes on without the rules, the lists stay", "rc=0" in said and got == ("direct",) * 7 and not left() and "alive" in inside and "way=direct" not in inside and lists() == had, (said[-300:], got, left(), inside))
            continue
        said = lua(page) if how == "the page" else ssh(LIB + "resources remove 2>&1; true")
        ident = re.search(r"^id=(\S+)", said, re.M); s = settle("pending", "idle"); got = ways()
        say("F12", how + ": on trial new TCP and UDP go as without the rules", ident and s.get("stage") == "pending" and got == OFF and not left(), (said[-300:], s, got, left()))
        if "not confirmed" in how:
            ssh(LIB + "safe-apply rollback"); settle("idle"); got = ways()
            say("F12", how + ": everything works again", got == ON, got)
            got = started(ON); say("F12", how + ": and after a restart", got == ON, got)
            continue
        ssh(LIB + "safe-apply confirm " + (ident.group(1) if ident else "0")); s = settle("idle"); got = ways()
        say("F12", how + ": confirmed, the lists stay", s.get("last", "").startswith("confirmed") and got == OFF and not left() and lists() == had, (s, got, left()))
        ssh("/etc/init.d/tproxy-manager restart; sleep 2"); got = ways(); say("F12", how + ": TPROXY started anew", got == OFF and not left(), (got, left()))
        boot(False); got = ways(); say("F12", how + ": the router started anew", got == OFF and not left(), (got, left()))


def f14():
    """P1-4: a part of the rules is lost while the trial waits for the answer."""
    c = config(); c["policies"] = c["policies"][1:]
    c["lists"].append({"id": "l6", "name": "By name", "entries": ["x.example"], "dedicated": [v4(70), v6(70)], "dns": True})
    c["policies"].insert(0, {"id": "r6", "name": "By name", "list": "l6", "mode": "direct", "early": True, "unblocked": True})
    rules = [r for r in ROUTING["routing"]["rules"] if r["outboundTag"] != "block"]
    trust(); put("/etc/xray/05_routing.json", {"routing": {"rules": rules}}); ssh(LIB + "engine-apply xray >/dev/null 2>&1; sleep 1")
    said, s = apply(c); ensure.done = False
    say("F14", "rules with a handler and a process of the DNS", s and s.get("last", "").startswith("confirmed") and ssh("pgrep -f '[r]esource-names'").strip(), (said[-400:], s))
    names, handler = LIB + "resource-names", "/opt/zapret2/nfq2/nfqws2"
    D = "/etc/tproxy-manager/resources/applied.json"
    parts = {"the handler": ("mv %s %s.off; kill $(pidof nfqws2)" % (handler, handler), "mv %s.off %s; /etc/init.d/tproxy-manager-resources start" % (handler, handler)),
             "the table": ("nft list table inet tproxy_mgr_res > /tmp/t.nft; nft delete table inet tproxy_mgr_res", "nft -f /tmp/t.nft"),
             "the record": ("mv %s /tmp/applied" % D, "cp /tmp/applied " + D),
             "the process of the DNS": ("mv %s %s.off; kill $(sed -n 's/^pid //p' /var/run/tproxy-manager-resources/names)" % (names, names), "mv %s.off %s; /etc/init.d/tproxy-manager-resources start" % (names, names))}
    program = LIB + "resources"
    parts["the process of the reserve"] = ("mv %s %s.off; kill $(pgrep -f '[r]esources watch')" % (program, program), "[ ! -e %s.off ] || mv %s.off %s; /etc/init.d/tproxy-manager-resources start" % (program, program, program))
    gone_now = lambda: ssh("lua -e 'print(require(\"tproxy_manager.resource_build\").missing(true))'").strip()
    lists = ["198.18.%d.0/24\n" % n for n in range(60)]; now = lambda: ssh("cat /etc/tproxy-manager/tproxy-manager.v4")
    for xray in ("with Xray", "with Xray stopped"):
        if xray != "with Xray": ssh("/etc/init.d/xray stop; sleep 1")
        for part, (gone, back) in parts.items():
            name = "%s, %s" % (part, xray)
            ident, said, s = tproxy_trial(lists.pop())
            ssh(gone); refused = ssh(LIB + "safe-apply confirm %s 2>&1; echo rc=$?" % ident)
            if "reserve" in part: lost = gone_now(); say("F14", name + ": only that is lost, the handler, the table and the DNS work", lost == "watch" and ssh("pidof nfqws2").strip() and ssh("pgrep -f '[r]esource-names'").strip(), lost)
            say("F14", name + ": confirmed at once: refused", s.get("stage") == "pending" and "rc=0" not in refused and status().get("stage") != "idle" , (said[-300:], s, refused))
            ssh(back); time.sleep(1)
            until(lambda: "rc=0" in ssh(LIB + "safe-apply confirm %s 2>&1; echo rc=$?" % ident) or status().get("stage") == "idle", 15, 1); s = settle("idle")
            say("F14", name + ": back in time: confirmed", s.get("last", "").startswith("confirmed"), s)
            if part == "the process of the DNS": continue
            if part == "the handler": gone, back = "/etc/init.d/tproxy-manager-resources stop", "true"
            # The way back needs the program: it is there again when that begins.
            if "reserve" in part: gone += "; (while [ -e %s.off ]; do case $(%ssafe-apply status) in *rolling_back*) mv %s.off %s ;; esac; sleep 1; done) >/dev/null 2>&1 </dev/null &" % (program, LIB, program, program)
            kept = now(); ident, said, s = tproxy_trial(lists.pop()); begin = time.time(); was = s.get("stage")
            ssh(gone); s = settle("idle", wait=60); took = time.time() - begin; ssh(back)
            say("F14", name + ": it does not come back: undone after %.0f s, long before the time is over" % took, was == "pending" and s.get("last", "").startswith("rolled") and took < 60 and now() == kept, s)
            until(lambda: ssh(LIB + "resources status").startswith("on") and "missing=\n" in ssh(LIB + "resources status") + "\n", 30, 1)
        gone, back = parts["the handler"]; kept = now(); ident, said, s = tproxy_trial(lists.pop()); ssh(gone); s = settle("rollback_incomplete", "idle", wait=100)
        say("F14", "the program of the handler is gone, %s: the return is not called complete, the reason is said" % xray, s.get("stage") == "rollback_incomplete" and "handler" in s.get("errors", ""), s)
        ssh(back); ssh(LIB + "safe-apply rollback"); s = settle("idle", wait=60)
        say("F14", "  the program is back: everything is as before the trial", s.get("stage") == "idle" and now() == kept and ssh(LIB + "resources status").startswith("on"), s)
        if xray != "with Xray":
            # The process of the reserve asks for Xray with "xray api": a short program of the same name, not the engine.
            seen = ssh("for i in 1 2 3 4 5; do for p in $(pidof xray); do tr '\\000' ' ' < /proc/$p/cmdline; echo; done; sleep 1; done 2>/dev/null; netstat -lnp | grep 'xray\\|:61219 '; true").strip()
            say("F14", "Xray was not started by any of it", not [x for x in seen.splitlines() if x.strip() and not re.match(r"(\S*/)?xray api ", x)], seen)
    ssh("/etc/init.d/xray start; sleep 2")
    watch = "$(pgrep -f '[r]esources watch')"; tell = lambda ident: ssh(LIB + "safe-apply confirm %s 2>&1; echo rc=$?" % ident)
    ident, said, s = tproxy_trial(lists.pop()); ssh("kill " + watch); time.sleep(5); got = tell(ident); s = settle("idle")
    say("F14", "the process of the reserve is started again by procd: confirmed", "rc=0" in got and s.get("last", "").startswith("confirmed"), (got, s))
    ident, said, s = tproxy_trial(lists.pop()); time.sleep(12); between = (gone_now(), status().get("stage")); ssh("kill -STOP " + watch); lost = until(lambda: gone_now() == "watch_stuck", 30, 1); got = tell(ident); ssh("kill -CONT " + watch)
    back = until(lambda: "rc=0" in tell(ident), 8, 1); s = settle("idle")
    say("F14", "it works for a while: not taken for lost; it hangs: not confirmed; it goes on: confirmed", between == ("", "pending") and lost and "rc=0" not in got and back and s.get("last", "").startswith("confirmed"), (between, lost, got, s))
    was = until(lambda: way("api.example", 68) == "split", 60, 1); ssh(parts["the handler"][0]); got = until(lambda: way("api.example", 68) == "remote", 30, 1)
    say("F14", "after all that it still switches: the handler is lost, new connections take the reserve", was and got, (was, got)); ssh(parts["the handler"][1])
    put("/etc/xray/05_routing.json", ROUTING)


def f21():
    """P2-1: another engine is chosen and the second file of resource routing cannot be written."""
    trust(); said, s = apply(by_address()); ensure.done = False; D = "/etc/tproxy-manager/resources/applied.json"
    ways = lambda: (way("media.example", 65), way("files.example", 67), way("x.example", 70)); WANT = ("split", "direct", "remote")
    live = lambda: (ssh("uci get tproxy-manager.main.proxy_engine").strip(), " ".join(e for e in ("xray", "mihomo", "sing-box") if ssh("pidof %s" % e).strip()), ssh("cd /etc/rc.d; ls | grep -o 'xray$\\|mihomo.*\\|sing-box.*' | sort | tr '\\n' ' '").strip())
    say("F21", "rules by address work", s and s.get("last", "").startswith("confirmed") and ways() == WANT, (said[-300:], ways()))
    before = live(); files = ssh("md5sum %s /etc/xray/zy-* 2>/dev/null" % D)
    # A file that something is mounted over cannot be replaced.
    ssh("cp %s /tmp/over; mount --bind /tmp/over %s" % (D, D)); said = activate("mihomo"); ssh("umount %s; rm /tmp/over" % D)
    say("F21", "refused with the reason; the engine, its autostart, the files and the ways are as before", said.split() == ["false", "resources"] and live() == before and ssh("md5sum %s /etc/xray/zy-* 2>/dev/null" % D) == files and ways() == WANT, (said, before, live(), ways()))
    said = activate("mihomo"); say("F21", "a second try works", said.startswith("true") and live()[0] == "mihomo" and ways() == WANT, (said, live(), ways()))
    now = live(); ssh("sync"); stand("crash"); stand("boot", wait=200); until(lambda: ssh("pidof mihomo").strip(), 60, 1); time.sleep(8)
    say("F21", "after a restart: the same engine and the same ways", live() == now and ways() == WANT, (now, live(), ways()))
    apply(config(enabled=False)); activate("xray")


def f25():
    """P1-3, P2-5: a check over TCP, a rule for both protocols, a rule for UDP, a handler that stops in between."""
    c = recover(); fake = "--payload=quic_initial --lua-desync=fake:blob=fake_default_quic:repeats=2"
    c["profiles"] += [{"id": "p4", "name": "Both", "tcp": True, "udp": True, "args": SPLIT + " " + fake}, {"id": "p5", "name": "QUIC", "udp": True, "args": fake}]
    c["policies"][4]["profile"] = "p4"
    c["lists"].append({"id": "l6", "name": "UDP", "entries": ["x.example"]})
    c["policies"].append({"id": "r6", "name": "UDP", "list": "l6", "mode": "zapret_proxy", "profile": "p5", "proto": "udp", "test": True, "comeback": True, "check": {"url": "https://x.example/", "status": 200, "marker": "x.example"}})
    trust(); said, s = apply(c); ensure.done = False
    say("F25", "applied, with a note about the rule for UDP", s and s.get("last", "").startswith("confirmed") and "UDP" in said, (said[-500:], s))
    state = lambda: (ram("state.json") or {}).get("rules", {})
    out = lambda: (way("api.example", 68), quic("api.example", 68), quic("x.example", 70))
    got = out(); local = got[1:]
    say("F25", "TCP and UDP both go past the proxy", got[0] == "split" and "remote" not in got and "refused" not in got, got)
    try:
        # TCP fails, UDP works: the resource answers TCP only through the proxy.
        control("PUT", "/gate", {"api.example": "disorder", "x.example": "disorder"}); begin = time.time()
        moved = until(lambda: state().get("r5", {}).get("way") == "reserve", 700, 2); got = out()
        say("F25", "TCP fails: after %.0f s only TCP uses the reserve, UDP stays" % (time.time() - begin), moved and got[0] == "remote" and got[1:] == local, (got, state()))
        say("F25", "the page says that it is TCP only", state().get("r5", {}).get("part"), state())
        say("F25", "the rule for UDP was not checked and has not moved", state().get("r6", {}).get("way") == "profile" and not ram("last/r6"), (state(), ram("last/r6")))
        control("PUT", "/gate", {"api.example": None, "x.example": None}); at_ = time.time()
        ssh("mv /opt/zapret2/nfq2/nfqws2 /opt/zapret2/nfq2/nfqws2.off; kill $(pidof nfqws2)")
        got = until(lambda: (lambda g: g if g == ("remote",) * 3 else None)(out()), 15, 0.3)
        say("F25", "the handlers stop: UDP uses the reserve too", got, (out(), state()))
        ssh("mv /opt/zapret2/nfq2/nfqws2.off /opt/zapret2/nfq2/nfqws2; /etc/init.d/tproxy-manager-resources start")
        got = until(lambda: (lambda g: g if g[1:] == local else None)(out()), 40, 0.5); time.sleep(12); got = out()
        say("F25", "the handlers are back: UDP returns, TCP keeps to the reserve after the failures", got[0] == "remote" and got[1:] == local, (got, state()))
        ssh("/etc/init.d/tproxy-manager-resources restart"); time.sleep(15); got = out()
        say("F25", "the watcher started anew: the same", got[0] == "remote" and got[1:] == local, (got, state()))
        back = until(lambda: state().get("r5", {}).get("way") == "profile", 700, 3); took = time.time() - at_; got = out()
        say("F25", "two fresh successes and five minutes at least: back after %.0f s" % took, back and took >= 240 and got[0] == "split" and got[1:] == local, (got, state()))
    finally:
        control("PUT", "/reset")


CASES = {"SETUP": ensure, "F11": f11, "F12": f12, "F14": f14, "F21": f21, "F25": f25, "GEO": geodata, "R02": r02, "DOWN": down, "R09": r09, "R12": r12, "R13": r13, "R13+": r13_many, "R14": r14, "R13b": r13_boot, "R05": r05, "R07": r07, "R08": r08, "R10": r10, "R11": r11, "R15": r15, "R21": r21, "R18": r18, "R19": r19, "R24": r24, "R24W": emergency(), "R24S": emergency("stable"), "R24WB": emergency(plain=True), "R24SB": emergency("stable", True), "R30": r30, "R32": r32, "ENGM": engine("mihomo"), "ENGS": engine("singbox"), "PKG": packages, "PKGM": lambda: packages("mihomo"), "PKGS": lambda: packages("singbox"), "PERF": performance, "IDLE": quiet, "SOAK": soak, "SOAKN": lambda: soak(True), "LOW": small, "R22": r22}

# Names and the DNS, each part with protected names in the settings (P) and without (O).
CASES.update({"N%d%s" % (i, "P" if protected else "O"): names(part, protected) for i, part in enumerate((names_exact, names_banned, names_zone, names_geosite, names_shared, names_life, names_grounds, names_events, names_missed), 1) for protected in (True, False) if part is not names_missed or not protected})


def main():
    put("/etc/xray/02_inbounds.json", INBOUNDS); put("/etc/xray/05_routing.json", ROUTING)
    ssh("/etc/init.d/xray restart; sleep 2")
    for rid, fn in CASES.items():
        if rid not in A.only.split(",") and (A.only or rid in LONG):
            continue
        begin = time.time()
        try:
            fn()
        except Exception as e:
            say(rid, "the scenario ended", False, "%s: %s" % (type(e).__name__, e))
        print("  %s took %d s" % (rid, time.time() - begin), flush=True)
    bad = [r for r in ROWS if r[2] != "PASS"]
    print("%s: %d passed, %d failed" % (A.guest, len(ROWS) - len(bad), len(bad)))
    if A.csv:
        with open(A.csv, "w", newline="") as f:
            csv.writer(f).writerows([("id", "case", "result", "detail")] + ROWS)
    sys.exit(1 if bad else 0)


main()
