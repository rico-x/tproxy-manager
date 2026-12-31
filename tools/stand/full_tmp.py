"""full_tmp.py <guest> <engine> <rounds> <out.json>: /tmp without one free byte, and what becomes of the router.

Runs beside the LAN client (stand.sh inlan) in a disposable guest, any version of the package. Each
round fills /tmp for 24 s, empties it and then watches for WATCH seconds (60): the boot id once a second,
so a restart after the disk was emptied is not lost, the memory, the processes of procd and of the engine,
the console, the sums of the files and the traffic of the LAN client. A restart of the system is counted as
one; the round is bad only when a file has changed, the client went past the proxy or did not come back.
procd keeps its log in a ring in /tmp/shm: a page of it that has no room in /tmp yet kills procd with
SIGBUS, and OpenWrt starts again. That happens to a clean system too."""
import json, os, re, socket, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import accept_flow

NAME, ENGINE, ROUNDS, OUT = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
WATCH, D = int(os.environ.get("WATCH", 60)), os.path.join(os.environ["STAND_DIR"], sys.argv[1])
SSH = "ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=2 -o ServerAliveInterval=2 -o ServerAliveCountMax=2 -o BatchMode=yes root@192.168.1.1".split()
PROCESS = {"xray": "xray", "mihomo": "mihomo", "singbox": "sing-box"}[ENGINE]
FILES = "cd /etc; cat xray/*.json mihomo/*.yaml mihomo/tproxy-manager.d/* sing-box/*.json sing-box/tproxy-manager.d/* tproxy-manager/watchdog.links config/* 2>/dev/null | md5sum"
LOOK = "cat /proc/sys/kernel/random/boot_id; cut -d' ' -f1 /proc/uptime; awk '/MemAvail/{print $2}' /proc/meminfo; df /tmp | awk 'END{print $4}'; tr '\\0' ' ' < /proc/1/cmdline; echo; pidof %s | wc -w; awk '/^State|VmRSS/{printf \"%%s \", $2}' /proc/1/status" % PROCESS


class Flow(accept_flow.Flow):
    def udp(self):
        """A new port every second: sing-box keeps each for minutes and has a thousand descriptors for everything."""
        s, since = None, 0
        while self.on:
            if s is None or time.time() - since > 1:
                if s: s.close()
                s, since = socket.socket(socket.AF_INET, socket.SOCK_DGRAM), time.time(); s.settimeout(0.7)
            data = b""
            try: s.sendto(b"x", ("203.0.113.10", 7001)); data = s.recv(4096)
            except OSError: since = 0
            self.add("udp", data); time.sleep(0.05)


def sh(cmd, wait=20):
    try: return subprocess.run(SSH + [cmd], capture_output=True, text=True, timeout=wait, stdin=subprocess.DEVNULL).stdout.strip()
    except subprocess.TimeoutExpired: return ""


def console(at):
    with open(D + "/serial.log", errors="replace") as f:
        f.seek(at); return [x.strip() for x in f if x.strip()]


def look():
    v = sh(LOOK, 6).splitlines()
    return dict(t=round(time.time() - T0, 1), boot=v[0][:8], up=float(v[1]), avail=int(v[2]), tmp=int(v[3]), init=v[4].strip(), engine=int(v[5]), procd=v[6].strip()) if len(v) == 7 else None


T0 = time.time(); flow = Flow(); rows = []; sh("sync"); time.sleep(3)
for i in range(ROUNDS):
    before, files, at, t0 = look(), sh(FILES), os.path.getsize(D + "/serial.log"), time.time(); seen = []
    # The console of the guest gets the words of procd and of the kernel.
    sh("echo 8 > /proc/sys/kernel/printk; echo 'tpm: round %d, /tmp is being filled' > /dev/kmsg; cat /dev/zero > /tmp/fill 2>/dev/null" % (i + 1))
    empty, freed = t0 + 24, None
    while time.time() < (freed or empty) + WATCH:
        if freed is None and time.time() >= empty:
            sh("rm -f /tmp/fill; echo 'tpm: /tmp is empty again' > /dev/kmsg", 6); freed = time.time()
        seen.append(look()); time.sleep(1)
    alive = [x for x in seen if x]; boots = list(dict.fromkeys(x["boot"] for x in alive))
    end = time.time() + 60
    while time.time() < end and not flow.since(time.time() - 3)["proxy"]: time.sleep(1)
    s = flow.since(t0); after = sh(FILES)
    first = next((x for x in alive if x["boot"] != before["boot"]), None)
    said = [x for x in console(at) if re.search(r"tpm:|procd|crash|reboot|panic|Out of memory|oom|Bus error|segfault|SIGBUS", x) and "procd: - " not in x.replace("procd: - Rebooting", "")]
    rows.append(dict(round=i + 1, restarts=len([b for b in boots if b != before["boot"]]), restart_s_after_fill=first and round(first["t"] - (t0 - T0) - first["up"], 1), freed_s=round(freed - t0, 1),
                     files_kept=files == after, lan=s, back=flow.since(time.time() - 3)["proxy"] > 0, lowest_kib=min((x["avail"] for x in alive), default=None), console=said[:40], samples=[x for x in seen if x][:4] + [x for x in seen if x][-2:]))
    r = rows[-1]; ok = r["files_kept"] and s["direct"] == 0 and r["back"]
    print("round %d: %s; restarts of the system %d%s, files %s, longest pause of the client %d ms, direct %d, back %s" % (i + 1, "PASS" if ok else "FAIL", r["restarts"], " (%.1f s after the disk was full)" % r["restart_s_after_fill"] if first else "",
          "the same" if r["files_kept"] else "CHANGED", s["max_pause_ms"], s["direct"], r["back"]), flush=True)
    for x in said if r["restarts"] else []: print("    " + x[:200])
open(re.sub(r"\.json$", "", OUT) + ".console", "w").write("\n".join(console(0)) + "\n")
json.dump(dict(guest=NAME, engine=ENGINE, rounds=rows), open(OUT, "w"), indent=1)
good = sum(r["files_kept"] and r["lan"]["direct"] == 0 and r["back"] for r in rows)
print("%d passed, %d failed; the system started again in %d of %d rounds" % (good, len(rows) - good, sum(r["restarts"] > 0 for r in rows), len(rows)))
sys.exit(good != len(rows))
