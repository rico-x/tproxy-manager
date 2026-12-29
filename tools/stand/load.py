#!/usr/bin/env python3
"""Two clients on the Watchdog page while all links are being checked. Runs in the client's
network: stand.sh inlan <name> python3 load.py <label> <out.jsonl> [seconds]"""
import json, random, subprocess, sys, threading, time
label, out, seconds = sys.argv[1], sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 40
sys.argv = ["bench.py", label, "/dev/null", "--n", "1", "--warm", "1", "--quiet", "--url", "tproxy=?tab=tproxy"]
import bench as b

SCAN = "/cgi-bin/luci/admin/network/tproxy_manager_scan"
scan = subprocess.Popen(b.SSH + ["tproxy-manager-watchdog.sh check-all >/dev/null 2>&1"])
time.sleep(3)
running = b.guest("tproxy-manager-watchdog.sh status | grep -c .; ps w | grep -c '[c]heck-all'").split()
rows, errors, till = {"page": [], "scan": []}, [], time.time() + seconds


def client():
    cookie = b.login()
    while time.time() < till:
        for kind, path in (("page", b.PAGE + "?tab=watchdog"), ("scan", SCAN), ("scan", SCAN)):
            try: rows[kind].append(b.get(path, cookie)[1])
            except (OSError, SystemExit) as e: errors.append(str(e))
            time.sleep(random.uniform(0.2, 0.8))  # or both clients keep asking at the same moment


t = [threading.Thread(target=client) for _ in range(2)]; [x.start() for x in t]; [x.join() for x in t]
mem = b.guest("awk '/MemAvailable/{print $2}' /proc/meminfo; dmesg | grep -ci 'out of memory'").split()
scan.kill()  # or it outlives the guest and complains into the log two hours later
row = {"label": label, "check running": int(running[-1]) > 0, "clients": 2, "errors": len(errors), "available_kib": int(mem[0]), "oom": int(mem[1])}
for k, v in rows.items(): row[k + "_n"], row[k + "_p50"], row[k + "_p95"] = len(v), round(b.pct(v, .5), 1), round(b.pct(v, .95), 1)
open(out, "a").write(json.dumps(row) + "\n"); print(json.dumps(row))
