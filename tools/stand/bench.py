#!/usr/bin/env python3
"""Server-side cost of the LuCI pages. Runs on the host inside the LAN client's
network (stand.sh inlan <name> python3 bench.py ...), so nothing of the
measurement itself runs on the guest except two reads of /proc.

  bench.py <label> <out.jsonl> [--n 30] [--warm 3] [--rss] [--url name=query ...]

Per page: p50/p95 of time to first byte and of the whole answer, bytes, and per
request the guest's CPU ms, processes started, sectors written. Answers and
cookies are never stored.
"""
import argparse, http.client, json, subprocess, sys, time, urllib.parse

HOST = "192.168.1.1"
SSH = ["ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "root@" + HOST]
PAGE = "/cgi-bin/luci/admin/network/tproxy_manager"

ap = argparse.ArgumentParser()
ap.add_argument("label"); ap.add_argument("out")
ap.add_argument("--n", type=int, default=30); ap.add_argument("--warm", type=int, default=3)
ap.add_argument("--rss", action="store_true")
ap.add_argument("--url", action="append")
ap.add_argument("--quiet", action="store_true"); ap.add_argument("--tags", default="")
a = ap.parse_args()
urls = [u.split("=", 1) for u in a.url or ["tproxy=?tab=tproxy", "watchdog=?tab=watchdog"]]


def guest(cmd):
    return subprocess.run(SSH + [cmd], capture_output=True, text=True, timeout=120).stdout


def login():
    c = http.client.HTTPConnection(HOST, timeout=60)
    c.request("POST", "/cgi-bin/luci/", urllib.parse.urlencode({"luci_username": "root", "luci_password": ""}),
              {"Content-Type": "application/x-www-form-urlencoded"})
    r = c.getresponse(); r.read()
    cookies = [v.split(";")[0] for k, v in r.getheaders() if k.lower() == "set-cookie"]
    if not cookies:
        sys.exit("login failed: %s" % r.status)
    return "; ".join(cookies)


def get(path, cookie):
    c = http.client.HTTPConnection(HOST, timeout=120)
    c.connect()
    t = time.perf_counter()
    c.request("GET", path, headers={"Cookie": cookie})
    r = c.getresponse()
    first = r.read(1)
    ttfb = time.perf_counter() - t
    body = first + r.read()
    total = time.perf_counter() - t
    if r.status != 200 or (path.startswith(PAGE + "?") and b"</html>" not in body[-400:]):
        sys.exit("%s: status %s, %d bytes" % (path, r.status, len(body)))
    return ttfb * 1000, total * 1000, len(body)


COUNTERS = "head -1 /proc/stat; grep ^processes /proc/stat; awk '$3==\"vda\"{print $10}' /proc/diskstats; ls /tmp | wc -l"


def counters():
    cpu, forks, sectors, tmp = guest(COUNTERS).strip().splitlines()
    v = [int(x) for x in cpu.split()[1:]]
    return (sum(v) - v[3] - v[4]) * 10, int(forks.split()[1]), int(sectors), int(tmp)


def pct(values, q):
    s = sorted(values)
    return s[min(len(s) - 1, int(round(q * (len(s) - 1))))]


cookie = login()
base = counters(); base2 = counters()
own_cpu, own_forks = base2[0] - base[0], base2[1] - base[1]  # what counters() itself costs
with open(a.out, "a") as out:
    for name, query in urls:
        path = query if query.startswith("/") else PAGE + query
        cold = get(path, cookie)
        for _ in range(a.warm - 1):
            get(path, cookie)
        before = counters()
        got = [get(path, cookie) for _ in range(a.n)]
        after = counters()
        row = {"label": a.label, "page": name, "n": a.n,
               "first_ms": round(cold[1], 1),
               "ttfb_p50": round(pct([g[0] for g in got], .5), 1), "ttfb_p95": round(pct([g[0] for g in got], .95), 1),
               "total_p50": round(pct([g[1] for g in got], .5), 1), "total_p95": round(pct([g[1] for g in got], .95), 1),
               "bytes": got[-1][2],
               "cpu_ms": round((after[0] - before[0] - own_cpu) / a.n, 1),
               "forks": round((after[1] - before[1] - own_forks) / a.n, 1),
               "sectors_written": after[2] - before[2], "tmp_files_delta": after[3] - before[3]}
        if a.tags:
            row.update(kv.split("=", 1) for kv in a.tags.split(","))
        if a.rss:
            # The page is built in a child of uhttpd or in a process it starts. VmHWM only
            # grows, so the last sample before the process ends is its peak.
            code = """local n,fs=require'nixio',require'nixio.fs'; local m,who,seen=0,'',{}; local till=os.time()+8
local function st(p) local f=io.open('/proc/'..p..'/status'); if not f then return end local d=f:read('*a') or ''; f:close(); return d:match('Name:%s*(%S+)'),d:match('PPid:%s*(%d+)'),tonumber(d:match('VmHWM:%s*(%d+)') or 0) end
local main={}; for p in fs.dir('/proc') do if p:match('^%d+$') and (st(p))=='uhttpd' then main[p]=true end end
while os.time()<till do for p in fs.dir('/proc') do if p:match('^%d+$') and tonumber(p)>300 and not main[p] then local a,pp,v=st(p); if a and (main[pp] or seen[pp]) then seen[p]=true; if v>m then m,who=v,a end end end end end
print(m)"""
            p = subprocess.Popen(SSH + ["cat > /tmp/rss.lua; lua /tmp/rss.lua; rm -f /tmp/rss.lua"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
            p.stdin.write(code); p.stdin.close()
            while p.poll() is None:
                get(path, cookie)
            row["peak_rss_kib"] = int(p.stdout.read().strip() or 0)
        out.write(json.dumps(row) + "\n")
        if not a.quiet: print(json.dumps(row))
