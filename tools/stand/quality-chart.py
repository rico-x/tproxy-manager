#!/usr/bin/env python3
"""quality-chart.py <result.json> <out.svg> [title]: a run of watchdog_quality.py on one axis of
time: the exit every new connection took, the state of each exit and the decisions of Watchdog."""
import json, sys
from xml.sax.saxutils import escape

d = json.load(open(sys.argv[1])); title = sys.argv[3] if len(sys.argv) > 3 else "%s, %s" % (d["engine"], d["group"])
line, start = d["timeline"], min(t for t, _, _ in d["timeline"]); end = max(t for t, _, _ in line) + 1
host, uptime = d["clock"]; W, LEFT, ROW = 1100, 120, 34; px = (W - LEFT - 20) / (end - start)
x = lambda t: LEFT + (min(max(t, start), end) - start) * px
lanes = ["A", "B", "C"] + sorted({v for _, v, _ in line} - set("ABC")); y = {n: 40 + i * ROW for i, n in enumerate(lanes)}
out = []; add = lambda s, *a: out.append(s % a)
text = lambda at, y_, s, more="": add('<text x="%.1f" y="%.1f" %s>%s</text>', at, y_, more, escape(s))

for n in lanes:  # the state of the exit behind, the traffic over it
    text(8, y[n] + 17, n if len(n) > 1 else "Exit " + n)
    if n in "ABC":
        state, since = "", start
        for t, what in d["events"] + [(end, "end " + n)]:
            word = what.split()
            if len(word) < 2 or word[1] != n: continue
            if state: add('<rect x="%.1f" y="%d" width="%.1f" height="24" fill="%s"/>', x(since), y[n], max(x(t) - x(since), 0.5), state)
            since = t
            if word[0] in ("stop", "start"): state = "#f3b8b0" if word[0] == "stop" else ""
            elif word[0] == "plan": state = "" if not word[2:3] or word[2].isdigit() and int(word[2]) < 500 else "#f7dfae"
    add('<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="#ccc"/>', LEFT, y[n] + 24, W - 20, y[n] + 24)
for n in lanes:
    spans = []
    for t in (t for t, v, _ in line if v == n):
        if spans and t - spans[-1][1] <= 1: spans[-1][1] = t
        else: spans.append([t, t])
    for a, b in spans:
        add('<rect x="%.1f" y="%d" width="%.1f" height="12" fill="%s"/>', x(a), y[n] + 6, max(x(b + 1) - x(a), 1), "#2f6fb5" if n in "ABC" else "#c0392b")

base = 40 + len(lanes) * ROW + 14; names = {}
for row in d["journal"]:
    f = row.split("\t"); t = float(f[0]) - uptime + host
    if f[1] in ("STEADY", "COLD_START", "STALE") or t < start: continue
    n = names.setdefault(f[1], len(names)); add('<line x1="%.1f" y1="%d" x2="%.1f" y2="%d" stroke="#555"/>', x(t), base - 6 + n * 15, x(t), base + 6 + n * 15)
for f, n in names.items(): text(LEFT - 4, base + 5 + n * 15, f, 'text-anchor="end" font-size="8"')
bottom = base + max(len(names), 1) * 15 + 6
step, drawn, out = next(s for s in (30, 60, 120, 300, 600) if (end - start) / s <= 16), out, []
for t in range(0, int(end - start) + 1, step):  # the grid lies under everything else
    add('<line x1="%.1f" y1="34" x2="%.1f" y2="%d" stroke="#eee"/>', x(start + t), x(start + t), bottom); text(x(start + t), bottom + 12, "%d s" % t, 'text-anchor="middle" font-size="9"')
out += drawn
text(8, 18, title, 'font-size="13" font-weight="bold"'); text(8, bottom + 30, "Blue: new connections through the exit. Yellow: the exit is slow or failing. Red: it is down. Below: decisions of Watchdog.", 'font-size="10"')
open(sys.argv[2], "w").write('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" font-family="sans-serif" font-size="11"><rect width="100%%" height="100%%" fill="#fff"/>\n%s\n</svg>\n' % (W, bottom + 40, "\n".join(out)))
