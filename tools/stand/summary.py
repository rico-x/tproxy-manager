#!/usr/bin/env python3
"""summary.py <rows.jsonl|rows.csv> ...: base and candidate side by side, as Markdown.
A cell is the median of the series; the change is that of p95."""
import collections, csv, json, statistics as st, sys

rows = []
for name in sys.argv[1:]:
    with open(name) as f:
        rows += list(csv.DictReader(f)) if name.endswith(".csv") else [json.loads(l) for l in f if l.strip()]
groups = collections.defaultdict(lambda: collections.defaultdict(list))
for r in rows:
    what = r.get("page") or r.get("action")
    if what and r.get("series") != "rss":
        groups[(str(r.get("set") or r.get("links") or ""), what, r["guest"])][r["label"]].append(r)


def mid(rs, *names):
    v = [float(r[n]) for r in rs or [] for n in names if r.get(n) not in (None, "")]
    return st.median(v) if v else None


def pair(b, c, *names, f="%.0f"):
    x, y = mid(b, *names), mid(c, *names)
    return " → ".join("–" if v is None else f % v for v in (x, y)), x, y


print("| Links | Page or action | Guest | p50, ms | p95, ms | p95 change | Bytes | CPU, ms | Processes | DOM |\n|---|---|---|---|---|---|---|---|---|---|")
for k in sorted(groups):
    b, c = groups[k].get("base"), groups[k].get("cand")
    p95, x, y = pair(b, c, "total_p95", "ready_p95", "p95", f="%.1f")
    print("| " + " | ".join([*k, pair(b, c, "total_p50", "ready_p50", "p50", f="%.1f")[0], p95, "%+.0f %%" % ((y / x - 1) * 100) if x and y else "–",
                             pair(b, c, "bytes")[0], pair(b, c, "cpu_ms", f="%.1f")[0], pair(b, c, "forks")[0], pair(b, c, "dom")[0]]) + " |")
