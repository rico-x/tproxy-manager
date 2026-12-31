#!/usr/bin/env python3
"""quality-summary.py <rows.jsonl> ...: what quality-series.sh measured, as Markdown.
A cell is the median of the series, "p50 / p95" in ms; the change is that of p95 against the
version before. A change of more than 10 % and 50 ms at once is marked with "!"."""
import collections, json, statistics as st, sys

LABELS = ["base", "old", "stable", "adaptive"]
rows = [json.loads(l) for name in sys.argv[1:] for l in open(name) if l.strip()]
got = collections.defaultdict(lambda: collections.defaultdict(list))
for r in rows:
    if r["series"] != "rss": got[(r["guest"], int(r["links"]), r.get("page") or r.get("action"))][r["label"]].append(r)
mid = lambda rs, *names: st.median([r[n] for r in rs for n in names if n in r]) if rs else None
print("| Guest | Links | What | " + " | ".join(LABELS) + " | p95 change: old, stable, adaptive | CPU, ms | Processes | Bytes |\n" + "|---" * (len(LABELS) + 7) + "|")
for key in sorted(got, key=lambda k: (k[0], k[1])):
    g, cells, change = got[key], [], []
    base = mid(g.get("base"), "total_p95", "p95")
    for l in LABELS:
        p50, p95 = mid(g.get(l), "total_p50", "p50"), mid(g.get(l), "total_p95", "p95")
        cells.append("–" if p50 is None else "%.0f / %.0f" % (p50, p95) if p95 >= 20 else "%.1f / %.1f" % (p50, p95))
        if l != "base": change.append("–" if None in (p95, base) else "%+.0f%%%s" % ((p95 / base - 1) * 100, " !" if p95 > base * 1.1 and p95 > base + 50 else ""))
    each = lambda *n, f="%.0f": " → ".join("–" if v is None else f % v for v in (mid([r for r in g.get(l, []) if any(x in r for x in n)] or None, *n) for l in LABELS))
    print("| " + " | ".join([key[0], str(key[1]), key[2], *cells, ", ".join(change), each("cpu_ms"), each("forks"), each("bytes")]) + " |")
rss = [r for r in rows if r["series"] == "rss"]
if rss:
    print("\nPeak memory of the process that makes the Watchdog page, KiB:\n")
    for g, n in sorted({(r["guest"], int(r["links"])) for r in rss}):
        print("- %s, %d links: %s" % (g, n, ", ".join("%s %d" % (l, r["peak_rss_kib"]) for l in LABELS for r in rss if (r["guest"], int(r["links"]), r["label"]) == (g, n, l))))
failed = [r for r in rows if r.get("failed")]
print("\nFailed requests or commands: %d of %d rows" % (len(failed), len(rows)))
