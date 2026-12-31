#!/usr/bin/env python3
"""resource-matrix.py <out> <group>...: is a run of resource-matrix.sh whole, and did it pass?

resource-matrix.ids has a line for each group and id with the number of its checks on 24.10
and on 25.12. A table
that is missing, an id without checks or with fewer than listed, a group that broke off, a
check that failed or was skipped: each is said and makes the status 1.
RECORD=1 writes the list from a run that has no failures.
"""
import collections, csv, os, re, sys

out, groups = sys.argv[1], sys.argv[2:]
LIST = os.path.join(os.path.dirname(os.path.abspath(__file__)), "resource-matrix.ids")
SYSTEMS = {"24": "24.10.8", "25": "25.12.7"}
rows, wrong, seen = [], [], collections.Counter()


def text(path):
    try: return open(path, errors="replace").read()
    except OSError: return ""


for g in groups:
    for v, system in SYSTEMS.items():
        log = text("%s/%s-%s.log" % (out, g, v))
        if g == "page":
            # One line for each language: "48 passed, 0 failed (ru)".
            for passed, failed, tongue in re.findall(r"(\d+) passed, (\d+) failed \((\w+)\)", log):
                seen[g, tongue, v] += int(passed) + int(failed)
                rows.append([system, g, tongue, "%s checks in the browser" % passed, "PASS" if failed == "0" else "FAIL", ""])
            wrong += ["%s %s: %s" % (g, v, x.strip()) for x in log.splitlines() if " FAIL" in x]
            continue
        try: table = list(csv.reader(open("%s/%s-%s.csv" % (out, g, v))))[1:]
        except OSError: table = []
        if not table: wrong.append("%s %s: no table, the group broke off" % (g, v))
        if not re.search(r"^\S+: %d passed, %d failed$" % (sum(r[2] == "PASS" for r in table), sum(r[2] != "PASS" for r in table)), log, re.M): wrong.append("%s %s: the log has no end" % (g, v))
        for r in table:
            seen[g, r[0], v] += 1; rows.append([system, g, *r[:3], r[3][:300] if r[2] != "PASS" else ""])
with open(out + "/all.csv", "w", newline="") as f: csv.writer(f).writerows([("system", "group", "id", "case", "result", "detail")] + rows)
bad = [r for r in rows if r[4] != "PASS"]
if os.environ.get("RECORD") and not bad and not wrong:
    old = [l.split() for l in text(LIST).splitlines() if l and l[0] != "#"]
    new = {(g, i): [str(seen[g, i, v]) for v in SYSTEMS] for g, i, _ in seen}
    with open(LIST, "w") as f:
        f.write("# group, id, checks on 24.10 and on 25.12. Written by RECORD=1 resource-matrix.sh\n")
        f.writelines("%s %s %s %s\n" % (g, i, *n) for (g, i), n in sorted({**{(g, i): n for g, i, *n in old if g not in groups}, **new}.items()))
known = [l.split() for l in text(LIST).splitlines() if l and l[0] != "#"]
for g in groups:
    if g not in {k[0] for k in known}: wrong.append("%s: resource-matrix.ids does not know this group" % g)
for g, i, *numbers in known:
    for v, n in zip(SYSTEMS, numbers):
        if g in groups and seen[g, i, v] < int(n): wrong.append("%s %s: %s has %d checks of %s" % (g, v, i, seen[g, i, v], n))
print("%d passed, %d failed, %d missing or broken off" % (len(rows) - len(bad), len(bad), len(wrong)))
for r in bad: print("  FAIL", *r)
for x in wrong: print("  NOT WHOLE", x)
sys.exit(1 if bad or wrong or not rows else 0)
