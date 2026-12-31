"""acceptance.py <out of acceptance.sh> [logs of an earlier run]: is every job of the plan there, and did it pass?
Writes all.csv. With the logs of an earlier run it also names the checks that are not in one of the two.
Exit 1 when a job is missing, broken off, without a check or has a failure."""
import csv, glob, os, re, sys

LINE = [re.compile(r"^\s*(?:[\d.]+ )?(?P<name>\S.*?)\s+(?P<v>PASS|FAIL|SKIP)\b(?P<rest>.*)$"), re.compile(r"^\s*(?P<v>PASS|FAIL|SKIP) (?P<name>.*?)(?P<rest>  <-.*)?$"),
        re.compile(r"^(?P<v>FAIL): (?P<name>.*)(?P<rest>)$")]


def read(path):
    """[(check, PASS|FAIL|SKIP, the rest)], the code the job ended with"""
    rows, rc, part = [], None, ""
    for line in open(path, errors="replace"):
        line = line.rstrip("\n")
        if line.startswith("rc="): rc = int(line[3:]); continue
        m = re.match(r"^==+ (.*?) ==+$", line.strip())
        if m: part = m.group(1); continue
        # A suite that prints only what failed and the numbers at the end.
        m = re.match(r"^(?:[\w-]+: )?(\d+) passed, (\d+) failed", line)
        if m and int(m[1]) and not any(p == part and v == "PASS" for p, _, v, _ in rows): rows.append((part, "the suite", "PASS" if m[2] == "0" else "FAIL", line)); continue
        for form in reversed(LINE):
            m = form.match(line)
            if m: rows.append((part, m["name"].strip(), m["v"], (m["rest"] or "").strip())); break
    return rows, rc


def plain(rows): return {re.sub(r"[\d.]+", "#", "%s: %s" % (p, n)) for p, n, _, _ in rows}


def find(ref, name):
    """The logs of last time, named a12-…, w12-…"""
    for lead in ("a12-", "w12-", ""):
        for tail in ("", ".log"):
            if os.path.exists(os.path.join(ref, lead + name + tail)): return [os.path.join(ref, lead + name + tail)]


def main():
    out, ref = sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None
    bad, table, total, suites = [], [], [0, 0, 0], {}
    plan = [line.split()[0] for line in open(os.path.join(out, "plan"))]
    for name in plan:
        path = os.path.join(out, "log", name + ".log")
        rows, rc = read(path) if os.path.exists(path) else ([], None)
        n = [sum(v == x for _, _, v, _ in rows) for x in ("PASS", "FAIL", "SKIP")]; total = [a + b for a, b in zip(total, n)]
        table.append([name, *n, rc])
        if rc is None: bad.append("%s: no end, broken off" % name)
        elif not n[0] and n[2] and rc == 0 and name.endswith("-dpi-stand.sh") and name[1:3] + "-dpi" in plan: pass  # its place is the job of that name
        elif not n[0]: bad.append("%s: not one check" % name)
        elif rc or n[1]: bad.append("%s: rc %s, %d failed: %s" % (name, rc, n[1], "; ".join("%s %s" % (c, r) for _, c, v, r in rows if v == "FAIL")[:600]))
        for p, c, v, r in rows:
            if v == "SKIP": print("SKIP %s: %s: %s" % (name, p, c[:160]))
        # The suites of a system are compared together: the earlier run may have had one job for all, "cNN-all".
        if re.match(r"c\d+-", name): suites.setdefault(name.split("-")[0], set()).update(plain(rows)); continue
        was = ref and find(ref, name)
        if was:
            a, b = set().union(*(plain(read(x)[0]) for x in was)), plain(rows)
            for x in sorted(a - b): print("only before %s: %s" % (name, x[:200]))
            for x in sorted(b - a): print("only now    %s: %s" % (name, x[:200]))
        elif ref: print("no run before: %s" % name)
    for name, b in suites.items() if ref else ():
        was = glob.glob(os.path.join(ref, name + "-*"))
        if not was: print("no run before: the suites of %s" % name); continue
        a = set().union(*(plain(read(x)[0]) for x in was))
        for x in sorted(a - b): print("only before %s: %s" % (name, x[:200]))
        for x in sorted(b - a): print("only now    %s: %s" % (name, x[:200]))
    with open(os.path.join(out, "all.csv"), "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n"); w.writerow(["job", "pass", "fail", "skip", "rc"]); w.writerows(table)
    for x in bad: print("BAD %s" % x)
    print("%d jobs of %d with an end, %d passed, %d failed, %d skipped, %d bad jobs" % (sum(t[4] is not None for t in table), len(table), *total, len(bad)))
    return 1 if bad or not table else 0


if __name__ == "__main__": sys.exit(main())
