"""Where the time of a change of the list goes, in the browser: "operation" is the time
until the POST has been answered with a redirect, "render" everything after it until the page is
loaded, "all" both. LABEL, SERIES, OUT, GUEST,
LINKS as in press.py, N presses of each (100). The list is put back after every ten, so its length
stays what LINKS says."""
import json, os, statistics as st, time
from common import guest, run

N, LIST = int(os.environ.get("N", 100)), "/etc/tproxy-manager/watchdog.links"


def main(b):
    p, out = b.page, {}
    sync = "lua /usr/bin/tproxy-manager-subscriptions.lua sync-links"
    guest(f"{sync}; cp {LIST} /tmp/links.kept")

    def timed(name, where):
        t = time.perf_counter()
        with p.expect_navigation(wait_until="load"): where.click()
        whole = (time.perf_counter() - t) * 1000
        assert p.locator(".msg.err").count() == 0, name + ": " + p.locator(".msg.err").first.inner_text()
        post = p.evaluate("(() => { const n = performance.getEntriesByType('navigation')[0]; return n.redirectEnd - n.redirectStart })()")
        assert post > 0, name + ": no redirect"
        for part, ms in (("operation", post), ("render", whole - post), ("all", whole)): out.setdefault((name, part), []).append(ms)

    for i in range(N + 3):
        if i % 10 == 0: guest(f"cp /tmp/links.kept {LIST}; {sync}")
        t = time.perf_counter(); b.open("watchdog", "wl_size=25&wl_page=1"); out.setdefault(("open", "all"), []).append((time.perf_counter() - t) * 1000)
        p.fill("[name=wd_add_link]", f"trojan://n{i}@198.18.77.{i+1}:443?sni=s.test#New"); timed("add", p.locator("[name=_wd_add]"))
        timed("move", p.locator("[name=_wd_move_down]").nth(5))
    guest(f"cp /tmp/links.kept {LIST}; {sync}")
    with open(os.environ["OUT"], "a") as f:
        for (name, part), v in out.items():
            v = [round(x, 1) for x in v[3:]]; s = sorted(v)
            f.write(json.dumps({"label": os.environ["LABEL"], "series": os.environ["SERIES"], "action": name, "part": part, "n": len(v), "p50": round(st.median(v), 1), "p95": s[min(len(s) - 1, round(.95 * (len(s) - 1)))],
                                "guest": os.environ.get("GUEST", ""), "links": os.environ.get("LINKS", ""), "ms": v}) + "\n")


run(main)
