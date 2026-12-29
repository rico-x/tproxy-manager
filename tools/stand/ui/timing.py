"""What a user waits for, measured in the browser. One revision, one series:

  timing.py  with LABEL, SERIES, N, OUT in the environment; appends one JSON line a page.

Ready means: the working buttons and the data they act on are in the page, laid out and
enabled. The bytes are those of every answer up to then, scripts and styles included
once (the cache is on, as for a user who has opened LuCI before).
"""
import json, os, time
from common import HOST, PAGE, run

LABEL, SERIES, N = os.environ["LABEL"], os.environ["SERIES"], int(os.environ.get("N", 30))
READY = {
    "tproxy": """() => { const f = document.querySelector('[name=tpx_nft_table]'), r = [...document.querySelectorAll('button,input[type=submit]')];
        return f && f.value && r.filter(b => b.offsetHeight > 0 && !b.disabled).length > 5 }""",
    "watchdog": "() => { const b = [...document.querySelectorAll('[name=_wd_apply]')]; return b.length > 0 && b[0].offsetHeight > 0 && !b[0].disabled }",
    "xray": "() => document.readyState !== 'loading' && document.querySelectorAll('button').length > 3",
    "journal": "() => document.readyState !== 'loading' && !!document.querySelector('.cbi-map')",
    "updates": "() => document.readyState !== 'loading' && document.querySelectorAll('button').length > 0",
}


def pct(v, q):
    v = sorted(v); return round(v[min(len(v) - 1, int(round(q * (len(v) - 1))))], 1)


def main(b):
    p, out, sizes = b.page, open(os.environ["OUT"], "a"), []
    p.on("response", lambda r: sizes.append(r))
    for tab, ready in READY.items():
        rows, failed = [], 0
        for i in range(N + 3):
            sizes.clear()
            try:
                t = time.perf_counter()
                p.goto(f"{PAGE}?tab={tab}", wait_until="commit")
                p.wait_for_function(ready, polling=5)
                ms = (time.perf_counter() - t) * 1000
                got = list(sizes)
                p.wait_for_load_state("load")
            except Exception:
                failed += 1; continue
            if i < 3: continue
            nav = p.evaluate("(() => { const n = performance.getEntriesByType('navigation')[0]; return [n.responseStart, n.domInteractive, n.loadEventEnd, document.querySelectorAll('*').length] })()")
            own = sum(r.request.sizes()["responseBodySize"] for r in got if "tproxy_manager" in r.url)
            rows.append([ms] + nav + [own, len(got)])
        col = list(zip(*rows))
        row = {"label": LABEL, "series": SERIES, "page": tab, "n": len(rows), "failed": failed, "ready_p50": pct(col[0], .5), "ready_p95": pct(col[0], .95),
               "interactive_p95": pct(col[2], .95), "load_p95": pct(col[3], .95), "dom": int(pct(col[4], .5)), "bytes": int(pct(col[5], .5)), "requests": int(pct(col[6], .5)),
               "guest": os.environ.get("GUEST", ""), "links": os.environ.get("LINKS", "")}
        out.write(json.dumps(row) + "\n"); print(json.dumps(row), flush=True)


def actions(b):
    """Reactions of the Watchdog page: the list ordered by country, page 2, the editor."""
    p, out, got = b.page, open(os.environ["OUT"], "a"), {}
    first = "document.querySelector('[name=_wd_apply]').value"
    def timed(name, act, until):
        t = time.perf_counter(); act(); p.wait_for_function(until, polling=5); got.setdefault(name, []).append((time.perf_counter() - t) * 1000)
    for _ in range(12):
        p.goto(f"{PAGE}?tab=watchdog", wait_until="load")
        old = p.evaluate(first)
        paged = p.locator(".wd-pager a").count()
        sort = "#wd-sort"
        now = p.input_value(sort); other = "country" if now != "country" else ""
        timed("sort", lambda: p.select_option(sort, other), f"{first} !== '{old}'")
        if paged:
            old = p.evaluate(first)
            timed("page 2", lambda: p.click(".wd-pager a >> nth=0"), f"{first} !== '{old}'")
            p.goto(f"{PAGE}?tab=watchdog", wait_until="load")
            d = p.locator("details:has([name=watchdog_links_text])").first
            timed("editor", lambda: d.locator("summary").first.click(), "document.querySelector('[name=watchdog_links_text]').value.length > 1000")
    write(got)


def write(got):
    out = open(os.environ["OUT"], "a")
    for name, v in got.items():
        row = {"label": LABEL, "series": SERIES, "action": name, "n": len(v), "p50": pct(v, .5), "p95": pct(v, .95), "guest": os.environ.get("GUEST", "")}
        out.write(json.dumps(row) + "\n"); print(json.dumps(row), flush=True)


def changes(b):
    """What changes the router: one link applied, TPROXY settings applied, confirmed and undone."""
    p, got = b.page, {}
    b.context.set_default_timeout(60000)
    def timed(name, act, done):
        t = time.perf_counter(); act(); done(); got.setdefault(name, []).append((time.perf_counter() - t) * 1000)
    def back(act):
        def f():
            with p.expect_navigation(wait_until="commit"): act()
        return f
    shown = lambda sel: (lambda: p.wait_for_selector(sel))
    for i in range(12):
        # the only link of the set that works; the old page ignores the query and shows all links
        b.open("watchdog", "wl_q=Stand%20proxy")
        timed("apply one link", back(lambda: p.locator("tr:has-text('Stand proxy') [name=_wd_apply]").first.click()), lambda: p.wait_for_function(READY["watchdog"], polling=5))
    trial = b.open("tproxy").locator('button[name="_trial_prepare"]').count() > 0
    for i in range(12):
        b.open("tproxy"); p.locator("#adv-wrap summary").click(); p.fill('[name="tpx_nft_table"]', "tp_time" + str(i))
        if not trial:
            timed("save and restart TPROXY", back(lambda: p.click('button[name="_tproxy_restart"]')), lambda: p.wait_for_function(READY["tproxy"], polling=5))
            continue
        p.click('button[name="_trial_prepare"]'); p.wait_for_selector("#tpm-trial button[value^='start:']")
        timed("trial: apply", lambda: p.click("#tpm-trial button[value^='start:']"), shown("#tpm-trial button[value^='confirm:']"))
        if i % 2: timed("trial: undo", lambda: p.click("#tpm-trial button[value^='rollback:']"), shown("#tpm-trial .msg.info"))
        else: timed("trial: confirm", lambda: p.click("#tpm-trial button[value^='confirm:']"), shown("#tpm-trial .msg.info"))
        while b.get("tproxy_manager_trial").json()["stage"] != "idle": time.sleep(0.1)
    write(got)


if SERIES == "changes": run(changes)
else:
    run(main)
    if SERIES == "1": run(actions)
