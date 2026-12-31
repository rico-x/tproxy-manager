"""How long a change of the list takes in a browser: from the button to the loaded page after
it, and how fast the page itself opens. LABEL, SERIES, OUT, GUEST, LINKS as in timing.py; N
presses of each, 16. Two more go before them and are not counted."""
import json, os, statistics as st, time
from common import PAGE, guest, run

N = int(os.environ.get("N", 16))
TEXT = "[name=watchdog_links_text]"


def main(b):
    p, out = b.page, {}
    guest("lua /usr/bin/tproxy-manager-subscriptions.lua sync-links")

    def timed(name, where):
        t = time.perf_counter()
        with p.expect_navigation(wait_until="load"): where.click()
        out.setdefault(name, []).append((time.perf_counter() - t) * 1000)
        assert p.locator(".msg.err").count() == 0, name + ": " + p.locator(".msg.err").first.inner_text()

    def at():
        t = time.perf_counter(); b.open("watchdog", "wl_size=25&wl_page=1"); out.setdefault("open", []).append((time.perf_counter() - t) * 1000)

    big = int(os.environ.get("LINKS", 0)) > 500  # more than 100 KB is not taken by the editor of LuCI
    for i in range(N + 2):
        at(); p.fill("[name=wd_add_link]", f"trojan://n{i}@198.18.77.{i+1}:443?sni=s.test#New"); timed("add", p.locator("[name=_wd_add]"))
        at(); timed("move", p.locator("[name=_wd_move_down]").nth(5))
        if big: continue
        at(); p.click("#wd-links-editor > summary"); p.wait_for_function(f"!document.querySelector('{TEXT}').disabled")
        v = p.input_value(TEXT).split("\n"); v.insert(len(v) // 2 + i, f"trojan://e{i}@198.18.78.{i+1}:443?sni=s.test#Ed"); p.fill(TEXT, "\n".join(v))
        timed("editor", p.locator("[name=_watchdog_save_links_text]"))
    with open(os.environ["OUT"], "a") as f:
        for name, v in out.items():
            v = sorted(v[2:]); at95 = v[min(len(v) - 1, round(.95 * (len(v) - 1)))]
            f.write(json.dumps({"label": os.environ["LABEL"], "series": os.environ["SERIES"], "action": "browser: " + name, "n": len(v), "p50": round(st.median(v), 1), "p95": round(at95, 1),
                                "guest": os.environ.get("GUEST", ""), "links": os.environ.get("LINKS", "")}) + "\n")


run(main)
