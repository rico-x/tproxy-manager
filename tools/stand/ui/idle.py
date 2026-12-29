"""An open Watchdog page left alone: requests of a visible and of a hidden tab, then 100
openings of the page and of its editor. LABEL, SECONDS (of each wait), CYCLES."""
import json, os
from common import PAGE, run

SECONDS, CYCLES = int(os.environ.get("SECONDS", 60)), int(os.environ.get("CYCLES", 100))
HIDE = "Object.defineProperty(document, 'hidden', {get: () => %s, configurable: true}); Object.defineProperty(document, 'visibilityState', {get: () => %s, configurable: true}); document.dispatchEvent(new Event('visibilitychange'))"


def main(b):
    p, out = b.page, {"label": os.environ["LABEL"]}
    def own(): return len([r for r in b.requests if "tproxy_manager" in r.url])
    for tab in ("watchdog", "tproxy"):
        b.open(tab); p.wait_for_timeout(1500)
        b.requests.clear(); p.wait_for_timeout(SECONDS * 1000); out[f"{tab} visible, requests"] = own()
        p.evaluate(HIDE % ("true", "'hidden'")); p.wait_for_timeout(500)
        b.requests.clear(); p.wait_for_timeout(SECONDS * 1000); out[f"{tab} hidden, requests"] = own()
    bad = 0
    for _ in range(CYCLES):
        r = p.goto(f"{PAGE}?tab=watchdog", wait_until="load"); bad += r.status != 200
        d = p.locator("details:has([name=watchdog_links_text])").first
        d.locator("summary").first.click()
        p.wait_for_function("document.querySelector('[name=watchdog_links_text]').value.length > 100")
        d.locator("summary").first.click()
    out["cycles"], out["bad answers"], out["script errors"] = CYCLES, bad, len(b.errors)
    print(json.dumps(out), flush=True)


run(main)
