"""The "stable" mode in the Watchdog tab, as a user works with it. Needs a router seeded with
seed.lua and at least 120 links in the file; the history is written by the test itself.
`watchdog_quality.py lists` puts lists of four lengths in place and works in two sessions."""
import json, os, re, sys, time
from common import Browser, HOST, PAGE, check, finish, guest, run

STORE, WD = "/usr/libexec/tproxy-manager/watchdog-quality", "/usr/bin/tproxy-manager-watchdog.sh"
SHOTS = os.environ.get("SHOTS")


# The files with the server at work, of every engine.
SERVER = "md5sum /etc/xray/04_outbounds.json /etc/mihomo/tproxy-manager-proxies.yaml /etc/sing-box/tproxy-manager.d/04-outbounds-managed.json 2>/dev/null"


def sh(cmd, data=None):
    return guest(cmd, data).decode().strip()


def uci(key):
    return sh("uci -q get tproxy-manager.main.watchdog_" + key)


def reload(p, action):
    with p.expect_navigation(wait_until="load"): action()


def unfold(p):
    p.evaluate("for (let d = document.querySelector('[name=watchdog_selection_mode]').closest('details'); d; d = d.parentElement.closest('details')) d.open = true")


def settle(p):
    p.wait_for_function("document.getElementById('wd-links-view').getAttribute('aria-busy') === null")


def badges(p):
    return p.eval_on_selector_all("#wd-links-pane [data-quality]", "e => e.map(x => [x.dataset.quality, x.textContent.replace('★ ', '')])")


def shot(p, name, at=None):
    if not SHOTS: return
    if at: p.locator(at).first.evaluate("e => e.scrollIntoView({block: 'start'})")
    p.screenshot(path=f"{SHOTS}/{name}-{'ru' if RU else 'en'}.png", full_page=False)


def history(rows):
    """hash -> list of (milliseconds or None, answered of 2); the newest is a second old."""
    up = int(float(sh("cut -d' ' -f1 /proc/uptime")))
    # A check from before the start of the router is not taken.
    if up < 40: time.sleep(40 - up); up = 40
    for i in range(max(len(v) for v in rows.values())):
        text = ""
        for h, v in rows.items():
            if i < len(v):
                ms, ok = v[-1 - i]
                text += f"{up - 1 - i * 3}\t{h}\t{'200' if ok else '000'}\t{ms or 0}\t{ok}/2\t\n"
        sh(f"{ENV} {STORE} record c up", text.encode())


def test(b):
    global ENV
    p = b.page
    print("== THE MODE IS OFF ==")
    b.open("watchdog"); unfold(p)
    check("no status of the mode, no ratings, no window", p.locator("#wd-quality-status, [data-quality], #wd-quality").count(), 0)
    check("no order by rating", p.locator("#wd-sort option[value=quality]").count(), 0)
    check("its settings are hidden", p.locator("#wd-stable-settings").is_visible(), False)
    r = b.get("tproxy_manager_quality?hash=" + "a" * 32)
    check("its address answers without an error", (r.status, "prefer" in r.json()), (200, True))
    before = {k: uci("quality_" + k) for k in ("window", "margin", "hold", "proactive", "adaptive", "failback")}

    print("== SETTINGS ==")
    p.select_option("[name=watchdog_selection_mode]", "stable")
    check("choosing the mode shows them", p.locator("#wd-stable-settings").is_visible()); shot(p, "settings", "#wd-stable-settings")
    p.fill("[name=watchdog_quality_window]", "40"); p.fill("[name=watchdog_quality_margin]", "15"); p.fill("[name=watchdog_quality_hold]", "300")
    for k in ("proactive", "adaptive", "failback"): p.check(f"[name=watchdog_quality_{k}]")
    reload(p, lambda: p.click("[name=_watchdog_save_settings]"))
    check("the settings of the router are those of the form", [uci("selection_mode")] + [uci("quality_" + k) for k in ("window", "margin", "hold", "proactive", "adaptive", "failback")], ["stable", "40", "15", "300", "1", "1", "1"])
    unfold(p); check("and the page shows them", (p.input_value("[name=watchdog_quality_window]"), p.is_checked("[name=watchdog_quality_failback]")), ("40", True))
    fields = p.evaluate("Object.fromEntries([...document.querySelectorAll('form [name]')].filter(e => e.name && (e.type !== 'checkbox' || e.checked) && !['submit', 'button'].includes(e.type) && !e.name.startsWith('_') && !e.name.startsWith('cbid')).map(e => [e.name, e.value]))")
    def post(change, **extra):
        form = {k: v for k, v in {**fields, "_watchdog_save_settings": "1", **change}.items() if v is not None}
        return b.context.request.post(PAGE + "?tab=watchdog", form=form, **extra)
    was = sh("md5sum /etc/config/tproxy-manager")
    for bad in ({"watchdog_quality_window": "19"}, {"watchdog_quality_margin": "abc"}, {"watchdog_quality_hold": ""}, {"watchdog_quality_hold": "1; reboot"}, {"watchdog_selection_mode": "best"}):
        r = post({"watchdog_interval": "77", **bad})
        check(f"refused as a whole: {bad}", (r.status, sh("md5sum /etc/config/tproxy-manager")), (200, was))
    r = post({"token": "0" * 32, "watchdog_quality_window": "20"}); check("a wrong token changes nothing", (r.status < 500, sh("md5sum /etc/config/tproxy-manager")), (True, was))
    r = post({"watchdog_quality_form": None, "watchdog_quality_window": None, "watchdog_quality_proactive": None})
    check("a page from before the update does not switch anything off", (uci("quality_window"), uci("quality_proactive")), ("40", "1"))

    print("== NO CHECKS YET ==")
    sh("/etc/init.d/tproxy-manager-watchdog stop; " + WD + " quality-clear")
    b.open("watchdog"); check("every link says that there is no data", set(x for _, x in badges(p)), {"No data"} if not RU else {"Нет данных"})
    text = p.inner_text("#wd-quality-status"); check("the status does not make up a rating", not re.search(r"\d+ (of|из) 100", text), True)
    sh("mkdir -p -m 700 /var/run/tproxy-manager.quality; head -c 3000 /dev/urandom > /var/run/tproxy-manager.quality/history; echo garbage > /var/run/tproxy-manager.quality/state; echo x > /var/run/tproxy-manager.quality/journal")
    b.open("watchdog"); check("a damaged history is no error", (p.locator("#wd-quality-status").count(), len(badges(p)) > 0), (1, True)); sh(WD + " quality-clear")

    print("== RATINGS ==")
    ENV = "QUALITY_ENGINE=%s QUALITY_URLS='%s' QUALITY_PROXY='%s'" % (sh("uci -q get tproxy-manager.main.proxy_engine").strip(), uci("check_url"), uci("proxy_url"))
    b.open("watchdog", "wl_size=100"); shown = list(dict.fromkeys(h for h, _ in badges(p)))
    p.click(".wd-pager a[title='Page 2'], .wd-pager a[title='Страница 2']"); settle(p); far = badges(p)[0][0]
    good, slow, dead, few, part = shown[3], shown[5], shown[7], shown[9], shown[11]
    file = sh("md5sum /etc/tproxy-manager/watchdog.links /etc/tproxy-manager/watchdog-subscriptions.json")
    history({far: [(50, 2)] * 6, good: [(100, 2)] * 6, slow: [(900, 2)] * 6, part: [(100, 1)] * 6, dead: [(None, 0)] * 6, few: [(100, 2)] * 2})
    b.open("watchdog", "wl_size=100&wl_sort="); rate = dict(badges(p))
    check("the ratings by the formula", (rate[good], rate[slow], rate[part]), ("95", "88", "88"))
    check("words where there is no number", (rate[dead], rate[few]), ("Недоступен", "Мало данных") if RU else ("Not available", "Few checks"))
    rev = p.input_value("[name=wl_rev]"); b.requests.clear()
    p.select_option("#wd-sort", "quality"); settle(p); order = [h for h, _ in badges(p)]
    check("the best of the whole list is the first, from another page", order[:2], [far, good]); shot(p, "list", "#wd-links-pane")
    check("then the slow and the partial, then the one that never answered, then few checks", (set(order[2:4]), order[4:6]), ({slow, part}, [dead, few]))
    check("the revision of the list is the same", p.input_value("[name=wl_rev]"), rev)
    check("the arrows are off in this order", p.locator("[name=_wd_move_up]:not([disabled])").count(), 0)
    check("the files are the same", sh("md5sum /etc/tproxy-manager/watchdog.links /etc/tproxy-manager/watchdog-subscriptions.json"), file)
    html = b.get("tproxy_manager?tab=watchdog").text(); check("no checks of links in the page itself", "wd-q-checks'" in html, False)

    print("== THE WINDOW OF A LINK ==")
    b.requests.clear(); p.click(f"[data-quality='{part}']"); p.wait_for_selector("#wd-quality[open] table"); shot(p, "window")
    check("one request, for this link", [r.url.split("?")[0].rsplit("/", 1)[1] for r in b.requests if "tproxy_manager" in r.url], ["tproxy_manager_quality"])
    if p.locator("#wd-quality tbody tr").count() != 6: print("     ", sh(f"cat /proc/uptime; grep {part} /var/run/tproxy-manager.quality/history; ps w | grep '[w]atchdog'; tail -n 5 /tmp/tproxy-manager-watchdog.log"))
    check("six checks with their addresses", (p.locator("#wd-quality tbody tr").count(), p.locator("#wd-quality tbody tr").first.inner_text().split("\t")[2].strip()), (6, "1/2"))
    raw = b.get("tproxy_manager_quality?hash=" + part).text(); link = [l for l in b.get("tproxy_manager_links?editor=1").json()["text"].split("\n") if "://" in l]
    check("the answer has no address, key or password", [w for w in ("://", "198.18.", "password", "0000-4000", "check.example") if w in raw], [])
    for bad in ("", "x", "../../etc/passwd", "a" * 500, "%00", "<b>"):
        r = b.get("tproxy_manager_quality?hash=" + bad); check(f"a wrong id is not an error of the server: {bad[:20]!r}", (r.status, "<b>" in r.text()), (200, False))
    p.keyboard.press("Escape"); p.wait_for_timeout(200); check("Escape closes it", p.locator("#wd-quality[open]").count(), 0)
    b.requests.clear(); p.wait_for_timeout(3500); check("and nothing is asked after that", [r.url for r in b.requests if "quality" in r.url], [])

    print("== THE PREFERRED SERVER ==")
    p.click(f"[data-quality='{good}']"); p.wait_for_selector("[name=_wd_prefer]:visible"); reload(p, lambda: p.click("[name=_wd_prefer]"))
    check("it is kept, and by its button only", (uci("quality_preferred"), uci("quality_window")), (good, "40"))
    check("the list keeps its order", p.input_value("#wd-sort"), "quality")
    check("the row has a star", p.locator(f"[data-quality='{good}']").first.inner_text().startswith("★"))
    r = b.context.request.post(PAGE + "?tab=watchdog", form={"token": "0" * 32, "cbi.submit": "1", "_wd_prefer": slow}); check("a wrong token does not change it", uci("quality_preferred"), good)
    token = p.locator("[name=token]").first.input_value()
    for bad in ("f" * 32, "x'; reboot", ""): b.context.request.post(PAGE + "?tab=watchdog", form={"token": token, "cbi.submit": "1", "_wd_prefer": bad} if bad else {"token": token, "cbi.submit": "1"})
    check("a link that is not in the list cannot be chosen", uci("quality_preferred"), good)
    sh(f"uci set tproxy-manager.main.watchdog_quality_preferred={'e' * 32}; uci commit tproxy-manager"); b.open("watchdog")
    check("one that has gone is shown as gone", ("Недоступен в текущем списке" if RU else "Not in the list now") in p.inner_text("#wd-quality-status"))
    sh(f"uci set tproxy-manager.main.watchdog_quality_preferred={good}; uci commit tproxy-manager"); b.open("watchdog", "wl_sort=quality")
    p.click(f"[data-quality='{good}']"); p.wait_for_selector("[name=_wd_unprefer]:visible"); reload(p, lambda: p.click("[name=_wd_unprefer]")); check("and it can be let go", uci("quality_preferred"), "")

    print("== THE DECISIONS ==")
    active = sh(f"{WD} status | sed -n 's/^LAST_APPLIED_HASH=//p'"); sh(f"{WD} apply-link {STAND}")
    for ms in (80, 82, 81, 80, 83, 82): sh(f"{WD} once >/dev/null 2>&1"); sh("/etc/init.d/tproxy-manager-watchdog restart; sleep 3; /etc/init.d/tproxy-manager-watchdog stop")
    b.open("watchdog"); text = p.inner_text("#wd-quality-status"); shot(p, "status"); print("      " + text.replace("\n", " | ")[:300])
    check("the status has the rating, the change and the decision", all(w in text for w in (("Оценка активного сервера", "Последняя смена", "Применён вручную", "Последнее решение") if RU else ("Rating of the active server", "Last change", "Applied by hand", "Last decision"))))
    check("no code of a reason is shown instead of words", re.findall(r"\b[A-Z]+_[A-Z_]+\b", text), [])
    check("no secret in the machine answers and the log", sh(f"({WD} quality-status; {WD} quality-explain; {WD} quality-status {good}; cat /tmp/tproxy-manager-watchdog.log; logread) | grep -cE 'ss://|vless://|trojan://|stand-password|c3RhbmQt'"), "0")
    check("the history is not in the backup", sh("lua -e 'local b=require(\"tproxy_manager.backup\"); print(1)' >/dev/null 2>&1; grep -c 'tproxy-manager.quality' /usr/lib/lua/tproxy_manager/backup.lua"), "0")

    print("== CLEARING, SWITCHING OFF ==")
    reload(p, lambda: p.click("[name=_watchdog_quality_clear]")); check("the ratings are cleared, the settings are not", (set(x for _, x in badges(p)), uci("quality_window")), ({"Нет данных" if RU else "No data"}, "40"))
    out = sh(SERVER); unfold(p); p.select_option("[name=watchdog_selection_mode]", "random"); reload(p, lambda: p.click("[name=_watchdog_save_settings]"))
    sh("/etc/init.d/tproxy-manager-watchdog restart; for i in 1 2 3 4 5 6 7 8 9 10; do sleep 1; [ -d /var/run/tproxy-manager.quality ] || break; done"); b.open("watchdog")
    check("the old mode is back, the server is the same", (uci("selection_mode"), sh(SERVER), p.locator("[data-quality]").count()), ("random", out, 0))
    check("and the memory is given back", sh("ls -d /var/run/tproxy-manager.quality 2>/dev/null && ls -la /var/run/tproxy-manager.quality && ps w | grep '[w]atchdog' && uci get tproxy-manager.main.watchdog_selection_mode"), "")
    b.page.set_viewport_size({"width": 390, "height": 800}); sh("uci set tproxy-manager.main.watchdog_selection_mode=stable; uci commit tproxy-manager"); b.open("watchdog"); shot(p, "phone"); shot(p, "phone-list", "#wd-links-pane")
    check("nothing is wider than a phone", p.evaluate("document.documentElement.scrollWidth <= innerWidth + 1"))
    sh("; ".join(f"uci set tproxy-manager.main.watchdog_quality_{k}='{v}'" for k, v in before.items()) + "; uci set tproxy-manager.main.watchdog_selection_mode=random; uci commit tproxy-manager; /etc/init.d/tproxy-manager-watchdog stop")
    check("no error in the page", b.errors, [])


def lists(b):
    """UI03: 20, 26, 500 and 1000 links, two sessions, a subscription that changes."""
    global ENV
    p, other = b.page, Browser(b.play)
    server, name = "http://198.51.100.1:8090/", "Synthetic A"
    files = "md5sum /etc/tproxy-manager/watchdog.links"
    ENV = "QUALITY_ENGINE=%s QUALITY_URLS='%s' QUALITY_PROXY='%s'" % (sh("uci -q get tproxy-manager.main.proxy_engine").strip(), uci("check_url"), uci("proxy_url"))
    for n in [int(x) for x in sys.argv[2:]] or (20, 26, 500, 1000):
        print(f"== {n} LINKS ==")
        sh(f"/etc/init.d/tproxy-manager-watchdog stop; lua /tmp/seed.lua {n}; uci -q delete tproxy-manager.main.watchdog_quality_preferred; uci set tproxy-manager.main.watchdog_selection_mode=stable; uci commit tproxy-manager; {WD} quality-clear")
        lines = [l for l in sh("cat /etc/tproxy-manager/watchdog.links").split("\n") if "://" in l]; hashes = [hashlib.md5(l.encode()).hexdigest() for l in lines]
        base = json.loads(sh("cat /etc/tproxy-manager/watchdog-subscriptions.json")); of_a = [h for h in hashes if any(k == "url:1" for k in base["links"].get(h, {}).get("sources", {}))]
        mine = [h for h in dict.fromkeys(hashes) if h not in base["links"] and h != STAND]
        last, first, kept, gone = mine[-1], mine[0], of_a[0], of_a[1]
        history({last: [(50, 2)] * 6, first: [(100, 2)] * 6, STAND: [(120, 2)] * 6, kept: [(150, 2)] * 6, gone: [(200, 2)] * 6}); file = sh(files)
        for x in (b, other): x.open("watchdog", "wl_size=25&wl_sort=quality&wl_page=1")
        order = list(dict.fromkeys(h for h, _ in badges(p))); check("the rated ones are the first, the best before the others", order[:5], [last, first, STAND, kept, gone])
        seen, page = [], 1
        while True:
            html = b.get(f"tproxy_manager_links?wl_size=25&wl_page={page}&wl_sort=quality").text(); got = re.findall(r"data-quality='([0-9a-f]+)'", html)
            if int(re.search(r'name="wl_page" value="(\d+)"', html).group(1)) < page: break
            seen += got; page += 1
        check("every line is on some page, none is lost by the order", sorted(seen) == sorted(hashes) or (len(seen), len(hashes)), True)
        p.fill("#wd-q", next(l for l in lines if hashlib.md5(l.encode()).hexdigest() == kept).split("#")[1].replace("%20", " ")); p.wait_for_timeout(500); settle(p)
        found = [h for h, _ in badges(p)]; check("a search keeps the order by rating", kept in found and found[:sum(h in (last, first, kept, gone) for h in found)] == [h for h in (last, first, kept, gone) if h in found]); p.fill("#wd-q", ""); p.wait_for_timeout(500); settle(p)

        reload(other.page, lambda: other.page.locator(f"[name=_wd_apply][value='{STAND}']").first.click()); q = other.page
        p.click(f"[data-quality='{last}']"); p.wait_for_selector("[name=_wd_prefer]:visible"); reload(p, lambda: p.click("[name=_wd_prefer]"))
        check("one session applies, the other chooses the preferred one: both are done", (uci("quality_preferred"), sh(f"{WD} status | sed -n 's/^LAST_APPLIED_HASH=//p'"), q.locator(".msg.err").count()), (last, STAND, 0))
        check("and the file has its order", sh(files), file)
        other.open("watchdog", "wl_size=25&wl_sort=quality"); reload(q, lambda: q.locator("#wd-links-pane tbody tr", has=q.locator(f"[data-quality='{last}']")).first.locator("[name=_wd_delete]").click())
        if last not in [hashlib.md5(l.encode()).hexdigest() for l in sh("cat /etc/tproxy-manager/watchdog.links").split("\n")]:
            left = [l for l in lines if hashlib.md5(l.encode()).hexdigest() != last]; check("one session deletes the preferred link: its line only", [l for l in sh("cat /etc/tproxy-manager/watchdog.links").split("\n") if "://" in l], left)
            p.click(f"[data-quality='{last}']"); p.wait_for_selector("#wd-quality[open]"); p.wait_for_timeout(500); p.keyboard.press("Escape")
            r = b.get("tproxy_manager_quality?hash=" + last); check("the old page of the other one asks about it without an error", r.status, 200)
            b.open("watchdog", "wl_size=25&wl_sort=quality"); check("and the status says that it has gone", "Недоступен в текущем списке" in p.inner_text("#wd-quality-status") or "Not in the list now" in p.inner_text("#wd-quality-status"))
        else: check("one session deletes the preferred link", False, "deleted")

        body = "".join(l + "\n" for l in lines if hashlib.md5(l.encode()).hexdigest() in of_a and hashlib.md5(l.encode()).hexdigest() != gone) + "trojan://fresh@198.18.8.9:443?sni=fresh.test#Fresh\n"
        sh(f"curl -fsS -X PUT --data-binary @- {server}quality", body.encode()); db = json.loads(sh("cat /etc/tproxy-manager/watchdog-subscriptions.json")); db["subscriptions"][0]["url"] = server + "quality"
        sh("cat > /etc/tproxy-manager/watchdog-subscriptions.json", json.dumps(db).replace('"url:', '"happ:').replace('"type": "url"', '"type": "happ"').encode())
        before = [l for l in sh("cat /etc/tproxy-manager/watchdog.links").split("\n") if "://" in l]; q = other.page; other.open("watchdog", "wl_size=25&wl_sort=quality")
        reload(q, lambda: q.locator("tr", has=q.locator("[name=_sub_fetch]"), has_text=name).locator("[name=_sub_fetch]").click())
        after = [l for l in sh("cat /etc/tproxy-manager/watchdog.links").split("\n") if "://" in l]; dead = next(l for l in lines if hashlib.md5(l.encode()).hexdigest() == gone)
        want = [l for l in before if l != dead] + ["trojan://fresh@198.18.8.9:443?sni=fresh.test#Fresh"]
        if after != want: print("     ", q.locator(".msg").all_inner_texts(), "missing", [l[-30:] for l in want if l not in after], "extra", [l[-30:] for l in after if l not in want], sh(f"curl -s {server}log | tail -n 3"))
        check("the subscription is updated: one goes, one comes, the rest is in its order", after, want)
        b.open("watchdog", "wl_size=25&wl_sort=quality"); rate = dict(badges(p))
        check("the ratings of the others are kept, the new one has none", (rate.get(first), rate.get(kept), gone in rate), ("95", "94", False))
    for x in (b, other): check("no error in the page", x.errors, [])
    other.close()


import hashlib
STAND = hashlib.md5(b"ss://YWVzLTI1Ni1nY206c3RhbmQtcGFzc3dvcmQ=@203.0.113.50:8443#Stand%20proxy").hexdigest()
ENV = ""
RU = False
if sys.argv[1:2] == ["lists"]:
    run(lists)
    finish()
for RU in (True, False):
    print("\n==== %s ====" % ("Русский" if RU else "English"))
    guest("uci set luci.languages.ru='Russian'; uci set luci.main.lang=%s; uci commit luci; rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache" % ("ru" if RU else "en"))
    run(test, locale="ru-RU" if RU else "en-US")
finish()
