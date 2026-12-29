"""Subscriptions and the lines of the user in one file (SYNC-01, 02, 05 ... 11, 13, 17 ... 21), through the page.
`links_sync.py hand` runs only what the user changes by hand between two updates (SYNC-17 ... 21).

The subscriptions come from the stand's own server in the WAN (internet.py, port 8090). Every
expected file is put together here and compared byte by byte with the one on the router."""
import json
import sys
import threading
import time

from playwright.sync_api import Error

from common import HOST, check, finish, guest, run
from links_copies import DIR, FILE, KEEP, SUBS, link, md5, now, put, same

SERVER = "http://198.51.100.1:8090/"
CLI = "lua /usr/bin/tproxy-manager-subscriptions.lua "
P = "vless://11111111-1111-4111-8111-111111111111@"
ONE = P + "192.0.2.1:10101"
OTHERS = [f"{P}192.0.2.2:{11000 + i}" for i in range(24)]
MINE = "# header\n" + ONE + " # first\n" + "".join(l + "\n" for l in OTHERS) + ONE + " # second\n"
NEW = "trojan://other@198.18.9.201:443?sni=other.test#Edited%20one"
A, B, C, D = (f"trojan://sub{n}@198.18.8.{i}:443?sni=sub{n.lower()}.test#From%20{n}" for i, n in enumerate(("Alpha", "Bravo", "Charlie", "Delta"), 1))
QUIET = "sleep 1; while pgrep -f '[t]proxy-manager-subscriptions.lua' >/dev/null; do sleep 1; done"


def added(*links): return "".join(l + "\n" for l in sorted(links, key=md5))
def give(name, *links, status=None): guest(f"curl -fsS -X PUT --data-binary @- {SERVER}{name}", (status or "".join(l + "\n" for l in links)).encode())
def asked(name): return [l for l in guest(f"curl -fsS {SERVER}log").decode().split("\n") if l.endswith("/" + name)]
def base(): return json.loads(guest(f"cat {SUBS}") or b"{}")
def empty(): return json.dumps({"version": 1, "next_id": 1, "links": {}, "excluded": {}, "removed": {}, "subscriptions": []})


def sync(b):
    p = b.page
    p.context.set_default_timeout(12000)
    row = lambda text, q=p: q.locator("#wd-links-pane tbody tr", has_text=text)
    at = lambda query="": b.open("watchdog", "wl_size=25" + ("&" + query if query else ""))
    refused = lambda q=p: q.locator(".msg.err").count() > 0
    sub = lambda name, q=p: q.locator("tr", has=q.locator("[name=_sub_fetch]"), has_text=name)

    def click(where, q=p):
        with q.expect_navigation(wait_until="load", timeout=30000): where.click()

    def press(text, name, q=p): click(row(text, q).locator(f"[name={name}]"), q)

    def shown():
        """Every link of the list as the page shows it: comment or name, page by page."""
        at(); pages = max([1] + [int(n) for n in p.locator(".wd-pager a, .wd-pager b, .wd-pager span").all_inner_texts() if n.strip().isdigit()]); n = 0
        for i in range(1, pages + 1): at(f"wl_page={i}"); n += p.locator("#wd-links-pane tbody tr").count()
        return n

    def form(name, url, hours):
        p.evaluate("document.querySelector('[name=sub_url]').closest('details').open = true")
        p.fill("[name=sub_name]", name); p.fill("[name=sub_url]", SERVER + url); p.fill("[name=sub_refresh_hours]", str(hours))
        p.set_checked("[name=sub_enabled]", True)
        click(p.locator("[name=_sub_save]"))

    def write(text=MINE):
        p.click("#wd-links-editor > summary")
        p.wait_for_function("!document.querySelector('[name=watchdog_links_text]').disabled")
        p.fill("[name=watchdog_links_text]", text)
        click(p.locator("[name=_watchdog_save_links_text]"))

    def alone():
        at(); write(); same("SYNC-01 the list is written with the editor", MINE)
        check("SYNC-01 26 links, two copies, three comments", (now().decode().count("vless://"), now().decode().count(ONE), now().decode().count("# ")), (26, 2, 3))
        guest(CLI + "sync-links"); same("SYNC-01 a synchronisation without subscriptions changes nothing", MINE)
        check("SYNC-01 the page shows all of them", shown(), 26)

    def one_source():
        put(MINE); put(empty(), SUBS); give("one", A, B); at(); form("Source one", "one", 24)
        check("SYNC-05 the subscription is saved, nothing is refused", (len(base()["subscriptions"]), refused()), (1, False)); same("SYNC-05 and the list is as it was", MINE)
        before = len(asked("one")); at(); click(sub("Source one").locator("[name=_sub_fetch]"))
        check("SYNC-05 its server was asked once", len(asked("one")) - before, 1); same("SYNC-05 an update adds two links, all else is whole", MINE + added(A, B))
        check("SYNC-05 the page shows 28", shown(), 28)
        at("wl_page=2"); check("SYNC-05 a link of it can be excluded, not edited", tuple(row("From Alpha").locator(f"[name={n}]").count() for n in ("_wd_exclude", "_wd_edit_start", "_wd_delete")), (1, 0, 0))
        check("SYNC-05 the second copy of the user can be edited", tuple(row("second").locator(f"[name={n}]").count() for n in ("_wd_exclude", "_wd_edit_start", "_wd_delete")), (0, 1, 1))
        # The second copy is on another page than the first one.
        text = MINE + added(A, B); known = guest(f"cat {SUBS}")
        press("second", "_wd_edit_start"); p.fill("[name=wd_edit_link]", NEW); click(p.locator("[name=_wd_edit_save]"))
        same("SYNC-02 after it the second copy is edited, on page 2", text.replace(ONE + " # second", NEW + " # second"))
        # The list goes back together with its database: alone it would be a change past the page.
        put(text); put(known, SUBS); at("wl_page=2"); press("second", "_wd_move_up")
        same("SYNC-02 moved over the edge of the page", text.replace(OTHERS[-1] + "\n" + ONE + " # second\n", ONE + " # second\n" + OTHERS[-1] + "\n"))
        press("second", "_wd_move_down"); same("SYNC-02 and back", text)
        at("wl_page=2"); press("second", "_wd_delete"); less = text.replace(ONE + " # second\n", ""); same("SYNC-02 deleted", less)
        at(); click(p.locator("[name=_sub_fetch_all]")); same("SYNC-02 an update does not bring it back", less)
        give("one", B, C); at(); click(sub("Source one").locator("[name=_sub_fetch]")); same("SYNC-09 the subscription has changed: one goes, one comes", less.replace(A + "\n", "") + C + "\n")

    def two_sources():
        put(MINE); put(empty(), SUBS); give("one", A, B); give("two", B, C)
        for n in ("one", "two"): at(); form("Source " + n, n, 24)
        at(); click(p.locator("[name=_sub_fetch_all]")); both = MINE + added(A, B, C); same("SYNC-06 a link of both is there once", both)
        give("one", A); at(); click(sub("Source one").locator("[name=_sub_fetch]")); same("SYNC-06 one gives it up: it stays", both)
        at("wl_page=2"); press("From Bravo", "_wd_exclude"); without = both.replace(B + "\n", ""); same("SYNC-08 it is excluded", without)
        at(); click(p.locator("[name=_sub_fetch_all]")); same("SYNC-08 an update does not bring it back", without)
        at("wl_page=2"); press("From Bravo", "_wd_include"); back = without + B + "\n"; same("SYNC-08 it is returned", back)
        at(); click(sub("Source two").locator("[name=_sub_delete]")); same("SYNC-09 the second subscription is deleted with its links only", MINE + A + "\n")
        check("SYNC-09 the database is right", ([s["name"] for s in base()["subscriptions"]], list(base()["links"])), (["Source one"], [md5(A)]))
        at(); click(sub("Source one").locator("[name=_sub_delete]")); same("SYNC-09 the first one too: the file of the user is left", MINE)

    def same_link():
        put(MINE); put(empty(), SUBS); give("one", A, ONE); at(); form("Source one", "one", 24); at(); click(p.locator("[name=_sub_fetch_all]"))
        same("SYNC-07 a link the user has is not added once more", MINE + A + "\n")
        at(); p.fill("[name=wd_add_link]", A + " # my copy"); click(p.locator("[name=_wd_add]")); mine = MINE + A + "\n" + A + " # my copy\n"
        same("SYNC-07 the user adds a copy of a link of the subscription", mine)
        at("wl_page=2"); press("From Alpha", "_wd_exclude") if row("From Alpha").count() == 1 else click(p.locator("[name=_wd_exclude]").first)
        same("SYNC-07 an exclusion takes the line of the subscription only", MINE + A + " # my copy\n")
        at(); click(sub("Source one").locator("[name=_sub_delete]")); same("SYNC-07 so does deleting it", MINE + A + " # my copy\n")

    def hand_edits():
        """Between two updates the user changes the list by hand; then the subscription brings Z instead of A."""
        X, Y, X2, Z = link(1), link(2), link(3), C
        text = lambda *lines: "".join(l + "\n" for l in lines)
        def begin(*lines):
            put(text(*lines)); put(empty(), SUBS); give("one", A); at(); form("Source one", "one", 24); fetch()
        def fetch(): at(); click(sub("Source one").locator("[name=_sub_fetch]"))
        def end(name, *lines):
            give("one", Z); fetch(); same(f"{name}: after the update", text(*lines))
            check(f"{name}: the update is ok, the database knows only Z", (base()["subscriptions"][0]["last_status"], list(base()["links"])), ("ok", [md5(Z)]))
            guest(CLI + "sync-links"); same(f"{name}: and after one more synchronisation", text(*lines))
        def editor(*lines): at(); write(text(*lines))
        def add(l): at(); p.fill("[name=wd_add_link]", l); click(p.locator("[name=_wd_add]"))
        def edit(row_, l): at(); click(row_.locator("[name=_wd_edit_start]")); p.fill("[name=wd_edit_link]", l); click(p.locator("[name=_wd_edit_save]"))
        def nth(i): return p.locator("#wd-links-pane tbody tr").nth(i)
        def kinds():
            """For every row: s is a line of the subscription, m is a line of the user."""
            at(); return "".join("s" if r.locator("[name=_wd_exclude]").count() else "m" if r.locator("[name=_wd_delete]").count() else "?" for r in p.locator("#wd-links-pane tbody tr").all())

        begin(X); same("SYNC-17 the subscription brings A", text(X, A)); editor(X); same("SYNC-17 A is deleted in the editor", text(X))
        add(Y); add(A); same("SYNC-17 Y and A are added with the button", text(X, Y, A)); check("SYNC-17 the page shows A as a link of the user", kinds(), "mmm")
        end("SYNC-17 A is added by hand below Y", X, Y, A, Z)
        begin(X); editor(X); add(A); check("SYNC-17a the page shows A as a link of the user", kinds(), "mm"); end("SYNC-17a A is added by hand in its old place", X, A, Z)
        begin(X, Y); editor(X, Y); edit(nth(1), A); same("SYNC-17b Y is edited into A", text(X, A)); end("SYNC-17b another link is edited into A", X, A, Z)
        begin(X); editor(X); editor(X, Y, A); end("SYNC-17c A is written in the editor later", X, Y, A, Z)
        begin(X); editor(X); fetch(); same("SYNC-17d an update brings the deleted A back", text(X, A)); add(A); check("SYNC-17d the second A is of the user", kinds(), "msm"); end("SYNC-17d A is of both", X, A, Z)

        begin(X); put(text(A, X, A)); check("SYNC-18 the first A is of the user", kinds(), "mms")
        edit(nth(1), X2); same("SYNC-18 the line between them is edited", text(A, X2, A)); check("SYNC-18 and the second A is still of the subscription", kinds(), "mms"); end("SYNC-18 edited neighbour", A, X2, Z)
        begin(X); put(text(A, X, A)); editor(A, X2, A); check("SYNC-18a edited in the editor", kinds(), "mms"); end("SYNC-18a edited in the editor", A, X2, Z)
        begin(Y, X); put(text(A, Y, X, A)); at(); click(nth(2).locator("[name=_wd_delete]")); check("SYNC-18b the line above is deleted", kinds(), "mms"); end("SYNC-18b deleted neighbour", A, Y, Z)
        begin(Y, X); put(text(A, Y, X, A)); at(); click(nth(2).locator("[name=_wd_move_up]")); check("SYNC-18c the line above is moved", kinds(), "mmms"); end("SYNC-18c moved neighbour", A, X, Y, Z)
        begin(X); put(text(A, X, A)); at(); click(nth(2).locator("[name=_wd_move_up]")); same("SYNC-18d the line of the subscription is moved up", text(A, A, X)); check("SYNC-18d it is the second one", kinds(), "msm"); end("SYNC-18d moved by the user", A, X, Z)
        begin(X); add(X); add(A); same("SYNC-18e equal pairs of lines", text(X, A, X, A)); at(); click(nth(1).locator("[name=_wd_move_down]")); same("SYNC-18e the line of the subscription goes down", text(X, X, A, A))
        check("SYNC-18e it is the first of the two", kinds(), "mmsm"); at(); click(nth(2).locator("[name=_wd_move_down]")); check("SYNC-18e it changes places with its copy", kinds(), "mmms"); end("SYNC-18e equal pairs", X, X, A, Z)

        begin(X, Y); editor(A, X, Y); check("SYNC-19 the line of the subscription is moved in the editor", kinds(), "smm"); end("SYNC-19 moved in the editor", X, Y, Z)
        begin(X); add(A); add(Y); editor(X, A, Y); check("SYNC-19a one of two is deleted in the editor", len(kinds()), 3); end("SYNC-19a one of two is deleted in the editor", X, A, Y, Z)
        begin(X); editor(X, A + " # mine"); check("SYNC-19b a comment makes the line a line of the user", kinds(), "mm"); end("SYNC-19b commented in the editor", X, A + " # mine", Z)
        begin(X); editor(X, A, A, Y, A); check("SYNC-19c three of them in the editor: one is of the subscription", kinds().count("s"), 1); end("SYNC-19c copies written in the editor", X, A, Y, A, Z)
        begin(X); editor("# top", X2, X, Y, A, "# end"); check("SYNC-19d other lines are written around it", kinds(), "mmms"); end("SYNC-19d lines around it", "# top", X2, X, Y, "# end", Z)

        # One of equal blocks is deleted: the text does not say which one, so the user keeps the link.
        begin(X); add(Y); add(A); add(Y); same("SYNC-21 two equal blocks, A of the subscription is in the first", text(X, A, Y, A, Y)); check("SYNC-21 the page knows it", kinds(), "msmmm")
        editor(X, A, Y); same("SYNC-21 the first block is deleted in the editor", text(X, A, Y)); check("SYNC-21 the A that is left is of the user", kinds(), "mmm"); end("SYNC-21 the first of equal blocks", X, A, Y, Z)
        for name, before, after in (("SYNC-21a with empty lines", (X, A, "", A, "", X2), (X, A, "", X2)), ("SYNC-21b with an empty line more", (X, A, "", A, "", X2), (X, A, "", "", X2)), ("SYNC-21c with two empty lines", (X, A, "", "", A, "", "", X2), (X, A, "", "", X2)),
                                    ("SYNC-21d another line below", (X, A, Y, A, Y, X2), (X, A, Y, X2)), ("SYNC-21e three blocks, two are deleted", (X, A, Y, A, Y, A, Y), (X, A, Y))):
            begin(X); editor(*before); check(f"{name}: A of the subscription is the first one", kinds().index("s"), 1)
            editor(*after); check(f"{name}: no line is of the subscription", kinds().count("s"), 0); end(name, *after, Z)
        begin(X); editor(X, A, Y, A, X2); editor(X, A, Y, X2); check("SYNC-21f the copy alone is deleted: A is still of the subscription", kinds(), "msmm"); end("SYNC-21f the copy alone", X, Y, X2, Z)
        begin(X); editor(X, A, Y, A, X2); editor(X, Y, A, X2); check("SYNC-21g A of the subscription alone is deleted", kinds(), "mmmm"); end("SYNC-21g the line of the subscription alone", X, Y, A, X2, Z)
        begin(X); editor(X, A, Y, A, Y); put(text(X, A, Y)); check("SYNC-21h a block is deleted past the page", kinds(), "mmm"); end("SYNC-21h past the page", X, A, Y, Z)

        # The database cannot be written: the change is refused as a whole, nothing is lost.
        begin(X); good = text(X, A); was = guest(f"md5sum < {SUBS}")
        for path, what in ((SUBS, "database"), (FILE, "list")):
            guest(f"mount --bind {path} {path}"); editor(X)
            check(f"SYNC-20 the {what} cannot be written: it is said", refused()); same(f"SYNC-20 the {what} cannot be written: the list stays", good); check(f"SYNC-20 the {what} cannot be written: the database stays", guest(f"md5sum < {SUBS}"), was)
            guest(f"umount {path}")
        editor(X); check("SYNC-20 later it works", refused(), False); add(A); end("SYNC-20 later it works", X, A, Z)

    def timer():
        put(MINE); put(empty(), SUBS); give("timed", A); at(); form("Source by timer", "timed", 0.002)
        guest("uci set tproxy-manager.main.watchdog_enabled=1; uci set tproxy-manager.main.watchdog_subscriptions_only=1; uci set tproxy-manager.main.watchdog_interval=5; uci commit tproxy-manager; /etc/init.d/tproxy-manager-watchdog enable; /etc/init.d/tproxy-manager-watchdog restart")
        def until(what, seconds=40):
            end = time.time() + seconds
            while time.time() < end and not what(): time.sleep(1)
        until(lambda: asked("timed")); guest(QUIET)
        check("SYNC-10 the Watchdog has asked the server by itself", len(asked("timed")) > 0); same("SYNC-10 its link is added, the rest is whole", MINE + A + "\n")
        n = len(asked("timed")); until(lambda: len(asked("timed")) > n + 1); at_ = guest(f"ls -li {FILE}")
        n = len(asked("timed")); until(lambda: len(asked("timed")) > n + 1); check("SYNC-10 the same answer again and again: the file is not written", guest(f"ls -li {FILE}"), at_); same("SYNC-10 and is the same", MINE + A + "\n")
        give("timed", B); n = len(asked("timed")); until(lambda: len(asked("timed")) > n + 1); guest(QUIET); same("SYNC-10 another answer: only its line changes", MINE + B + "\n")
        give("timed", status="!503"); n = len(asked("timed")); until(lambda: len(asked("timed")) > n + 1); guest(QUIET); same("SYNC-11 the server fails: everything stays", MINE + B + "\n")
        guest("/etc/init.d/tproxy-manager-watchdog stop; /etc/init.d/tproxy-manager-watchdog disable; uci set tproxy-manager.main.watchdog_enabled=0; uci commit tproxy-manager; " + QUIET)
        times = [float(l.split()[0]) for l in asked("timed")]; print("    seconds between the requests: " + " ".join(f"{b - a:.0f}" for a, b in zip(times, times[1:])))

    def failures():
        put(MINE); put(empty(), SUBS); give("one", A); at(); form("Source one", "one", 24); at(); click(p.locator("[name=_sub_fetch_all]")); good = MINE + A + "\n"
        for what, status in (("404", "!404"), ("an empty answer", " "), ("a page without links", "<html>no</html>")):
            give("one", status=status); at(); click(sub("Source one").locator("[name=_sub_fetch]")); check(f"SYNC-11 {what}: it is said", refused()); same(f"SYNC-11 {what}: the list stays", good)
        give("one", B)
        for what, path in (("list", FILE), ("database", SUBS)):
            at(); was = guest(f"md5sum < {SUBS}"); guest(f"mount --bind {path} {path}"); click(sub("Source one").locator("[name=_sub_fetch]"))
            check(f"SYNC-12 the {what} cannot be written: it is said", refused()); same(f"SYNC-12 the {what} cannot be written: the list stays", good)
            check(f"SYNC-12 the {what} cannot be written: so does the database", guest(f"md5sum < {SUBS}"), was); guest(f"umount {path}")
        at(); click(sub("Source one").locator("[name=_sub_fetch]")); same("SYNC-12 written again: the update works", MINE + B + "\n")

    def two_sessions():
        other = b.browser.new_context(viewport={"width": 1280, "height": 900}); other.set_default_timeout(12000)
        other.request.post(HOST + "/cgi-bin/luci/", form={"luci_username": "root", "luci_password": ""}, max_redirects=0); q = other.new_page(); q.on("dialog", lambda d: d.accept())
        page = lambda query="": q.goto(f"{HOST}/cgi-bin/luci/admin/network/tproxy_manager?tab=watchdog&wl_size=25" + ("&" + query if query else ""), wait_until="load")
        put(MINE); put(empty(), SUBS); give("one", A); at(); form("Source one", "one", 24)
        page("wl_page=2"); press("second", "_wd_edit_start", q); q.fill("[name=wd_edit_link]", NEW)
        at(); click(sub("Source one").locator("[name=_sub_fetch]")); same("SYNC-13 one user updates while another is typing", MINE + A + "\n")
        click(q.locator("[name=_wd_edit_save]"), q); same("SYNC-13 the older page does not write over it", MINE + A + "\n")
        check("SYNC-13 the conflict is said and the typed text is kept", (refused(q), q.evaluate("t => [...document.querySelectorAll('input:not([type=hidden]), textarea')].some(e => e.value === t)", NEW)), (True, True))
        page("wl_page=2"); press("second", "_wd_delete", q); text = MINE.replace(ONE + " # second\n", "") + A + "\n"; same("SYNC-13 repeated on a new page it works", text)
        # Both at the same moment: the updates run in the router, the page adds links meanwhile.
        give("one", *[link(i) for i in range(100, 110)]); stop = []; n = [0]
        def updates():
            while not stop: guest(CLI + "fetch 1"); n[0] += 1
        t = threading.Thread(target=updates); t.start(); lost, told = [], 0
        for i in range(8):
            mine = f"trojan://mine{i}@198.18.7.{i + 1}:443?sni=m.test#Mine%20{i} # note {i}"
            page(); q.fill("[name=wd_add_link]", mine); click(q.locator("[name=_wd_add]"), q)
            if (mine in now().decode()) == refused(q): lost.append(i)
            told += refused(q)
        stop.append(1); t.join(); left = now().decode().split("\n"); print(f"    {n[0]} updates meanwhile, {told} of 8 additions were refused with a message")
        check("SYNC-13 every addition is in the list or was refused with a message", lost, []); check("SYNC-13 no line of the user is lost", [l for l in text.split("\n")[:-2] if l not in left], [])
        guest(CLI + "fetch 1"); left = now().decode().split("\n"); check("SYNC-13 every link of the subscription is there once", [left.count(link(i)) for i in range(100, 110)], [1] * 10); other.close()

    guest("rm -rf /tmp/keep; mkdir /tmp/keep; cp -a " + " ".join(KEEP) + " /etc/config/tproxy-manager /tmp/keep/ 2>/dev/null; /etc/init.d/tproxy-manager-watchdog stop"); put(empty(), SUBS)
    try:
        for name, fn in (("NO SUBSCRIPTIONS", alone), ("ONE SUBSCRIPTION", one_source), ("TWO SUBSCRIPTIONS", two_sources), ("THE SAME LINK", same_link),
                         ("CHANGED BY HAND", hand_edits),
                         ("THE TIMER", timer), ("FAILURES", failures), ("TWO USERS", two_sessions)):
            if sys.argv[1:] == ["hand"] and fn is not hand_edits: continue
            print(f"== {name} ==")
            try: fn()
            except Error as e: check(f"{name}: goes through", str(e).split("\n")[0])
            finally: guest(f"for f in {FILE} {SUBS}; do while umount $f; do :; done; done 2>/dev/null")
        check("no script errors with subscriptions", b.errors, [])
    finally:
        guest(f"cp -a /tmp/keep/tproxy-manager /etc/config/; rm -f /tmp/keep/tproxy-manager; cp -a /tmp/keep/. {DIR}; rm -rf /tmp/keep")


if __name__ == "__main__":
    run(sync)
    finish()
