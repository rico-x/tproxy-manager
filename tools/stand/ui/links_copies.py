"""Equal links in the file: a button works on the row it is in, and only its line changes.
The file is compared byte by byte after every action."""
import hashlib
import json

from playwright.sync_api import Error

from common import check, guest

DIR = "/etc/tproxy-manager/"
FILE, SUBS, DPI, SHARE = DIR + "watchdog.links", DIR + "watchdog-subscriptions.json", DIR + "dpi-strategies", DIR + "watchdog-share.json"
KEEP = (FILE, SUBS, DPI, SHARE, DIR + "watchdog.countries")
TWICE = "trojan://same@198.18.9.200:443?sni=same.test#Twice"
NEW = "trojan://other@198.18.9.201:443?sni=other.test#Edited%20one"
ARGS = "--payload=tls_client_hello --lua-desync=fake:blob=fake_default_tls:ttl=3"


def link(i): return f"trojan://pw{i}@198.18.9.{i}:443?sni=s{i}.test#Link%20{i}"
def md5(text): return hashlib.md5(text.encode()).hexdigest()
def now(): return guest(f"cat {FILE}")


def put(data, path=FILE):
    data = data if isinstance(data, bytes) else data.encode()
    guest(f"cat > {path}.t && chmod 600 {path}.t && mv {path}.t {path}", data)


def same(name, want):
    got, want = now(), want if isinstance(want, bytes) else want.encode()
    a, b = got.splitlines(True), want.splitlines(True)
    n = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
    check(name, got == want or f"{len(a)} lines, line {n + 1} is {a[n:n + 1]} and not {b[n:n + 1]}")
    print(f"    expected {len(want)} bytes {hashlib.sha256(want).hexdigest()[:16]}, in the file {len(got)} bytes {hashlib.sha256(got).hexdigest()[:16]}")


def subscriptions(*links):
    """The database with one subscription that has brought these links."""
    seen = {md5(l): {"hash": md5(l), "raw_link": l, "first_seen": 1, "last_seen": 1,
                     "sources": {"url:1": {"type": "url", "id": 1, "label": "Synthetic", "last_seen": 1}}} for l in links}
    return json.dumps({"version": 1, "next_id": 2, "links": seen, "excluded": {}, "removed": {}, "subscriptions": [
        {"id": 1, "name": "Synthetic", "type": "url", "url": "http://198.51.100.1/a", "enabled": True, "interval": 86400, "headers": {}}]})


def copies(b):
    p = b.page
    p.context.set_default_timeout(8000)
    row = lambda text: p.locator("#wd-links-pane tbody tr", has_text=text)
    rows = lambda: p.locator("#wd-links-pane tbody tr").count()

    def at(query=""): b.open("watchdog", "wl_size=25" + ("&" + query if query else ""))

    def press(text, name):
        with p.expect_navigation(wait_until="load"):
            row(text).locator(f"[name={name}]").click()

    def edit(text, value):
        """Opens the row, types and saves; False if the row could not be opened."""
        press(text, "_wd_edit_start")
        return save(value) if p.locator("[name=wd_edit_link]").count() else False

    def save(value):
        p.fill("[name=wd_edit_link]", value)
        with p.expect_navigation(wait_until="load"):
            p.click("[name=_wd_edit_save]")
        return True

    refused = lambda: p.locator(".msg.err").count() > 0
    kept = lambda text: p.evaluate("t => [...document.querySelectorAll('input:not([type=hidden]), textarea')].some(e => e.value === t)", text)

    def part(name, fn):
        print(f"== {name} ==")
        try: fn()
        except Error as e: check(f"{name}: goes through", str(e).split("\n")[0])
        finally: guest(f"while umount {FILE}; do :; done 2>/dev/null")

    first, second = TWICE + " # first\n", TWICE + " # second\n"
    middle = [link(i) + (f" # note {i}" if i % 5 == 0 else "") + "\n" for i in range(1, 25)]
    head = "# header\n\n"
    text = head + first + "".join(middle) + second

    def twenty_six():
        at()
        p.click("#wd-links-editor > summary")
        p.wait_for_function("!document.querySelector('[name=watchdog_links_text]').disabled")
        p.fill("[name=watchdog_links_text]", text)
        with p.expect_navigation(): p.click("[name=_watchdog_save_links_text]")
        same("26 links are written with the editor", text)
        at(); check("25 of them are on the first page", rows(), 25)
        check("the 26th is not in its HTML", ">second</td>" in b.get("tproxy_manager?tab=watchdog&wl_size=25").text(), False)
        at("wl_page=2"); check("it is alone on the second page", rows(), 1)
        press("second", "_wd_delete"); same("deleting it on page 2 takes away its line and nothing else", text[:-len(second)])
        put(text); at("wl_page=2"); edit("second", NEW)
        same("editing it changes only its address", text[:-len(second)] + NEW + " # second\n")
        put(text); at(); edit("first", NEW)
        same("editing the first one leaves the second", head + NEW + " # first\n" + "".join(middle) + second)
        put(text); at(); press("first", "_wd_delete"); same("so does deleting the first one", head + "".join(middle) + second)

    def moving():
        put(text); at("wl_page=2"); press("second", "_wd_move_up")
        up = head + first + "".join(middle[:-1]) + second + middle[-1]
        same("up over the edge of the page: the comment goes along", up)
        check("the page follows it", (p.locator("[name=wl_page]").input_value(), row("second").count()), ("1", 1))
        press("second", "_wd_move_down"); same("and back", text)
        at(); press("Link 1", "_wd_move_up") if row("Link 1").count() == 1 else p.locator("#wd-links-pane tbody tr").nth(1).locator("[name=_wd_move_up]").click()
        p.wait_for_load_state("load")
        same("the header and the empty line stay on top", head + middle[0] + first + "".join(middle[1:]) + second)

    def three():
        one, two, three = (TWICE + f" # copy {n}\n" for n in ("one", "two", "three"))
        t3 = head + middle[0] + one + middle[1] + two + middle[2] + three + middle[3]
        put(t3); at("wl_q=copy%20two"); check("found by its comment", rows(), 1)
        press("copy two", "_wd_delete"); same("the second of three, found by a search, is deleted", head + middle[0] + one + "".join(middle[1:3]) + three + middle[3])
        put(t3); at("wl_sort=country"); press("copy three", "_wd_delete"); same("the third one, in another order", t3.replace(three, ""))
        put(t3); at("wl_state=unchecked"); edit("copy two", NEW + " # new note"); same("the second one is edited in a filtered list, with its comment", t3.replace(two, NEW + " # new note\n"))
        at("wl_sort="); press("copy three", "_wd_move_up"); same("the third one is moved", head + middle[0] + one + middle[1] + NEW + " # new note\n" + three + "".join(middle[2:4]))

    def bytewise():
        raw = (f"# header\r\n\r\n  {TWICE} # first  \r\n{link(1)}\r\n\t{link(2)}   # tabs\t\n\n{TWICE}#x\r\n# in between\n{TWICE} # second").encode()
        put(raw); at(); press("first", "_wd_delete"); same("CRLF, spaces, no final line end: deleted", raw.replace(f"  {TWICE} # first  \r\n".encode(), b""))
        put(raw); at(); edit("second", NEW); same("edited", raw[:-len(f"{TWICE} # second")] + f"{NEW} # second".encode())
        put(raw); at(); edit("first", NEW); same("edited between spaces", raw.replace(f"{TWICE} # first".encode(), f"{NEW} # first".encode()))
        put(raw); at(); p.fill("[name=wd_add_link]", NEW)
        with p.expect_navigation(): p.click("[name=_wd_add]")
        check("added at the end, everything before it as it was", now().startswith(raw) and now()[len(raw):].decode().strip(), NEW)

    def stale():
        other = head + "".join(middle) + second
        put(text); at("wl_page=2"); put(other); press("second", "_wd_delete")
        same("an old page does not delete", other); check("and says so", refused())
        put(text); at("wl_page=2"); put(other); press("second", "_wd_move_up"); same("nor move", other)
        put(text); at("wl_page=2"); put(other); press("second", "_wd_edit_start"); check("nor open the editor", (p.locator("[name=wd_edit_link]").count(), refused()), (0, True))
        put(text); at("wl_page=2"); press("second", "_wd_edit_start"); put(other)
        if p.locator("[name=wd_edit_link]").count(): save(NEW)
        same("nor save", other); check("the typed text is kept", kept(NEW))
        for what in ("_wd_delete", "_wd_move_up"):
            put(text); at("wl_page=2"); p.evaluate("document.querySelectorAll('[name=wl_rev]').forEach(e => e.remove())"); press("second", what)
            same(f"a request without the revision changes nothing ({what[4:]})", text)
        put(text); at(); press("first", "_wd_edit_start"); p.evaluate("document.querySelectorAll('[name=wl_rev], [name=wd_edit_rev]').forEach(e => e.remove())"); save(NEW)
        same("nor does a save without it", text)
        put(text); at(); edit("first", "not a link"); same("a wrong address is not saved", text)
        check("and stays in the field of its row", p.locator("[name=wd_edit_link]").count() == 1 and p.input_value("[name=wd_edit_link]"), "not a link")
        save(NEW); same("corrected, it is", text.replace(first, NEW + " # first\n"))

    def subscribed():
        plain = head + TWICE + "\n" + "".join(middle) + second
        put(text); put(subscriptions(link(40)), SUBS); at(); press("first", "_wd_edit_start")
        guest("lua /usr/bin/tproxy-manager-subscriptions.lua sync-links"); after = now(); save(NEW)
        check("the update of a subscription has brought a link", link(40).encode() in after)
        same("a save after it is refused", after); check("the typed text is kept", kept(NEW))
        put(plain); put(subscriptions(), SUBS); at(); press("Twice", "_wd_edit_start"); put(subscriptions(TWICE), SUBS); save(NEW)
        same("a line that has become a subscription's is not edited", plain)
        put(subscriptions(), SUBS); at(); put(subscriptions(TWICE), SUBS); press("Twice", "_wd_delete"); same("nor deleted", plain)
        at("wl_page=2"); press("second", "_wd_delete"); same("the copy of the user, with its comment, is", plain[:-len(second)])
        put(subscriptions(), SUBS)

    bound = lambda: sorted(l.split("\t")[1] for l in guest(f"cat {DPI}").decode().split("\n") if l.startswith("link\t"))
    bind = lambda: guest(f"cat > {DPI}", f"strategy\t1790000000\t{md5(TWICE)}\t{ARGS}\nlink\t{md5(TWICE)}\t{ARGS}\n".encode())

    def bindings():
        bind(); put(text); at(); check("a strategy is bound to the link", bound(), [md5(TWICE)])
        at("wl_page=2"); press("second", "_wd_delete"); check("one copy is deleted, the other keeps its strategy", bound(), [md5(TWICE)])
        at(); press("first", "_wd_delete"); check("the last one takes it along", bound(), [])
        bind(); put(text); at("wl_page=2"); edit("second", NEW); check("one copy is edited: both have it", bound(), sorted([md5(TWICE), md5(NEW)]))
        bind(); put(text[:-len(second)]); at(); edit("first", NEW); check("the only copy is edited: it moves", bound(), [md5(NEW)])
        # The file cannot be replaced while it is a mount point; the strategies can.
        bind(); put(text[:-len(second)]); at(); guest(f"mount --bind {FILE} {FILE}"); press("first", "_wd_delete")
        same("the file cannot be written: nothing is deleted", text[:-len(second)]); check("it is said, and the strategy stays", (refused(), bound()), (True, [md5(TWICE)]))
        at(); edit("first", NEW); same("nothing is edited", text[:-len(second)])
        check("the typed text and the strategy stay", (kept(NEW), bound()), (True, [md5(TWICE)]))
        guest(f"umount {FILE}"); save(NEW); same("written again: the same form saves it", text[:-len(second)].replace(first, NEW + " # first\n"))

    def sharing():
        put(text); at()
        opened = "document.getElementById('share_selection_mode').closest('details').open = true"
        p.evaluate(opened); p.select_option("#share_selection_mode", "selected")
        p.evaluate("document.querySelectorAll('.wd-share-checkbox').forEach(e => { if (e.checked) e.click() })")
        p.locator(".wd-share-checkbox").nth(3).check()
        p.locator(".wd-pager a").first.click(); p.wait_for_function("document.querySelector('[name=wl_page]').value === '2'")
        row("second").locator(".wd-share-checkbox").check()
        with p.expect_navigation(): p.click("[name=_share_save]")
        marked = lambda: sorted(h for h, on in (json.loads(guest(f"cat {SHARE}")).get("selected") or {}).items() if on)
        check("marks of two pages are saved", marked(), sorted([md5(TWICE), md5(link(3))]))
        same("the list is as it was", text)
        at("wl_page=2"); press("second", "_wd_delete"); check("one copy is deleted: the other is still shared", marked(), sorted([md5(TWICE), md5(link(3))]))

    guest("rm -rf /tmp/keep; mkdir /tmp/keep; cp -a " + " ".join(KEEP) + " /tmp/keep/ 2>/dev/null")
    guest(f"rm -f {DPI}"); put(subscriptions(), SUBS)
    try:
        for name, fn in (("26 LINKS, THE FIRST AND THE LAST ARE EQUAL", twenty_six), ("MOVING AN EQUAL LINK", moving), ("THREE EQUAL LINKS", three), ("BYTES", bytewise),
                         ("AN OLD PAGE", stale), ("SUBSCRIPTIONS", subscribed), ("WHAT IS TIED TO A LINK", bindings), ("SHARING OF EQUAL LINKS", sharing)):
            part(name, fn)
        check("no script errors with equal links", b.errors, [])
    finally:
        guest(f"rm -f {DPI}; cp -a /tmp/keep/. {DIR}; rm -rf /tmp/keep")
