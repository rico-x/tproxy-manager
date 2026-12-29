"""The paged link list of the Watchdog tab, as a user works with it. Needs a router seeded
with seed.lua and at least 120 links in the file. The equal links of links_copies.py have
their own small file, put in place for the time of that part; `links.py copies` runs it alone."""
import json
import re
import sys
from common import check, finish, run
from links_copies import copies


def file_lines(b):
    r = b.get("tproxy_manager_links?editor=1").json()
    return [l for l in r["text"].split("\n") if l and not l.startswith("#")]


def own(b):
    """Requests of this package; the theme has its own background polling."""
    return [r.url.split("?")[0].rsplit("/", 1)[1] for r in b.requests if "tproxy_manager" in r.url]


def rows(p):
    return p.locator("#wd-links-pane tbody tr").count()


def settle(p):
    p.wait_for_function("document.getElementById('wd-links-view').getAttribute('aria-busy') === null")


def hashes(p):
    return p.eval_on_selector_all(".wd-share-checkbox", "els => els.map(e => e.value)")


def page_no(p):
    return p.locator("[name=wl_page]").input_value()


def with_reload(p, action):
    with p.expect_navigation(wait_until="load"):
        action()


def share_marks(b, size=100):
    """hash -> marked, over every page, as the router has saved it."""
    out = {}
    n = 1
    while True:
        html = b.get(f"tproxy_manager_links?wl_size={size}&wl_page={n}&wl_sort=").text()
        for h, m in re.findall(r"value='([0-9a-f]+)' data-share-selected='(\d)'", html):
            out[h] = m == "1"
        if int(re.search(r'name="wl_page" value="(\d+)"', html).group(1)) < n or n > 20:
            return out
        n += 1


def with_scripts(b):
    p = b.page
    print("== PAGES ==")
    b.open("watchdog")
    lines = file_lines(b)
    first = hashes(p)
    check("50 rows on the first screen", rows(p), 50)
    check("the text of the links file is not on the page", p.locator("[name=watchdog_links_text]").input_value(), "")
    p.fill("[name=wd_add_link]", "draft in another field")
    b.requests.clear()
    p.click(".wd-pager a[title='Page 2'], .wd-pager a[title='Страница 2']")
    settle(p)
    check("page 2 is shown", page_no(p), "2")
    check("with one request, for the list only", own(b), ["tproxy_manager_links"])
    check("a field outside the list keeps its text", p.input_value("[name=wd_add_link]"), "draft in another field")
    check("page 2 has other links", bool(set(hashes(p)) & set(first)), False)
    p.fill("[name=wd_add_link]", "")

    print("== THE ACTIVE LINK ==")
    p.fill("#wd-q", "Stand proxy"); p.wait_for_timeout(500); settle(p)
    active = p.locator("[name=_wd_apply]").first.get_attribute("value")
    with_reload(p, lambda: p.locator("[name=_wd_apply]").first.click())
    for _ in range(40):
        b.open("watchdog")
        if p.locator(".wd-jump").count(): break
        p.wait_for_timeout(500)
    check("an applied link is offered from page 1, where it is not shown",
          p.locator(".wd-jump").count() and p.locator("tr.wd-active-row").count(), 0)

    print("== ORDER, FILTER, SEARCH ==")
    p.select_option("#wd-size", "25"); settle(p)
    check("25 rows", rows(p), 25)
    p.select_option("#wd-sort", "country"); settle(p)
    check("sorted by country the arrows are off", p.locator("[name=_wd_move_up]:not([disabled])").count(), 0)
    b.open("watchdog")
    check("order and size are remembered", p.input_value("#wd-sort") + p.input_value("#wd-size"), "country25")
    p.select_option("#wd-sort", ""); settle(p)
    p.select_option("#wd-size", "50"); settle(p)
    p.fill("#wd-q", "no such link"); p.wait_for_timeout(500); settle(p)
    check("a search without results says so", rows(p), 1)
    p.fill("#wd-q", ""); p.wait_for_timeout(500); settle(p)
    check("an empty search shows all again", rows(p), 50)
    p.route("**/tproxy_manager_links*", lambda r: r.abort())
    p.click(".wd-pager a[title='Page 2'], .wd-pager a[title='Страница 2']"); settle(p)
    check("without a connection the old rows stay", rows(p) == 50 and page_no(p) == "1")
    check("and the failure is named", p.inner_text("#wd-links-note") != "")
    p.unroute("**/tproxy_manager_links*")
    p.click(".wd-jump"); settle(p)
    check("the active link is on the shown page", p.locator("tr.wd-active-row[data-focus]").count(), 1)
    check("it is the applied one", p.locator(f"tr.wd-active-row [name=_wd_apply][value='{active}']").count(), 1)
    check("and in sight", p.evaluate("""() => { const r = document.querySelector('tr[data-focus]').getBoundingClientRect(),
      q = document.getElementById('wd-links-pane').getBoundingClientRect(); return r.top >= q.top - 1 && r.bottom <= q.bottom + 1 }"""))

    print("== MOVE ACROSS THE EDGE OF A PAGE ==")
    b.open("watchdog")
    last = hashes(p)[49]
    with_reload(p, lambda: p.locator(f"[name=_wd_move_down][value^='{last}']").click())
    check("the page follows the moved link", page_no(p), "2")
    check("the link is the first there", hashes(p)[0], last)
    now = file_lines(b)
    check("two neighbours are swapped in the file, nothing else", now, lines[:49] + [lines[50], lines[49]] + lines[51:])
    with_reload(p, lambda: p.locator(f"[name=_wd_move_up][value^='{last}']").click())
    check("and back to page 1", page_no(p) + " " + hashes(p)[49], "1 " + last)
    check("the file is as before", file_lines(b), lines)
    p.evaluate("document.querySelector('[name=wl_rev]').value = '1.1.1.1'")
    with_reload(p, lambda: p.locator(f"[name=_wd_move_down][value^='{last}']").click())
    check("a list changed meanwhile is not reordered", file_lines(b), lines)

    print("== ACTIONS KEEP THE PLACE ==")
    b.open("watchdog", "wl_page=3")
    at = page_no(p)
    victim = p.locator("[name=_wd_edit_start]").nth(3).get_attribute("value")
    with_reload(p, lambda: p.locator(f"[name=_wd_edit_start][value='{victim}']").click())
    check("editing opens on the same page", page_no(p) + str(p.locator("[name=wd_edit_link]").count()), at + "1")
    with_reload(p, lambda: p.click("[name=_wd_edit_cancel]"))
    check("cancel returns to the page", page_no(p), at)
    excl = p.locator("[name=_wd_exclude]")
    if excl.count():
        h = excl.first.get_attribute("value")
        with_reload(p, lambda: excl.first.click())
        check("exclusion returns to the page", page_no(p), at)
        b.open("watchdog", "wl_state=excluded&wl_size=100")
        check("the link is among the excluded", p.locator(f"[name=_wd_include][value='{h}']").count(), 1)
        with_reload(p, lambda: p.locator(f"[name=_wd_include][value='{h}']").click())
        check("inclusion keeps the filter", p.input_value("#wd-state"), "excluded")
        check("the link is not excluded any more", p.locator(f"[name=_wd_include][value='{h}']").count(), 0)

    print("== SHARING ==")
    b.open("watchdog")
    p.evaluate("document.getElementById('share_selection_mode').closest('details').open = true")
    p.select_option("#share_selection_mode", "selected")
    p.evaluate("document.querySelectorAll('.wd-share-checkbox').forEach(e => { if (e.checked) e.click() })")
    one = p.locator(".wd-share-checkbox:not([disabled])").nth(2); h1 = one.get_attribute("value"); one.check()
    p.click(".wd-pager a[title='Page 2'], .wd-pager a[title='Страница 2']"); settle(p)
    two = p.locator(".wd-share-checkbox:not([disabled])").nth(1); h2 = two.get_attribute("value"); two.check()
    p.click(".wd-pager a[title='Page 3'], .wd-pager a[title='Страница 3']"); settle(p)
    with_reload(p, lambda: p.click("[name=_share_save]"))
    marks = share_marks(b)
    check("marks made on pages 1 and 2 are saved from page 3", sorted(h for h, m in marks.items() if m), sorted([h1, h2]))
    b.open("watchdog", "wl_page=2")
    p.evaluate("document.getElementById('share_selection_mode').closest('details').open = true")
    check("the mark is shown", p.locator(f".wd-share-checkbox[value='{h2}']").first.is_checked())
    p.locator(f".wd-share-checkbox[value='{h2}']").first.uncheck()
    with_reload(p, lambda: p.click("[name=_share_save]"))
    check("saving on page 2 leaves page 1 alone", [h for h, m in share_marks(b).items() if m], [h1])
    p.evaluate("document.getElementById('share_selection_mode').closest('details').open = true")
    p.select_option("#share_selection_mode", "all")
    with_reload(p, lambda: p.click("[name=_share_save]"))
    p.evaluate("document.getElementById('share_selection_mode').closest('details').open = true")
    check("sharing everything marks everything", p.locator(".wd-share-checkbox:not(:checked):not([data-share-blocked='1'])").count(), 0)

    print("== EDITOR OF THE LINKS FILE ==")
    # An exclusion rewrites the part of the file made from subscriptions.
    lines = file_lines(b)
    b.open("watchdog")
    b.requests.clear()
    p.click("#wd-links-editor > summary")
    p.wait_for_function("!document.querySelector('[name=watchdog_links_text]').disabled")
    check("the text is loaded on opening", p.input_value("[name=watchdog_links_text]").count("://"), len(lines))
    check("by one request", own(b), ["tproxy_manager_links"])
    text = p.input_value("[name=watchdog_links_text]")
    p.fill("[name=watchdog_links_text]", text + "trojan://new@new.example:443#From the editor\n")
    with_reload(p, lambda: p.click("[name=_watchdog_save_links_text]"))
    check("the text is saved", file_lines(b), lines + ["trojan://new@new.example:443#From the editor"])
    p.click("#wd-links-editor > summary")
    p.wait_for_function("!document.querySelector('[name=watchdog_links_text]').disabled")
    # Another window changes the list meanwhile.
    other = b.context.new_page()
    other.goto(p.url.split("#")[0]); other.fill("[name=wd_add_link]", "trojan://two@two.example:443#Second window")
    with other.expect_navigation(): other.click("[name=_wd_add]")
    other.close()
    p.fill("[name=watchdog_links_text]", "trojan://mine@mine.example:443#My draft\n")
    p.once("dialog", lambda d: None)
    with_reload(p, lambda: p.click("[name=_watchdog_save_links_text]"))
    check("a changed file is not overwritten", len(file_lines(b)), len(lines) + 2)
    check("the draft is kept", "My draft" in p.input_value("[name=watchdog_links_text]"))
    p.fill("[name=watchdog_links_text]", text)
    with_reload(p, lambda: p.click("[name=_watchdog_save_links_text]"))
    check("the next save replaces the file", file_lines(b), lines)
    r = b.context.request.post(p.url.split("?")[0] + "?tab=watchdog", form={
        "token": p.locator("[name=token]").first.input_value(), "cbi.submit": "1", "_watchdog_save_links_text": "1",
        "watchdog_links_file": "/etc/tproxy-manager/watchdog.links"})
    check("a request without the text does not empty the list", file_lines(b), lines)

    print("== CHECK AND DPI WINDOW ON ANOTHER PAGE ==")
    b.open("watchdog", "wl_q=Stand%20proxy")
    row = "tr:has([name=_wd_test][value='" + active + "'])"
    was = p.locator(row).inner_text()
    p.click(row + " [name=_wd_test]")
    p.wait_for_function("([s, t]) => { const r = document.querySelector(s); return r && r.innerText !== t && /OK/.test(r.innerText) && !document.querySelector('#wd-links-view[aria-busy]') }",
                        arg=[row, was], timeout=60000)
    check("the checked link gets its new result", "OK" in p.locator(row).inner_text())
    check("the search is kept", p.input_value("#wd-q"), "Stand proxy")
    def dpi(on):
        b.open("watchdog")
        box = p.locator("[name=watchdog_dpi_enabled]")
        p.evaluate("for (let d = document.querySelector('[name=watchdog_dpi_enabled]').closest('details'); d; d = d.parentElement.closest('details')) d.open = true")
        box.set_checked(on)
        with_reload(p, lambda: p.click("[name=_watchdog_save_settings]"))
        b.open("watchdog")
        return p.locator("[name=watchdog_dpi_enabled]").is_checked()
    before = p.locator("[name=watchdog_dpi_enabled]").is_checked()
    check("DPI bypass is switched on", dpi(True), True)
    p.click(".wd-pager a[title='Page 2'], .wd-pager a[title='Страница 2']"); settle(p)
    button = p.locator("[data-dpi]").first
    name = button.get_attribute("data-name")
    button.click(); p.wait_for_selector("#wd-dpi[open]")
    p.wait_for_function("n => document.querySelector('#wd-dpi').innerText.includes(n)", arg=name)
    check("a row loaded later opens the DPI window of its own link", page_no(p), "2")
    p.keyboard.press("Escape")
    check("and off again", dpi(before), before)

    print("== LOG ==")
    b.open("tproxy")
    check("no log is read before it is opened", [r.url for r in b.requests if "syslog" in r.url], [])
    typed = p.locator("[name=tpx_nft_table]")
    p.evaluate("document.querySelector('[name=tpx_nft_table]').value = 'typed_value'")
    b.requests.clear()
    p.click("#tpm-syslog > summary")
    p.wait_for_function("document.querySelector('#tpm-syslog pre').textContent.length > 0")
    check("opening it makes one request", len([r for r in b.requests if "syslog" in r.url]), 1)
    check("typed settings stay", typed.input_value(), "typed_value")
    check("no script errors", b.errors, [])


def without_scripts(b):
    p = b.page
    print("== WITHOUT SCRIPTS ==")
    b.open("watchdog")
    n = len(file_lines(b))
    p.click(".wd-pager a >> nth=0")
    check("the pager is made of plain links", page_no(p), "2")
    b.open("watchdog", "wl_editor=1")
    check("the editor can be opened by a link", p.input_value("[name=watchdog_links_text]").count("://"), n)
    b.open("tproxy", "syslog=1")
    check("and the log", p.locator("#tpm-syslog pre").count(), 1)


if sys.argv[1:] != ["copies"]:
    run(with_scripts)
    run(without_scripts, java_script_enabled=False)
run(copies)
finish()
