"""Trial apply of the TPROXY settings in a browser: buttons, banner, countdown, conflicts, no scripts."""
import re
import time

from playwright.sync_api import Error

from common import HOST, PAGE, Browser, check, finish, guest, run

TABLE = 'input[name="tpx_nft_table"]'
OLD, NEW = "tp_mgr", "tp_try"
BANNER = "#tpm-trial"


def table(b):
    """nft table in the saved settings, as a fresh page shows it."""
    html = b.get("tproxy_manager?tab=tproxy").text()
    return re.search(r'name="tpx_nft_table" value="([^"]*)"', html).group(1)


def state(b):
    return b.get("tproxy_manager_trial").json()


def wait(b, stage, seconds=30):
    till = time.time() + seconds
    while time.time() < till:
        if state(b)["stage"] == stage:
            return stage
        time.sleep(0.3)
    return state(b)["stage"]


def edit(p, value):
    p.locator("#adv-wrap summary").click()
    p.fill(TABLE, value)


def prepare(b, value=NEW):
    p = b.open("tproxy")
    edit(p, value)
    p.click('button[name="_trial_prepare"]')
    try:
        p.wait_for_selector(f"{BANNER} button[value^='start:']")
    except Error:
        print("  the page says instead: " + " | ".join(p.locator(f".msg, {BANNER}").all_inner_texts()) + f" {state(b)}")
        raise
    return p


def start(b, value=NEW):
    p = prepare(b, value)
    p.click(f"{BANNER} button[value^='start:']")
    p.wait_for_selector(f"{BANNER} button[value^='confirm:']")
    return p


def main(b):
    s = state(b)
    if s["stage"] != "idle":
        raise SystemExit(f"a trial is left on the guest: {s['stage']}")

    print("\n== save without applying ==")
    p = b.open("tproxy")
    check("no buttons of a trial without one", p.locator("button[name=_trial]").count(), 0)
    edit(p, "tp_saved")
    with p.expect_navigation():
        p.click('button[name="_save_tproxy_main"]')
    check("saved", table(b), "tp_saved")
    check("the page says it is not applied", p.locator(".msg.trial").count(), 1)
    edit(p, OLD)
    with p.expect_navigation():
        p.click('button[name="_save_tproxy_main"]')
    check("back again, the note is gone", (table(b), p.locator(".msg.trial").count()), (OLD, 0))

    print("\n== discard and prepare ==")
    edit(p, "tp_typed")
    with p.expect_navigation():
        p.click('button[name="_cancel_tproxy_main"]')
    check("discarded edits are gone", p.input_value(TABLE), OLD)
    p = prepare(b)
    check("nothing is written before the start", table(b), OLD)
    check("the change is listed", f"{OLD}" in p.inner_text(BANNER) and NEW in p.inner_text(BANNER))
    check("the form keeps the edit", p.input_value(TABLE), NEW)
    p.click(f"{BANNER} button[value^='cancel:']")
    p.wait_for_function("!document.querySelector('#tpm-trial button[name=_trial]')")
    check("cancelled", (state(b)["stage"], table(b), p.input_value(TABLE)), ("idle", OLD, NEW))
    b.page.click('button[name="_trial_prepare"]')
    p.wait_for_selector(f"{BANNER} button[value^='start:']")
    check("and can be prepared again from the same page", state(b)["stage"], "prepared")

    print("\n== confirm ==")
    p.click(f"{BANNER} button[value^='start:']")
    p.wait_for_selector(f"{BANNER} button[value^='confirm:']")
    left = int(p.inner_text(f"{BANNER} [data-left]"))
    check("the countdown starts at 90 or a little less", 80 <= left <= 90)
    p.wait_for_timeout(2500)
    check("and goes down", int(p.inner_text(f"{BANNER} [data-left]")) < left)
    other = b.context.new_page()
    for tab in ("watchdog", "journal", "updates"):
        other.goto(f"{PAGE}?tab={tab}")
        check(f"the banner is on {tab}", other.locator(f"{BANNER} button[value^='confirm:']").count(), 1)
    other.goto(f"{PAGE}?tab=tproxy")
    other.click('button[name="_tproxy_restart"]')
    other.wait_for_selector(".msg.err")
    check("restart is refused meanwhile", other.locator(".msg.err").count(), 1)
    other.goto(f"{PAGE}?tab=tproxy")
    other.locator("#adv-wrap summary").click()
    other.press(TABLE, "Enter")
    other.wait_for_load_state("load")
    check("Enter in a field does not confirm", state(b)["stage"], "pending")
    other.close()
    p.click(f"{BANNER} button[value^='confirm:']")
    p.wait_for_selector(f"{BANNER} .msg.info")
    check("confirmed", (wait(b, "idle"), table(b)), ("idle", NEW))

    print("\n== rollback ==")
    p = start(b, OLD)
    check("on trial", table(b), OLD)
    p.click(f"{BANNER} button[value^='rollback:']")
    p.wait_for_selector(f"{BANNER} .msg.info")
    check("undone", (wait(b, "idle"), table(b)), ("idle", NEW))
    b.open("tproxy")
    check("the page tells why", p.locator(f"{BANNER} .msg.info").count(), 1)
    p = start(b, OLD)
    p.click(f"{BANNER} button[value^='confirm:']")
    check("back to the first settings", (wait(b, "idle"), table(b)), ("idle", OLD))

    print("\n== a mistake keeps the edits ==")
    p = b.open("tproxy")
    edit(p, "tp_kept")
    p.fill('textarea[name="uniedit_text"]', "not a port")
    p.click('button[name="_trial_prepare"]')
    p.wait_for_selector(".msg.err")
    check("the file and the line are named", bool(re.search(r"/etc/tproxy-manager/\S+:1", p.inner_text(".msg.err"))))
    check("the fields stay", (p.input_value(TABLE), p.input_value('textarea[name="uniedit_text"]')), ("tp_kept", "not a port"))
    check("nothing is written", (table(b), state(b)["stage"]), (OLD, "idle"))
    first = b.open("tproxy")
    second = b.context.new_page()
    second.goto(f"{PAGE}?tab=tproxy")
    text = first.input_value('textarea[name="uniedit_text"]')
    second.fill('textarea[name="uniedit_text"]', text + "# second window\n")
    second.click('button[name="_uniedit_save"]')
    second.wait_for_selector(".msg.info")
    edit(first, "tp_stale")
    first.click('button[name="_save_tproxy_main"]')
    first.wait_for_selector(".msg.err")
    check("an older page does not overwrite", table(b), OLD)
    second.goto(f"{PAGE}?tab=tproxy")
    second.fill('textarea[name="uniedit_text"]', text)
    second.click('button[name="_uniedit_save"]')
    second.wait_for_selector(".msg.info")
    second.close()

    print("\n== the engine does not take the traffic ==")
    before = guest("nft -s list ruleset; ip rule; ip -6 rule")
    p = b.open("tproxy")
    p.check('input[name="tpx_split"]')
    p.fill('input[name="tpx_port_tcp"]', "61219")
    p.fill('input[name="tpx_port_udp"]', "61991")
    p.click('button[name="_trial_prepare"]')
    p.wait_for_selector(f".msg.err, {BANNER} button[value^='start:']")
    text = p.inner_text(".msg.err") if p.locator(".msg.err").count() else "accepted: " + p.inner_text(BANNER)
    check("no UDP listener: the protocol, the port and the family are named", not text.startswith("accepted") and "UDP" in text and "61991" in text and "IPv4" in text and "TCP" not in text or text)
    check("there is nothing to start or to confirm", p.locator(f"{BANNER} button[name=_trial]").count(), 0)
    check("the rules are the same, the field keeps its value", (guest("nft -s list ruleset; ip rule; ip -6 rule") == before, p.input_value('input[name="tpx_port_udp"]')), (True, "61991"))
    if p.locator(f"{BANNER} button[value^='start:']").count():
        p.click(f"{BANNER} button[value^='start:']")
        p.wait_for_selector(f"{BANNER} button[value^='confirm:']")
        p.click(f"{BANNER} button[value^='confirm:']")
        check("such settings cannot be kept", (wait(b, "idle"), guest("uci -q get tproxy-manager.main.tproxy_port_udp").strip()) != ("idle", b"61991"))
        return
    service = guest("for s in xray tproxy-manager-mihomo tproxy-manager-sing-box; do ubus call service list \"{\\\"name\\\":\\\"$s\\\"}\" | grep -q '\"running\": true' && echo $s; done").decode().split()[0]
    p = start(b)
    guest(f"/etc/init.d/{service} stop")
    p.wait_for_selector(f"{BANNER} .msg.err", timeout=20000)
    check("the engine has stopped: undone, nothing to confirm", (wait(b, "idle"), table(b), p.locator(f"{BANNER} button[value^='confirm:']").count()), ("idle", OLD, 0))
    check("the page tells why", bool(re.search("engine|ядро", p.inner_text(f"{BANNER} .msg.err"))) or p.inner_text(f"{BANNER} .msg.err"))
    p = prepare(b)
    p.click(f"{BANNER} button[value^='start:']")
    p.wait_for_selector(f"{BANNER} button[value^='confirm:']")
    check("an engine that was off before is only mentioned", bool(re.search("not checked|не проверен", p.inner_text(BANNER))) or p.inner_text(BANNER))
    p.click(f"{BANNER} button[value^='rollback:']")
    wait(b, "idle")
    guest(f"/etc/init.d/{service} start; sleep 3")

    print("\n== requests ==")
    html = b.get("tproxy_manager?tab=tproxy").text()
    token = re.search(r'name="token" value="(\w+)"', html).group(1)
    post = b.context.request.post
    url = HOST + "/cgi-bin/luci/admin/network/tproxy_manager_trial"
    check("no token: refused", post(url, form={"_trial": "confirm:00", "ajax": "1"}).status, 403)
    check("another id: refused", "error" in post(url, form={"_trial": "confirm:00", "ajax": "1", "token": token}).json())
    check("the answer is not cached", b.get("tproxy_manager_trial").headers.get("cache-control"), "no-store")
    r = post(PAGE + "?tab=tproxy", form={"tab": "tproxy", "token": token, "_save_tproxy_main": "1", "_tproxy_restart": "1", "tpx_nft_table": "tp_two"}).text()
    check("two actions in one request: neither", ('class=\'msg err\'' in r, table(b)), (True, OLD))
    post(PAGE + "?tab=tproxy", form={"tab": "tproxy", "_save_tproxy_main": "1", "tpx_nft_table": "tp_forged", "tpx_port": "61219"})
    check("a save without the token: refused", table(b), OLD)
    check("no script errors", b.errors, [])


def plain(b):
    print("\n== without scripts ==")
    p = b.open("tproxy")
    p.locator("#adv-wrap summary").click()
    p.fill(TABLE, NEW)
    p.click('button[name="_trial_prepare"]')
    p.wait_for_selector(f"{BANNER} button[value^='start:']")
    p.click(f"{BANNER} button[value^='start:']")
    p.wait_for_selector(f"{BANNER} button[value^='confirm:']", timeout=20000)
    check("on trial", table(b), NEW)
    p.click(f"{BANNER} button[value^='rollback:']")
    check("undone", (wait(b, "idle"), table(b)), ("idle", OLD))


if __name__ == "__main__":
    run(main)
    run(plain, java_script_enabled=False)
    finish()
