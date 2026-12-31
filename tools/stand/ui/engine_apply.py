"""The "Apply config" button on the page of the active engine: its place, the hint, unsaved text, the messages."""
import os

from common import Browser, check, finish, guest, run

ENGINE = guest("uci get tproxy-manager.main.proxy_engine").decode().strip()
SERVICE = {"xray": "xray", "mihomo": "tproxy-manager-mihomo", "singbox": "tproxy-manager-sing-box"}[ENGINE]
AREA = {"xray": "json_text", "mihomo": "mihomo_text", "singbox": "singbox_text"}[ENGINE]
BUTTON, SHOTS = "button[name=_engine_apply]", os.environ.get("SHOTS", "")
DONE = {"ru": "Конфиг применён", "en": "The config is applied"}


def shot(p, name):
    if SHOTS: p.screenshot(path=f"{SHOTS}/{ENGINE}-{name}.png")


def main(b):
    p = b.page
    for lang, label, stop in (("en", "Apply config", "Stop"), ("ru", "Применить конфиг", "Остановить")):
        guest(f"uci set luci.main.lang={lang}; uci commit luci")
        b.open(ENGINE); button = p.locator(BUTTON)
        check(f"{lang}: one button", (button.count(), button.inner_text()), (1, label))
        near, own = p.locator(f"input[value='{stop}']").first.bounding_box(), button.bounding_box()
        check("  in one line with the others", abs(near["y"] - own["y"]) < 8, True)
        check("  of the same height", abs(near["height"] - own["height"]) < 3, True)
        check("  says what happens to connections", len(button.get_attribute("title")) > 40)
        shot(p, lang)
        with p.expect_navigation(wait_until="load"): button.click()
        check("  a message after it", p.locator(".msg.info").first.inner_text().startswith(DONE[lang]))
        check("  no error", p.locator(".msg.err").count(), 0); shot(p, lang + "-done")
    b.open(ENGINE); before = guest("logread | grep -c 'applying the config of'")
    text = p.locator(f"textarea[name={AREA}]"); text.press_sequentially(" ")
    p.evaluate("window.confirm = m => { window.asked = m; return false }"); p.locator(BUTTON).click(); p.wait_for_timeout(1500)
    asked = p.evaluate("window.asked || ''")
    check("unsaved text: a question first", "несохран" in asked.lower(), True)
    check("  and nothing on a no", guest("logread | grep -c 'applying the config of'"), before)
    for tab in {"xray", "mihomo", "singbox"} - {ENGINE}:
        b.open(tab); check(f"no button for {tab}, which does not run", p.locator(BUTTON).count(), 0)
    b.open("tproxy"); check("nor for TPROXY", p.locator(BUTTON).count(), 0)
    p.set_viewport_size({"width": 390, "height": 844}); b.open(ENGINE); shot(p, "phone")
    check("a phone: the page is not wider than the screen", p.evaluate("document.documentElement.scrollWidth <= innerWidth + 1"))
    guest(f"/etc/init.d/{SERVICE} stop; sleep 4"); b.open(ENGINE)
    check("a stopped engine: no button", p.locator(BUTTON).count(), 0)
    check("no errors of scripts", b.errors, [])


run(main)
finish()
