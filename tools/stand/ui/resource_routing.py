"""The page "Resource routing" with a real browser and the traffic of its LAN client. The
guest has the settings of resource-routing.py applied. TONGUE=ru reads the page in Russian: the
words are compared with the translation in /po. Writes screenshots to /out."""
import http.client, json, os, re, subprocess, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import HOST, PAGE, check, finish, guest, run

LIB = "/usr/libexec/tproxy-manager/"
TONGUE = os.environ.get("TONGUE", "en")
TAG = os.environ.get("TAG", "rr") + "-" + TONGUE
WORDS = dict(re.findall(r'^msgid "(.+)"\nmsgstr "(.+)"$', open("/po/ru.po", encoding="utf-8").read(), re.M)) if TONGUE == "ru" else {}


def T(text):
    """The text of the page in the language of the run. Without a translation the check fails."""
    return WORDS[text.replace('"', '\\"')].replace('\\"', '"') if TONGUE == "ru" else text


def way(name, addr):
    q = [dict(id="q", name=name, addr=addr, wait=4)]
    p = subprocess.run(["python3", "-I", "/stand/resource_client.py"], input=json.dumps(q), capture_output=True, text=True)
    r = json.loads(p.stdout)
    return r["way"] if r["ok"] else "refused"


def saved():
    return json.loads(guest("cat /etc/tproxy-manager/resources.json") or b"{}")


def answer(page, act="check"):
    page.evaluate("document.querySelector('#rr-answer').textContent = ''")
    page.click(f"[data-act={act}]"); page.wait_for_selector("#rr-answer li")
    return page.locator("#rr-answer").inner_text()


def conflicts(b, page):
    """A rule that cannot be: said on the page in its language, and the router has nothing of it."""
    before, ways = guest("cat /etc/config/tproxy-manager /etc/tproxy-manager/resources.json /etc/xray/* | md5sum; nft -s list ruleset | md5sum; pidof xray dnsmasq"), (way("y.example", "203.0.113.71"), way("secret.example", "203.0.113.60"))
    page.click("[data-add=lists]"); form = page.locator(".form").first
    form.locator("input[type=text]").first.fill("By DNS"); form.locator("textarea").fill("y.example")
    form.get_by_label(T("Dedicated networks")).fill("203.0.113.70/31"); hint = form.inner_text()
    check("the help says what decides and what is needed", T("For decisions before TPROXY, only within the dedicated networks and only while the answer is valid. When a rule above goes by names or the config of Xray blocks something, the engine decides by the name instead. A client with a DNS of its own goes the usual way through the engine. Needs the package ucode-mod-socket.") in hint)
    form.locator("input[type=checkbox]").first.check(); form.locator("[data-ok]").click(); page.wait_for_function("!document.querySelector('[data-ok]')")
    page.click("[data-add=policies]"); form = page.locator(".form").first
    form.locator("input[type=text]").first.fill("Early"); form.locator("select").first.select_option(label="By DNS"); form.locator("input[value=direct]").check()
    form.get_by_label(T("Decide before TPROXY, by address")).check(); page.screenshot(path=f"/out/{TAG}-early.png", full_page=True)
    form.locator("[data-ok]").click()
    said = answer(page)
    check("a name that Xray blocks: refused with the reason", T("the config of Xray blocks %s").replace("%s", "full:y.example") in said, True) or print(said)
    page.screenshot(path=f"/out/{TAG}-refused.png", full_page=True)
    said = answer(page, "prepare")
    check("no trial can be prepared of it", (T("the config of Xray blocks %s").replace("%s", "full:y.example") in said, page.locator("#tpm-trial[data-stage=prepared]").count()), (True, 0))
    row = page.locator("table[data-kind=lists] tbody tr").last; row.locator("button").first.click()
    page.locator(".form").first.locator("textarea").fill("shared-a.example"); page.locator(".form").first.locator("[data-ok]").click(); page.wait_for_function("!document.querySelector('[data-ok]')")
    said = answer(page); note = T("its addresses from the DNS are not used before TPROXY: the rule %s goes by names and comes first, the engine decides by the name of each connection")
    check("a protected name comes first: the page says that the engine decides", all(x in said for x in note.split("%s")), True) or print(said)
    page.screenshot(path=f"/out/{TAG}-engine.png", full_page=True)
    check("nothing of that has changed the router", (guest("cat /etc/config/tproxy-manager /etc/tproxy-manager/resources.json /etc/xray/* | md5sum; nft -s list ruleset | md5sum; pidof xray dnsmasq"), (way("y.example", "203.0.113.71"), way("secret.example", "203.0.113.60"))), (before, ways))
    for kind in ("policies", "lists"):
        n = page.locator(f"table[data-kind={kind}] tbody tr").count()
        page.locator(f"table[data-kind={kind}] tbody tr").last.locator("button.cbi-button-remove").click(); page.wait_for_function(f"document.querySelectorAll('table[data-kind={kind}] tbody tr').length === {n - 1}")


def main(b):
    guest("uci set luci.languages.ru='Русский'; uci set luci.main.lang=%s; uci commit luci" % TONGUE)
    page = b.open("resources")
    page.wait_for_selector("#rr table")
    b.requests.clear()
    check("the page works without errors", b.errors, [])
    check("the state is shown", page.locator("[data-state]").get_attribute("data-state"), "on")
    check("five rules", page.locator("table[data-kind=policies] tbody tr").count(), 5)
    page.screenshot(path=f"/out/{TAG}-page.png", full_page=True)

    # a list with every kind of line
    page.click("[data-add=lists]")
    form = page.locator(".form").first
    form.locator("input[type=text]").first.fill("From the browser <b>")
    form.locator("textarea").fill("X.example\nx.example\nhttps://bad.example/path\n10.0.0.1/8\ndomain:пример.example\n")
    form.locator("[data-read]").click()
    page.wait_for_selector("[data-result]")
    text = form.inner_text()
    check("the import counts the lines", "2" in page.locator("[data-result]").inner_text() and text.count("example") > 2)
    check("wrong lines have numbers", [n in text for n in ("3: https://bad.example/path", "4: 10.0.0.1/8")], [True, True])
    form.locator("[data-ok]").click()
    check("wrong lines are not dropped silently", page.locator(".form").count() >= 2)
    page.locator(".form").first.locator("input[type=checkbox]").first.check()
    form.locator("[data-ok]").click()
    check("the list is there, its name is only text", page.locator("table[data-kind=lists] tbody tr").last.locator("td").first.inner_text(), "From the browser <b>")
    check("a name in other letters is kept in its wire form", "xn--" in page.locator("table[data-kind=lists] tbody tr").last.inner_text())

    # a device, and a rule for both
    page.click("[data-add=devices]"); form = page.locator(".form").first
    form.locator("input[type=text]").first.fill("This client"); form.locator("textarea").nth(1).fill("192.168.1.100"); form.locator("[data-ok]").click()
    page.click("[data-add=policies]")
    form = page.locator(".form").first
    form.locator("input[type=text]").first.fill("X directly")
    form.locator("select").first.select_option(label="From the browser <b>"); form.locator("select").nth(1).select_option(label="This client")
    # What a check is about, for the protocols of the rule.
    form.locator("input[value=zapret_proxy]").check(); form.locator("details summary").first.click()
    proto = form.locator("select", has=page.locator("option[value=udp]")); about = form.locator("[data-check]")
    regular = lambda: page.evaluate("[...document.querySelectorAll('.form details input[type=checkbox]')].filter(function(x){ return x.offsetParent; }).length")
    check("a check says that it is about TCP only", (about.inner_text(), regular()), (T("The check asks over TCP and says nothing about UDP (QUIC): only new TCP connections move to the reserve and back by it. UDP uses the reserve when the handler stops or when you choose it."), 2))
    proto.select_option("udp"); page.screenshot(path=f"/out/{TAG}-udp.png", full_page=True)
    check("a rule for UDP has no regular checks, and why", (about.inner_text(), regular()), (T("This rule is for UDP only and a check over TCP says nothing about it: there are no regular checks here. The rule still uses its reserve when the handler stops or when you choose it."), 0))
    proto.select_option("any"); check("both protocols: the checks are back", regular(), 2)
    form.locator("input[value=direct]").check()
    form.locator("[data-ok]").click()
    check("six rules on the page", page.locator("table[data-kind=policies] tbody tr").count(), 6)
    check("and the router has nothing of it", len(saved()["policies"]), 5)
    check("nothing was sent to a resource", [r.url for r in b.requests if HOST not in r.url], [])
    page.reload(); page.wait_for_selector("#rr table")
    check("a reload keeps what was not applied", page.locator("table[data-kind=policies] tbody tr").count(), 6)

    page.fill("#rr-why input >> nth=0", "192.168.1.100"); page.fill("#rr-why input >> nth=1", "203.0.113.70"); page.fill("#rr-why input >> nth=2", "x.example")
    page.click("[data-ask]"); page.wait_for_function("document.querySelector('[data-why]').textContent")
    why = page.locator("[data-why]").inner_text()
    check("why this way: the rule is named", "X directly" in why and "x.example" in why)
    print("    " + why.replace("\n", "\n    "))

    page.fill("#rr-why input >> nth=0", "192.168.1.101"); page.evaluate("document.querySelector('[data-why]').textContent = ''"); page.click("[data-ask]"); page.wait_for_function("document.querySelector('[data-why]').textContent")
    check("another device has nothing of the rule", "X directly" in page.locator("[data-why]").inner_text(), False)
    check("the page speaks the language", T("Way") + ":" in why and T("Decided") + ":" in why)
    conflicts(b, page)

    page.click("[data-act=check]"); page.wait_for_selector("#rr-answer li")
    check("the check shows what changes", "X directly" in page.locator("#rr-answer").inner_text())
    page.screenshot(path=f"/out/{TAG}-check.png", full_page=True)
    before = way("x.example", "203.0.113.70")
    page.click("[data-act=prepare]"); page.wait_for_selector("#tpm-trial[data-stage=prepared] button[value^='start:']")
    check("the banner names the change", "X directly" in page.locator("#tpm-trial").inner_text())
    page.screenshot(path=f"/out/{TAG}-prepared.png")
    page.click("button[value^='start:']"); page.wait_for_selector("button[value^='confirm:']", timeout=60000)
    check("on trial the traffic goes the new way", (before, way("x.example", "203.0.113.70")), ("remote", "direct"))
    page.click("button[value^='rollback:']"); page.wait_for_function("!document.querySelector(\"button[value^='rollback:']\")", timeout=60000)
    for _ in range(40):
        if b"stage=idle" in guest(LIB + "safe-apply status"):
            break
        time.sleep(0.5)
    check("rolled back: the traffic goes as before", way("x.example", "203.0.113.70"), "remote")
    page = b.open("resources"); page.wait_for_selector("#rr table")
    check("rolled back: the changes are still on the page", page.locator("table[data-kind=policies] tbody tr").count(), 6)

    page.click("[data-act=prepare]"); page.wait_for_selector("button[value^='start:']"); page.click("button[value^='start:']")
    page.wait_for_selector("button[value^='confirm:']", timeout=60000); page.click("button[value^='confirm:']")
    for _ in range(40):
        if len(saved()["policies"]) == 6 and b"stage=idle" in guest(LIB + "safe-apply status"):
            break
        time.sleep(0.5)
    page = b.open("resources"); page.wait_for_selector("#rr table")
    check("confirmed: the router has the rule", saved()["policies"][-1]["name"], "X directly")
    check("confirmed: no changes are left", page.locator("[data-act]").count(), 2)
    page.locator("table[data-kind=lists] tbody tr").last.locator("button.cbi-button-remove").click()
    check("a list in use is not deleted", page.locator("table[data-kind=lists] tbody tr").count(), 6)

    # traffic, recommendations, a check and the reserve
    page.check("[data-switch=stats]"); page.check("[data-switch=names]")
    page.click("[data-act=prepare]"); page.wait_for_selector("button[value^='start:']")
    check("the switches are in the list of changes", page.locator("#tpm-trial li").count(), 2)
    page.click("button[value^='start:']"); page.wait_for_selector("button[value^='confirm:']", timeout=60000); page.click("button[value^='confirm:']")
    for _ in range(40):
        if saved().get("stats") and b"stage=idle" in guest(LIB + "safe-apply status"):
            break
        time.sleep(0.5)
    # What passed before the counting began is not of its window.
    since = time.time()
    while b"stats.json" not in guest("ls /var/run/tproxy-manager-resources") and time.time() - since < 30:
        time.sleep(0.5)
    print("    the counting began after %.1f s" % (time.time() - since))
    q = [dict(id="q", name="other.example", addr="203.0.113.20", path="/blob/%d" % (18 << 20), wait=30, count=3), dict(id="p", name="secret.example", addr="203.0.113.60", path="/blob/%d" % (18 << 20), wait=30, count=3)]
    subprocess.run(["python3", "-I", "/stand/resource_client.py"], input=json.dumps(q), capture_output=True, text=True)
    # The page shows what there is when it opens: the numbers are renewed every ten seconds.
    since = time.time()
    while True:
        time.sleep(3)
        b.requests.clear()
        page = b.open("resources"); page.wait_for_selector("#rr-traffic h3")
        rows = page.locator("table[data-kind=traffic] tr", has_text="other.example")
        if rows.count() and page.locator("table[data-kind=advice] tbody tr").count() or time.time() - since > 60:
            break
    print("    the traffic is on the page after %d s" % (time.time() - since), page.locator("#rr-traffic").inner_text()[:300].replace("\n", " | ") if not rows.count() else "")
    check("the traffic of a resource is shown", page.locator("table[data-kind=traffic] tr", has_text="other.example").inner_text().count("MiB"), 1)
    check("recommended: only what has no rule for the proxy", [r.split("\t")[0].strip() for r in page.locator("table[data-kind=advice] tbody tr").all_inner_texts()], ["other.example"])
    check("looking asks no resource anything", [r.url for r in b.requests if HOST not in r.url], [])
    check("the tunnel is apart", page.locator("table[data-kind=ways] tr").last.inner_text().startswith(T("Tunnel to the server, outside")))
    page.screenshot(path=f"/out/{TAG}-traffic.png", full_page=True)
    page.click("[data-try='other.example']")
    page.locator("#rr-variants input[type=text]").nth(2).fill("other.example")
    page.click("[data-start]"); page.wait_for_selector("[data-variants] .msg")
    check("no check without the consent", T("confirm that the resource may see the address of your provider") in page.locator("[data-variants]").inner_text())
    page.locator("#rr-variants input[type=checkbox]").nth(1).check()
    page.click("[data-start]"); page.wait_for_selector("[data-variants] .msg.trial", timeout=80000)
    check("the check names a profile", T('The profile "%s" works: two new connections in a row.').split("%s")[1] in page.locator("[data-variants]").inner_text())
    page.screenshot(path=f"/out/{TAG}-variants.png", full_page=True)
    page = b.open("resources"); page.wait_for_selector("table[data-kind=advice]")
    check("the recommendation remembers it", T('The profile "%s" was proved by a check of this resource on this line.').split("%s")[1] in page.locator("table[data-kind=advice]").inner_text())
    page.click("[data-hide='other.example']"); page.wait_for_function("!document.querySelector('table[data-kind=advice]')")
    page = b.open("resources"); page.wait_for_selector("table[data-kind=traffic]")
    check("hidden stays hidden", page.locator("table[data-kind=advice]").count(), 0)
    page.click("[data-way=reserve]"); page.wait_for_selector("[data-live=reserve]")
    check("the reserve by hand", way("api.example", "203.0.113.68"), "remote")
    page.click("[data-way=profile]"); page.wait_for_function("!document.querySelector('[data-live=reserve]')")
    check("and back", way("api.example", "203.0.113.68"), "split")
    page.click("[data-clear]"); time.sleep(12)
    page = b.open("resources"); page.wait_for_selector("#rr-traffic h3")
    check("the history is cleared", page.locator("table[data-kind=traffic] tr", has_text="other.example").count(), 0)
    guest("rm -f /etc/tproxy-manager/resources-notes.json")

    # the endpoint
    url = HOST + "/cgi-bin/luci/admin/network/tproxy_manager_resources"
    good = page.evaluate("JSON.parse(document.getElementById('rr-data').textContent).token")
    config = saved()

    def post(token, value, act="prepare", **more):
        return b.context.request.post(url, multipart=dict({"token": token, "act": act, "config": {"name": "config", "mimeType": "application/json", "buffer": value}}, **more))
    before = guest("md5sum /etc/tproxy-manager/resources.json")
    check("a wrong token is refused", post("0" * 32, json.dumps(config).encode()).status, 403)
    check("no token at all is refused", b.context.request.post(url, multipart={"act": "prepare"}).status, 403)
    old = dict(config, rev=config["rev"] - 1)
    check("an older page cannot overwrite", (post(good, json.dumps(old).encode()).json().get("ready"), len(post(good, json.dumps(old).encode()).json()["errors"])), (None, 1))
    for name, value in (("no JSON", b"{{{"), ("a list", b"[1,2]"), ("wrong types", json.dumps(dict(config, lists="x", policies=5)).encode()),
                        ("a deep nesting", b"[" * 5000 + b"]" * 5000), ("a wrong mode", json.dumps(dict(config, policies=[dict(config["policies"][0], mode="$(reboot)")])).encode()),
                        ("a command in the options", json.dumps(dict(config, profiles=[dict(config["profiles"][0], args="--lua-desync=fake; touch /tmp/pwned")])).encode())):
        r = post(good, value)
        check(f"{name}: refused without a failure of the page", (r.status, r.json().get("ready"), bool(r.json().get("errors"))), (200, None, True))
    # Only the head of such a request: the answer comes before the body is read.
    conn = http.client.HTTPConnection(HOST.split("//")[1], timeout=10)
    conn.putrequest("POST", url.split(HOST)[1])
    for k, v in (("Cookie", "; ".join(c["name"] + "=" + c["value"] for c in b.context.cookies())), ("Content-Type", "multipart/form-data; boundary=x"), ("Content-Length", str(3 << 20))):
        conn.putheader(k, v)
    conn.endheaders()
    check("too large: refused", conn.getresponse().status, 413)
    conn.close()
    check("nothing of that reached the router", (guest("md5sum /etc/tproxy-manager/resources.json"), guest("ls /tmp/pwned 2>/dev/null")), (before, b""))
    check("no secret of a link is in the answer", any(w in b.get("tproxy_manager_resources").text() for w in ("stand-password", "ss://", "vless://")), False)

    page.set_viewport_size({"width": 390, "height": 844})
    page = b.open("resources", "add=y.example"); page.wait_for_selector("[data-add-to]")
    check("a narrow page does not scroll sideways", page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1"))
    page.screenshot(path=f"/out/{TAG}-phone.png", full_page=True)
    page.locator(".msg:has([data-add-to]) select").select_option(label="Files"); page.click("[data-add-to]")
    page.wait_for_function("[...document.querySelectorAll('table[data-kind=lists] tr')].some(r => r.textContent.includes('y.example'))")
    check("a name from the journal gets into a list", True)
    check("no errors in the browser", b.errors, [])


run(main, locale={"ru": "ru-RU", "en": "en-US"}[TONGUE])
finish(f" ({TONGUE})")
