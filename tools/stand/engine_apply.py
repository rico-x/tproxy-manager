#!/usr/bin/env python3
"""The "Apply config" button of an engine on a full guest, with traffic of a LAN client. Runs on
the host inside the client's network:
  stand.sh inlan <name> python3 engine_apply.py <name> <xray|mihomo|singbox> [out.json]"""
import json, re, subprocess, sys, time

ENGINE, OUT = sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else ""
sys.argv = [sys.argv[0], sys.argv[1], "apply"]
from accept import Form, Luci, PAGE, sh
from accept_flow import Flow

SERVICE = {"xray": "xray", "mihomo": "tproxy-manager-mihomo", "singbox": "tproxy-manager-sing-box"}[ENGINE]
DIR = {"xray": "/etc/xray", "mihomo": "/etc/mihomo/tproxy-manager.d", "singbox": "/etc/sing-box/tproxy-manager.d"}[ENGINE]
EXTRA = DIR + ("/90-extra.yaml" if ENGINE == "mihomo" else "/90_extra.json")
CLI = "/usr/libexec/tproxy-manager/engine-apply " + ENGINE
RELOADS = ENGINE != "xray"
APPLIED = "Конфиг применён без перезапуска" if RELOADS else "Конфиг применён, ядро перезапущено"
results, measured = [], {}


def check(name, ok, got=""):
    results.append({"check": name, "ok": bool(ok), "got": "" if ok else str(got)[:400]})
    print(f"  {name:<82} {'PASS' if ok else 'FAIL'}" + ("" if ok else f"  <- {str(got)[:400]}"), flush=True)


def pid(): return sh("ubus call service list '{\"name\":\"%s\"}' | jsonfilter -e '@[*].instances[@.running=true].pid'" % SERVICE)
def listens(port): return sh("netstat -ltn | grep -c ':%d '" % port) != "0"


def extra(port, broken=False):
    """One more port for the engine, in a fragment of the user."""
    if ENGINE == "mihomo":
        text = "socks-port: %s\n" % ("nonsense" if broken else port)
    elif ENGINE == "singbox":
        text = json.dumps({"inbounds": [{"type": "nonsense" if broken else "socks", "tag": "extra", "listen": "127.0.0.1", "listen_port": port}]})
    else:
        text = json.dumps({"inbounds": [{"tag": "extra", "listen": "127.0.0.1", "port": port, "protocol": "nonsense" if broken else "socks", "settings": {}}]})
    sh("cat > %s <<'X'\n%s\nX" % (EXTRA, text))


def press():
    """The button on the page of the engine; the message on the page after it. An engine that is
    down has "Start" there instead, the console works all the same."""
    page = luci.req("GET", PAGE + "?tab=" + ENGINE)[1]
    if "name='_engine_apply' value='%s'" % ENGINE not in page: return "no button"
    fields = Form(page).f; fields["_engine_apply"] = ENGINE
    t = time.time(); r, _ = luci.req("POST", PAGE + "?tab=" + ENGINE, fields)
    text = luci.req("GET", r.getheader("Location"))[1]
    press.seconds = round(time.time() - t, 1)
    return " ".join(re.sub(r"<[^>]+>", " ", m) for m in re.findall(r"<div class='msg [^>]*>(.*?)</div>", text, re.S)).replace("&#34;", '"')


sh("uci set luci.main.lang=ru; uci commit luci; /etc/init.d/tproxy-manager-watchdog stop; sleep 3")
luci = Luci(); flow = Flow(); time.sleep(3)

t0, old = time.time(), pid(); said = press(); new = pid(); time.sleep(2)
measured["apply"] = {**flow.since(t0), "seconds": press.seconds, "message": said}
check("nothing edited: " + ("the same process" if RELOADS else "another process"), old and (new == old) == RELOADS, (old, new, said))
check("  the message says how it was applied", said.startswith(APPLIED), said)
check("  nothing went past the proxy", measured["apply"]["direct"] == 0, measured["apply"])

LINKS = ["ss://YWVzLTI1Ni1nY206c3RhbmQtcGFzc3dvcmQ=@203.0.113.50:8443#" + n for n in ("Stand%20proxy", "Other")]
def server(link):
    sh("h=$(printf %%s '%s' | md5sum | cut -d' ' -f1); tproxy-manager-watchdog.sh apply-link $h >/dev/null 2>&1" % link)
if RELOADS:
    sh("echo '%s' >> /etc/tproxy-manager/watchdog.links" % LINKS[1]); server(LINKS[1]); time.sleep(2)

extra(10899); t0, old = time.time(), pid(); said = press(); time.sleep(2)
measured["edited"] = {**flow.since(t0), "seconds": press.seconds}
check("an edited config is in use", listens(10899) and said.startswith(APPLIED), said)
check("  " + ("the same process" if RELOADS else "another process"), (pid() == old) == RELOADS, (old, pid()))
time.sleep(1); f = flow.since(time.time() - 2)
check("  traffic goes through the proxy", f["proxy"] > 5 and f["direct"] == f["blocked"] == 0, f)
if RELOADS:
    old = pid(); server(LINKS[0])
    check("  the server is still changed without a restart after it", pid() == old, (old, pid(), sh("tail -n 6 /tmp/tproxy-manager-watchdog.log")))

extra(10898, broken=True); t0, old = time.time(), pid(); said = press(); f = flow.since(t0)
check("a config the engine rejects is not applied", said.startswith("Конфиг не применён, ядро его не принимает") and len(said) > 90, said)
check("  the engine is not touched", pid() == old and listens(10899) and f["blocked"] == f["direct"] == f["long_connection_errors"] == 0, (old, pid(), f))
check("  the console says the same", sh(CLI + "; echo $?").startswith("config_rejected: ") , sh(CLI))
if RELOADS:
    sh("/etc/init.d/%s reload" % SERVICE); time.sleep(2)
    check("  nor by the init script", pid() == old and listens(10808), (old, pid()))

sh("(lua -e 'local s=require(\"nixio\").bind(\"127.0.0.1\",10897); s:listen(1); require(\"nixio\").nanosleep(200,0)' >/dev/null 2>&1 &) ; sleep 1")
extra(10897); said = press()
check("a port that is taken is reported", ("не смогло открыть" if ENGINE == "mihomo" else "ядро с ним не работает") in said and "10897" in said, said)
measured["busy"] = said
extra(10896); said = press()
if said == "no button": said = sh(CLI); check("  the console starts it again on a corrected config", said.startswith("restarted"), said); said = "Конфиг применён"
time.sleep(3); f = flow.since(time.time() - 2)
check("  and a corrected config brings the engine back", listens(10896) and f["proxy"] > 5 and "Конфиг применён" in said and ", но " not in said, (said, f))

field = {"xray": ("02_inbounds.json", "10808", "10809"), "mihomo": ("", "10808", "10809"), "singbox": ("", "10808", "10809")}[ENGINE]
name = field[0] or sh("cd %s; grep -l 10808 * | head -n 1" % DIR)
sh("cp %s/%s /tmp/kept; sed -i 's/10808/10809/' %s/%s" % (DIR, name, DIR, name)); said = press()
check("a port of the Watchdog that is gone is reported", "больше не слушает порт" in said and "10808" in said, said)
sh("cp /tmp/kept %s/%s; rm %s" % (DIR, name, EXTRA)); said = press(); time.sleep(3)
check("  and is back", listens(10808) and not listens(10896), said)

# UDP of TPROXY only: the TCP port of the same number stays.
sh("cp %s/%s /tmp/kept" % (DIR, name)); config = sh("cat %s/%s" % (DIR, name))
if ENGINE == "mihomo": less = config.replace("udp: true", "udp: false")
elif ENGINE == "singbox": less = config.replace('"type": "tproxy",', '"type": "tproxy", "network": "tcp",')
else: less = config.replace('"network": "tcp,udp"', '"network": "tcp"')
port = sh("uci get tproxy-manager.main.tproxy_port"); udp = lambda: sh("netstat -lun | grep -c ':%s '" % port) != "0"
had = udp(); sh("cat > %s/%s <<'X'\n%s\nX" % (DIR, name, less)); said = press()
check("the UDP port of TPROXY that is gone is reported", had and not udp() and listens(int(port)) and "больше не слушает порт" in said and port + " (UDP)" in said, (had, udp(), said))
measured["udp"] = said
sh("cp /tmp/kept %s/%s" % (DIR, name)); said = press()
check("  and is back", udp() and said.startswith("Конфиг применён") and ", но " not in said, said)

if RELOADS:
    old = pid()
    sh("mkdir -p /var/run/tproxy-manager-journal; " + ("touch /var/run/tproxy-manager-journal/mihomo.on" if ENGINE == "mihomo" else "echo '{\"log\":{\"level\":\"info\"}}' > /var/run/tproxy-manager-journal/sing-box.json"))
    sh("/etc/init.d/%s reload; sleep 6" % SERVICE); new = pid()
    check("another command of the service: procd restarts it, no signal kills it", new and new != old and listens(10808), (old, new)); sh("sleep 4")
    check("  once", pid() == new, (new, pid()))
    sh("rm -f /var/run/tproxy-manager-journal/*"); said = press()
    check("  the button does the same and says so", "поэтому ядро перезапущено" in said and listens(10808), said)
    sh("uci set tproxy-manager.main.watchdog_hot_switch=0; uci commit tproxy-manager"); sh(CLI); old = pid(); said = sh(CLI)
    check("without the API of the hot switch", said == "reloaded" and pid() == old, (said, old, pid()))

sh("/etc/init.d/%s stop; sleep 3" % SERVICE)
check("a stopped engine has no such button", press() == "no button")
check("  and the console says why", sh(CLI + "; echo $?") == "not_running\n1", sh(CLI))
flow.on = False
if OUT: json.dump({"engine": ENGINE, "results": results, "measured": measured}, open(OUT, "w"), ensure_ascii=False, indent=1)
print(json.dumps(measured, ensure_ascii=False))
bad = sum(not r["ok"] for r in results); print(f"\n{len(results) - bad} passed, {bad} failed")
sys.exit(bool(bad))
