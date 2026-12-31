#!/usr/bin/env python3
"""The proxies A, B and C of the stand, for the checks of the "stable" mode. Runs in the
WAN container:

  exits.py start [A B C] | stop A [B C] | plan <exit> <answers...> | log

Every proxy is a process of its own and leaves by an address of its own, 203.0.113.50, .51
and .52 (IPv6 with the same last number), so the other side always knows which of them a
connection came through. "plan" tells the checks on port 8070 how to answer it: internet.py.
"""
import json, os, signal, subprocess, sys, urllib.request

EXITS = {"A": 50, "B": 51, "C": 52}


def config(n):
    out = {"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}
    return {"log": {"loglevel": "warning"}, "dns": {"servers": ["198.51.100.1"], "queryStrategy": "UseIPv4"},
            "inbounds": [{"listen": "203.0.113.%d" % n, "port": 8443, "protocol": "shadowsocks",
                          "settings": {"method": "aes-256-gcm", "password": "stand-password", "network": "tcp,udp"}}],
            "outbounds": [dict(out, tag="v4", sendThrough="203.0.113.%d" % n, streamSettings={"sockopt": {"domainStrategy": "UseIPv4"}}),
                          dict(out, tag="v6", sendThrough="2001:db8:f::%d" % n)],
            "routing": {"domainStrategy": "AsIs", "rules": [{"type": "field", "ip": ["::/0"], "outboundTag": "v6"}]}}


def stop(name):
    try:
        os.kill(int(open("/tmp/exit-%s.pid" % name).read()), signal.SIGKILL)
        os.remove("/tmp/exit-%s.pid" % name)
    except (OSError, ValueError):
        pass


def ask(method, path, body=None):
    request = urllib.request.Request("http://198.51.100.1:8070" + path, data=body, method=method)
    return urllib.request.urlopen(request, timeout=5).read().decode()


what, names = sys.argv[1], sys.argv[2:]
if what == "start":
    for name in names or EXITS:
        stop(name)
        path = "/tmp/exit-%s.json" % name
        json.dump(config(EXITS[name]), open(path, "w"))
        p = subprocess.Popen(["/engines/xray", "run", "-c", path], stdout=open(path + ".log", "a"), stderr=subprocess.STDOUT, start_new_session=True)
        open("/tmp/exit-%s.pid" % name, "w").write(str(p.pid))
elif what == "stop":
    for name in names:
        stop(name)
elif what == "plan":
    ask("PUT", "/203.0.113.%d" % EXITS[names[0]], " ".join(names[1:]).encode())
elif what == "log":
    print(ask("GET", "/log"))
else:
    sys.exit(__doc__)
