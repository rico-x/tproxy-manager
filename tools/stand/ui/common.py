"""Shared parts of the browser checks. They run in the network of the stand's LAN client:

  docker run --rm --network container:tpm-stand-lan-<name> -v tools/stand/ui:/ui:ro \
    -v <results>:/out <image with playwright> python3 /ui/<check>.py
"""
import json
import os
import re
import subprocess
import sys

from playwright.sync_api import sync_playwright

HOST = os.environ.get("ROUTER", "http://192.168.1.1")
PAGE = HOST + "/cgi-bin/luci/admin/network/tproxy_manager"
passed = failed = 0


def check(name, got, want=True):
    global passed, failed
    ok = got == want
    passed, failed = passed + ok, failed + (not ok)
    print(f"  {name:<72} {'PASS' if ok else 'FAIL'}" + ("" if ok else f"  <- got {str(got)[:200]}, want {str(want)[:200]}"), flush=True)
    return ok


def guest(cmd, data=None):
    """Bytes a command prints on the router, which lets root in without a password."""
    ssh = ["ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", "BatchMode=yes"]
    return subprocess.run(ssh + ["root@" + HOST.split("//")[1], cmd], input=data, capture_output=True, timeout=60).stdout


def finish(note=""):
    print(f"\n{passed} passed, {failed} failed{note}")
    sys.exit(1 if failed else 0)


class Browser:
    """One signed-in user."""

    def __init__(self, play, **context):
        self.play, self.browser = play, play.chromium.launch()
        self.context = self.browser.new_context(viewport={"width": 1280, "height": 900}, **context)
        self.context.set_default_timeout(20000)
        self.page = self.context.new_page()
        self.errors, self.requests = [], []
        self.page.on("pageerror", lambda e: self.errors.append(str(e)))
        self.page.on("dialog", lambda d: d.accept())
        self.page.on("request", lambda r: self.requests.append(r))
        self.context.request.post(HOST + "/cgi-bin/luci/", form={"luci_username": "root", "luci_password": ""}, max_redirects=0)

    def open(self, tab, query=""):
        self.requests.clear()
        self.page.goto(f"{PAGE}?tab={tab}{'&' + query if query else ''}", wait_until="load")
        return self.page

    def get(self, path):
        return self.context.request.get(HOST + "/cgi-bin/luci/admin/network/" + path)

    def close(self):
        self.browser.close()


def run(fn, **context):
    with sync_playwright() as play:
        b = Browser(play, **context)
        try:
            fn(b)
        finally:
            b.close()
