#!/usr/bin/env python3
"""The other side of the stand: DNS, HTTP, HTTPS-shaped and echo servers.

Every answer names the address the request came from, so a client can tell a
direct connection (198.51.100.2, the router's WAN) from one that went through
the proxy (203.0.113.50, the proxy's exit).

Port 8090 is a subscription server: PUT /<name> keeps a body, GET /<name> gives
it, a body "!503" gives that status instead. GET /turn/<a>/<b> gives the two by
turns, GET /log lists the requests.

Port 8070 is what the checks of the "stable" mode ask: GET /204 and GET /204/2. How it
answers depends on the exit the request came from. PUT /<exit address> takes the answers
one after another, "300 1200 drop s503 wait 80/drop": milliseconds before a 204, a status,
a closed connection, no answer at all, and for a pair the second address apart; the last
one stays, "loop" at the end starts again. GET /log lists the requests, by the clock that
nobody sets.
"""
import http.server, json, socket, socketserver, struct, threading, time

NAMES = {"direct.example": 10, "other.example": 20, "check.example": 20}


def who(addr):
    return addr[0].replace("::ffff:", "")


class Http(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(10)
        try:
            line = self.rfile.readline(2048).decode("latin1").split()
            while self.rfile.readline(2048).strip():
                pass
        except OSError:
            return
        path = line[1] if len(line) > 1 else "/"
        if path.startswith("/204"):
            self.wfile.write(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            return
        body = ("src=%s dst=%s path=%s\n" % (who(self.client_address), who(self.request.getsockname()), path)).encode()
        self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: %d\r\n\r\n" % len(body) + body)


class Subscriptions(http.server.BaseHTTPRequestHandler):
    kept, log = {}, []

    def answer(self, status, body=b""):
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_PUT(self):
        self.kept[self.path] = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.answer(200)

    def do_GET(self):
        if self.path == "/log":
            return self.answer(200, "".join(self.log).encode())
        self.log.append("%.1f %s %s\n" % (time.time(), who(self.client_address), self.path))
        name = self.path
        if name.startswith("/turn/"):
            name = "/" + name.split("/")[2 + sum(l.endswith(" " + name + "\n") for l in self.log) % 2]
        body = self.kept.get(name, b"!404")
        self.answer(int(body[1:]) if body.startswith(b"!") else 200, body)

    def log_message(self, *_args):
        pass


class Checks(http.server.BaseHTTPRequestHandler):
    plans, turn, log, lock = {}, {}, [], threading.Lock()

    def answer(self, status, body=b""):
        self.send_response(status)
        if status != 204:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_PUT(self):
        name = self.path[1:]
        with self.lock:
            self.plans[name] = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode().split()
            self.turn[name] = {}
        self.answer(200)

    def do_GET(self):
        if self.path == "/log":
            return self.answer(200, json.dumps(self.log[-5000:]).encode())
        exit_, second = who(self.client_address), self.path.startswith("/204/2")
        with self.lock:
            plan = self.plans.get(exit_) or ["0"]
            loop = plan[-1] == "loop"
            steps = plan[:-1] if loop else plan
            n = self.turn.setdefault(exit_, {}).get(second, 0)
            self.turn[exit_][second] = n + 1
            step = steps[n % len(steps) if loop else min(n, len(steps) - 1)]
            step = step.split("/")[-1 if second else 0]
            self.log.append([round(time.monotonic(), 3), exit_, int(second) + 1, step])
        self.close_connection = True
        if step == "drop":
            return
        if step == "wait":
            time.sleep(60)
            return
        if step[0] == "s":
            return self.answer(int(step[1:]))
        time.sleep(int(step) / 1000)
        self.answer(204)

    def log_message(self, *_args):
        pass


class Echo(socketserver.BaseRequestHandler):
    """First says where the client came from, then echoes for as long as it is open."""
    def handle(self):
        self.request.sendall(("src=%s\n" % who(self.client_address)).encode())
        while True:
            data = self.request.recv(4096)
            if not data:
                return
            self.request.sendall(data)


class Tcp(socketserver.ThreadingTCPServer):
    address_family = socket.AF_INET6
    allow_reuse_address = True
    daemon_threads = True


def udp(port, reply):
    for n in (10, 20):
        for fam, host in ((socket.AF_INET, "203.0.113.%d" % n), (socket.AF_INET6, "2001:db8:f::%d" % n)):
            s = socket.socket(fam, socket.SOCK_DGRAM)
            s.bind((host, port))
            threading.Thread(target=serve_udp, args=(s, reply), daemon=True).start()


def serve_udp(s, reply):
    while True:
        data, addr = s.recvfrom(4096)
        out = reply(data, addr)
        if out:
            s.sendto(out, addr)


def dns(data, _addr):
    labels, i = [], 12
    while data[i]:
        labels.append(data[i + 1:i + 1 + data[i]].decode("latin1"))
        i += data[i] + 1
    kind = struct.unpack(">H", data[i + 1:i + 3])[0]
    n = NAMES.get(".".join(labels).lower())
    answer = b""
    if n and kind == 1:
        answer = socket.inet_aton("203.0.113.%d" % n)
    elif n and kind == 28:
        answer = socket.inet_pton(socket.AF_INET6, "2001:db8:f::%d" % n)
    head = data[:2] + struct.pack(">HHHHH", 0x8580 | (0 if n else 3), 1, 1 if answer else 0, 0, 0)
    rr = b"\xc0\x0c" + struct.pack(">HHIH", kind, 1, 5, len(answer)) + answer if answer else b""
    return head + data[12:i + 5] + rr


def main():
    for port, handler in ((80, Http), (443, Echo), (8080, Http), (7000, Echo), (22, Echo), (8090, Subscriptions), (8070, Checks)):
        threading.Thread(target=Tcp(("::", port), handler).serve_forever, daemon=True).start()
    for port in (443, 7001):
        udp(port, lambda d, a: ("src=%s " % who(a)).encode() + d)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("198.51.100.1", 53))
    serve_udp(s, dns)


main()
