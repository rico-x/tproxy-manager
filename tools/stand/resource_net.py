#!/usr/bin/env python3
"""The internet of the resource routing scenarios: DNS, HTTP, TLS and UDP of made up resources.

What makes the ways to a resource different, with the same address of the router in two of them:

  direct     the first data segment of a TLS connection has the whole hello
  split      it has a byte or two: the handler cut the hello
  disorder   it is not the first one of the stream: the handler changed the order
  remote     the connection was not seen on the WAN wire at all: it came out of a proxy
  fake       (UDP) more than one datagram came before the answer

The wire is listened to separately from the servers, so attempts that never became a request
are seen too. A gate stands for an operator: PUT /gate {"name": "split"} on port 8099 lets a
TLS connection for the name through only in that form, others are reset ("hang:split": never
answered). It is a condition of the stand, not a model of a real operator.

Port 8099: GET /log?after=N (requests) and /wire?after=N (everything that left the router for
the resources), PUT /gate, PUT /dns {"name": {"A": [], "AAAA": [], "CNAME": "", "ttl": 60}},
PUT /mode {"name": "status:503" | "slow:3000" | "short" | "redirect:http://..." | "wrong"}, PUT /reset.
PUT /file {"hex": "..."} keeps a file, GET /file gives it.
"""
import hashlib, http.server, json, os, random, re, socket, socketserver, ssl, struct, subprocess, threading, time, urllib.parse

ROUTER = ("198.51.100.2", "2001:db8:100::2", "2001:db8:1::")
ZONE = {}
FILE = {}
LOG, WIRE, GATE, MODE, FLOWS = [], [], {}, {}, {}
LOCK = threading.Lock()
BLOB = random.Random(20261230).randbytes(16 << 20)


def host(n):
    return {"A": ["203.0.113.%d" % n], "AAAA": ["2001:db8:f::%d" % n if n < 60 else "2001:db8:f:1::%x" % n], "ttl": 5}


def defaults():
    ZONE.clear(); GATE.clear(); MODE.clear()
    for name, n in {"direct.example": 10, "other.example": 20, "check.example": 20,
                    # one address for all of these
                    "shared-a.example": 60, "shared-b.example": 60, "secret.example": 60, "www.shared-a.example": 60,
                    # addresses of their own
                    "media.example": 65, "cdn.media.example": 66, "files.example": 67, "api.example": 68,
                    "x.example": 70, "y.example": 71, "z.example": 72, "protected.example": 80}.items():
        ZONE[name] = host(n)
    ZONE["alias.example"] = {"CNAME": "media.example", "ttl": 5}


def who(addr):
    return addr[0].replace("::ffff:", "")


def from_router(src):
    return src.startswith(ROUTER)


def note(kind, **row):
    with LOCK:
        row.update(n=len(LOG) + 1, t=round(time.time(), 3), kind=kind)
        LOG.append(row)
    return row


def sniff():
    """Every packet from the router to the resources, as it is on the wire."""
    s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.ntohs(3))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
    s.bind(("brwan", 3))
    while True:
        data, meta = s.recvfrom(200)
        if meta[2] == 4:
            continue
        if data[0] >> 4 == 4:
            size, proto, src, dst = struct.unpack(">H", data[2:4])[0], data[9], socket.inet_ntoa(data[12:16]), socket.inet_ntoa(data[16:20])
            head = (data[0] & 15) * 4
        elif data[0] >> 4 == 6:
            size, proto = struct.unpack(">H", data[4:6])[0] + 40, data[6]
            src, dst, head = socket.inet_ntop(socket.AF_INET6, data[8:24]), socket.inet_ntop(socket.AF_INET6, data[24:40]), 40
        else:
            continue
        if not from_router(src) or proto not in (6, 17) or dst.startswith("198.51.100.") or dst == "2001:db8:100::1":
            continue
        sport, dport = struct.unpack(">HH", data[head:head + 4])
        key = (src, sport, dst, dport, proto)
        if proto == 6:
            seq, _, off, flags = struct.unpack(">IIBB", data[head + 4:head + 14])
            size -= head + (off >> 4) * 4
            if flags & 2:
                FLOWS[key] = {"isn": seq, "segs": []}
                with LOCK:
                    WIRE.append(dict(n=len(WIRE) + 1, t=round(time.time(), 3), proto="tcp", src=src, sport=sport, dst=dst, dport=dport))
            elif size > 0:
                flow = FLOWS.get(key)
                if flow and len(flow["segs"]) < 6:
                    flow["segs"].append(((seq - flow["isn"] - 1) & 0xffffffff, size))
        else:
            flow = FLOWS.setdefault(key, {"isn": 0, "segs": []})
            if len(flow["segs"]) < 6:
                flow["segs"].append((time.time(), size - head - 8))
            with LOCK:
                WIRE.append(dict(n=len(WIRE) + 1, t=round(time.time(), 3), proto="udp", src=src, sport=sport, dst=dst, dport=dport))


def form(src, sport, dst, dport):
    if not from_router(src):
        return "remote"
    for _ in range(20):
        segs = FLOWS.get((src, sport, dst, dport, 6), {}).get("segs")
        if segs:
            return "disorder" if segs[0][0] > 0 else "split" if segs[0][1] <= 5 else "direct"
        time.sleep(0.01)
    return "unseen"


def sni_of(sock):
    """The name in the hello, without taking it from the socket."""
    end = time.time() + 5
    while time.time() < end:
        data = sock.recv(16384, socket.MSG_PEEK)
        if not data:
            return None
        if data[0] != 22:
            return ""
        if len(data) >= 5 and len(data) >= 5 + struct.unpack(">H", data[3:5])[0]:
            m = re.search(rb"\x00\x00..\x00[\x01-\xff]?.?\x00\x00?.([a-z0-9.-]+\.example)", data, re.S)
            m = m or re.search(rb"([a-z0-9-]+(?:\.[a-z0-9-]+)*\.example)", data)
            return m.group(1).decode() if m else ""
        time.sleep(0.005)
    return None


class Web(socketserver.BaseRequestHandler):
    tls = False

    def handle(self):
        sock, (src, sport) = self.request, (who(self.client_address), self.client_address[1])
        dst, dport = who(sock.getsockname()), sock.getsockname()[1]
        sock.settimeout(20)
        way, name = "", ""
        try:
            if self.tls:
                name = sni_of(sock)
                if name is None:
                    return
                way = form(src, sport, dst, dport)
                gate = GATE.get(name)
                if gate and way != "remote":
                    hang, gate = gate.startswith("hang:"), gate.replace("hang:", "")
                    if gate != "any" and way not in gate.split("|"):
                        note("gate", src=src, sport=sport, dst=dst, dport=dport, name=name, way=way)
                        if hang:
                            time.sleep(15)
                        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                        return
                sock = CONTEXT.wrap_socket(sock, server_side=True)
            else:
                way = "direct" if from_router(src) else "remote"
            f = sock.makefile("rb")
            while True:
                line = f.readline(4096).decode("latin1").split()
                if len(line) < 2:
                    return
                head = {}
                while True:
                    h = f.readline(8192).decode("latin1").strip()
                    if not h:
                        break
                    k, _, v = h.partition(":")
                    head[k.lower()] = v.strip()
                self.answer(sock, f, line[0], line[1], head, dict(src=src, sport=sport, dst=dst, dport=dport, name=name or head.get("host", ""), way=way))
                if head.get("connection", "").lower() == "close":
                    return
        except (OSError, ValueError):
            pass
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def answer(self, sock, f, method, path, head, row):
        up = hashlib.sha256()
        left = got = int(head.get("content-length") or 0)
        while left:
            data = f.read(min(left, 65536))
            if not data:
                return
            up.update(data)
            left -= len(data)
        row.update(path=path, up=got, down=0)
        mode = MODE.get(row["name"].split(":")[0], "")
        status, extra, short = "200 OK", "", False
        m = re.match(r"/blob/(\d+)", path)
        if m:
            size = int(m.group(1))
            body = (BLOB * (size // len(BLOB) + 1))[:size]
        elif method in ("PUT", "POST"):
            body = json.dumps({"up": got, "sha": up.hexdigest()}).encode()
        else:
            body = ("resource=%s\nsrc=%s dst=%s way=%s path=%s\n" % (row["name"], row["src"], row["dst"], row["way"], path)).encode()
        if mode.startswith("status:"):
            status, body = mode[7:] + " Refused", b"an error page\n"
        elif mode.startswith("slow:"):
            time.sleep(int(mode[5:]) / 1000)
        elif mode.startswith("redirect:"):
            status, extra, body = "302 Found", "Location: %s\r\n" % mode[9:], b""
        elif mode == "wrong":
            body = b"this is not the page you are looking for\n"
        short = mode == "short"
        row["down"] = len(body) // 2 if short else len(body)
        done = note("request", status=status[:3], **row)
        sock.sendall(("HTTP/1.1 %s\r\nContent-Type: application/octet-stream\r\n%sContent-Length: %d\r\n\r\n" % (status, extra, len(body))).encode())
        if short:
            sock.sendall(body[:len(body) // 2])
            raise OSError("short")
        # The time limit is for a piece: a whole file may take longer.
        for i in range(0, len(body), 1 << 20):
            sock.sendall(body[i:i + (1 << 20)])
        done["sent"] = True


class Tls(Web):
    tls = True


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        src = who(self.client_address)
        note("open", src=src, sport=self.client_address[1], dst=who(self.request.getsockname()), dport=self.request.getsockname()[1])
        self.request.sendall(("src=%s\n" % src).encode())
        while True:
            data = self.request.recv(65536)
            if not data:
                return
            self.request.sendall(data)


class Control(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        url = urllib.parse.urlparse(self.path)
        after = int(urllib.parse.parse_qs(url.query).get("after", ["0"])[0])
        rows = {"/log": LOG, "/wire": WIRE}.get(url.path)
        if url.path == "/file": return self.reply(bytes.fromhex(FILE.get("hex", "")))
        body = "" if rows is None else "".join(json.dumps(r) + "\n" for r in rows[after:])
        self.reply(body.encode())

    def do_PUT(self):
        text = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        value = json.loads(text or b"{}")
        if self.path == "/reset":
            defaults()
        else:
            {"/gate": GATE, "/dns": ZONE, "/mode": MODE, "/file": FILE}[self.path].update(value)
            for table in (GATE, MODE, ZONE):
                for k in [k for k, v in table.items() if v is None]:
                    del table[k]
        self.reply(b"ok\n")

    def reply(self, body):
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


class Tcp(socketserver.ThreadingTCPServer):
    address_family = socket.AF_INET6
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 256


def udp(port):
    """Answers from the address that was asked, as a client expects."""
    for fam, level, opt in ((socket.AF_INET, socket.IPPROTO_IP, 8), (socket.AF_INET6, socket.IPPROTO_IPV6, 49)):
        s = socket.socket(fam, socket.SOCK_DGRAM)
        if fam == socket.AF_INET6:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        s.setsockopt(level, opt, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
        s.bind(("", port))
        threading.Thread(target=serve_udp, args=(s, fam, level, port), daemon=True).start()


def serve_udp(s, fam, level, port):
    while True:
        data, anc, _, addr = s.recvmsg(65536, 256)
        info = anc[0][2]
        dst = socket.inet_ntoa(info[8:12]) if fam == socket.AF_INET else socket.inet_ntop(fam, info[:16])
        src = who(addr)
        time.sleep(0.002)
        segs = FLOWS.get((src, addr[1], dst, port, 17), {}).get("segs", [])
        way = "remote" if not from_router(src) else "fake" if len(segs) > 1 and segs[1][0] - segs[0][0] < 0.05 else "direct"
        if len(data) < 2000:
            note("udp", src=src, sport=addr[1], dst=dst, dport=port, way=way, size=len(data), id=data[:40].decode("latin1"))
        back = info[:4] + info[8:12] + info[8:12] if fam == socket.AF_INET else info
        back = struct.pack("I", 0) + info[8:12] + info[8:12] if fam == socket.AF_INET else info[:16] + struct.pack("I", 0)
        try:
            s.sendmsg([("src=%s way=%s " % (src, way)).encode() + data], [(level, 8 if fam == socket.AF_INET else 50, back)], 0, addr)
        except OSError:
            pass


def name_of(data, i):
    labels = []
    while data[i]:
        labels.append(data[i + 1:i + 1 + data[i]].decode("latin1"))
        i += data[i] + 1
    return ".".join(labels).lower(), i + 1


def packed(name):
    return b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0"


def dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("198.51.100.1", 53))
    while True:
        try:
            data, addr = s.recvfrom(4096)
            name, i = name_of(data, 12)
            kind = struct.unpack(">H", data[i:i + 2])[0]
            rr, owner, entry = [], name, ZONE.get(name)
            note("dns", name=name, type=kind, src=addr[0])
            while entry and entry.get("CNAME"):
                rr.append(packed(owner) + struct.pack(">HHIH", 5, 1, entry.get("ttl", 5), len(packed(entry["CNAME"]))) + packed(entry["CNAME"]))
                owner = entry["CNAME"]
                entry = ZONE.get(owner)
            for a in (entry or {}).get({1: "A", 28: "AAAA"}.get(kind, ""), []):
                raw = socket.inet_pton(socket.AF_INET if kind == 1 else socket.AF_INET6, a)
                rr.append(packed(owner) + struct.pack(">HHIH", kind, 1, entry.get("ttl", 5), len(raw)) + raw)
            s.sendto(data[:2] + struct.pack(">HHHHH", 0x8580 | (0 if ZONE.get(name) else 3), 1, len(rr), 0, 0) + data[12:i + 4] + b"".join(rr), addr)
        except (OSError, IndexError, struct.error):
            pass


defaults()
subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "30", "-subj", "/CN=stand",
                "-addext", "subjectAltName=DNS:*.example,DNS:*.media.example,DNS:*.shared-a.example", "-keyout", "/tmp/stand.key", "-out", "/tmp/stand.crt"],
               check=True, stderr=subprocess.DEVNULL)
CONTEXT = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
CONTEXT.load_cert_chain("/tmp/stand.crt", "/tmp/stand.key")
threading.Thread(target=sniff, daemon=True).start()
for port, handler in ((80, Web), (443, Tls), (7000, Echo), (22, Echo)):
    threading.Thread(target=Tcp(("::", port), handler).serve_forever, daemon=True).start()
threading.Thread(target=http.server.ThreadingHTTPServer(("198.51.100.1", 8099), Control).serve_forever, daemon=True).start()
for port in (443, 7001):
    udp(port)
dns()
