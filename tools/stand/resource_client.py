#!/usr/bin/env python3
"""A LAN client of the resource routing scenarios.

stdin: a JSON list of requests, all made at the same moment:
  {"id": "a", "addr": "203.0.113.65", "port": 443, "kind": "tls|http|udp|tcp", "name": "media.example",
   "path": "/", "wait": 5, "source": "", "count": 1}
A name of null sends no SNI, "pause" is the silence before the first byte, in seconds. "data"
is one datagram in hex. stdout: one JSON line for each connection with what came back;
"way" is what the server saw, "sport" is the port of this client.

resource_client.py first: one request instead of a list, made anew every "every" seconds without
waiting for the ones before, "limit" seconds at most. stdout: when the first of them worked, or 0.
"""
import concurrent.futures, hashlib, json, os, re, socket, ssl, sys, threading, time


# Made beforehand: it takes long enough for an engine to give up waiting for a name.
TLS = ssl.create_default_context()
TLS.check_hostname, TLS.verify_mode = False, ssl.CERT_NONE


def one(q):
    kind, addr, port, name = q.get("kind", "tls"), q["addr"], q.get("port", 443), q.get("name")
    out = dict(id=q["id"], n=q["n"], name=name, addr=addr, port=port, kind=kind, ok=False, way=None, error="", body=0)
    begin = time.time()
    fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM if kind == "udp" else socket.SOCK_STREAM)
    s.settimeout(q.get("wait", 5))
    try:
        if q.get("source"):
            s.bind((q["source"], 0))
        s.connect((addr, port))
        out["sport"] = s.getsockname()[1]
        if kind == "udp":
            mark = ("%s-%d-%f " % (q["id"], q["n"], begin)).encode()
            for _ in range(1 if q.get("data") else 3):
                s.send(bytes.fromhex(q["data"]) if q.get("data") else mark)
                s.settimeout(q.get("wait", 5) / 3)
                try:
                    data = s.recv(65536)
                    break
                except socket.timeout:
                    data = b""
            text = data.decode("latin1")
            out["ok"] = text.startswith("src=") if q.get("data") else mark.decode() in text
        elif kind == "tcp":
            data = s.recv(200)
            s.sendall(b"ping")
            text = data.decode("latin1") + s.recv(100).decode("latin1")
            out["ok"] = text.endswith("ping")
        else:
            time.sleep(q.get("pause", 0))
            if kind == "tls":
                s = TLS.wrap_socket(s, server_hostname=name)
            s.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % (q.get("path", "/"), name or addr)).encode())
            data, need = bytearray(), None
            while need is None or len(data) < need:
                more = s.recv(1 << 18)
                if not more:
                    break
                data += more
                at = data.find(b"\r\n\r\n") if need is None else -1
                if at >= 0:
                    size = re.search(rb"[Cc]ontent-[Ll]ength: (\d+)", data[:at])
                    need = at + 4 + int(size.group(1)) if size else 1 << 62
            head, _, body = bytes(data).partition(b"\r\n\r\n")
            whole = need is not None and len(data) >= need
            text = body[:300].decode("latin1")
            out.update(ok=whole and head.startswith(b"HTTP/1.1 200"), body=len(body), **({"sha": hashlib.sha256(body).hexdigest()} if q.get("sum") else {}))
        m = re.search(r"way=(\w+)", text)
        out["way"] = m.group(1) if m else None
        m = re.search(r"src=([0-9a-f.:]+)", text)
        out["src"] = m.group(1) if m else None
    except Exception as e:
        out["error"] = type(e).__name__ + " " + str(e)[:60]
    finally:
        s.close()
    out["ms"] = round((time.time() - begin) * 1000)
    return out


if sys.argv[1:] == ["first"]:
    q, worked = dict(json.load(sys.stdin), n=0), []
    end = time.time() + q["limit"]
    while not worked and time.time() < end:
        threading.Thread(target=lambda: one(q)["ok"] and worked.append(time.time()), daemon=True).start()
        time.sleep(q["every"])
    print(min(worked, default=0), flush=True)
    os._exit(0)

todo = [dict(q, n=n) for q in json.load(sys.stdin) for n in range(q.get("count", 1))]
with concurrent.futures.ThreadPoolExecutor(min(64, len(todo) or 1)) as pool:
    for r in pool.map(one, todo):
        print(json.dumps(r), flush=True)
