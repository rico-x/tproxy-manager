#!/usr/bin/env python3
"""LAN client: which way does each kind of traffic go? Prints one line per check:
<name> direct|proxy|blocked|other. Exit code 0 always, the caller compares."""
import socket, sys

VIA = {"198.51.100.2": "direct", "2001:db8:100::2": "direct", "2001:db8:1::100": "direct", "192.168.1.100": "direct",
       "203.0.113.50": "proxy", "2001:db8:f::50": "proxy"}
T = float(sys.argv[1]) if len(sys.argv) > 1 else 3.0


def label(data):
    src = data.decode("latin1").split("src=", 1)[-1].split()[0] if b"src=" in data else ""
    return VIA.get(src, "other:" + src)


def tcp(host, port):
    try:
        s = socket.create_connection((host, port), T)
        s.settimeout(T)
        if port in (80, 8080):
            s.sendall(b"GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % host.encode())
            data = b""
            while b"src=" not in data:
                got = s.recv(4096)
                if not got:
                    break
                data += got
        else:
            s.sendall(b"hello\n")
            data = s.recv(4096)
        return label(data)
    except OSError:
        return "blocked"


def udp(host, port):
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.settimeout(T / 2)
    for _ in range(2):
        try:
            s.sendto(b"hello", (host, port))
            return label(s.recvfrom(4096)[0])
        except OSError:
            pass
    return "blocked"


def dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(T)
    try:
        s.sendto(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06direct\x07example\x00\x00\x01\x00\x01", ("192.168.1.1", 53))
        return "ok" if s.recvfrom(512)[0].endswith(socket.inet_aton("203.0.113.10")) else "other"
    except OSError:
        return "blocked"


for name, f in (("dns", dns),
                ("tcp4-80", lambda: tcp("203.0.113.10", 80)), ("tcp4-443", lambda: tcp("203.0.113.10", 443)),
                ("tcp4-7000", lambda: tcp("203.0.113.10", 7000)), ("tcp6-80", lambda: tcp("2001:db8:f::10", 80)),
                ("udp4-7001", lambda: udp("203.0.113.10", 7001)), ("udp4-443", lambda: udp("203.0.113.10", 443)),
                ("udp6-7001", lambda: udp("2001:db8:f::10", 7001))):
    print(name, f(), flush=True)
