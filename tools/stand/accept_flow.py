"""Control traffic of the LAN client during a scenario; used by accept.py and quiet.py."""
import socket, threading, time


class Row(tuple):
    """(when it ended, kind, which way), and when it was sent."""
    sent = 0


class Flow:
    """New connections all the time, and one that stays open."""
    VIA = {b"198.51.100.2": "direct", b"2001:db8:100::2": "direct", b"203.0.113.50": "proxy", b"2001:db8:f::50": "proxy"}

    def __init__(self):
        self.rows, self.long_errors, self.on, self.asked = [], [], True, {}
        for f in (self.tcp, self.udp, self.long):
            threading.Thread(target=f, daemon=True).start()

    def add(self, kind, data):
        src = data.split(b"src=", 1)[-1].split()[0] if b"src=" in data else b""
        row = Row((time.time(), kind, self.VIA.get(src, "blocked"))); row.sent = self.asked.pop(kind, row[0])
        self.rows.append(row)

    def tcp(self):
        while self.on:
            data = b""; self.asked["tcp"] = time.time()
            try:
                with socket.create_connection(("203.0.113.10", 80), 1) as s:
                    s.settimeout(1)
                    s.sendall(b"GET / HTTP/1.1\r\nHost: direct.example\r\n\r\n")
                    while b"src=" not in data:
                        got = s.recv(4096)
                        if not got: break
                        data += got
            except OSError: pass
            self.add("tcp", data); time.sleep(0.05)

    def udp(self):
        while self.on:
            data = b""; self.asked["udp"] = time.time()
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(0.5)
                try: s.sendto(b"x", ("203.0.113.10", 7001)); data = s.recv(4096)
                except OSError: pass
            self.add("udp", data); time.sleep(0.05)

    def long(self):
        s = None
        while self.on:
            try:
                if s is None:
                    s = socket.create_connection(("203.0.113.10", 7000), 1); s.settimeout(1); s.recv(4096)
                s.sendall(b"ping"); s.recv(4096)
            except OSError:
                self.long_errors.append(time.time()); s = None
            time.sleep(0.2)

    def since(self, t0, t1=None):
        """What was sent from t0 on. One without an answer ends half a second or more after it was sent: by its
        end it would be counted for what comes after, and at the end of a scenario not at all."""
        end = t1 or time.time(); till = end + 3
        while self.on and time.time() < till and any(t <= end for t in list(self.asked.values())): time.sleep(0.02)
        rows = [r for r in list(self.rows) if t0 <= r.sent <= end]
        out = {"requests": len(rows)}
        for label in ("proxy", "direct", "blocked"): out[label] = sum(r[2] == label for r in rows)
        pause = 0
        for kind in ("tcp", "udp"):
            good = [t0] + [r[0] for r in rows if r[1] == kind and r[2] != "blocked"]
            pause = max([pause] + [b - a for a, b in zip(good, good[1:])])
        out["max_pause_ms"] = round(pause * 1000)
        for kind in ("tcp", "udp"): out["blocked_" + kind] = sum(r[1] == kind and r[2] == "blocked" for r in rows)
        out["long_connection_errors"] = sum(t0 <= t <= end for t in self.long_errors)
        out["lost_before"] = sum(r.sent < t0 <= r[0] and r[2] != "proxy" for r in list(self.rows))  # sent earlier, ended here
        return out
