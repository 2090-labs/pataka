#!/usr/bin/env python3
"""Preview router and database routing: bench/check_serve.py <pataka> <snap_dir>"""
import base64, hashlib, http.client, http.server, json, os, socket, socketserver, subprocess, sys, threading, time

BIN, SNAP = sys.argv[1], sys.argv[2]
API, PV, bad = 17170, 17777, 0


def check(what, ok, out=""):
    global bad
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        bad += 1
        print("     " + str(out).replace("\n", "\n     ")[:1200])


class Echo(socketserver.StreamRequestHandler):
    """A stand-in database: names itself and counts lines per session."""
    def handle(self):
        n = 0
        for line in self.rfile:
            n += 1
            self.wfile.write(f"{self.server.name} {n} {line.decode()}".encode())


# Longer waits on a slow machine, such as an emulated one.
SLOW = int(os.environ.get("PATAKA_TEST_SLOW", 1))


def database(name):
    s = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Echo)
    s.name, s.daemon_threads = name, True
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s.server_address[1]


runs = []


class Forkbase(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        ok = self.headers["authorization"] == "Bearer fba_test" and self.path == "/agents/v1/runs"
        port = database(f"run{len(runs)}")
        runs.append(body["intent"])
        out = json.dumps({"id": "run_x", "database_url": f"postgres://u{len(runs) - 1}:pw@127.0.0.1:{port}/main"} if ok else {"message": "bad token"}).encode()
        self.send_response(201 if ok else 401)
        self.send_header("content-length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *a):
        pass


fb = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Forkbase)
threading.Thread(target=fb.serve_forever, daemon=True).start()
env = dict(os.environ, PATAKA_FORKBASE_URL=f"http://127.0.0.1:{fb.server_address[1]}", PATAKA_FORKBASE_KEY="fba_test")
srv = subprocess.Popen([BIN, "serve", SNAP, f"--listen=127.0.0.1:{API}", f"--preview=127.0.0.1:{PV}"], env=env)


def api(world, action, **body):
    c = http.client.HTTPConnection("127.0.0.1", API, timeout=40 * SLOW)
    c.request("POST", f"/v1/worlds/{world.replace('/', '%2F')}/{action}", json.dumps(body), {"content-type": "application/json"})
    r = json.loads(c.getresponse().read())
    return r.get("text") or "ERROR " + r.get("error", "")


def get(host, path="/", body=None, conn=None):
    c = conn or http.client.HTTPConnection("127.0.0.1", PV, timeout=30 * SLOW)
    c.request("POST" if body is not None else "GET", path, body, {"Host": f"{host}.pataka.localhost:{PV}"})
    r = c.getresponse()
    return r.status, r.read()


SERVER = r'''
import http.server, threading, hashlib, base64, os
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        if self.headers.get("Upgrade") == "websocket":
            k = base64.b64encode(hashlib.sha1((self.headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
            self.send_response(101); self.send_header("Upgrade", "websocket"); self.send_header("Connection", "Upgrade"); self.send_header("Sec-WebSocket-Accept", k); self.end_headers()
            while True:
                h = self.rfile.read(2)
                if len(h) < 2: return
                n = h[1] & 127; m = self.rfile.read(4); d = bytes(b ^ m[i % 4] for i, b in enumerate(self.rfile.read(n)))
                self.wfile.write(bytes([0x81, n + 3]) + b"re:" + d)
        if self.path == "/big": b = bytes(range(256)) * 20000
        else: b = open("/tmp/who").read().encode()
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_POST(self):
        b = self.rfile.read(int(self.headers["Content-Length"])); open("/tmp/posted", "ab").write(b[:20])
        b = hashlib.sha256(b).hexdigest().encode()
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", 3000), H).serve_forever()
'''
try:
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", API), 1).close()
            break
        except OSError:
            time.sleep(0.1)
    api("main", "exec", python=f"open('/tmp/s.py','w').write({SERVER!r})")
    api("main", "exec", command="echo main > /tmp/who; python3 /tmp/s.py >/tmp/s.log 2>&1 & i=0; until grep -q ':0BB8 ' /proc/net/tcp || [ $i -ge 300 ]; do sleep 0.1; i=$((i+1)); done")
    s, b = get("main")
    check("preview reaches port 3000", (s, b) == (200, b"main\n"), (s, b))
    c = http.client.HTTPConnection("127.0.0.1", PV, timeout=30 * SLOW)
    ts = []
    for _ in range(30):
        t = time.time(); s, b = get("main", conn=c); ts.append(1e3 * (time.time() - t))
    ts.sort()
    check(f"30 requests on one connection (median {ts[15]:.1f} ms, p95 {ts[28]:.1f})", b == b"main\n")
    t = time.time(); s, b = get("main", "/big")
    check(f"5 MB binary reply ({5.12 / (time.time() - t):.0f} MB/s)", b == bytes(range(256)) * 20000, (s, len(b)))
    up = os.urandom(3_000_000)
    s, b = get("main", "/", up)
    check("3 MB upload", b.decode() == hashlib.sha256(up).hexdigest(), (s, b))
    res = []
    th = [threading.Thread(target=lambda: res.append(get("main")[1])) for _ in range(20)]
    [x.start() for x in th]; [x.join() for x in th]
    check("20 connections at once", res == [b"main\n"] * 20, res)
    api("main", "fork", new_world="Fix/A")
    api("Fix/A", "exec", command="echo fix > /tmp/who")
    a, b = get("fix--a")[1], get("main")[1]
    check("each fork serves its own state", (a, b) == (b"fix\n", b"main\n"), (a, b))
    o = api("main", "exec", command="wc -c < /tmp/posted")
    check("what a preview request wrote is kept", "20" in o.split("stdout")[-1], o)
    w = socket.create_connection(("127.0.0.1", PV), 10 * SLOW)
    w.sendall(f"GET /ws HTTP/1.1\r\nHost: main.pataka.localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {base64.b64encode(os.urandom(16)).decode()}\r\n\r\n".encode())
    h = b""
    while b"\r\n\r\n" not in h:
        h += w.recv(4096)
    w.sendall(b"\x81\x85" + b"\0\0\0\0" + b"hello"); r1 = w.recv(100)
    time.sleep(1)
    api("main", "exec", command="true")
    w.sendall(b"\x81\x85" + b"\0\0\0\0" + b"again"); r2 = w.recv(100)
    check("WebSocket, across an agent turn", b"101" in h and r1[2:] == b"re:hello" and r2[2:] == b"re:again", (h, r1, r2))
    api("main", "rewind", target="base")
    w.settimeout(10 * SLOW)
    check("rewind closes connections the world no longer has", w.recv(10) == b"")
    s, b = get("main")
    check("502 when nothing listens", s == 502 and b"Nothing is listening" in b, (s, b))
    s, b = get("8123.main"); check("other port", s == 502, (s, b))
    s, b = get("nope"); check("404 for an unknown world", s == 404 and b"main" in b, (s, b))

    DB = "import socket\nc=socket.create_connection(('127.0.0.1',5432),5); f=c.makefile('rw')\ndef q(x):\n  f.write(x+'\\n'); f.flush(); print(f.readline().strip())\nq('hi')"
    o = api("main", "exec", python="import socket\nc=socket.create_connection(('127.0.0.1',5432),5)\nprint('got', c.recv(10))")
    check("no database attached: connection closes", "got b''" in o, o)
    check("attach by address", "5432 ->" in (o := api("main", "db", upstream=f"127.0.0.1:{database('plain')}")), o)
    check("guest reaches it", "plain 1 hi" in (o := api("main", "exec", python=DB)), o)
    check("session survives between turns", "plain 2 more" in (o := api("main", "exec", python="q('more')")), o)
    api("main", "fork", new_world="kid")
    o = api("kid", "exec", python="q('steal')")
    check("a fork does not share the session", "plain 3" not in o, o)
    check("the parent still has it", "plain 3 x" in (o := api("main", "exec", python="q('x')")), o)
    check("a fork can open its own", "plain 1 hi" in (o := api("kid", "exec", python=DB)), o)

    api("kid", "db", upstream="forkbase")
    o = api("kid", "exec", python="import os; print(os.environ['DATABASE_URL'])\n" + DB)
    check("Forkbase run and DATABASE_URL in Python", "postgres://u0:pw@127.0.0.1:5432/main" in o and "run0 1 hi" in o, o)
    check("DATABASE_URL in the shell", "u0:pw@127.0.0.1:5432" in (o := api("kid", "exec", command="echo $DATABASE_URL")), o)
    api("kid", "fork", new_world="kid2")
    o = api("kid2", "exec", python="import os; print(os.environ['DATABASE_URL'])\n" + DB)
    check("a fork gets a run of its own", "u1:pw" in o and "run1 1 hi" in o and runs == ["pataka world kid", "pataka world kid2"], (o, runs))
    o = api("kid", "race", verify="cat /tmp/db", branches=[{"name": n, "python": DB.replace("print(f.readline().strip())", "open('/tmp/db','w').write(f.readline())")} for n in "ab"])
    check("race branches get runs too", "run2 1 hi" in o and "run3 1 hi" in o, o)
    check("main has no DATABASE_URL", "[]" in (o := api("main", "exec", command="echo [$DATABASE_URL]")), o)
finally:
    srv.terminate(); srv.wait()
print("ALL OK" if not bad else f"{bad} FAILED")
sys.exit(bool(bad))
