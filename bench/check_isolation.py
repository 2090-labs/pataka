#!/usr/bin/env python3
"""Worlds side by side, each in a locked-down VM process: bench/check_isolation.py <pataka> <snap_dir>"""
import ctypes, glob, http.client, json, os, pathlib, shutil, signal, socket, subprocess, sys, tempfile, threading, time

BIN, SNAP = sys.argv[1], sys.argv[2]
SLOW = int(os.environ.get("PATAKA_TEST_SLOW", 1))  # longer waits on a slow machine
LINUX = sys.platform == "linux"
fails = 0


def check(name, ok, detail=""):
    global fails
    fails += not ok
    print(f"{'ok  ' if ok else 'FAIL'} {name}" + (f"\n     {str(detail)[:1500]}" if not ok else ""), flush=True)


class Mcp:
    """Calls may overlap: each waits for the answer with its own id."""

    def __init__(self, *more, env=None):
        self.p = subprocess.Popen([BIN, "mcp", SNAP, *map(str, more)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True, bufsize=1, env={**os.environ, **(env or {})})
        self.n, self.got, self.order, self.more = 0, {}, [], threading.Condition()
        threading.Thread(target=self.read, daemon=True).start()
        self.err = []
        threading.Thread(target=lambda: self.err.extend(self.p.stderr), daemon=True).start()

    def read(self):
        for line in self.p.stdout:
            r = json.loads(line)
            with self.more:
                self.got[r["id"]] = "ERROR " + r["error"]["message"] if "error" in r else r["result"]["content"][0]["text"]
                self.order.append(r["id"])
                self.more.notify_all()

    def send(self, name, **args):
        self.n += 1
        self.p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": self.n, "method": "tools/call", "params": {"name": name, "arguments": args}}) + "\n")
        return self.n

    def wait(self, i):
        with self.more:
            assert self.more.wait_for(lambda: i in self.got, 60 * SLOW), f"no answer to call {i}"
            return self.got[i]

    def call(self, name, **args):
        return self.wait(self.send(name, **args))

    def out(self, **args):
        return printed(self.call("world_exec", **args))


def printed(t):
    return t.split("--- stdout ---\n")[1].split("\n---")[0].strip() if "--- stdout ---" in t else t


def processes():
    """pid -> (parent, state, CPU seconds, arguments)"""
    if not LINUX:
        o = subprocess.run(["ps", "-axo", "pid=,ppid=,stat=,time=,args="], capture_output=True, text=True).stdout
        secs = lambda t: sum(float(x) * 60 ** i for i, x in enumerate(reversed(t.split(":"))))
        return {int(l[0]): (int(l[1]), l[2][0], secs(l[3]), l[4]) for l in (l.split(None, 4) for l in o.splitlines()) if len(l) == 5}
    got = {}
    for d in glob.glob("/proc/[0-9]*"):
        try:
            f = open(d + "/stat").read().rsplit(") ", 1)[1].split()
            got[int(d[6:])] = (int(f[1]), f[0], (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK"), open(d + "/cmdline").read().replace("\0", " "))
        except OSError:
            pass  # it has just ended
    return got


def workers(parent):
    return [p for p, (pp, state, _, args) in processes().items() if pp == parent and state != "Z" and " world-vm " in args]


def alive(pid):
    return processes().get(pid, (0, "Z"))[1] != "Z"


def within(seconds, what):
    end = time.time() + seconds * SLOW
    while time.time() < end:
        if what():
            return True
        time.sleep(0.02)
    return bool(what())


def locked(pid):
    if LINUX:
        s = dict(l.split(":\t", 1) for l in open(f"/proc/{pid}/status").read().splitlines() if ":\t" in l)
        return s["Seccomp"].strip() == "2" and s["NoNewPrivs"].strip() == "1"
    f = ctypes.CDLL("/usr/lib/libsandbox.1.dylib").sandbox_check
    f.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
    return f(pid, None, 0) == 1


tmp = pathlib.Path(tempfile.mkdtemp(prefix="pataka_iso_"))
ws, ws2 = tmp / "ws", tmp / "ws2"
ws.mkdir(), ws2.mkdir()
(ws / "a.txt").write_text("one\n")
(ws2 / "secret.txt").write_text("other world's file\n")
nap = 3 * SLOW

# --- side by side ---------------------------------------------------------------------------
m = Mcp(ws, "--allow-net=example.com", "--secret=TOPSECRET=hunter2-iso@example.com", env={"PATAKA_ISO_PROBE": "hunter3-iso"})
m.call("world_exec", python="import time; x = 1")
m.call("world_fork", src_world="main", new_world="b")
m.call("world_exec", world="b", python="x = 100")
t = time.time()
slow = m.send("world_exec", python=f"time.sleep({nap}); x += 1; print(x)")
quick = [m.send("world_exec", world="b", python="x += 1; print(x)") for _ in range(5)]
last = printed(m.wait(quick[-1]))
took = time.time() - t
check("a slow command in one world does not hold up another", last == "105" and slow not in m.got and took < nap * 0.8, (last, took))
after = m.send("world_exec", python="print(x)")
check("calls on one world run in order", (printed(m.wait(slow)), printed(m.wait(after))) == ("2", "2") and m.order.index(slow) < m.order.index(after), m.order)
mixed = [(w, m.send("world_exec", world=w, python="x += 1; print(x)")) for _ in range(20) for w in ("main", "b")]
got = {w: [int(printed(m.wait(i))) for v, i in mixed if v == w] for w in ("main", "b")}
check("40 calls at once, mixed", got == {"main": list(range(3, 23)), "b": list(range(106, 126))}, got)
r = m.call("world_race", branches=[{"name": f"r{i}", "command": f"sleep {nap / 3}; echo {i} > /tmp/i"} for i in range(4)], verify="true")
wall = float(r.split("wall=")[1].split("ms")[0]) / 1e3
check("race branches run side by side", r.count("[PASS]") == 4 and wall < nap, r)

# --- what a VM process can reach ------------------------------------------------------------
pids = workers(m.p.pid)
check("each world has its own process", len(pids) >= 6, pids)
check("every one is locked down", all(map(locked, pids)), [p for p in pids if not locked(p)])
if LINUX:
    # A locked-down process hides these from its own user: only root may look.
    root = [] if os.geteuid() == 0 else ["sudo", "-n"]
    if root:
        check("its own user cannot look into it", not any(os.access(f"/proc/{p}/{f}", os.R_OK) for p in pids for f in ("environ", "fd", "mem")))
    seen = "".join(f"{p} " + subprocess.run([*root, "cat", f"/proc/{p}/cmdline", f"/proc/{p}/environ"], capture_output=True, text=True, check=True).stdout + "\n" for p in pids).replace("\0", " ")
else:
    seen = subprocess.run(["ps", "-Ewwp", ",".join(map(str, pids))], capture_output=True, text=True).stdout
check("no secrets in their arguments or environment", seen.count(" world-vm ") == len(pids) and "hunter" not in seen, seen)
check("the guest has none either", "hunter" not in (o := m.out(command="env; cat /proc/*/environ /proc/cmdline")), o)
if LINUX:
    held = subprocess.run([*root, "sh", "-c", 'for p; do for f in /proc/$p/fd/*; do readlink "$f"; done; done', "sh", *map(str, pids)], capture_output=True, text=True).stdout.splitlines()
else:
    held = [l[1:] for l in subprocess.run(["lsof", "-Fn", "-a", "-d", "0-999", "-p", ",".join(map(str, pids))], capture_output=True, text=True).stdout.splitlines() if l[0] == "n"]
check("none holds a file of a workspace", held and not any(str(tmp.resolve()) in h or str(tmp) in h for h in held), held)
m.call("world_exec", world="c", workspace=str(ws2), python="pass")
got = [m.out(world="c", command="cat /workspace/secret.txt; ls /workspace"), m.out(command="ls /workspace")]
check("a world sees its own workspace", got == ["other world's file\nsecret.txt", "a.txt"], got)

# --- processes that die ---------------------------------------------------------------------
m.call("world_fork", src_world="main", new_world="d")
m.call("world_exec", world="d", python="y = 7")
busy = m.send("world_exec", world="d", python="y = 8\nwhile True: pass")
other = m.send("world_exec", world="b", python="print('fine')")
m.wait(other)
first, before = workers(m.p.pid), processes()
time.sleep(1.5 * SLOW)
used = {p: processes()[p][2] - before[p][2] for p in first}
os.kill(max(used, key=used.get), signal.SIGKILL)  # the one that computes
o = m.wait(busy)
check("a killed VM process is an error for its world", o.startswith("ERROR"), o)
check("and the world is at its last checkpoint", (o := m.out(world="d", python="print(y)")) == "7", o)
check("others go on", m.out(world="b", python="print(x)") == "125" and m.out(python="print(x)") == "22")
time.sleep(0.5 * SLOW)  # the last turns' checkpoints are taken after their replies
idle = set(workers(m.p.pid))
for p in idle:
    os.kill(p, signal.SIGKILL)
within(5, lambda: not any(map(alive, idle)))
check("idle VM processes that die cost nothing", (o := [m.out(world=w, python="print(x)") for w in ("main", "b")]) == ["22", "125"], o)

# --- deleting a busy world ------------------------------------------------------------------
busy = m.send("world_exec", world="d", python=f"time.sleep({60 * SLOW})")
time.sleep(0.5 * SLOW)
t = time.time()
o = m.call("world_delete", world="d", force=True)
check("a busy world can be deleted at once", "ERROR" not in o and time.time() - t < 5 * SLOW and m.wait(busy).startswith("ERROR"), (o, m.got.get(busy)))
check("and is gone", "d:" not in (o := m.call("world_list")), o)
left = workers(m.p.pid)
m.p.kill(), m.p.wait()
check("kill -9 on pataka ends every VM process", left and within(5, lambda: not any(map(alive, left))), left)

# --- more worlds than VMs -------------------------------------------------------------------
m = Mcp("--vms=2")
for i in range(5):
    m.call("world_exec", world=f"w{i}", python=f"x = {i}")
ids = [m.send("world_exec", world=f"w{i}", python="x += 10; print(x)") for _ in range(3) for i in range(5)]
got = [int(printed(m.wait(i))) for i in ids]
check("5 worlds share 2 VMs", got == [i + 10 * k for k in (1, 2, 3) for i in range(5)], got)
n = len(workers(m.p.pid))
check("and no more than 2 and a spare exist", n <= 3, n)
r = m.call("world_race", world="w0", branches=[{"name": f"r{i}", "python": f"x += {i}"} for i in range(5)], verify="true")
check("a race wider than that finishes", r.count("[PASS]") == 5, r)
last = [m.send("world_exec", world=f"w{i}", python="print(x)") for i in range(5)]
m.p.stdin.close()
m.p.wait(60 * SLOW)
time.sleep(0.2)
check("calls already sent are answered before it ends", all(i in m.got for i in last) and m.p.returncode == 0, (m.order[-6:], m.err))
bad = subprocess.run([BIN, "mcp", str(tmp)], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30 * SLOW)
check("a folder that is no snapshot fails at once", bad.returncode != 0 and "snap" in bad.stderr, bad.stderr)

# --- previews beside other worlds -----------------------------------------------------------
API, PV = 17172, 17779
SERVER = "import http.server\nclass H(http.server.BaseHTTPRequestHandler):\n  def do_GET(s): b=b'hello'; s.send_response(200); s.send_header('Content-Length','5'); s.end_headers(); s.wfile.write(b)\n  def log_message(s,*a): pass\nhttp.server.ThreadingHTTPServer(('127.0.0.1',3000),H).serve_forever()\n"
srv = subprocess.Popen([BIN, "serve", SNAP, f"--listen=127.0.0.1:{API}", f"--preview=127.0.0.1:{PV}"], stderr=subprocess.PIPE, text=True)


def req(port, method, path, body=None, host="localhost"):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=60 * SLOW)
    c.request(method, path, json.dumps(body) if body else None, {"Host": host, "content-type": "application/json"})
    r = c.getresponse()
    return r.status, r.read().decode()


def up():
    try:
        socket.create_connection(("127.0.0.1", API), 1).close()
        return True
    except OSError:
        return False


within(30, up)
req(API, "POST", "/v1/worlds/web/exec", {"python": f"open('/tmp/s.py','w').write({SERVER!r})"})
req(API, "POST", "/v1/worlds/web/exec", {"command": "nohup python3 /tmp/s.py >/dev/null 2>&1 & i=0; until grep -q ':0BB8 ' /proc/net/tcp || [ $i -ge 600 ]; do sleep 0.1; i=$((i+1)); done"})
done = []
t = threading.Thread(target=lambda: done.append(req(API, "POST", "/v1/worlds/main/exec", {"command": f"sleep {nap}; echo done"})))
t.start()
time.sleep(0.2)
start = time.time()
pages = [req(PV, "GET", "/", host="web.pataka.localhost") for _ in range(10)]
took = time.time() - start
check("previews answer while another world is busy", pages == [(200, "hello")] * 10 and not done and took < nap, (pages, took, done))
t.join()
check("which ends well", done[0][0] == 200 and "done" in done[0][1], done)
left = workers(srv.pid)
srv.terminate()
srv.wait(30 * SLOW)
check("nothing is left running", left and within(5, lambda: not any(map(alive, left))), left)

shutil.rmtree(tmp)
print("ALL OK" if not fails else f"{fails} FAILED")
sys.exit(bool(fails))
