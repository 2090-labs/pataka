#!/usr/bin/env python3
"""End-to-end check of `--state`: worlds survive a clean exit, kill -9 at any moment, SIGTERM
under preview traffic, a full disk and a damaged file.

usage: bench/check_state.py <pataka-binary> <snap_dir> [rounds of kill -9, default 12]
"""
import glob, http.client, json, os, pathlib, random, shutil, signal, socket, subprocess, sys, tempfile, threading, time

BIN, SNAP = sys.argv[1], sys.argv[2]
ROUNDS = int(sys.argv[3]) if len(sys.argv) > 3 else 12
# Longer waits on a slow machine, such as an emulated one.
SLOW = int(os.environ.get("PATAKA_TEST_SLOW", 1))
tmp = pathlib.Path(tempfile.mkdtemp(prefix="pataka_state_"))
fails = 0


def check(name, ok, detail=""):
    global fails
    fails += not ok
    print(f"{'ok  ' if ok else 'FAIL'} {name}" + (f"\n     {detail}" if not ok else ""), flush=True)


class Mcp:
    def __init__(self, state, *more, snap=SNAP):
        self.p = subprocess.Popen([BIN, "mcp", snap, *map(str, more), f"--state={state}"], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)

    def send(self, name, **args):
        self.p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                       "params": {"name": name, "arguments": args}}) + "\n")

    def call(self, name, **args):
        self.send(name, **args)
        r = json.loads(self.p.stdout.readline())
        return "ERROR " + r["error"]["message"] if "error" in r else r["result"]["content"][0]["text"]

    def out(self, **args):
        t = self.call("world_exec", **args)
        return t.split("--- stdout ---\n")[1].split("\n---")[0].strip() if "--- stdout ---" in t else t

    def close(self):
        self.p.stdin.close()
        self.p.wait(60 * SLOW)
        return self.p.stderr.read()

    def kill(self):
        self.p.kill()
        self.p.wait()


def refused(state, *more, snap=SNAP):
    p = subprocess.run([BIN, "mcp", snap, *more, f"--state={state}"], stdin=subprocess.DEVNULL, capture_output=True, text=True)
    return p.stderr if p.returncode else "started"


def saved(state):
    return sorted(int(pathlib.Path(p).stem) for p in glob.glob(f"{state}/checkpoints/*.ck"))


# --- a clean exit -------------------------------------------------------------------------
ws, st = tmp / "ws", tmp / "state"
ws.mkdir()
(ws / "a.txt").write_text("one\n"); (ws / "b.txt").write_text("one\n"); (ws / "gone.txt").write_text("x\n")
m = Mcp(st, ws, "--shadow-net", "--allow-net=example.com")
m.call("world_exec", python="x = 5; import numpy as np; a = np.arange(10)")
m.call("world_exec", command="cat a.txt b.txt > /dev/null; echo two >> a.txt; rm gone.txt; ln -s a.txt l; echo marker > /tmp/m; mkdir d; echo big > d/f; chmod 750 d/f")
m.call("world_exec", command="echo served > /tmp/i; cd /tmp; nohup python3 -m http.server 8123 >/dev/null 2>&1 & i=0; until grep -q ':1FBB ' /proc/net/tcp || [ $i -ge 600 ]; do sleep 0.1; i=$((i+1)); done")
m.call("world_checkpoint", label="five")
m.call("world_exec", python="x = 6")
m.call("world_fork", new_world="alt", from_checkpoint="five")
m.call("world_exec", world="alt", python="x = 100")
m.call("world_race", branches=[{"name": "r", "python": "x = x + 1000"}], verify="true")
m.call("world_exec", python="y = 41\nraise ValueError('boom')")
m.call("world_exec", world="web", python="import urllib.request as u\ntry: u.urlopen(u.Request('http://example.com/pay', data=b'\\x00\\xffbody', method='POST'), timeout=5)\nexcept Exception as e: print(e)")
diff, box, names = m.call("world_diff"), m.call("world_outbox", world="web"), m.call("world_list")
check("a second process is refused", "in use by another pataka" in (o := refused(st)), o)
check("a staged write to carry over", "POST http://example.com/pay" in box, box)
err = m.close()
check("clean exit", m.p.returncode == 0 and "pataka:" not in err, err)
check("files are owner-only", not [p for p in [st, *st.rglob("*")] if p.stat().st_mode & 0o077], str(st))

m = Mcp(st, ws, "--shadow-net", "--allow-net=example.com")
check("every world is back", m.call("world_list") == names, names)
check("the diff is the same", m.call("world_diff") == diff and "+two" in diff, diff)
check("staged writes are back", m.call("world_outbox", world="web") == box, box)
check("the crash can still be inspected", "42" in (o := m.call("world_inspect_crash", expr="y + 1")), o)
m.call("world_rewind", target="last_good")
check("Python objects", (o := m.out(python="print(x, a.sum())")) == "6 45", o)
check("files, links and modes", (o := m.out(command="cat /tmp/m a.txt l; ls gone.txt 2>&1 | tail -1; stat -c %a d/f")).split("\n")
      == ["marker", "one", "two", "one", "two", "ls: gone.txt: No such file or directory", "750"], o)
check("a server started before the restart still answers", (o := m.out(command="curl -s http://127.0.0.1:8123/i")) == "served", o)
check("fork", (o := m.out(world="alt", python="print(x)")) == "100", o)
check("race branch", (o := m.out(world="main/r", python="print(x)")) == "1006", o)
m.call("world_rewind", target="five")
check("tags", (o := m.out(python="print(x)")) == "5", o)
time.sleep(0.01)
(ws / "a.txt").write_text("someone else\n")
m.close()
m = Mcp(st, ws)
check("apply still knows what the world first read", "409 Conflict" in (o := m.call("world_apply")), o)
(ws / "a.txt").unlink(); shutil.copy2(ws / "b.txt", ws / "a.txt")
n = len(saved(st))
check("delete", "Deleted" in (o := m.call("world_delete", world="alt")) and len(saved(st)) < n, f"{o} {n} {saved(st)}")
check("main cannot be deleted", "ERROR" in (o := m.call("world_delete", world="main")), o)
m.close()

# --- what must not start ------------------------------------------------------------------
other = tmp / "snap"; other.mkdir()
for f in os.listdir(SNAP):
    if f != "snap.state":
        os.symlink(os.path.abspath(f"{SNAP}/{f}"), other / f)
(other / "snap.state").write_bytes(pathlib.Path(SNAP, "snap.state").read_bytes() + b"\0")
check("another guest snapshot is refused", "another guest snapshot" in (o := refused(st, snap=str(other))), o)
check("a folder of other files is refused", "not empty" in (o := refused(ws)), o)

# --- a disk that stops taking writes ------------------------------------------------------
if os.geteuid():
    st = tmp / "full"
    m = Mcp(st)
    m.out(python="x = 1"); m.call("world_checkpoint", label="one")
    os.chmod(st / "checkpoints", 0o500)
    m.out(python="x = 2")
    check("a checkpoint that cannot be saved is an error", "not saved to disk" in (o := m.call("world_checkpoint", label="two")), o)
    check("turns go on, and say so", "[not saved]" in (o := m.call("world_exec", python="x += 1")), o)
    os.chmod(st / "checkpoints", 0o700)
    check("saving resumes", "Saved" in (o := m.call("world_checkpoint", label="three")), o)
    m.kill()
    m = Mcp(st)
    check("nothing was lost", (o := m.out(python="print(x)")) == "3", o)
    m.close()

# --- a damaged checkpoint -----------------------------------------------------------------
st = tmp / "damaged"
m = Mcp(st)
for i in range(1, 5):
    m.out(python=f"x = {i}")
m.call("world_fork", new_world="old", from_checkpoint="#2")
m.out(world="old", python="x = 20")
m.close()
p = st / "checkpoints" / "3.ck"
b = bytearray(p.read_bytes()); b[len(b) // 2] ^= 1; p.write_bytes(b)
m = Mcp(st)
check("the world falls back to the checkpoint before the damage", (o := m.out(python="print(x)")) == "2", o)
check("other worlds are whole", (o := m.out(world="old", python="print(x)")) == "20", o)
check("the damaged file is kept", p.with_suffix(".damaged").exists())
check("and it says so", "checkpoint #3 is lost: damaged" in (e := m.close()), e)

# --- kill -9 at any moment ----------------------------------------------------------------
st = tmp / "kill"
seed = int(os.environ.get("SEED", random.randrange(10**6)))
rnd = random.Random(seed)
told = tagged = 0
bad = []
for r in range(ROUNDS + 1):
    m = Mcp(st)
    got = m.out(python="import os\nx = globals().get('x', 0)\nprint(x, open('/tmp/n').read() if os.path.exists('/tmp/n') else 0)").split()
    # Python and the file moved together, nothing tagged is lost, and nothing appears from nowhere.
    if len(got) != 2 or got[0] != got[1] or not tagged <= int(got[0]) <= told + 1:
        bad.append(f"round {r}: got {got}, tagged {tagged}, told {told}")
        break
    x = told = int(got[0])
    if r == ROUNDS:
        m.close()
        break
    stop = threading.Timer(rnd.uniform(0.0, 0.12) * SLOW, m.p.kill)
    stop.start()
    try:
        while True:
            m.send("world_exec", python=f"x = {x + 1}; _ = open('/tmp/n', 'w').write(str(x))")
            json.loads(m.p.stdout.readline()); x += 1; told = x
            if rnd.random() < 0.3:
                m.send("world_checkpoint", label=f"t{x}")
                json.loads(m.p.stdout.readline()); tagged = x
    except (ValueError, OSError):
        pass
    m.p.wait()
check(f"{ROUNDS} times kill -9 in the middle of turns ({told} turns, seed {seed})", not bad and told > 0, bad)
left = saved(st); index = [c[0] for c in json.loads((st / "worlds.json").read_text().split("\n")[0])["checkpoints"]]
check("no stray files", left == index, f"{left} {index}")

# --- the server ---------------------------------------------------------------------------
SERVER = r'''
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(open("/tmp/posts").read()) + 1; open("/tmp/posts", "w").write(str(n))
        self.send_response(200); self.send_header("Content-Length", "0"); self.end_headers()
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", 3000), H).serve_forever()
'''
st, API, PV = tmp / "serve", 17171, 17778


class Serve:
    def __init__(self):
        self.p = subprocess.Popen([BIN, "serve", SNAP, f"--state={st}", f"--listen=127.0.0.1:{API}", f"--preview=127.0.0.1:{PV}"], stderr=subprocess.PIPE, text=True)
        for _ in range(300 * SLOW):
            try:
                socket.create_connection(("127.0.0.1", API), 1).close()
                return
            except OSError:
                time.sleep(0.1)

    def req(self, port, method, path, body=None, host="localhost"):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=40 * SLOW)
        c.request(method, path, body, {"Host": host, "content-type": "application/json"})
        r = c.getresponse()
        return r.status, r.read().decode()

    def sh(self, command):
        return json.loads(self.req(API, "POST", "/v1/worlds/main/exec", json.dumps({"command": command}))[1])["text"]


def posts(s):
    return s.sh("cat /tmp/posts").split("--- stdout ---\n")[-1].strip()


s = Serve()
s.req(API, "POST", "/v1/worlds/main/exec", json.dumps({"python": f"open('/tmp/s.py','w').write({SERVER!r}); open('/tmp/posts','w').write('0')"}))
s.sh("nohup python3 /tmp/s.py >/dev/null 2>&1 & i=0; until grep -q ':0BB8 ' /proc/net/tcp || [ $i -ge 600 ]; do sleep 0.1; i=$((i+1)); done")
code = [s.req(PV, "POST", "/", "x", "main.pataka.localhost")[0] for _ in range(3)]
s.p.send_signal(signal.SIGTERM)
check("SIGTERM exits cleanly", s.p.wait(30 * SLOW) == 0 and code == [200] * 3, (s.p.returncode, code))
s = Serve()
check("and keeps what previews changed", (o := posts(s)) == "3", o)
time.sleep(0.5)
index = (st / "worlds.json").read_text()
s.req(PV, "POST", "/", "x", "main.pataka.localhost")
for _ in range(60 * SLOW):  # saved by itself within about 5 s
    time.sleep(0.2)
    if (st / "worlds.json").read_text() != index:
        break
s.p.kill(); s.p.wait()
s = Serve()
check("kill -9 a few seconds after a preview request keeps it", (o := posts(s)) == "4", o)
o = json.loads(s.req(API, "GET", "/v1/worlds")[1])
check("the API says where worlds are saved", o["state_dir"] == str(st) and o["save_error"] is None, str(o))
s.sh("exit 3")
s.req(PV, "POST", "/", "x", "main.pataka.localhost")
s.req(API, "POST", "/v1/worlds/main/rewind", "{}")
check("preview traffic after a crash does not count as good", (o := posts(s)) == "4", o)
s.p.terminate(); s.p.wait()

shutil.rmtree(tmp)
print("ALL OK" if not fails else f"{fails} FAILED")
sys.exit(fails > 0)
