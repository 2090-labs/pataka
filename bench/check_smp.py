#!/usr/bin/env python3
"""Check worlds on a guest with several CPUs: speed-up, clocks, rewind, fork, race, long run.

usage: bench/check_smp.py <pataka> <snap_dir booted with --cpus=N, N > 1>
"""
import json, os, statistics, subprocess, sys, tempfile, time

pataka, snap = (os.path.abspath(p) for p in sys.argv[1:3])
ws = tempfile.mkdtemp(prefix="pataka_smp_")
p = subprocess.Popen([pataka, "mcp", snap, ws], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
n_id, failed = 0, []


def call(name, /, **args):
    global n_id
    n_id += 1
    p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": n_id, "method": "tools/call",
                              "params": {"name": name, "arguments": args}}) + "\n")
    p.stdin.flush()
    r = json.loads(p.stdout.readline())
    return r["result"]["content"][0]["text"] if "result" in r else "ERROR " + json.dumps(r["error"])


def out(**a):
    return call("world_exec", **a).split("--- stdout ---\n")[-1]


def check(name, ok, detail=""):
    print(("ok   " if ok else "FAIL ") + name + (f"  ({detail})" if detail else ""), flush=True)
    if not ok:
        failed.append(name)


cpus = int(out(command="nproc"))
check("several CPUs", cpus > 1, f"{cpus}")

spin = "i=0; while [ $i -lt 400000 ]; do i=$((i+1)); done"
t = time.time(); call("world_exec", command=spin); one = time.time() - t
t = time.time(); call("world_exec", command=f"for c in $(seq {cpus}); do ({spin}) & done; wait"); many = time.time() - t
check("CPUs run at the same time", many < one * cpus * 0.6, f"1 job {one:.2f} s, {cpus} jobs {many:.2f} s")

# A clock that differed between CPUs would step backwards when a thread moves.
clock = """
import os, time
bad = 0; last = time.monotonic_ns(); n = os.cpu_count()
for i in range(4000):
    os.sched_setaffinity(0, {i % n}); now = time.monotonic_ns(); bad += now < last; last = now
os.sched_setaffinity(0, set(range(n))); print("backwards", bad)
"""
check("clocks agree", "backwards 0" in out(python=clock))

# Threads keep counting on every CPU across turns, checkpoints, forks and rewinds.
call("world_exec", python="""
import threading, time, os
counts = [0] * os.cpu_count(); stop = False
def work(i):
    os.sched_setaffinity(0, {i})
    while not stop:
        counts[i] += 1
        if counts[i] % 2000 == 0: time.sleep(0.0005)
ts = [threading.Thread(target=work, args=(i,), daemon=True) for i in range(len(counts))]
[t.start() for t in ts]; x = 1
""")
call("world_checkpoint", world="main", label="one")
got = []
lat = []
for i in range(60):
    t = time.time()
    got.append(out(python=f"x += 1; time.sleep(0.004); print(x, *counts)").split())
    lat.append((time.time() - t) * 1000)
ok = all(int(b[0]) == int(a[0]) + 1 and all(int(v) > int(u) for u, v in zip(a[1:], b[1:])) for a, b in zip(got, got[1:]))
check("60 turns with a busy thread on every CPU", ok, f"turn median {statistics.median(lat):.1f} ms including 4 ms sleep")
check("no guest errors", not any(w in (d := out(command="dmesg")) for w in ("BUG", "stall", "lockup", "Oops", "WARNING")), "" if "BUG" not in d else d[-500:])
check("fork", "Forked" in call("world_fork", src_world="main", new_world="alt", from_checkpoint="one"))
a = out(world="alt", python="print(x); time.sleep(0.01); print(all(c > 0 for c in counts))")
check("fork resumes every CPU", a.split() == ["1", "True"], "" if a.split() == ["1", "True"] else a)
check("parent kept its state", out(python="print(x)").strip() == "61")
call("world_rewind", world="main", target="one")
check("rewind", out(python="print(x)").strip() == "1")
r = call("world_race", world="main", branches=[{"name": c, "python": f"x += {i}"} for i, c in enumerate("abc")],
         verify=f"[ $(nproc) = {cpus} ]")
check("race", r.count("[PASS]") == 3, "" if r.count("[PASS]") == 3 else r)
call("world_exec", python="stop = True; [t.join() for t in ts]")
quiet = []
for i in range(60):
    t = time.time(); call("world_exec", python="x += 1"); quiet.append((time.time() - t) * 1000)
check("idle turns", True, f"median {statistics.median(quiet):.1f} ms")
p.stdin.close(); p.wait(10)
print("ALL OK" if not failed else f"{len(failed)} FAILED: {failed}")
sys.exit(bool(failed))
