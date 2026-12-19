#!/usr/bin/env python3
"""End-to-end check of world semantics over MCP stdio: hot turns, tags, rewind, fork,
crash-freeze + inspect, and race. Every step that leaves the hot VM forces a cold restore
from the chained deltas, so wrong deltas or a missing GIC state show up as wrong values.

usage: bench/check_worlds.py <pataka-binary> <snap_dir>
"""
import json, re, subprocess, sys

binary, snap = sys.argv[1], sys.argv[2]
p = subprocess.Popen([binary, "mcp", snap], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
rid = 0
fails = 0

def call(name, **arguments):
    global rid
    rid += 1
    p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": rid, "method": "tools/call",
                              "params": {"name": name, "arguments": arguments}}) + "\n")
    p.stdin.flush()
    r = json.loads(p.stdout.readline())
    if "error" in r:
        return "ERROR " + r["error"]["message"]
    return r["result"]["content"][0]["text"]

def stdout(text):
    return text.split("--- stdout ---\n")[1].split("\n")[0] if "--- stdout ---" in text else text

def check(label, got, want):
    global fails
    ok = want in got
    fails += not ok
    print(f"[{'ok' if ok else 'FAIL'}] {label}: {got.strip()[:160]!r}" + ("" if ok else f" (want {want!r})"))

inc = "x = globals().get('x', 0) + 1\nprint(x)"
for i in range(1, 6):
    t = call("world_exec", python=inc)
check("5 hot turns keep Python state", stdout(t), "5")
check("turn ran on the hot VM", t, "hot=1")
check("tag", call("world_checkpoint", label="five"), "Saved checkpoint 'five'")
call("world_exec", command="echo eight > /tmp/marker")
for i in range(3):
    t = call("world_exec", python=inc)
check("3 more turns", stdout(t), "8")
check("shell state on the same VM", stdout(call("world_exec", command="cat /tmp/marker")), "eight")
check("rewind", call("world_rewind", target="five"), "Rewound")
t = call("world_exec", python=inc)
check("after rewind, cold restore from chain", stdout(t), "6")
check("rewound turn was a cold restore", t, "hot=0")
check("/tmp rewound too", stdout(call("world_exec", command="cat /tmp/marker 2>/dev/null || echo none")), "none")
check("fork", call("world_fork", src_world="main", new_world="alt", from_checkpoint="five"), "Forked")
check("fork starts at tag", stdout(call("world_exec", world="alt", python=inc)), "6")
check("fork continues hot", stdout(call("world_exec", world="alt", python=inc)), "7")
check("main unaffected by fork", stdout(call("world_exec", python=inc)), "7")
t = call("world_exec", python="y = 41\nraise ValueError('boom')")
check("crash freeze", t, "[crash-freeze]")
check("inspect crash", call("world_inspect_crash", expr="y + 1"), "42")
check("rewind to last good", call("world_rewind", target="last_good"), "Rewound")
check("state after crash rewind", stdout(call("world_exec", python=inc)), "8")
t = call("world_race", branches=[{"name": "a", "python": "x = x + 100"}, {"name": "b", "python": "x = x + 200"}],
         verify="true")
check("race ran", t, "[PASS] branch 'a'")
check("race branch a state", stdout(call("world_exec", world="main/a", python="print(x)")), "108")
check("race branch b state", stdout(call("world_exec", world="main/b", python="print(x)")), "208")
check("main after race", stdout(call("world_exec", python="print(x)")), "8")
for i in range(40):
    t = call("world_exec", python=inc)
check("40 more turns", stdout(t), "48")
m = re.search(r"stored_kib=(\d+) checkpoints=(\d+)", t)
print(f"stored deltas after {rid} calls: {m.group(1)} KiB in {m.group(2)} checkpoints" if m else t[:300])
p.stdin.close()
p.wait(timeout=10)
print("ALL OK" if fails == 0 else f"{fails} FAILED")
sys.exit(1 if fails else 0)
