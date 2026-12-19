#!/usr/bin/env python3
"""Drive `pataka mcp` over stdio and time consecutive world_exec turns.

usage: bench/turns.py <pataka-binary> <snap_dir> [turns] [--py|--sh] [--noop] [--think MS] [--ws DIR]

--think MS sleeps between turns, like an agent reading the reply; pataka finishes each
checkpoint (GIC state) in that gap, so the next reply is not delayed by it.

Prints per-turn wall time (host round trip, ms), the server's own time_ms and the
checkpoint delta size it reports, then min / median / p95 over the turns after the first.
"""
import json, re, statistics, subprocess, sys, time

def main():
    args = sys.argv[1:]
    if len(args) < 2:
        print(__doc__)
        sys.exit(2)
    binary, snap = args[0], args[1]
    turns = int(args[2]) if len(args) > 2 and args[2].isdigit() else 20
    mode = "python" if "--sh" not in args else "command"
    extra = []
    if "--ws" in args:
        extra.append(args[args.index("--ws") + 1])
    p = subprocess.Popen([binary, "mcp", snap, *extra], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, text=True, bufsize=1)
    rid = 0

    def call(method, params):
        nonlocal rid
        rid += 1
        p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params}) + "\n")
        p.stdin.flush()
        line = p.stdout.readline()
        if not line:
            raise SystemExit("server closed stdout")
        return json.loads(line)

    call("initialize", {})
    walls, server, deltas = [], [], []
    think = float(args[args.index("--think") + 1]) / 1e3 if "--think" in args else 0.0
    for i in range(turns):
        if think and i:
            time.sleep(think)
        code = f"x = globals().get('x', 0) + 1\nprint(x)" if mode == "python" else ("true" if "--noop" in args else f"echo turn{i} >> /tmp/log; wc -l < /tmp/log")
        t0 = time.perf_counter()
        r = call("tools/call", {"name": "world_exec", "arguments": {mode: code}})
        wall = (time.perf_counter() - t0) * 1e3
        if "error" in r:
            raise SystemExit(f"turn {i}: {r['error']}")
        text = r["result"]["content"][0]["text"]
        m = re.search(r"time_ms=([\d.]+)", text)
        d = re.search(r"prev_delta_kib=(\d+)", text)
        brk = " ".join(f"{k}={v}" for k, v in re.findall(r"(run_ms|capture_ms|hot|exits)=([\d.]+)", text))
        out = text.split("--- stdout ---\n")[1].split("\n")[0] if "--- stdout ---" in text else "?"
        walls.append(wall)
        server.append(float(m.group(1)) if m else float("nan"))
        deltas.append(int(d.group(1)) if d else -1)
        print(f"turn {i:3d}: wall {wall:8.3f} ms  server {server[-1]:8.3f} ms  previous delta {deltas[-1]:7d} KiB  {brk}  out={out}")
    p.stdin.close()
    p.wait(timeout=10)
    rest = walls[1:] or walls
    rs = sorted(rest)
    p95 = rs[min(len(rs) - 1, int(len(rs) * 0.95))]
    print(f"\nturns 2..{turns}: wall min {min(rest):.3f} ms | median {statistics.median(rest):.3f} ms | p95 {p95:.3f} ms")
    dr = [d for d in deltas[1:] if d >= 0]
    if dr:
        print(f"checkpoint delta: median {statistics.median(dr):.0f} KiB | max {max(dr)} KiB | total {sum(deltas)} KiB over {turns} turns")

if __name__ == "__main__":
    main()
