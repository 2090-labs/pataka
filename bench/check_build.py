#!/usr/bin/env python3
"""Check `pataka build`: Dockerfile features, prewarmed servers, and worlds on the result.

usage: bench/check_build.py <pataka> <snap_dir>     (pulls alpine from Docker Hub)
"""
import json, os, pathlib, shutil, subprocess, sys, tempfile, time

pataka, snap = (os.path.abspath(p) for p in sys.argv[1:3])
tmp = pathlib.Path(tempfile.mkdtemp(prefix="pataka_build_"))
ctx, out, ws = tmp / "ctx", tmp / "out", tmp / "ws"
for d in (ctx / "src" / "deep", ctx / "node_modules" / "x", ws):
    d.mkdir(parents=True)
(ctx / "src" / "a.txt").write_text("alpha\n")
(ctx / "src" / "deep" / "b.txt").write_text("beta\n")
(ctx / "src" / "run.sh").write_text("#!/bin/sh\necho ran $1\n")
os.chmod(ctx / "src" / "run.sh", 0o755)
os.symlink("a.txt", ctx / "src" / "link")
(ctx / "node_modules" / "x" / "big.js").write_text("no\n")
(ctx / "debug.log").write_text("no\n")
(ctx / "has space.txt").write_text("space\n")
(ctx / ".dockerignore").write_text("node_modules\n*.log\n")
subprocess.run(["tar", "-czf", ctx / "pack.tgz", "-C", ctx / "src", "a.txt"], check=True,
               env={**os.environ, "COPYFILE_DISABLE": "1"})
(ctx / "Dockerfile").write_text(r"""# syntax=docker/dockerfile:1
ARG BASE=alpine
ARG WHO=global
FROM ${BASE} AS tools
RUN apk add --no-cache busybox-extras >/dev/null \
  && echo built-in-tools > /tool.txt

FROM tools AS unused
RUN exit 9

FROM ${BASE}:latest AS code
WORKDIR /app
COPY . .
RUN ls -a > /listing.txt; chown 1234:2345 src/a.txt

FROM tools
ARG WHO
ARG GIVEN=default
ENV GREETING="hello world" N=3
ENV COPY_OF=$GREETING-${N}
WORKDIR /srv
COPY --from=code /app/src ./code
COPY --from=code /listing.txt /app/src/a.txt /picked/
COPY --chmod=0700 ["has space.txt", "named.txt"]
ADD pack.tgz /unpacked
COPY <<EOF <<'RAW' /docs/
n is $N
EOF
raw $N
RAW
RUN <<EOF
echo "$WHO $GIVEN" > /args.txt
test "$GREETING" = "hello world"
EOF
SHELL ["/bin/sh", "-ec"]
RUN false || echo shell > /shell.txt
RUN rm /etc/motd; mkdir -p www && echo warm-page > www/index.html
EXPOSE 3000
USER nobody
CMD ["httpd"]
""")

failed = []


def check(name, ok, detail=""):
    print(("ok   " if ok else "FAIL ") + name + (f"  ({detail})" if detail else ""), flush=True)
    if not ok:
        failed.append(name)


def build(*args):
    t = time.time()
    r = subprocess.run([pataka, "build", *map(str, args), f"--base={snap}"], capture_output=True, text=True)
    return r, time.time() - t


r, secs = build("-f", ctx / "Dockerfile", ctx, "-o", out, "--build-arg=GIVEN=given",
                "--prewarm=httpd -p 3000 -h /srv/www", "--ready-port=3000")
check("multi-stage Dockerfile builds", r.returncode == 0, f"{secs:.1f} s")
if r.returncode:
    print(r.stderr)
    sys.exit(1)
check("unused stage skipped", "exit 9" not in r.stderr)
files = sorted(p.name for p in out.iterdir())
check("only the needed image is kept", files == ["image.json", "image0", "snap.mem", "snap.state"], str(files))


class Mcp:
    def __init__(self, snap_dir):
        self.p = subprocess.Popen([pataka, "mcp", str(snap_dir), str(ws)], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, text=True)
        self.n = 0
        self.call("initialize", {"protocolVersion": "2025-03-26", "capabilities": {},
                                 "clientInfo": {"name": "t", "version": "0"}})

    def call(self, method, params):
        self.n += 1
        self.p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": self.n, "method": method, "params": params}) + "\n")
        self.p.stdin.flush()
        while True:
            m = json.loads(self.p.stdout.readline())
            if m.get("id") == self.n:
                return m

    def tool(self, name, **args):
        r = self.call("tools/call", {"name": name, "arguments": args})
        return r["result"]["content"][0]["text"] if "result" in r else str(r)

    def sh(self, cmd, world="main"):
        return self.tool("world_exec", world=world, command=cmd)

    def close(self):
        self.p.stdin.close()
        self.p.wait(10)


(ws / "mine.txt").write_text("workspace file\n")
t = time.time()
m = Mcp(out)
first = m.sh("wget -qO- http://127.0.0.1:3000/; cat /workspace/mine.txt")
wake = (time.time() - t) * 1000
check("prewarmed server answers on the first turn", "warm-page" in first, f"process start to answer {wake:.0f} ms")
check("workspace is mounted inside the image", "workspace file" in first, "" if "workspace file" in first else first)
t = time.time()
m.sh("true")
check("next turn", True, f"{(time.time() - t) * 1000:.1f} ms")


def has(name, cmd, *want):
    got = m.sh(cmd).split("--- stdout ---")[-1]
    ok = all(w in got for w in want)
    check(name, ok, "" if ok else got.strip()[:400])


has("stage on a stage", "cat /tool.txt", "built-in-tools")
has("COPY --from another stage", "cat /srv/code/a.txt /srv/code/deep/b.txt /srv/code/link /picked/a.txt; "
    "readlink /srv/code/link; /srv/code/run.sh x", "alpha", "beta", "a.txt", "ran x")
has("owner kept by COPY --from", "stat -c %u:%g /srv/code/a.txt", "1234:2345")
lst = m.sh("cat /picked/listing.txt")
check(".dockerignore", "src" in lst and "node_modules" not in lst and "debug.log" not in lst)
has("names with spaces, --chmod", "stat -c %a '/srv/named.txt'; cat /srv/named.txt", "700", "space")
has("ADD unpacks archives", "cat /unpacked/a.txt", "alpha")
has("COPY here-documents", "cat /docs/EOF /docs/RAW", "n is 3", "raw $N")
has("ARG: global, --build-arg", "cat /args.txt", "global given")
has("ENV in later commands", 'echo "[$GREETING][$COPY_OF]"', "[hello world][hello world-3]")
has("SHELL, deletions from the image", "cat /shell.txt; ls /etc/motd 2>&1", "shell", "No such file")
has("build context not left behind", "ls -a /.pataka-context 2>&1", "No such file")

# Worlds on an image: fork, race, apply to the host workspace.
m.sh("echo one > /srv/state; echo w > /workspace/new.txt")
m.tool("world_fork", src_world="main", new_world="b2")
m.sh("echo two > /srv/state", "b2")
a, b = m.sh("cat /srv/state"), m.sh("cat /srv/state", "b2")
check("forks are separate", "one" in a and "two" in b, "" if "one" in a and "two" in b else a + b)
race = m.tool("world_race", world="main",
              branches=[{"name": "x", "command": "echo X > /srv/state"}, {"name": "y", "command": "false"}],
              verify="grep -q X /srv/state && wget -qO- http://127.0.0.1:3000/ && find /usr/share/apk/keys | wc -l")
ok = "[PASS] branch 'x'" in race and "[FAIL] branch 'y'" in race
check("race on an image", ok, "" if ok else race)
m.tool("world_apply", world="main")
check("apply writes only the workspace", (ws / "new.txt").exists() and not (ws / "state").exists())
one = m.tool("sandbox_exec", command="cat /etc/alpine-release; cat /tool.txt")
check("one-shot sandbox runs in the image", "built-in-tools" in one, "" if "built-in-tools" in one else one[:300])
m.close()

# Failures: a clear message and no half-made snapshot.
bad = tmp / "bad"
(ctx / "Bad").write_text("FROM alpine\nCOPY missing.txt /\n")
r, _ = build("-f", ctx / "Bad", "-o", bad)
ok = r.returncode != 0 and "line 2" in r.stderr and "missing.txt: not found" in r.stderr and not bad.exists()
check("missing COPY source", ok, r.stderr.strip()[-160:])
r, _ = build("no-such-image-2090/none", "-o", bad)
check("unknown image", r.returncode != 0 and not bad.exists(), r.stderr.strip().splitlines()[-1][:160])
r, _ = build("alpine", "-o", ctx)
check("refuses a folder in use", r.returncode != 0 and (ctx / "src" / "a.txt").exists(), r.stderr.strip()[:160])

shutil.rmtree(tmp)
print("ALL OK" if not failed else f"{len(failed)} FAILED: {failed}")
sys.exit(bool(failed))
