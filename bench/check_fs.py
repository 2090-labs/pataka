#!/usr/bin/env python3
"""End-to-end checks of the lazily mounted workspace: bench/check_fs.py <pataka> <snap_dir>"""
import json, os, re, shutil, subprocess, sys, tempfile, time

BIN, SNAP = sys.argv[1], sys.argv[2]
ws = tempfile.mkdtemp(prefix="pataka_fs_")
bad = 0


def put(rel, data, mode=0o644):
    p = os.path.join(ws, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode())
    os.chmod(p, mode)


put("a.txt", "alpha\nbeta\n")
put("src/deep/x.py", "X = 41\n")
put("run.sh", "#!/bin/sh\necho ran-$1\n", 0o755)
put("big.bin", os.urandom(3 * 1024 * 1024 + 123))
put("gone.txt", "bye\n")
put("dir/one", "1")
put("dir/two", "2")
put(".git/HEAD", "ref: refs/heads/main\n")
os.symlink("a.txt", os.path.join(ws, "link"))
for i in range(5000):
    put(f"many/d{i % 50}/f{i}.txt", f"file {i}\n")
big_sum = subprocess.run(["shasum", "-a", "256", os.path.join(ws, "big.bin")], capture_output=True, text=True).stdout.split()[0]

p = subprocess.Popen([BIN, "mcp", SNAP, ws], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
n = 0


def call(tool, **args):
    global n
    n += 1
    p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": n, "method": "tools/call", "params": {"name": tool, "arguments": args}}) + "\n")
    p.stdin.flush()
    r = json.loads(p.stdout.readline())
    return "ERROR " + r["error"]["message"] if "error" in r else r["result"]["content"][0]["text"]


def check(what, ok, out=""):
    global bad
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        bad += 1
        print("     " + out.replace("\n", "\n     ")[:1500])


def sh(cmd, world="main"):
    return call("world_exec", world=world, command=cmd)


t = time.time()
o = sh("cat a.txt; grep -i pataka /tmp/.pataka_agent.log; cat /tmp/.pataka_agent.log")
print(f"     first turn {1e3 * (time.time() - t):.0f} ms, " + " ".join(re.findall(r"lazy /workspace.*", o)))
check("read a file", "alpha\nbeta" in o, o)
check("mount is overlay", "overlay on /workspace" in (o := sh("mount | grep workspace")), o)
check("exec bit", "ran-7" in (o := sh("./run.sh 7")), o)
check("symlink", "link -> a.txt" in (o := sh("ls -l link; cat link")) and "alpha" in o, o)
check("3 MiB file is intact", big_sum in (o := sh("sha256sum big.bin")), o)
t = time.time()
o = sh("find many -type f | wc -l")
check(f"walk 5000 files ({1e3 * (time.time() - t):.0f} ms)", "5000" in o, o)
check("grep across them", "file 4321" in (o := sh("grep -rh 'file 4321' many")), o)
check(".git is visible", "refs/heads/main" in (o := sh("cat .git/HEAD")), o)
check("no changes yet", "has no file diffs" in (o := call("world_diff")), o)
check("import from python", "42" in (o := call("world_exec", python="import sys; sys.path.insert(0,'/workspace/src/deep'); import x; print(x.X+1)")), o)

o = sh("echo gamma >> a.txt; rm gone.txt; rm -r dir; mkdir dir; echo 3 > dir/three; mkdir -p new/sub; echo hi > new/sub/n.txt; chmod +x src/deep/x.py; ln -s run.sh l2")
for line in ["[modified] a.txt", "[deleted] gone.txt", "[deleted] dir/one", "[deleted] dir/two", "[created] dir/three", "[created] new/sub/n.txt", "[modified] src/deep/x.py", "[created] l2"]:
    check("change list: " + line, line in o, o)
check("host untouched", open(os.path.join(ws, "a.txt")).read() == "alpha\nbeta\n" and os.path.exists(os.path.join(ws, "gone.txt")))
check("diff shows the new line", "+gamma" in (o := call("world_diff")), o)

call("world_fork", src_world="main", new_world="f1")
sh("echo forked > only_f1", "f1")
check("fork is isolated", "No such file" in (o := sh("cat only_f1")), o)
check("fork has parent's edits", "gamma" in (o := sh("cat a.txt", "f1")), o)
call("world_rewind", world="f1", target="base")
check("rewind to base drops edits", "gamma" not in (o := sh("cat a.txt", "f1")) and "alpha" in o, o)

other = tempfile.mkdtemp(prefix="pataka_fs_")
with open(os.path.join(other, "a.txt"), "w") as f:
    f.write("other folder\n")
call("world_exec", world="w2", workspace=other, command="echo 1 > mine")
o = sh("cat a.txt; ls") + sh("cat a.txt; ls", "w2") + sh("cat a.txt; ls")
check("worlds keep their own folders", o.count("other folder") == 1 and o.count("gamma") == 2 and o.count("\nmine\n") == 1, o)
shutil.rmtree(other)

o = call("world_race", world="main", verify="cat who; wc -l < a.txt", branches=[{"name": "r1", "command": "echo one > who"}, {"name": "r2", "command": "echo two > who; echo d >> a.txt"}])
check("race branches mount the workspace", o.count("[PASS]") == 2 and "one\n3" in o and "two\n4" in o, o)

put("a.txt", "changed on host\n")
o = call("world_apply")
check("apply refuses a host file changed meanwhile", "409" in o and os.path.exists(os.path.join(ws, "gone.txt")), o)
put("a.txt", "alpha\nbeta\n")
o = call("world_apply", world="main/r2")
check("restored text but new mtime is still a conflict", "409" in o, o)
p.stdin.close(); p.wait()

p = subprocess.Popen([BIN, "mcp", SNAP, ws], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
sh("echo gamma >> a.txt; rm gone.txt; rm -r dir; echo 1 > new.txt; chmod +x src/deep/x.py; ln -s run.sh l2; rm link")
o = call("world_apply")
check("apply", "Applied" in o, o)
e = lambda r: os.path.lexists(os.path.join(ws, r))
check("apply: content, deletes, modes, links",
      open(os.path.join(ws, "a.txt")).read().endswith("gamma\n") and not e("gone.txt") and not e("dir") and e("new.txt")
      and os.access(os.path.join(ws, "src/deep/x.py"), os.X_OK) and os.readlink(os.path.join(ws, "l2")) == "run.sh" and not e("link") and e(".git/HEAD"),
      "\n".join(sorted(os.listdir(ws))))
p.stdin.close(); p.wait()
shutil.rmtree(ws)
print("ALL OK" if not bad else f"{bad} FAILED")
sys.exit(bool(bad))
