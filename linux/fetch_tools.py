#!/usr/bin/env python3
"""Fetch the guest's kernel and tools from Alpine Linux:  linux/fetch_tools.py <aarch64|x86_64>

Writes linux/Image or linux/bzImage, the guest's root folder linux/initrd_root[_x86_64], and
linux/packages-<arch>.tsv: every package in it with its version, licence and source."""
import gzip
import io
import os
import struct
import sys
import tarfile
import urllib.request

ALPINE_MIRROR = "https://dl-cdn.alpinelinux.org/alpine/latest-stable"
REPOS = ["main", "community"]
HERE = os.path.dirname(os.path.abspath(__file__))
ARCH = sys.argv[1] if len(sys.argv) == 2 else ""
if ARCH not in ("aarch64", "x86_64"):
    sys.exit(__doc__)
ROOT = os.path.join(HERE, "initrd_root" + ("_x86_64" if ARCH == "x86_64" else ""))

def fetch_bytes(url):
    with urllib.request.urlopen(url, timeout=30) as r:
        return r.read()

def parse_index(repo):
    url = f"{ALPINE_MIRROR}/{repo}/{ARCH}/APKINDEX.tar.gz"
    raw = fetch_bytes(url)
    tf = tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz")
    txt = tf.extractfile("APKINDEX").read().decode()
    pkgs = {}
    provides = {}
    for blk in txt.strip().split("\n\n"):
        d = {}
        for line in blk.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                d[k] = v
        if "P" not in d:
            continue
        d["_repo"] = repo
        pkgs[d["P"]] = d
        provides[d["P"]] = d["P"]
        for tok in d.get("p", "").split():
            name = tok.split("=")[0]
            provides.setdefault(name, d["P"])
    return pkgs, provides

# Modules the guest loads, and those bench/qemu_linux.sh needs in the Linux around it.
GUEST_MODULES = ["fuse", "overlay"]
HOST_MODULES = ["netfs", "9pnet", "9pnet_virtio", "9p", "failover", "net_failover", "virtio_net",
                "irqbypass", "kvm", "kvm-amd"]

def save_kernel(tf):
    """The kernel and decompressed modules, all from one kernel package."""
    for m in tf.getmembers():
        base = os.path.basename(m.name)
        mod = base.removesuffix(".ko.gz")
        if m.name == "boot/vmlinuz-virt":
            data = tf.extractfile(m).read()
            out = os.path.join(HERE, "Image" if ARCH == "aarch64" else "bzImage")
            if data[4:8] == b"zimg":  # arm64 kernels come as a self-extracting EFI program
                at, size = struct.unpack_from("<II", data, 8)
                data = gzip.decompress(data[at:at + size])
        elif mod != base and (mod in GUEST_MODULES or ARCH == "x86_64" and mod in HOST_MODULES):
            folder = os.path.join(ROOT, "lib/modules") if mod in GUEST_MODULES else os.path.join(HERE, "qemu_modules")
            out, data = os.path.join(folder, mod + ".ko"), gzip.decompress(tf.extractfile(m).read())
        else:
            continue
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with open(out, "wb") as f:
            f.write(data)

def main():
    pkgs = {}
    provides = {}
    for repo in REPOS:
        p, pr = parse_index(repo)
        for k, v in p.items():
            pkgs.setdefault(k, v)
        for k, v in pr.items():
            provides.setdefault(k, v)

    seeds = [
        "busybox",
        "python3",
        "ripgrep",
        "git",
        "py3-numpy",
        "py3-pandas",
        "duckdb",
        "sqlite",
        "jq",
        "bc",
        "gawk",
        "curl",
        "linux-virt",
    ]
    needed = {}
    queue = list(seeds)
    while queue:
        req = queue.pop(0)
        base = req.split(">=")[0].split("<=")[0].split("~")[0].split("=")[0]
        if base.startswith("!") or base in ("/bin/sh", "cmd:sh"):
            continue
        pkg_name = provides.get(base)
        if not pkg_name:
            continue
        if pkg_name in needed:
            continue
        info = pkgs[pkg_name]
        needed[pkg_name] = info
        if pkg_name == "linux-virt":
            continue  # only the kernel and a few modules are taken, not what installs them
        for dep in info.get("D", "").split():
            queue.append(dep)

    print(f"Resolved {len(needed)} Alpine packages:")
    total_kb = 0
    for name, info in sorted(needed.items()):
        sz = int(info.get("S", 0)) // 1024
        total_kb += sz
        print(f"  {name} {info['V']} ({sz} KB)")
    print(f"Total compressed download: {total_kb / 1024:.2f} MiB")

    if os.path.exists(ROOT):
        sys.exit(f"{ROOT} exists already: move it away first, so that nothing old stays in the guest")
    os.makedirs(ROOT, exist_ok=True)
    with open(os.path.join(HERE, f"packages-{ARCH}.tsv"), "w") as f:
        f.write("package\tversion\tlicence\thomepage\tsource\taports commit\n")
        for name, i in sorted(needed.items()):
            f.write("\t".join([name, i["V"], i.get("L", ""), i.get("U", ""), f"{i['_repo']}/{i['o']}", i["c"]]) + "\n")
    for name, info in sorted(needed.items()):
        apk_url = f"{ALPINE_MIRROR}/{info['_repo']}/{ARCH}/{name}-{info['V']}.apk"
        apk_bytes = fetch_bytes(apk_url)
        # Alpine APK is concatenated gzip streams; tarfile r:* reads or extract sequentially
        bio = io.BytesIO(apk_bytes)
        with tarfile.open(fileobj=bio, mode="r:gz") as tf:
            if name == "linux-virt":
                save_kernel(tf)
                continue
            for m in tf.getmembers():
                if m.name.startswith((".", "boot/")):
                    continue
                # Skip huge docs/tests/pyc caches to keep snapshot lean & fast
                if any(x in m.name for x in ("/share/doc/", "/share/man/", "/__pycache__/", "/test/", "/tests/", "/idlelib/", "/tkinter/", "/ensurepip/", "lib/modules/", "lib/firmware/")):
                    continue
                target = os.path.join(ROOT, m.name.lstrip("/"))
                if m.isdir():
                    os.makedirs(target, exist_ok=True)
                elif m.issym():
                    os.makedirs(os.path.dirname(target), exist_ok=True)
                    if os.path.lexists(target):
                        os.unlink(target)
                    os.symlink(m.linkname, target)
                elif m.islnk():
                    os.makedirs(os.path.dirname(target), exist_ok=True)
                    link_src = os.path.join(ROOT, m.linkname.lstrip("/"))
                    if os.path.lexists(target):
                        os.unlink(target)
                    if os.path.exists(link_src):
                        os.link(link_src, target)
                elif m.isfile():
                    os.makedirs(os.path.dirname(target), exist_ok=True)
                    with open(target, "wb") as out:
                        out.write(tf.extractfile(m).read())
                    os.chmod(target, m.mode & 0o777)
    print("Extracted cleanly into", ROOT)

if __name__ == "__main__":
    main()
