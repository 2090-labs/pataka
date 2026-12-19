#!/usr/bin/env python3
"""Gather the source code of every package in the guest:  linux/fetch_sources.py <out_dir>

Reads linux/packages-*.tsv (from fetch_tools.py). For each package: Alpine's build recipe and
patches at the commit it was built from, and the original source archives, each checked against
the recipe's sha512. Their licence texts are also copied to <out_dir>/licences, for the guest's
archive."""
import concurrent.futures, csv, glob, hashlib, io, os, re, subprocess, sys, tarfile, tempfile, time
import urllib.parse, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
APORTS = "https://github.com/alpinelinux/aports.git"  # Alpine's own mirror of its recipes
DISTFILES = "https://distfiles.alpinelinux.org/distfiles"


def fetch(url, tries=4):
    for n in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "pataka-sources"}), timeout=120) as r:
                return r.read()
        except Exception:
            if n == tries - 1:
                raise
            time.sleep(3 * (n + 1))


def package(out, recipes, release, source, commit, version):
    folder = os.path.join(out, f"{source.split('/')[1]}-{version}")
    os.makedirs(folder, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(recipes[commit, source])) as tf:
        for m in tf.getmembers():
            if m.isfile():
                with open(os.path.join(folder, os.path.basename(m.name)), "wb") as f:
                    f.write(tf.extractfile(m).read())
    recipe = open(os.path.join(folder, "APKBUILD")).read()
    sums = re.search(r'sha512sums="(.*?)"', recipe, re.S)
    got = 0
    for line in (sums[1] if sums else "").split("\n"):
        if not line.strip():
            continue
        want, name = line.split()
        path = os.path.join(folder, name)
        if not os.path.exists(path):
            data = fetch(f"{DISTFILES}/{release}/{urllib.parse.quote(name)}")
            with open(path, "wb") as f:
                f.write(data)
        if hashlib.sha512(open(path, "rb").read()).hexdigest() != want:
            raise SystemExit(f"{name} of {source} does not match its checksum")
        got += 1
    return f"{source} {version}: {got} files"


LICENCE = re.compile(r"(?i)^(copying|licen[cs]e|copyright|notice|unlicense)[^/]*$")


def licences(out):
    """Copy the licence texts in the top two levels of every source archive."""
    for path in sorted(glob.glob(os.path.join(out, "*", "*"))):
        if not tarfile.is_tarfile(path):
            continue
        package = os.path.basename(os.path.dirname(path))
        with tarfile.open(path) as tf:
            for m in tf:
                parts = m.name.removeprefix("./").split("/")
                if not m.isfile() or len(parts) > 3 or len(parts) == 3 and "licen" not in parts[1].lower() or not LICENCE.match(parts[-1]) and len(parts) < 3:
                    continue
                to = os.path.join(out, "licences", package, "-".join(parts[1:]) or parts[0])
                os.makedirs(os.path.dirname(to), exist_ok=True)
                with open(to, "wb") as f:
                    f.write(tf.extractfile(m).read())


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    out = sys.argv[1]
    release = "v" + re.search(rb"branch: v([\d.]+)", fetch("https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64/latest-releases.yaml"))[1].decode()
    todo = set()
    for tsv in glob.glob(os.path.join(HERE, "packages-*.tsv")):
        for row in csv.DictReader(open(tsv), delimiter="\t"):
            todo.add((row["source"], row["aports commit"], row["version"]))
    only = os.environ.get("ONLY", "").split()
    todo = sorted(t for t in todo if not only or t[0] in only)
    with tempfile.TemporaryDirectory() as repo:
        git = lambda *a: subprocess.run(["git", "-C", repo, *a], check=True, stdout=subprocess.PIPE).stdout
        git("init", "-q")
        git("remote", "add", "origin", APORTS)
        git("fetch", "-q", "--depth=1", "--filter=blob:none", "origin", *sorted({t[1] for t in todo}))
        recipes = {(commit, source): git("archive", commit, source) for source, commit, _ in todo}
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        for done in pool.map(lambda t: package(out, recipes, release, *t), todo):
            print(done, flush=True)
    licences(out)


main()
