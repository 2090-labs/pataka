#!/bin/sh
# Installs Pataka (beta) for this user: the `pataka` program and its guest, a small Linux that is booted once
# here and saved. Nothing runs as root. Every download is checked against the release's SHA256SUMS.
#
#   curl -fsSL https://raw.githubusercontent.com/2090-labs/pataka/main/install.sh | sh
#
#   PATAKA_VERSION      a release tag (default: the one below)
#   PATAKA_INSTALL_DIR  where the program goes (default ~/.local/bin)
#   PATAKA_HOME         where the guest goes (default ~/.local/share/pataka)
#   PATAKA_BASE_URL     where the files come from (a mirror, or file:// for tests)
#
# To remove it: delete ~/.local/bin/pataka and ~/.local/share/pataka.
set -eu

# Everything runs from main at the end, so a download of this script cut off halfway runs nothing.
main() {
version=${PATAKA_VERSION:-v0.1.0-beta.1}
bin=${PATAKA_INSTALL_DIR:-$HOME/.local/bin}
home=${PATAKA_HOME:-$HOME/.local/share/pataka}
base=${PATAKA_BASE_URL:-https://github.com/2090-labs/pataka/releases/download/$version}

case "$(uname -s)/$(uname -m)" in
  Darwin/arm64)
    target=aarch64-apple-darwin arch=aarch64 kernel=Image
    [ "$(sysctl -n kern.hv_support 2>/dev/null)" = 1 ] || fail "this Mac does not offer virtualization to programs (kern.hv_support is not 1; a Mac that is itself a virtual machine often lacks it)" ;;
  Linux/x86_64 | Linux/amd64)
    target=x86_64-unknown-linux-musl arch=x86_64 kernel=bzImage
    [ -e /dev/kvm ] || fail "there is no /dev/kvm: turn virtualization on in the firmware, or use a machine or cloud instance that offers it"
    { [ -r /dev/kvm ] && [ -w /dev/kvm ]; } || fail "you may not use /dev/kvm. Run: sudo usermod -aG kvm $(id -un)   then log in again" ;;
  *) fail "Pataka runs on Apple silicon Macs and on x86-64 Linux with KVM, not on $(uname -s) $(uname -m)" ;;
esac
for c in curl tar gzip; do command -v $c >/dev/null || fail "needs $c"; done
if command -v sha256sum >/dev/null; then sha="sha256sum"; else sha="shasum -a 256"; fi

dest=$home/$version
mkdir -p "$bin" "$home"
free=$(df -Pk "$home" | awk 'NR == 2 { print int($4 / 1024) }')
[ "$free" -ge 2500 ] || fail "needs 2.5 GB free in $home; there are $free MB"
tmp=$(mktemp -d "$home/install.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
trap 'exit 130' INT TERM

say "Pataka $version for $target"
fetch SHA256SUMS
fetch "pataka-$target.tar.gz"
fetch "pataka-guest-$arch.tar.gz"
(cd "$tmp" && tar -xzf "pataka-$target.tar.gz" && mkdir guest && tar -xzf "pataka-guest-$arch.tar.gz" -C guest)
"$tmp/pataka" --version >/dev/null || fail "the downloaded program does not run here"

say "Booting the guest once and saving it (about 1 GB)"
mkdir "$tmp/snap"
"$tmp/pataka" linux-snap "$tmp/guest/$kernel" "$tmp/guest/initramfs.cpio" "$tmp/snap" >"$tmp/boot.log" 2>&1 </dev/null ||
  { tail -n 15 "$tmp/boot.log" >&2; fail "the guest did not boot"; }
out=$("$tmp/pataka" linux-run "$tmp/snap" 'echo it works' 2>"$tmp/run.log" </dev/null) || true
[ "$out" = "it works" ] || { tail -n 15 "$tmp/run.log" >&2; fail "the saved guest does not run"; }

# The program and its guest belong together, so they are replaced together, and only now. A guest that is
# there already stays: worlds saved with --state only open with the guest they began on.
mkdir -p "$dest"
if [ -e "$dest/snap/snap.mem" ]; then
  say "Keeping the guest in $dest/snap"
else
  mv "$tmp/snap" "$dest/snap"
fi
cp "$tmp"/LICENSE "$tmp"/NOTICE "$dest/"
cp "$tmp/guest/PACKAGES.tsv" "$dest/"
mv -f "$tmp/pataka" "$bin/pataka"
ln -sfn "$version/snap" "$home/snap"

say ""
say "Installed $("$bin/pataka" --version) in $bin, its guest in $home/snap"
case ":$PATH:" in *":$bin:"*) ;; *) say "($bin is not on your PATH; the commands below work anyway)" ;; esac
say ""
say "Try it:"
say "  $bin/pataka linux-py $home/snap 'import platform; print(platform.platform())'"
say ""
say "Give it to Claude Code, from your project's folder:"
say "  claude mcp add pataka -- $bin/pataka mcp $home/snap \"\$PWD\""
say ""
say "Beta: no outside security review yet. See https://github.com/2090-labs/pataka#limits"
}

say() { printf '%s\n' "$*"; }
fail() { printf 'pataka: %s\n' "$*" >&2; exit 1; }

fetch() {
  say "Downloading $1"
  curl -fL --progress-bar --retry 5 --retry-delay 2 -C - -o "$tmp/$1" "$base/$1" || fail "could not download $base/$1"
  [ "$1" = SHA256SUMS ] && return 0
  want=$(awk -v f="$1" '$2 == f { print $1 }' "$tmp/SHA256SUMS")
  [ -n "$want" ] || fail "$1 is not in SHA256SUMS"
  [ "$(cd "$tmp" && $sha "$1" | cut -d' ' -f1)" = "$want" ] || fail "$1 does not match its checksum"
}

main "$@"
