#!/bin/sh
# Build the guest agent and pack the initramfs.
#   linux/build_initramfs.sh aarch64 | x86_64
# aarch64: linux/initrd_root        -> linux/initramfs_tools.cpio        (boots with linux/Image)
# x86_64:  linux/initrd_root_x86_64 -> linux/initramfs_tools_x86_64.cpio (boots with linux/bzImage)
# The kernel and the root folder come from linux/fetch_tools.py <arch>.
# Needs the Rust target <arch>-unknown-linux-musl (rustup target add ...).
set -eu
cd "$(dirname "$0")/.."
arch=$1
case $arch in
  aarch64) root=linux/initrd_root out=linux/initramfs_tools.cpio ;;
  x86_64) root=linux/initrd_root_x86_64 out=linux/initramfs_tools_x86_64.cpio ;;
  *) echo "unknown architecture $arch" >&2; exit 1 ;;
esac
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# On the machine Pataka is made on, heavy jobs take turns through a script called ctest.
turn=; if grep -qs chronos-ctest "$(command -v ctest)"; then turn="ctest exec --"; fi
$turn rustc --edition 2021 -O --target "$arch-unknown-linux-musl" \
  -C target-feature=+crt-static -C linker=rust-lld -C link-self-contained=yes \
  -C strip=symbols linux/agent_init.rs -o "$tmp/init"
install -m 755 "$tmp/init" "$root/init"
(cd "$root" && find . | LC_ALL=C sort | cpio -o -H newc --quiet) > "$out.new"
mv "$out.new" "$out"
