#!/bin/sh
# Rebuild the guest on this Mac: agent -> initramfs -> booted snapshot.
#   linux/build_guest.sh <pataka-binary> <out_snap_dir> [--ram=MiB] [--cpus=N]
# For the Linux version: build_initramfs.sh x86_64, then, on the Linux machine,
#   pataka linux-snap linux/bzImage linux/initramfs_tools_x86_64.cpio <out_snap_dir>
set -eu
cd "$(dirname "$0")/.."
bin=$1; out=$2; shift 2
linux/build_initramfs.sh aarch64
mkdir -p "$out"
"$bin" linux-snap linux/Image linux/initramfs_tools.cpio "$out" "$@"
