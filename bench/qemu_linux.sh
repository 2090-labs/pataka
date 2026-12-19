#!/bin/sh
# Try the Linux (x86_64, KVM) version on a machine without KVM: QEMU emulates an AMD PC with
# virtualization, a small Linux boots in it, and Pataka runs there. Far too slow for timings.
#   bench/qemu_linux.sh up            boot it (needs the files below)
#   bench/qemu_linux.sh run NAME      run the shell script on stdin there; NAME must be new
#   bench/qemu_linux.sh down          switch it off
# In there: /share is ~/.cache/pataka/qemu/share (with pataka, bzImage, initramfs.cpio, bench/),
# /data keeps snapshots. First:
#   python3 linux/fetch_tools.py x86_64 "$PWD/linux/initrd_root_x86_64"
#   linux/build_initramfs.sh x86_64
#   ctest exec -- env CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
#     CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS='-C target-feature=+crt-static -C link-self-contained=yes' \
#     cargo build --release --target x86_64-unknown-linux-musl
# Then, for example (pandas alone takes minutes to load, hence the long limits):
#   echo 'mkdir -p /data/snap; PATAKA_TURN_TIMEOUT=1500 /share/pataka linux-snap /share/bzImage /share/initramfs.cpio /data/snap' | bench/qemu_linux.sh run snap
#   echo 'PATAKA_TURN_TIMEOUT=600 PATAKA_TEST_SLOW=10 python3 -u /share/bench/check_fs.py /share/pataka /data/snap' | bench/qemu_linux.sh run fs
set -eu
cd "$(dirname "$0")/.."
work=$HOME/.cache/pataka/qemu

up() {
  # A folder of its own for each boot, so nothing old has to be removed.
  boot=$(mktemp -d "$work/boot.XXXXXX")
  jobs=$boot/jobs
  mkdir -p "$boot/root" "$jobs" "$work/share" "$work/data"
  ln -sfn "$jobs" "$work/jobs"
  cp "${PATAKA_LINUX:-$HOME/.cache/chronos-ctest/pataka/target/x86_64-unknown-linux-musl/release/pataka}" "$work/share/pataka"
  cp linux/bzImage "$work/share/"
  cp linux/initramfs_tools_x86_64.cpio "$work/share/initramfs.cpio"
  cp -R bench "$work/share/"
  cp -R linux/initrd_root_x86_64/. "$boot/root/"
  cp linux/qemu_modules/*.ko "$boot/root/lib/modules/"
  cat > "$boot/root/init" <<'INIT'
#!/bin/busybox sh
export PATH=/usr/local/bin:/usr/bin:/usr/sbin:/bin:/sbin HOME=/root
/bin/busybox mkdir -p /usr/local/bin /proc /sys /dev /tmp /root /share /data /jobs
/bin/busybox --install -s /usr/local/bin
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev
mkdir -p /dev/pts /dev/shm; mount -t devpts pts /dev/pts; mount -t tmpfs shm /dev/shm; mount -t tmpfs tmp /tmp
for m in netfs 9pnet 9pnet_virtio 9p failover net_failover virtio_net irqbypass kvm kvm-amd; do insmod /lib/modules/$m.ko; done
mount -t 9p -o trans=virtio,version=9p2000.L,msize=512000,cache=none share /share
mount -t 9p -o trans=virtio,version=9p2000.L,msize=512000,cache=none jobs /jobs
mount -t 9p -o trans=virtio,version=9p2000.L,msize=512000,cache=loose data /data
ifconfig lo 127.0.0.1 up; ifconfig eth0 10.0.2.15 up; route add default gw 10.0.2.2
echo nameserver 10.0.2.3 > /etc/resolv.conf; echo root:x:0:0:root:/root:/bin/sh > /etc/passwd
printf '#!/bin/sh\nshift 2\nexec sha256sum "$@"\n' > /usr/local/bin/shasum; chmod +x /usr/local/bin/shasum
[ -c /dev/kvm ] && touch /jobs/ready
while :; do
  for f in /jobs/*.sh; do
    [ -e "$f" ] || continue
    n=${f%.sh}; mv "$f" "$n.started"
    (sh "$n.started" > "$n.out" 2>&1 </dev/null; echo $? > "$n.rc") &
  done
  sleep 1
done
INIT
  chmod +x "$boot/root/init"
  (cd "$boot/root" && find . | cpio -o -H newc --quiet) | gzip -1 > "$boot/initramfs.gz"
  nohup qemu-system-x86_64 -M q35 -accel tcg,thread=multi,tb-size=768 -cpu max -smp 4 -m 2560 \
    -nodefaults -display none -no-reboot -serial "file:$boot/console.log" -pidfile "$work/pid" \
    -kernel linux/bzImage -initrd "$boot/initramfs.gz" -append "console=ttyS0 rdinit=/init panic=1 mitigations=off" \
    -virtfs "local,path=$work/share,mount_tag=share,security_model=none" \
    -virtfs "local,path=$jobs,mount_tag=jobs,security_model=none" \
    -virtfs "local,path=$work/data,mount_tag=data,security_model=none" \
    -netdev user,id=n -device virtio-net-pci,netdev=n > "$boot/qemu.log" 2>&1 < /dev/null &
  i=0
  until [ -e "$jobs/ready" ]; do
    i=$((i + 1)); [ $i -lt 300 ] || { echo "not up after 5 minutes; see $boot/console.log" >&2; exit 1; }
    sleep 1
  done
  echo "up, with /dev/kvm ($boot)"
}

run() {
  jobs=$work/jobs
  [ ! -e "$jobs/$1.started" ] || { echo "$1 ran already; use a new name" >&2; exit 1; }
  cat > "$jobs/$1.tmp" && mv "$jobs/$1.tmp" "$jobs/$1.sh"
  until [ -e "$jobs/$1.out" ]; do sleep 1; done
  tail -n +1 -f "$jobs/$1.out" & t=$!
  until [ -e "$jobs/$1.rc" ]; do sleep 1; done
  sleep 1; kill $t
  exit "$(cat "$jobs/$1.rc")"
}

case ${1:-} in
  up) mkdir -p "$work"; up ;;
  run) run "$2" ;;
  down) kill "$(cat "$work/pid")" ;;
  *) sed -n '2,20p' "$0"; exit 1 ;;
esac
