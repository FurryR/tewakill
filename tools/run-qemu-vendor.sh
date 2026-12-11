#!/usr/bin/env bash
# Boot the real TEWA-708G squashfs rootfs under QEMU Malta.
#
# This is NOT the vendor BCM96848 kernel. It is a 4.1.45 Malta kernel
# rebuilt with CONFIG_SQUASHFS_XZ, so the unmodified vendor rootfs can be
# mounted. Vendor daemons that need BCM GPON/WiFi/NAND will fail; the point
# is a usable MIPS32r1 big-endian userland shell for inspecting binaries.
set -euo pipefail

DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
KERNEL=${KERNEL:-"$DIR/firmware/vmlinux-malta-r1-xz"}
ROOTFS=${ROOTFS:-"$DIR/firmware/rootfs.squashfs"}

[ -f "$KERNEL" ] || {
    echo "kernel not found: $KERNEL" >&2
    echo "set KERNEL=... (firmware images are not part of this repo)" >&2
    exit 1
}
[ -f "$ROOTFS" ] || {
    echo "rootfs not found: $ROOTFS" >&2
    echo "set ROOTFS=... (firmware images are not part of this repo)" >&2
    exit 1
}

exec qemu-system-mips \
  -M malta \
  -cpu 4Kc \
  -smp 1 \
  -m 230M \
  -kernel "$KERNEL" \
  -drive file="$ROOTFS",format=raw,if=ide,index=0,media=disk \
  -append 'console=ttyS0,115200 root=/dev/sda rootfstype=squashfs ro init=/bin/sh' \
  -display none \
  -serial stdio \
  -monitor none \
  -no-reboot \
  "$@"
