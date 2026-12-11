#!/bin/sh
# Read-only full flash dump for TEWA-708G.
# Writes raw MTD partitions + UBI block images + metadata to external USB.
# Run as root.  Default output: /mnt/usb1_1/mtd_dump
#
# Usage: sh /var/dump_mtd.sh [OUTDIR]
# Nothing on the flash is written; only /dev/mtdXro is read.

OUT=${1:-/mnt/usb1_1/mtd_dump}
MTD=/dev
BS=131072

if [ ! -r /dev/mtd0ro ]; then
    echo "ERROR: need root (cannot read /dev/mtd0ro)" >&2
    exit 1
fi

mkdir -p "$OUT/raw" "$OUT/meta" || exit 1
echo "output: $OUT"
echo "start:  $(date)"

# --- metadata -------------------------------------------------------------
cat /proc/mtd          > "$OUT/meta/proc_mtd.txt"
cat /proc/partitions   > "$OUT/meta/proc_partitions.txt"
cat /proc/mounts       > "$OUT/meta/proc_mounts.txt"
cat /proc/cmdline      > "$OUT/meta/proc_cmdline.txt" 2>/dev/null
uname -a               > "$OUT/meta/uname.txt" 2>&1
dmesg                  > "$OUT/meta/dmesg.txt" 2>&1
if [ -r /proc/config.gz ]; then
    cp /proc/config.gz "$OUT/meta/proc_config.gz"
fi
ls -l /dev/mtd* /dev/mtdblock* /dev/ubi* /dev/ubiblock* \
    > "$OUT/meta/dev_nodes.txt" 2>&1

# --- raw MTD partitions ---------------------------------------------------
# /proc/mtd:
#   mtd0: 014e0000 00020000 "rootfs"
while read -r dev size erase name; do
    case "$dev" in
        mtd*:) ;;
        *) continue ;;
    esac
    dev=${dev%:}
    idx=${dev#mtd}
    name=${name#\"}
    name=${name%\"}
    [ -n "$name" ] || name=unnamed
    src="$MTD/${dev}ro"
    dst="$OUT/raw/mtd${idx}_${name}.bin"
    echo "dumping $src -> $dst ($size)"
    dd if="$src" of="$dst" bs=$BS 2> "$OUT/raw/mtd${idx}.dd.log"
    rc=$?
    if [ $rc -ne 0 ]; then
        echo "  WARNING: dd rc=$rc for $src" >&2
    fi
    wc -c "$dst"      >> "$OUT/meta/sizes.txt" 2>&1
    md5sum "$dst"     >> "$OUT/meta/md5sums.txt" 2>&1
done < /proc/mtd

# --- UBI block devices (easy squashfs images) -----------------------------
for b in /dev/ubiblock*; do
    [ -r "$b" ] || continue
    bn=${b##*/}
    dst="$OUT/raw/${bn}.bin"
    echo "dumping $b -> $dst"
    dd if="$b" of="$dst" bs=$BS 2> "$OUT/raw/${bn}.dd.log"
    [ $? -ne 0 ] && echo "  WARNING: dd rc=$? for $b" >&2
    wc -c "$dst"  >> "$OUT/meta/sizes.txt" 2>&1
    md5sum "$dst" >> "$OUT/meta/md5sums.txt" 2>&1
done

sync
echo "done:   $(date)"
echo "files:"
ls -l "$OUT/raw" "$OUT/meta"
echo "DUMP_ALL_DONE"
