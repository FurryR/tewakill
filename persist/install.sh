#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Install tewakill persistence from inside the SAF LXC container (as root).
#
# usage: install.sh [su-binary]
#
#   [su-binary]     optional MIPS exp to store as /opt/tewakill/su
#
# No password is stored.  The daemon reads /data/psi itself.
#
# Everything is written to the container's writable overlay, which is the
# host ubifs volume /opt/upt/apps/apps.  It survives reboot.
set -eu

SU=${1:-}
case $0 in
    */*) HERE=${0%/*} ;;
    *)   HERE=. ;;
esac
HERE=$(cd "$HERE" && pwd)
DIR=/opt/tewakill

mkdir -p "$DIR"

# Install via rename: overwriting a running binary in place returns ETXTBSY.
for f in boot.sh stage2.sh install-host.sh; do
    [ -f "$HERE/$f" ] || continue
    cp "$HERE/$f" "$DIR/$f.new"
    chmod 755 "$DIR/$f.new"
    mv -f "$DIR/$f.new" "$DIR/$f"
done

rm -f "$DIR/pw"

if [ -n "$SU" ] && [ -f "$SU" ]; then
    cp "$SU" "$DIR/su.new"
    chmod 4755 "$DIR/su.new"
    mv -f "$DIR/su.new" "$DIR/su"
fi

cat > "$DIR/rc.local.new" <<'EOF'
#!/bin/sh
[ -x /opt/tewakill/boot.sh ] && /opt/tewakill/boot.sh >/tmp/tewakill.log 2>&1 &
exit 0
EOF
chmod 755 "$DIR/rc.local.new"
mv -f "$DIR/rc.local.new" "$DIR/rc.local"

# Overlay copy-up: shadows the framework /etc/rc.local in the rw upper layer.
cp "$DIR/rc.local" /etc/rc.local.new
chmod 755 /etc/rc.local.new
mv -f /etc/rc.local.new /etc/rc.local

echo "[+] installed to $DIR"
echo "[+] /etc/rc.local -> $DIR/boot.sh"
