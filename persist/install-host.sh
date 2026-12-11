#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Install persistence from a host root shell, e.g.
#   /data/su -c 'sh /var/tmp/tk/install-host.sh'
# The bundle directory must contain boot.sh, stage2.sh and su.  It is safe to
# run from the installed directory itself (reinstall / update path).
set -eu

case $0 in
    */*) HERE=${0%/*} ;;
    *)   HERE=. ;;
esac
HERE=$(cd "$HERE" && pwd)
ROOT=/opt/upt/apps/apps
DIR=$ROOT/opt/tewakill

mkdir -p "$DIR" "$ROOT/etc"

# Install via rename: overwriting a running binary in place returns ETXTBSY.
# Running from the overlay means the files are already there; skip the copy.
if [ "$HERE" != "$DIR" ]; then
    for f in boot.sh stage2.sh install-host.sh; do
        [ -f "$HERE/$f" ] || continue
        cp "$HERE/$f" "$DIR/$f.new"
        chmod 755 "$DIR/$f.new"
        mv -f "$DIR/$f.new" "$DIR/$f"
    done
    cp "$HERE/su" "$DIR/su.new"
    chmod 4755 "$DIR/su.new"
    mv -f "$DIR/su.new" "$DIR/su"
fi

cat > "$DIR/rc.local.new" <<'EOS'
#!/bin/sh
[ -x /opt/tewakill/boot.sh ] && /opt/tewakill/boot.sh >/tmp/tewakill.log 2>&1 &
exit 0
EOS
chmod 755 "$DIR/rc.local.new"
mv -f "$DIR/rc.local.new" "$DIR/rc.local"

cp "$DIR/rc.local" "$ROOT/etc/rc.local.new"
chmod 755 "$ROOT/etc/rc.local.new"
mv -f "$ROOT/etc/rc.local.new" "$ROOT/etc/rc.local"

ln -sfn "$DIR/su" /data/su
sh "$DIR/stage2.sh"

# Remove the unprivileged staging copy.  The installed copy in the overlay is
# complete by this point; stage2 only uses $DIR.
case $HERE in
    /var/tmp/tk|/var/tk)
        rm -rf "$HERE" "$HERE.tgz"
        ;;
esac
