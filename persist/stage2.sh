#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Runs on the host as root from the modprobe helper (initial namespaces).
# Copies/starts the root daemon in the host mount namespace and disables
# the vendor telemetry/remote-management channels.
LOG=/tmp/tewakill.log
exec >>"$LOG" 2>&1
echo "[*] tewakill $(date)"

# Hard guard: this script is the modprobe helper, so it must be in the
# initial mount/PID namespace.  The container rootfs has neither marker.
if [ ! -e /proc/1/root/etc/rc3.d/S25mount-fs ] &&
   [ ! -x /proc/1/root/bin/bcm_boot_launcher ]; then
    echo "[-] not in host namespace, refusing to start su"
    exit 1
fi

# Proof for boot.sh: container sees this through /e8cvar = host /var.
touch /var/tmp/.tewakill-stage2.ok 2>/dev/null

# Only one stage2 at a time per boot.  Concurrent boot hooks would all run
# the exploit before the build hash file exists.
LOCK=/var/tmp/.tewakill-stage2.lock
if ! mkdir "$LOCK" 2>/dev/null; then
    exit 0
fi
trap 'rm -rf "$LOCK" 2>/dev/null' 0 2 15

ROOT=/opt/upt/apps/apps
SU=$ROOT/opt/tewakill/su
[ -x "$SU" ] || SU=/tmp/su

# telemetry processes/configs are handled by the exp daemon itself.

# --- su / dropbear ---
[ -x "$SU" ] || { echo "[-] no su at $SU"; exit 1; }

# Compatibility link only: /data is 2 MB jffs2, the binary stays in ubifs.
if [ -d /data ] && [ ! -L /data/su ]; then
    rm -f /data/su
    ln -s "$ROOT/opt/tewakill/su" /data/su 2>/dev/null
fi

# Do not unlink rootd.sock or kill dropbear here: the buildhash logic in
# su reuses the same build and hands the netns over on a different build.
# Keep /data/dropbear_ed25519_host_key: dropbear reuses it for stable SSH
# fingerprints across connections and reboots.
rm -f /data/dropbear "$ROOT/opt/tewakill/pw" 2>/dev/null

"$SU" -c true
echo "[*] su rc=$?"
