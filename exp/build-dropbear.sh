#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Rebuild the static dropbear embedded in exp.
#
# Minimal server:
#   - port 22, password auth only, root password from DROPBEAR_ROOT_PASSWORD
#   - Ed25519 host key only
#   - no pubkey/authfile, no forwarding, no client, no zlib/syslog/utmp
#
# Output: exp/dropbear-mips.upx (UPX-packed)
set -euo pipefail

DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
TC=${TC_ROOT:-"$DIR/../toolchain/mips-linux-musl-cross/bin"}
CROSS=${CROSS:-mips-linux-musl}
VERSION=2022.83
WORK=${WORK:-/tmp/opencode/dropbear-build}
UPX=${UPX:-"$DIR/../toolchain/upx"}

mkdir -p "$WORK"
cd "$WORK"
if [ ! -f "dropbear-$VERSION.tar.bz2" ]; then
    curl -fsSL -o "dropbear-$VERSION.tar.bz2" \
        "https://matt.ucc.asn.au/dropbear/releases/dropbear-$VERSION.tar.bz2"
fi
rm -rf "dropbear-$VERSION"
tar xjf "dropbear-$VERSION.tar.bz2"
cd "dropbear-$VERSION"

cat > localoptions.h <<'EOF'
/* One host key, one cipher, one KEX, one MAC. */
#define DROPBEAR_ED25519 1
#define DROPBEAR_RSA 0
#define DROPBEAR_RSA_SHA1 0
#define DROPBEAR_RSA_SHA256 0
#define DROPBEAR_DSS 0
#define DROPBEAR_ECDSA 0
#define DROPBEAR_ECDH 0
#define DROPBEAR_SK_KEYS 0

#define DROPBEAR_CHACHA20POLY1305 1
#define DROPBEAR_AES128 0
#define DROPBEAR_AES256 0
#define DROPBEAR_3DES 0
#define DROPBEAR_ENABLE_CTR_MODE 0
#define DROPBEAR_ENABLE_CBC_MODE 0
#define DROPBEAR_ENABLE_GCM_MODE 0
#define DROPBEAR_SHA2_256_HMAC 1
#define DROPBEAR_SHA1_HMAC 0
#define DROPBEAR_SHA1_96_HMAC 0
#define DROPBEAR_SHA2_512_HMAC 0

#define DROPBEAR_CURVE25519 1
#define DROPBEAR_DH_GROUP14_SHA1 0
#define DROPBEAR_DH_GROUP14_SHA256 0
#define DROPBEAR_DH_GROUP16 0
#define DROPBEAR_DH_GROUP1 0

/* Server only: password auth, no authorized_keys, no forwarding. */
#define DROPBEAR_CLIENT 0
#define DROPBEAR_SVR_PUBKEY_AUTH 0
#define DROPBEAR_SVR_AGENTFWD 0
#define DROPBEAR_X11FWD 0
#define DROPBEAR_SVR_LOCALTCPFWD 0
#define DROPBEAR_SVR_REMOTETCPFWD 0
#define DROPBEAR_USER_ALGO_LIST 0
#define DO_MOTD 0
#define DROPBEAR_SFTPSERVER 0
EOF

# root ignores /etc/shadow and compares against DROPBEAR_ROOT_PASSWORD.
python3 - <<'PY'
p = "svr-authpasswd.c"
s = open(p).read()
old = '''\tpassword = buf_getstring(ses.payload, &passwordlen);
\tif (valid_user && passwordlen <= DROPBEAR_MAX_PASSWORD_LEN) {'''
new = '''\tpassword = buf_getstring(ses.payload, &passwordlen);
\t/* exp: root uses a fixed password, not /etc/shadow */
\tif (valid_user && strcmp(ses.authstate.pw_name, "root") == 0) {
\t\tconst char *want = getenv("DROPBEAR_ROOT_PASSWORD");
\t\tint ok;

\t\tif (!want || !*want)
\t\t\twant = "useradmin";
\t\tok = (passwordlen == strlen(want) &&
\t\t      constant_time_memcmp(password, want, passwordlen) == 0);
\t\tm_burn(password, passwordlen);
\t\tm_free(password);
\t\tif (ok) {
\t\t\tdropbear_log(LOG_NOTICE, "Password auth succeeded for 'root'");
\t\t\tsend_msg_userauth_success();
\t\t} else {
\t\t\tdropbear_log(LOG_WARNING, "Bad password attempt for 'root'");
\t\t\tsend_msg_userauth_failure(0, 1);
\t\t}
\t\treturn;
\t}
\tif (valid_user && passwordlen <= DROPBEAR_MAX_PASSWORD_LEN) {'''
assert old in s, "svr-authpasswd hunk not found"
s = s.replace(old, new)

# Only root is accepted.  Drop the crypt()/shadow path entirely.
start = s.index('\tif (valid_user && passwordlen <= DROPBEAR_MAX_PASSWORD_LEN) {')
end = s.rindex('#endif')
s = s[:start] + ('\tm_burn(password, passwordlen);\n'
                 '\tm_free(password);\n'
                 '\tsend_msg_userauth_failure(0, 1);\n'
                 '}\n\n') + s[end:]
s = s.replace('\tchar * passwdcrypt = NULL; /* the crypt from /etc/passwd or /etc/shadow */\n'
              '\tchar * testcrypt = NULL; /* crypt generated from the user\'s password sent */\n', '')
open(p, "w").write(s)
PY

# libtommath is only needed for ECC/DH.  Do not pull it in unconditionally.
python3 - <<'PY'
p = "crypto_desc.c"
s = open(p).read()
s = s.replace('''/* Wrapper for libtommath */
static mp_err dropbear_rand_source(void* out, size_t size) {
\tgenrandom((unsigned char*)out, (unsigned int)size);
\treturn MP_OKAY;
}''','''#if DROPBEAR_ECC
/* Wrapper for libtommath */
static mp_err dropbear_rand_source(void* out, size_t size) {
\tgenrandom((unsigned char*)out, (unsigned int)size);
\treturn MP_OKAY;
}
#endif''')
s = s.replace('\tmp_rand_source(dropbear_rand_source);',
              '#if DROPBEAR_ECC\n\tmp_rand_source(dropbear_rand_source);\n#endif')
open(p, "w").write(s)
PY

# Ed25519 host key: generate in memory, never write a file.
python3 - <<'PY'
p = "svr-kex.c"
s = open(p).read()
old = '''#if DROPBEAR_ED25519
\t\tcase DROPBEAR_SIGNKEY_ED25519:
\t\t\tfn = ED25519_PRIV_FILENAME;
\t\t\tbreak;
#endif'''
new = '''#if DROPBEAR_ED25519
\t\tcase DROPBEAR_SIGNKEY_ED25519:
\t\t\t/* exp: ephemeral host key, no file */
\t\t\tseedrandom();
\t\t\tsvr_opts.hostkey->ed25519key = gen_ed25519_priv_key(256);
\t\t\treturn;
#endif'''
assert old in s, "svr-kex hostkey hunk not found"
s = s.replace(old, new)
s = s.replace('#include "gensignkey.h"',
              '#include "gensignkey.h"\n#include "gened25519.h"')
open(p, "w").write(s)
PY

CC="$TC/$CROSS-gcc" \
CFLAGS="-Os -march=mips32 -mabi=32 -fno-pie -ffunction-sections -fdata-sections" \
LDFLAGS="-static -no-pie -Wl,--gc-sections -s" \
./configure --host="$CROSS" --enable-static \
    --disable-zlib --disable-syslog --disable-shadow --disable-lastlog \
    --disable-utmp --disable-utmpx --disable-wtmp --disable-wtmpx \
    --disable-pututline --disable-pututxline --disable-harden >/dev/null

make -j"$(nproc)" PROGRAMS=dropbear >/dev/null

"$UPX" -9 -o "$DIR/dropbear-mips.upx" dropbear
echo "wrote $DIR/dropbear-mips.upx ($(wc -c < "$DIR/dropbear-mips.upx") bytes)"
