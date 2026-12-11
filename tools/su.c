/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Tiny setuid-root helper for TEWA-708G.
 *
 * Build (from repo root):
 *   TC=toolchain/mips32--glibc--stable-2018.11-1/bin
 *   $TC/mips-buildroot-linux-gnu-gcc -static -Os -s -march=mips32 -mabi=32 \
 *       -no-pie -o su tools/su.c
 *
 * Install (as root):
 *   cp su /opt/upt/apps/su && chown 0:0 /opt/upt/apps/su && chmod 4755 /opt/upt/apps/su
 *
 * Then from the low-privilege telnet account:
 *   /opt/upt/apps/su                 # interactive root sh
 *   /opt/upt/apps/su -c 'cmd ...'    # one command as root
 */
#include <stdio.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    (void)argc;

    if (geteuid() != 0) {
        fprintf(stderr, "su: not installed setuid-root\n");
        return 1;
    }

    /* Privileged process: these set real/effective/saved ids to 0. */
    if (setgid(0) != 0 || setuid(0) != 0) {
        perror("su: setuid");
        return 1;
    }
    if (getuid() != 0 || geteuid() != 0) {
        fprintf(stderr, "su: failed to become root\n");
        return 1;
    }

    argv[0] = "/bin/sh";
    execv("/bin/sh", argv);
    perror("su: execv");
    return 1;
}
