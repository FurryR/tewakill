# TEWA-708G target notes

Collected read-only over the stock telnet account.  Firmware images, MTD
dumps, PSI, credentials and serial numbers are not part of this repository.

## uname

```text
Linux 127.0.0.1 4.1.45 #1 SMP PREEMPT Thu Sep 12 14:30:48 CST 2019 mips
```

```text
Linux version 4.1.45 (publisher@compiler.ty.sc BC96 Revision: 5326) (gcc version 5.3.0 (Buildroot 2016.02) ) #1 SMP PREEMPT Thu Sep 12 14:30:48 CST 2019
```

```text
irqaffinity=0
```

## CPU

```text
system type             : 968488X41
machine                 : Unknown
processor               : 0
cpu model               : Broadcom BMIPS4350 V8.1
BogoMIPS                : 598.01
isa                     : mips1 mips2 mips32r1
processor               : 1
cpu model               : Broadcom BMIPS4350 V8.1
BogoMIPS                : 606.20
isa                     : mips1 mips2 mips32r1
```

- 2 cores
- MIPS32r1
- big-endian (`CONFIG_CPU_BIG_ENDIAN=y`)

## Memory

```text
MemTotal:         228188 kB
MemFree:           18420 kB
MemAvailable:      79212 kB
Buffers:           13484 kB
Cached:            60212 kB
SwapTotal:             0 kB
```

## MTD layout

```text
dev:    size   erasesize  name
mtd0: 014e0000 00020000 "rootfs"
mtd1: 014e0000 00020000 "rootfs_update"
mtd2: 00200000 00020000 "data"
mtd3: 00020000 00020000 "nvram"
mtd4: 014e0000 00020000 "image_update"
mtd5: 014e0000 00020000 "image"
mtd6: 00600000 00020000 "usrex"
mtd7: 04d20000 00020000 "saf"
mtd8: 00900000 00020000 "frwk1"
mtd9: 00900000 00020000 "frwk2"
mtd10: 03b20000 00020000 "apps"
mtd11: 00f04000 0001f000 "rootfs_ubifs"
mtd12: 0001f000 0001f000 "METADATA"
mtd13: 0001f000 0001f000 "METADATACOPY"
mtd14: 00447d26 0001f000 "filestruct_full.bin"
mtd15: 00535000 0001f000 "usrex_ubi"
mtd16: 0388d000 0001f000 "apps"
mtd17: 0081d000 0001f000 "frwk1_ubi"
mtd18: 0081d000 0001f000 "frwk2_ubi"
```

| MTD | Size (hex) | Size |
|---|---:|---:|
| mtd0 rootfs | 0x014e0000 | 20.875 MiB |
| mtd1 rootfs_update | 0x014e0000 | 20.875 MiB |
| mtd2 data | 0x00200000 | 2.000 MiB |
| mtd3 nvram | 0x00020000 | 128 KiB |
| mtd4 image_update | 0x014e0000 | 20.875 MiB |
| mtd5 image | 0x014e0000 | 20.875 MiB |
| mtd6 usrex | 0x00600000 | 6.000 MiB |
| mtd7 saf | 0x04d20000 | 77.125 MiB |
| mtd8 frwk1 | 0x00900000 | 9.000 MiB |
| mtd9 frwk2 | 0x00900000 | 9.000 MiB |
| mtd10 apps | 0x03b20000 | 59.125 MiB |
| mtd11 rootfs_ubifs | 0x00f04000 | 15.016 MiB |
| mtd12 METADATA | 0x0001f000 | 124 KiB |
| mtd13 METADATACOPY | 0x0001f000 | 124 KiB |
| mtd14 filestruct_full.bin | 0x00447d26 | 4.281 MiB |
| mtd15 usrex_ubi | 0x00535000 | 5.207 MiB |
| mtd16 apps | 0x0388d000 | 56.551 MiB |
| mtd17 frwk1_ubi | 0x0081d000 | 8.113 MiB |
| mtd18 frwk2_ubi | 0x0081d000 | 8.113 MiB |

## Block devices

```text
major minor  #blocks  name
   1        0      16384 ram0
  31        0      21376 mtdblock0
  31        1      21376 mtdblock1
  31        2       2048 mtdblock2
  31        3        128 mtdblock3
  31        4      21376 mtdblock4
  31        5      21376 mtdblock5
  31        6       6144 mtdblock6
  31        7      78976 mtdblock7
  31        8       9216 mtdblock8
  31        9       9216 mtdblock9
  31       10      60544 mtdblock10
  31       11      15376 mtdblock11
  31       12        124 mtdblock12
  31       13        124 mtdblock13
  31       14       4383 mtdblock14
 254        0      15376 ubiblock0_0
  31       15       5332 mtdblock15
 254      128       5332 ubiblock1_0
  31       16      57908 mtdblock16
  31       17       8308 mtdblock17
  31       18       8308 mtdblock18
```

## Mounts

```text
/dev/root on / type squashfs (ro,relatime)
devtmpfs on /dev type devtmpfs (rw,relatime,size=113976k,nr_inodes=28494,mode=755)
proc on /proc type proc (rw,nosuid,nodev,noexec,relatime)
tmpfs on /var type tmpfs (rw,nosuid,relatime)
tmpfs on /mnt type tmpfs (rw,nosuid,nodev,noexec,relatime,size=16k,mode=755)
sysfs on /sys type sysfs (rw,nosuid,nodev,noexec,relatime)
debugfs on /sys/kernel/debug type debugfs (rw,relatime)
/dev/ubiblock1_0 on /usrex type squashfs (ro,relatime)
mtd:data on /data type jffs2 (rw,relatime)
cgroup on /sys/fs/cgroup type tmpfs (rw,relatime)
...
ubi2:apps on /opt/upt/apps type ubifs (rw,sync,relatime,compr=zlib)
tmpfs on /lib/lxc/rootfs type tmpfs (rw,relatime)
/dev/mtdblock17 on /opt/upt/framework type squashfs (ro,relatime)
devpts on /dev/pts type devpts (rw,relatime,mode=600,ptmxmode=666)
```

## Filesystem usage

Raw BusyBox `df -k` output (units as reported by this build):

```text
Filesystem           1024-blocks    Used Available Use% Mounted on
/dev/root                65890     65890         0 100% /
devtmpfs             134105675         0 134105675   0% /dev
tmpfs                134242162  10551868 123690295   8% /var
tmpfs                    18826         0     18826   0% /mnt
/dev/ubiblock1_0         23532     23532         0 100% /usrex
mtd:data               2409704    522416   1887288  22% /data
cgroup               134242162         0 134242162   0% /sys/fs/cgroup
ubi2:apps             60854439   3576904  54128917   6% /opt/upt/apps
tmpfs                134242162         0 134242162   0% /lib/lxc/rootfs
/dev/mtdblock17         136487    136487         0 100% /opt/upt/framework
```

Notes:

- `/` is squashfs, read-only
- `/data` is jffs2, writable, about 1.8 MiB free
- `/opt/upt/apps` is ubifs, writable, about 51.6 MiB free
- `/var` is tmpfs, about 118 MiB free, RAM-backed

## Permissions

```text
crw-rw----  root root  /dev/mtd*
brw-rw----  root root  /dev/mtdblock*
-r--------   root root  /proc/kcore
crw-r-----   root mem   /dev/mem
c---------   root kmem  /dev/kmem
```

`telnetuser` is UID 100, so MTD and kernel memory are not readable.

## Kernel config highlights

```text
CONFIG_CPU_BIG_ENDIAN=y
CONFIG_CPU_MIPS32_R1=y
CONFIG_SMP=y
CONFIG_PREEMPT=y
CONFIG_USER_NS=y
CONFIG_NET_NS=y
CONFIG_NET_CLS_ROUTE4=y
CONFIG_NET_CLS_TCINDEX=y
CONFIG_NET_CLS_ACT=y
CONFIG_PACKET=y
CONFIG_NETFILTER=y
CONFIG_NETFILTER_XTABLES=y
# CONFIG_NF_TABLES is not set
# CONFIG_BPF_SYSCALL is not set
# CONFIG_KEYS is not set
# CONFIG_CHECKPOINT_RESTORE is not set
# CONFIG_IP_DCCP is not set
# CONFIG_SECCOMP is not set
CONFIG_KALLSYMS=y
# CONFIG_KALLSYMS_ALL is not set
CONFIG_DEVMEM=y
CONFIG_FUSE_FS=y
CONFIG_OVERLAY_FS=y
```

## Access

```text
telnet 127.0.0.1 2323
user: telnetuser
uid: 100
```
