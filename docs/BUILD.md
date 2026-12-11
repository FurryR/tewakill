# Build

## Cross toolchain

The exploit is built with a MIPS32 big-endian musl toolchain.  The tested one
is `musl.cc` `mips-linux-musl-cross.tgz` (GCC 11.2.1).  This repository
expects it in `toolchain/`:

```text
toolchain/
  mips-linux-musl-cross/bin/mips-linux-musl-gcc
  upx
```

`TC_ROOT=/path/to/toolchain` overrides that default.  The arm builds
additionally need `musl.cc` cross toolchains in the same directory
(`aarch64-linux-musl-cross`, `arm-linux-musleabihf-cross`), or set
`AARCH64_TC` / `ARMV7_TC`:

```sh
make tewakill-arm64
make tewakill-armv7
```

The old buildroot glibc toolchain is still selectable:

```sh
make -C exp TOOLCHAIN=glibc
```

but the default and tested build is musl.

## UPX

The final `exp` and the embedded dropbear are UPX-packed.  Use UPX 5.x
with the `linux/mips` stub:

```sh
# from https://github.com/upx/upx/releases
cp upx-5.*-amd64_linux/upx toolchain/upx
chmod +x toolchain/upx
```

For a raw, unpacked binary:

```sh
make -C exp UPX=true
```

## dropbear

`exp/build-dropbear.sh` downloads dropbear 2022.83, applies the small source
changes described in `DROPBEAR.md`, builds it with the same musl toolchain,
and produces `exp/dropbear-mips.upx`.  CI runs the same script for every
release; the repository does not store the resulting binaries.

```sh
cd exp
./build-dropbear.sh
make
```

The resulting `exp` is UPX-packed.  `make` then copies it into the
`tewakill` uploader as raw data.

## QEMU

Firmware images are **not** included.  `tools/run-qemu-vendor.sh` boots a
vendor rootfs with a rebuilt Malta kernel:

```sh
KERNEL=/path/to/vmlinux-malta-r1-xz \
ROOTFS=/path/to/rootfs.squashfs \
./tools/run-qemu-vendor.sh
```

The kernel must have `CONFIG_SQUASHFS_XZ` and the userland needs the vendor
`/init`.  This is only for inspecting the userland; it is not the vendor
BCM96848 kernel.

## Test status

- Exploit + `su`: verified in QEMU Malta with the vendor rootfs.
- Dropbear: verified with password login, Ed25519 host key, memfd + UPX
  self-extraction, on the same 4.1.45 kernel.
- LuCI uploader: login/token/`setAppParas`/transfer paths tested against a
  mock; test on a real unit before relying on it.
