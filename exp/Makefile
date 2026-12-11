# SPDX-License-Identifier: AGPL-3.0-or-later
# Cross toolchain root (contains mips-linux-musl-cross/ and upx).
# Default: <repo>/toolchain.  Override TC_ROOT=... for another path.
ROOT    ?= $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/..)
TC_ROOT ?= $(ROOT)/toolchain

# TOOLCHAIN=musl  -> static musl, small binary (default)
# TOOLCHAIN=glibc -> buildroot glibc, previous toolchain
TOOLCHAIN ?= musl

MUSL_TC  ?= $(TC_ROOT)/mips-linux-musl-cross/bin
GLIBC_TC ?= $(TC_ROOT)/mips32--glibc--stable-2018.11-1/bin

ifeq ($(TOOLCHAIN),musl)
CC := $(MUSL_TC)/mips-linux-musl-gcc
LD := $(MUSL_TC)/mips-linux-musl-ld
else
CC := $(GLIBC_TC)/mips-buildroot-linux-gnu-gcc
LD := $(GLIBC_TC)/mips-buildroot-linux-gnu-ld
endif

# -Os + -s: shrink code and drop symbols.
# --gc-sections: drop unused libc code linked in by -static.
CFLAGS := -static -Os -s -march=mips32 -mabi=32 -no-pie \
          -ffunction-sections -fdata-sections -Wl,--gc-sections

# Embedded UPX-packed dropbear (see README.dropbear.md).
# The final exp is UPX-packed too; use `make UPX=true` for a raw one.
UPX ?= $(TC_ROOT)/upx
DROPBEAR_UPX := dropbear-mips.upx
DROPBEAR_OBJ := dropbear_blob.o

all: exp

exp: exp.c payload.S $(DROPBEAR_OBJ)
	$(CC) $(CFLAGS) -o $@ $^
	$(UPX) -9 $@

$(DROPBEAR_UPX):
	@echo "missing $@; run ./build-dropbear.sh" >&2
	@exit 1

$(DROPBEAR_OBJ): $(DROPBEAR_UPX)
	$(LD) -r -b binary -o $@ $<

clean:
	rm -f exp $(DROPBEAR_OBJ)

.PHONY: all clean
