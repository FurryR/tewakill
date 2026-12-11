# SPDX-License-Identifier: AGPL-3.0-or-later
# Build tewakill and the payloads it embeds.
#
# Cross toolchain root.  Default: ./toolchain (or set TC_ROOT=...).
# It must contain mips-linux-musl-cross/, aarch64/armv7 musl crosses and upx.
TC_ROOT ?= $(CURDIR)/toolchain
export TC_ROOT

CC      ?= cc
CFLAGS  ?= -O2 -Wall -Wextra
LD      ?= ld

# arm64 tewakill (same embedded MIPS exploit, arm64 host executable).
AARCH64_TC ?= $(TC_ROOT)/aarch64-linux-musl-cross/bin
AARCH64_CC ?= $(AARCH64_TC)/aarch64-linux-musl-gcc
AARCH64_LD ?= $(AARCH64_TC)/aarch64-linux-musl-ld

# armv7l tewakill (OpenWrt ipq53xx, Cortex-A7 + NEON/VFPv4, musl).
ARMV7_TC ?= $(TC_ROOT)/arm-linux-musleabihf-cross/bin
ARMV7_CC ?= $(ARMV7_TC)/arm-linux-musleabihf-gcc
ARMV7_LD ?= $(ARMV7_TC)/arm-linux-musleabihf-ld
ARMV7_CFLAGS ?= -march=armv7-a -mtune=cortex-a7 -mfpu=neon-vfpv4 -mfloat-abi=hard

EXP_BLOB := exp/exp
PERSIST_BLOB := build/persist_blob.tar.gz
PERSIST_SRC := persist/install.sh persist/install-host.sh persist/boot.sh persist/stage2.sh

all: tewakill

# The exploit is built by exp/Makefile with the MIPS musl toolchain.
$(EXP_BLOB):
	$(MAKE) -C exp

# Self-contained persistence bundle: scripts + the MIPS su binary.
$(PERSIST_BLOB): $(PERSIST_SRC) $(EXP_BLOB)
	rm -rf build/persist
	mkdir -p build/persist
	cp $(PERSIST_SRC) build/persist/
	cp $(EXP_BLOB) build/persist/su
	chmod 755 build/persist/*.sh build/persist/su
	tar -czf $@ -C build/persist .

persist_blob.o: $(PERSIST_BLOB)
	cd build && $(LD) -r -b binary -o ../$@ persist_blob.tar.gz

tewakill: tewakill.c persist_blob.o
	$(CC) $(CFLAGS) -o $@ tewakill.c persist_blob.o

persist_blob_arm64.o: $(PERSIST_BLOB)
	cd build && $(AARCH64_LD) -r -b binary -o ../$@ persist_blob.tar.gz

tewakill-arm64: tewakill.c persist_blob_arm64.o
	$(AARCH64_CC) -static -no-pie -s $(CFLAGS) -o $@ \
		tewakill.c persist_blob_arm64.o

persist_blob_armv7.o: $(PERSIST_BLOB)
	cd build && $(ARMV7_LD) -r -b binary -o ../$@ persist_blob.tar.gz

tewakill-armv7: tewakill.c persist_blob_armv7.o
	$(ARMV7_CC) -static -no-pie -s $(CFLAGS) $(ARMV7_CFLAGS) -o $@ \
		tewakill.c persist_blob_armv7.o

clean:
	$(MAKE) -C exp clean
	rm -rf build/persist
	rm -f build/persist_blob.tar.gz
	rm -f tewakill tewakill-arm64 tewakill-armv7
	rm -f persist_blob.o persist_blob_arm64.o persist_blob_armv7.o

.PHONY: all clean
