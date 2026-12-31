#!/bin/sh
# SPDX-FileCopyrightText: 2026 Timothy Middelkoop
# SPDX-License-Identifier: MPL-2.0

# Builds Trusted Firmware-A's bl31.bin for the Raspberry Pi 4 into build/rpi4/bl31.bin, from v2.16.0, pinned
# by commit, which it fetches, and by the checksum of what comes out. Does nothing if it's there.
#
# The checksum holds for Homebrew's aarch64-elf-gcc 16.2.0. Another compiler may give other octets: then this
# stops and names the checksum that it got, which BL31_SHA256 takes instead.
#
# On a Mac it needs Homebrew's make (gmake) and aarch64-elf-gcc, and the cross-compiler's archiver and objcopy
# named: by default Trusted Firmware-A picks up the Mac's, and the link fails.
# Erratum 1319367 is of every Cortex-A72, and Trusted Firmware-A leaves its workaround off for this board:
# without it, a speculative address translation while EL3 switches worlds can leave a wrong TLB entry.
set -eu
commit=87cc230066271910096e025cf07376dba6c361d8
sum=${BL31_SHA256:-5fd3419aacdfa677eddc9fb9e732f2b54282095945b57d3fa457115d2f173b83}
cd "$(dirname "$0")/../.."
out=$PWD/build/rpi4
src=$out/trusted-firmware-a
right() { echo "$sum  $1" | shasum -a 256 -c - >/dev/null 2>&1; }
right "$out/bl31.bin" && exit 0
if [ ! -e "$src/contrib/dtc/libfdt" ]; then
	mkdir -p "$src"
	git -C "$src" init -q
	git -C "$src" fetch -q --depth 1 https://github.com/TrustedFirmware-A/trusted-firmware-a.git $commit
	git -C "$src" checkout -q $commit
	git -C "$src" submodule update -q --init --depth 1 contrib/dtc
fi
[ "$(git -C "$src" rev-parse HEAD)" = $commit ] && [ -z "$(git -C "$src" status --porcelain)" ] ||
	{ echo "$src isn't at $commit, or has changes" >&2; exit 1; }
# From nothing, and with neither the time nor what git calls the commit in it.
rm -rf "$out/tfa"
mkdir -p "$out/tfa"
gmake -C "$src" -j4 PLAT=rpi4 DEBUG=0 ERRATA_A72_1319367=1 CROSS_COMPILE=aarch64-elf- AR=aarch64-elf-gcc-ar \
	OC=aarch64-elf-objcopy OD=aarch64-elf-objdump BUILD_STRING=87cc230 \
	'BUILD_MESSAGE_TIMESTAMP="from a pinned commit"' BUILD_BASE="$out/tfa" bl31 >"$out/tfa.log" 2>&1 ||
	{ tail -20 "$out/tfa.log" >&2; exit 1; }
built=$out/tfa/rpi4/release/bl31.bin
right "$built" || {
	echo "$built: another checksum than expected, by $(aarch64-elf-gcc --version | head -1). To take it:" >&2
	echo "export BL31_SHA256=$(shasum -a 256 "$built" | cut -d' ' -f1)" >&2
	exit 1
}
cp "$built" "$out/bl31.bin"
