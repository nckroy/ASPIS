#!/bin/sh
# SPDX-FileCopyrightText: 2026 Timothy Middelkoop
# SPDX-License-Identifier: MPL-2.0

# Builds what tools/rpi4/card.py puts on a card, each a folder with a config.txt and a boot.img in build/rpi4:
#   tools/rpi4/build.sh          aspis, the production build, and bench
#   tools/rpi4/build.sh test     aspis-test, whose log and boot monitor are on the USB-C port, and bench
#   tools/rpi4/build.sh bench    bench alone
set -eu
cd "$(dirname "$0")/../.."
out=build/rpi4
mkdir -p $out
case ${1:-} in
'') flavor=production name=aspis option='' ;;
test) flavor=test name=aspis-test option=--test-build ;;
bench) flavor='' ;;
*) echo "usage: tools/rpi4/build.sh [test|bench]" >&2; exit 2 ;;
esac
if [ -n "$flavor" ]; then
	cargo xtask build --rpi4 $option
	# The firmware's watchdog resets a board whose loader hangs within 15 s. ASPIS has its own after that.
	INITFS=build/$flavor/rpi4/initfs.img tools/rpi4/bootimg.sh build/$flavor/rpi4/loader.bin $out/$name kernel_watchdog_timeout=15
fi
src=tools/rpi4/bench
aarch64-elf-gcc -O2 -Wall -Wextra -ffreestanding -nostdlib -mgeneral-regs-only -mstrict-align \
	-fpie -static -Wl,-Ttext=0,-e,_start,--no-warn-rwx-segments -o $out/bench.elf \
	$src/start.S $src/bench.c $src/usb.c $src/sd.c $src/gpt.c
# Linked for 0 and run at 0x80000, with nothing to relocate it: a table of addresses would be wrong.
if aarch64-elf-readelf -SW $out/bench.elf | grep -q ' \.got '; then
	echo "bench.elf has a .got: declare the symbols it holds hidden" >&2
	exit 1
fi
aarch64-elf-objcopy -O binary $out/bench.elf $out/bench.bin
tools/rpi4/bootimg.sh $out/bench.bin $out/bench
