#!/bin/sh
# SPDX-FileCopyrightText: 2026 Timothy Middelkoop
# SPDX-License-Identifier: MPL-2.0

# Makes a boot folder, a config.txt and a boot.img, of a program that is to run under Trusted Firmware-A:
#   tools/rpi4/bootimg.sh <program.bin> <folder> [config.txt line]...
# INITFS=<file> adds an initial image, which the firmware puts at 128 MiB in RAM.
# SIGN_KEY=<RSA-2048 key, .pem> adds boot.sig, for a board whose bootloader asks for signatures (SIGNED_BOOT=1).
# That takes a clone of github.com/raspberrypi/usbboot, in USBBOOT.
#
# The same files give the same boot.img, whenever and wherever it is made, with the same mtools: the dates,
# the volume's number, the files' order and the size are fixed.
set -eu
export LC_ALL=C # the order of *
prog=$(realpath "$1")
initfs=${INITFS:+$(realpath "$INITFS")}
key=${SIGN_KEY:+$(realpath "$SIGN_KEY")}
mkdir -p "$2"
out=$(realpath "$2")
shift 2
cd "$(dirname "$0")/../.."
tools/rpi4/firmware.sh
tools/rpi4/tfa.sh
fw=build/rpi4/firmware files=$out/files
rm -rf "$files" "$out/boot.img" "$out/boot.sig"
mkdir -p "$files/overlays"
cp "$prog" "$files/program.bin"
cp build/rpi4/bl31.bin "$fw/start4.elf" "$fw/fixup4.dat" "$fw/bcm2711-rpi-400.dtb" "$fw/bcm2711-rpi-4-b.dtb" "$files/"
cp "$fw/overlays/disable-bt.dtbo" "$fw/overlays/overlay_map.dtb" "$fw/overlays/README" "$files/overlays/"
cat >"$files/config.txt" <<'CFG'
arm_64bit=1
armstub=bl31.bin
enable_gic=1
kernel=program.bin
enable_uart=1
uart_2ndstage=1
dtoverlay=disable-bt
disable_overscan=1
CFG
if [ -n "$initfs" ]; then
	cp "$initfs" "$files/initfs.img"
	echo 'initramfs initfs.img 0x8000000' >>"$files/config.txt"
fi
for line; do echo "$line" >>"$files/config.txt"; done
# The bootloader takes everything in one FAT image, boot.img, of 180 MB at most. It is as many times 4 MiB as the
# files need, with 512 KiB to spare, and 8 MiB at least, which FAT16 needs: the bootloader reads all of it.
octets=$(cat "$files"/*.* "$files"/overlays/* | wc -c)
sectors=$(((octets / 1024 + 512 + 4095) / 4096 * 8192))
[ $sectors -ge 16384 ] || sectors=16384
[ $sectors -le 65536 ] && cluster=2 || cluster=8
# mtools takes this for the time now, and writes local time. 2026-01-01, which nothing reads.
export SOURCE_DATE_EPOCH=1767225600 TZ=UTC0
mformat -C -i "$out/boot.img" -T $sectors -h 8 -s 32 -c $cluster -N 41535049 ::
mcopy -i "$out/boot.img" "$files"/*.* ::
mmd -i "$out/boot.img" ::overlays
mcopy -i "$out/boot.img" "$files"/overlays/* ::overlays
unset TZ
rm -r "$files"
[ -z "$key" ] ||
	"${USBBOOT:?a clone of github.com/raspberrypi/usbboot}/tools/rpi-eeprom-digest" -k "$key" -i "$out/boot.img" -o "$out/boot.sig"
printf 'boot_ramdisk=1\nuart_2ndstage=1\n' >"$out/config.txt"
# For rpiboot, which loads such a folder over USB: it wants a first stage there, though a Pi 4 whose bootloader
# waits on USB is sent none. Empty, because the ones that come with rpiboot flash the board's EEPROM.
: >"$out/bootcode4.bin"
echo "$out: $(($(wc -c <"$out/boot.img") >> 20)) MiB${key:+, signed}"
