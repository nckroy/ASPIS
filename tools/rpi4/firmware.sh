#!/bin/sh
# SPDX-FileCopyrightText: 2026 Timothy Middelkoop
# SPDX-License-Identifier: MPL-2.0

# Fetches the Raspberry Pi firmware that a boot.img needs into build/rpi4/firmware, pinned: release
# 1.20260915 of github.com/raspberrypi/firmware, by commit and checksum. Does nothing if it's there.
set -eu
cd "$(dirname "$0")/../.."
url=https://raw.githubusercontent.com/raspberrypi/firmware/6f0881cba8bea8ec24956a5718714730e9936ec5/boot
out=build/rpi4/firmware
mkdir -p "$out/overlays"
while read -r sum file; do
	if ! echo "$sum  $out/$file" | shasum -a 256 -c - >/dev/null 2>&1; then
		curl -sSfL -m 60 -o "$out/$file.part" "$url/$file"
		echo "$sum  $out/$file.part" | shasum -a 256 -c - >/dev/null || { echo "$file: wrong checksum" >&2; exit 1; }
		mv "$out/$file.part" "$out/$file"
	fi
done <<'SUMS'
560ead37044d849325755d3684ac1f74654b3ce6450604a42df6dd832cda9ede start4.elf
d181d5055daebac22513d6904fa9ce21d1e99b852cc391af095ade6f0b45c400 fixup4.dat
d750046f964db97ded3bffccafcc30f96336da7cf9f2e8b6575aef45c73ee3d2 bcm2711-rpi-400.dtb
75761b73c284e26623e4d1624bff13e67bce2ae620880efd81d6571a3739fcfb bcm2711-rpi-4-b.dtb
ea69d22dedc607fee75eec57d8a4cc0f0eab93cd75393e61a64c49fbac912d02 overlays/disable-bt.dtbo
2d4617de880e377a6a63ee1a642ec69b22700ed1b74d0e89bc5e7653b333121a overlays/overlay_map.dtb
48a13f1f5fa1de9f60d81447ca9166e1b355fd7449ccb6bb5d5e3bb94794f595 overlays/README
c7283ff51f863d93a275c66e3b4cb08021a5dd4d8c1e7acc47d872fbe52d3d6b LICENCE.broadcom
SUMS
