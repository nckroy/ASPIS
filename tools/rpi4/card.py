#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Timothy Middelkoop
# SPDX-License-Identifier: MPL-2.0
"""Makes what goes on an SD card that a Raspberry Pi 4 starts ASPIS from (ADR 0111). For a Mac.

  tools/rpi4/card.py disk5 recovery=build/rpi4/bench a=build/rpi4/aspis-test normal=a

disk5 is the card, as `diskutil list external physical` has it. b=<folder> puts a second system beside the first.
A folder is one of tools/rpi4/build.sh's. The card gets a GUID Partition Table with

  1  recovery, FAT32, 64 MiB: a system for when neither of the others starts, and autoboot.txt, which says which of
     them the bootloader starts, and which it tries once when it is asked to
  2  ASPIS's store, 16 GiB, behind the others: ASPIS formats it, once a person has typed a new passphrase twice
  3  a, and 4  b, FAT32, 224 MiB each; 2 and 3 to the bootloader, which doesn't count the store

This writes build/rpi4/card/front.img and back.img, the table's copy for the card's end, and nothing to the card: that
takes sudo. The commands it prints check that the disk is an external one of the same size, and then write it.
Everything on the card is lost.
"""
import os
import plistlib
import struct
import subprocess
import sys
import uuid
import zlib

SECTOR = 512
MIB = 2048  # sectors
RECOVERY = (MIB, 64 * MIB)  # first sector, sectors
STORE = (513 * MIB, 16384 * MIB)
A = (65 * MIB, 224 * MIB)
B = (289 * MIB, 224 * MIB)
CLEAR = 4 * MIB  # of the store, by whose first blocks ASPIS sees that it is empty
ENTRIES = 32  # sectors

# The kinds are the UEFI specification's and ASPIS's (crates/gpt); the others are from uuidgen.
EFI_SYSTEM = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
ASPIS_STORE = "a591b5ed-951b-4b8d-b631-926a1281e4ea"
DISK = "7d0f7c1e-52a5-4b0e-9a55-0c3f3c0c8a11"
PARTITIONS = [  # the bench wants the store to be the second
    (EFI_SYSTEM, "e1b2c0d4-6d0b-4a5e-8f43-2b7d5a9c1e60", RECOVERY, "recovery"),
    (ASPIS_STORE, "2f9a6c58-0b1d-4c7e-a3f2-91d4e85b7c03", STORE, "ASPIS store"),
    (EFI_SYSTEM, "8c3e5b72-41f6-4d19-b0a8-5f27c6d9e314", A, "ASPIS a"),
    (EFI_SYSTEM, "d47a1f09-9b2c-4e85-8d63-0ae1b75c42f8", B, "ASPIS b"),
]
NUMBER = {"a": 2, "b": 3}  # the bootloader counts only the partitions of its own kind
PLACE = {"recovery": RECOVERY, "a": A, "b": B}
CHOICE = 4099  # the sector of autoboot.txt, the first file of its partition, which ASPIS's update program writes


def guid(text):
    return uuid.UUID(text).bytes_le


def table(sectors):
    """The first 34 sectors of the card, and the last 33."""
    entries = b"".join(
        guid(kind) + guid(own) + struct.pack("<QQQ", first, first + count - 1, 0) + name.encode("utf-16le").ljust(72, b"\0")
        for kind, own, (first, count), name in PARTITIONS
    ).ljust(ENTRIES * SECTOR, b"\0")

    def header(here, other, at):
        head = struct.pack("<8sIIIIQQQQ16sQIII", b"EFI PART", 0x10000, 92, 0, 0, here, other, ENTRIES + 2,
                           sectors - ENTRIES - 2, guid(DISK), at, 128, 128, zlib.crc32(entries))
        return (head[:16] + struct.pack("<I", zlib.crc32(head)) + head[20:]).ljust(SECTOR, b"\0")

    # One old-style partition over the whole disk, so that no tool takes it for free.
    mbr = b"\0" * 446 + struct.pack("<4sB3sII", b"\0\0\2\0", 0xEE, b"\xff\xff\xff", 1, min(sectors - 1, 2**32 - 1))
    mbr = mbr.ljust(510, b"\0") + b"\x55\xaa"
    last = sectors - 1
    return mbr + header(1, last, 2) + entries, entries + header(last, 1, last - ENTRIES)


def choice(normal):
    """autoboot.txt, which is always one sector long, so that another choice is one write."""
    other = "b" if normal == "a" else "a"
    text = f"[all]\ntryboot_a_b=1\nboot_partition={NUMBER[normal]}\n[tryboot]\nboot_partition={NUMBER[other]}\n"
    return text.encode().ljust(SECTOR, b"\n")


def file_system(name, folder, image, normal):
    """Makes a partition's file system in the card's image, with a boot folder's files."""
    first, sectors = PLACE[name]
    at = f"{image}@@{first * SECTOR}"
    env = dict(os.environ, SOURCE_DATE_EPOCH="1767225600", TZ="UTC0")  # as bootimg.sh
    # FAT32 wants 65525 clusters at least.
    subprocess.run(["mformat", "-i", at, "-F", "-T", str(sectors), "-h", "64", "-s", "32",
                    "-c", "1" if name == "recovery" else "4", "-H", str(first), "-N", "41535049", "-v",
                    "RECOVERY" if name == "recovery" else "SYSTEM", "::"], check=True, env=env)
    if name == "recovery":  # first, so its place is always the same
        subprocess.run(["mcopy", "-i", at, "-", "::autoboot.txt"], input=choice(normal), check=True, env=env)
        with open(image, "rb") as f:
            f.seek(CHOICE * SECTOR)
            if f.read(SECTOR) != choice(normal):
                sys.exit("autoboot.txt isn't where ASPIS's update program looks for it")
    files = [os.path.join(folder, file) for file in ("config.txt", "boot.sig", "boot.img")]
    # A board that doesn't ask for a signature needs none.
    files = [file for file in files if not file.endswith(".sig") or os.path.exists(file)]
    subprocess.run(["mcopy", "-i", at, *files, "::"], check=True, env=env)


def main():
    if len(sys.argv) < 3 or not all("=" in arg for arg in sys.argv[2:]):
        sys.exit(__doc__)
    disk, parts = os.path.basename(sys.argv[1]), dict(arg.split("=", 1) for arg in sys.argv[2:])
    normal = parts.pop("normal", None)
    if not set(parts) <= set(PLACE) or "recovery" not in parts or normal not in NUMBER or normal not in parts:
        sys.exit(__doc__)
    out = os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "..", "build", "rpi4", "card")
    out = os.path.normpath(out)
    os.makedirs(out, exist_ok=True)
    info = plistlib.loads(subprocess.run(["diskutil", "info", "-plist", disk], check=True, capture_output=True).stdout)
    if info.get("Internal", True) or not info.get("WholeDisk") or info.get("VirtualOrPhysical") == "Virtual":
        sys.exit(f"{disk} is no external disk")
    # A backup drive is external and large enough too, but its medium doesn't come out.
    if not info.get("RemovableMedia"):
        sys.exit(f"{disk} is no card: its medium can't be taken out")
    octets = info["TotalSize"]
    sectors = octets // SECTOR
    if sectors < STORE[0] + STORE[1] + MIB:
        sys.exit(f"{disk} is too small: {octets} octets")
    front, back = os.path.join(out, "front.img"), os.path.join(out, "back.img")
    first, last = table(sectors)
    with open(back, "wb") as f:
        f.write(last)
    with open(front, "wb") as f:
        f.write(first)
        f.truncate((STORE[0] + CLEAR) * SECTOR)
    for name, folder in parts.items():
        file_system(name, folder, front, normal)
    print(f"""{disk}: {info.get("MediaName")}, {octets / 1e9:.0f} GB. To erase it and write the card:

diskutil info -plist {disk} | plutil -extract TotalSize raw - | grep -qx {octets} && \\
diskutil info {disk} | grep -q 'Device Location: *External' && diskutil unmountDisk {disk} && \\
sudo sh -c 'dd if="{front}" of=/dev/r{disk} bs=4m && dd if="{back}" of=/dev/r{disk} bs=512 seek={sectors - ENTRIES - 1}' && \\
diskutil eject {disk}""")


if __name__ == "__main__":
    main()
