# SPDX-FileCopyrightText: 2027 Nicole Roy
# SPDX-License-Identifier: MPL-2.0

"""Packs the preview into one zip, for people who have QEMU and nothing else.

The same inputs give the same octets with the same Python: the entries have a
fixed order, date and mode, and nothing of the files' own dates, owners and
extended attributes. Another zlib may compress differently, and the files in
the zip are the same then too.

What goes in, all of it in one folder:

- `aspis`, `fit-window.js` and `README.md` from tools/preview/zip/. What stands
  there between two @ is filled in here, so that each fact has one place;
- realm.img, the disk with a trial realm in which nobody has logged in yet, and
  fonts.img, an empty font disk. `cargo xtask run --window --login` makes both;
- LICENSE, THIRD-PARTY-NOTICES.txt (notices.py makes it) and GRUB's source;
- SHA256SUMS of all of these.

It ends with an error, and writes nothing, if an input isn't what it should
be, or has a path, a user's name or a host's name of this machine in it.

Usage: python3 -I tools/preview/pack.py --realm DIR --serial HEX
           --licenses DIR --out aspis-0.01a.zip

DIR of --realm has realm.img, fonts.img and realm.txt, and that of --licenses
has THIRD-PARTY-NOTICES.txt and grub-source/. The serial number is the one that
the disk had at QEMU when the realm was founded. Python 3.11 or newer, and no
other package.

Build the images and found the realm from the very commit that gets the tag,
with everything committed: the commit's date is in them. Whoever builds the tag
gets the same aspis.efi and initfs.img then.
"""

import argparse
import getpass
import hashlib
import io
import re
import socket
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = ROOT / "tools/preview/zip"

VERSION = "0.01a"
FOLDER = f"aspis-{VERSION}"
TAG = f"v{VERSION}"

# When the zip's files are from, whatever their own dates are.
DATE = (2027, 1, 1, 0, 0, 0)

# The oldest QEMU with which a login pad was seen. The kernel refuses 7.2, whose
# SMMUv3 can't be told to stop every device (GBPA came with 8.0), and 8.0 and 8.1
# weren't tried.
OLDEST = (8, 2)

# The screen's size on the disk, as the realm is made.
MODE = b"root.virtio-gpu.mode=1280x1024 "

# What the node says on its serial line once every server was started.
READY = "boot complete"


def fail(what):
    sys.exit(f"pack.py: {what}")


def only(pattern, path):
    """What the one place in a source file says that fits the pattern."""
    found = re.findall(pattern, (ROOT / path).read_text("utf-8"))
    if len(found) != 1:
        fail(f"{path} has {len(found)} places like {pattern}")
    return found[0]


def facts(disk, notes, serial):
    """What stands between two @ in the files of the zip."""
    if disk.count(MODE) != 1:
        fail(f"realm.img has {disk.count(MODE)} places with {MODE.decode()!r}")
    code = re.findall(r"^code=((?:[0-9a-f]{4}-){7}[0-9a-f]{4})$", notes, re.M)
    if len(code) != 1:
        fail("realm.txt has no one-time code")
    if not re.fullmatch(r"[0-9a-f]{16}", serial):
        fail("the disk's serial number has 16 digits of 0 to 9 and a to f")
    name = only(r'pub const PREVIEW: &str = "([^"]+)";', "crates/version/src/lib.rs")
    if name != f"ASPIS {VERSION}":
        fail(f"the images call themselves {name}")
    if name.encode() not in disk:
        fail(f"realm.img doesn't say {name}")
    return {
        "NAME": name,
        "VERSION": VERSION,
        "FOLDER": FOLDER,
        "TAG": TAG,
        "SERIAL": serial,
        "MODE_AT": str(disk.index(MODE)),
        "ALICES": code[0],
        "BOBS": only(r'GUEST_CODE: &str = "([0-9a-f-]{39})";', "xtask/src/login_window.rs"),
        "PHRASE": only(r'pub const FIXED: &str = "([a-z ]+)";', "xtask/src/phrase.rs"),
        "READY": READY,
        "OLDEST_MAJOR": str(OLDEST[0]),
        "OLDEST_MINOR": str(OLDEST[1]),
    }


def filled(path, known):
    text = path.read_text("utf-8")
    text = re.sub(r"@([A-Z_]+)@", lambda m: known[m[1]], text)
    return text.encode()


def private():
    """What no file of the zip may have, as text of one and of two octets each."""
    words = ["/Users/", "/home/", "/private/tmp", "/Volumes/", getpass.getuser()]
    host = socket.gethostname()
    words += [host, host.split(".")[0]]
    words = {word for word in words if len(word) > 3}
    return [(w, form) for w in words for form in (w.encode(), w.encode("utf-16-le"))]


def main():
    args = argparse.ArgumentParser(description="Packs the preview into one zip.")
    args.add_argument("--realm", type=Path, required=True)
    args.add_argument("--serial", required=True)
    args.add_argument("--licenses", type=Path, required=True)
    args.add_argument("--out", type=Path, required=True)
    args = args.parse_args()

    disk = (args.realm / "realm.img").read_bytes()
    known = facts(disk, (args.realm / "realm.txt").read_text("utf-8"), args.serial)
    files = {
        "README.md": filled(HERE / "README.md", known),
        "aspis": filled(HERE / "aspis", known),
        "fit-window.js": (HERE / "fit-window.js").read_bytes(),
        "realm.img": disk,
        "fonts.img": (args.realm / "fonts.img").read_bytes(),
        "LICENSE": (ROOT / "LICENSE").read_bytes(),
        "LICENSES/CC-BY-4.0.txt": (ROOT / "LICENSES/CC-BY-4.0.txt").read_bytes(),
    }
    notices = (args.licenses / "THIRD-PARTY-NOTICES.txt").read_bytes()
    if TAG.encode() not in notices:
        fail(f"THIRD-PARTY-NOTICES.txt doesn't name the tag {TAG}")
    # The FAT file system's boot sector says which mtools made it, as MTOO4050,
    # and so does the sector's copy.
    made = list(set(re.findall(rb"\xeb\x58\x90MTOO(\d)(\d)(\d\d)", disk)))
    if len(made) != 1:
        fail(f"realm.img is from {len(made)} versions of mtools")
    if "GNU mtools {}.{}.{}\n".format(*(n.decode() for n in made[0])).encode() not in notices:
        fail("THIRD-PARTY-NOTICES.txt doesn't name the mtools that made realm.img's file system")
    files["THIRD-PARTY-NOTICES.txt"] = notices

    # GRUB's source, held to what the repository's Dockerfile builds GRUB from.
    source = args.licenses / "grub-source"
    for name in ("Dockerfile", "early.cfg"):
        files[f"grub-source/{name}"] = (ROOT / "tools/grub" / name).read_bytes()
    archive = (source / "grub-2.14.tar.xz").read_bytes()
    if hashlib.sha256(archive).hexdigest().encode() not in files["grub-source/Dockerfile"]:
        fail("grub-2.14.tar.xz isn't the archive that tools/grub/Dockerfile names")
    files["grub-source/grub-2.14.tar.xz"] = archive
    files["grub-source/grub-2.14.tar.xz.sig"] = (source / "grub-2.14.tar.xz.sig").read_bytes()

    for name, octets in files.items():
        for word, form in private():
            if form in octets:
                fail(f"{name} has {word!r} in it")
    sums = [f"{hashlib.sha256(files[name]).hexdigest()}  {name}\n" for name in sorted(files)]
    files["SHA256SUMS"] = "".join(sums).encode()

    packed = io.BytesIO()
    with zipfile.ZipFile(packed, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as out:
        for name in sorted(files):
            entry = zipfile.ZipInfo(f"{FOLDER}/{name}", DATE)
            entry.compress_type = zipfile.ZIP_DEFLATED
            entry.create_system = 3  # Unix, whose modes the next line has
            entry.external_attr = (0o100755 if name == "aspis" else 0o100644) << 16
            out.writestr(entry, files[name])
    packed = packed.getvalue()
    digest = hashlib.sha256(packed).hexdigest()
    args.out.write_bytes(packed)
    args.out.with_name(args.out.name + ".sha256").write_text(f"{digest}  {args.out.name}\n")
    print(f"{args.out.name}: {len(packed):,} octets, SHA-256 {digest}")
    for name in sorted(files):
        print(f"  {len(files[name]):>11,}  {name}")


if __name__ == "__main__":
    main()
