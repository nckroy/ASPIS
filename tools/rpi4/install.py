#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Timothy Middelkoop
# SPDX-License-Identifier: MPL-2.0
"""Puts a new system on the card in a Raspberry Pi 4 that runs ASPIS, over its USB-C cable alone. For a Mac.

  tools/rpi4/install.py build/rpi4/aspis-test

The folder is one of tools/rpi4/build.sh's, whose test build and bench have to be there. The card has to be one of
tools/rpi4/card.py's with ASPIS on it, and stays in the board. What it does:

  1  `reboot usb` in ASPIS's boot monitor: ASPIS shuts down in order, and the board waits on USB
  2  rpiboot loads the bench into RAM, with the new system beside it
  3  the bench writes that into the place, a or b, that isn't the normal one, reads it back, and starts it once
  4  ASPIS keeps it, 30 s after "boot complete", if it works (ADR 0111)

Until it is kept, any other start is the old system again. The store is left as it is. If ASPIS asks for the disk's
passphrase, type it at the console, /dev/cu.usbmodemaspis3: this waits 5 minutes for it.

The board's bootloader needs BOOT_ORDER with 3 in it (RPIBOOT), and a section [partition=62] with a boot order of USB:
README.md has them. A production build has no boot monitor: unplug the board, take the card out, start this, plug the
board in, and put the card back once this says that it loads.
"""
import os
import re
import select
import struct
import subprocess
import sys
import termios
import time

sys.dont_write_bytecode = True
import card  # noqa: E402, beside this file

LOG = "/dev/cu.usbmodemaspis1"  # a test build's log, with the boot monitor; a production build's console
CONSOLE = "/dev/cu.usbmodemaspis3"  # a test build's alone
BENCH = "/dev/cu.usbmodemaspisbench1"
ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", ".."))
OUT = os.path.join(ROOT, "build", "rpi4")


class Port:
    """A serial port of the board's, which may come later, and go and come again."""

    def __init__(self, path):
        self.path, self.fd, self.said, self.at = path, None, b"", 0

    def look(self, seconds):
        """Reads what there is, and waits that long at the most."""
        try:
            if self.fd is None:
                self.fd = os.open(self.path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
                mode = termios.tcgetattr(self.fd)
                mode[0] = mode[1] = mode[3] = 0
                mode[2] |= termios.CREAD | termios.CLOCAL
                termios.tcsetattr(self.fd, termios.TCSANOW, mode)
            if select.select([self.fd], [], [], seconds)[0]:
                got = os.read(self.fd, 4096)
                if not got:
                    raise OSError
                self.said += got
        except BlockingIOError:
            pass
        except (OSError, termios.error):
            self.close()
            time.sleep(min(seconds, 0.2))

    def wait_for(self, pattern, seconds):
        """The first match in what is said from here on, or None."""
        end = time.monotonic() + seconds
        while not (found := re.search(pattern, self.said[self.at:])):
            if time.monotonic() > end:
                return None
            self.look(0.1)
        self.at += found.end()
        return found

    def type(self, text):
        for octet in text.encode():
            os.write(self.fd, bytes([octet]))
            self.look(0.01)

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
        self.fd = None


def idle_system(folder):
    """The partition's sectors that hold something, as the bench takes them: behind a sector that says what follows."""
    image = os.path.join(OUT, "install", "part.img")
    card.PLACE["idle"] = (0, card.A[1])  # the bench knows where
    with open(image, "wb") as f:
        f.truncate(card.A[1] * card.SECTOR)
    card.file_system("idle", folder, image, "a")
    with open(image, "rb") as f:
        head = f.read(card.SECTOR)
        cluster, reserved, fats = struct.unpack_from("<BHB", head, 13)
        size, = struct.unpack_from("<I", head, 36)
        f.seek(reserved * card.SECTOR)
        table = struct.unpack(f"<{size * card.SECTOR // 4}I", f.read(size * card.SECTOR))
        last = max(n for n, entry in enumerate(table) if entry & 0x0FFFFFFF)
        f.seek(0)
        octets = f.read((reserved + fats * size + (last - 1) * cluster) * card.SECTOR)
    os.remove(image)
    head = b"ASPISCR2" + struct.pack("<III", 1, 0, len(octets) // card.SECTOR)
    path = os.path.join(OUT, "install", "system.bin")
    with open(path, "wb") as f:
        f.write(head.ljust(card.SECTOR, b"\0") + octets)
    return path


def to_usb():
    """Has whatever runs on the board bring it to wait on USB."""
    if os.path.exists(BENCH):
        port, line = Port(BENCH), "u"
    elif os.path.exists(CONSOLE):
        port, line = Port(LOG), "\rreboot usb\r"
    elif os.path.exists(LOG):
        sys.exit("the board runs a production build, which takes no commands: see --help")
    else:
        return print("no ASPIS on USB: waiting for a board that waits there itself")
    print("asking the board to wait on USB")
    port.look(1)
    if port.fd is None:
        sys.exit(f"{port.path} can't be opened: does another program have it?")
    port.type(line)
    end = time.monotonic() + 60
    while os.path.exists(port.path):
        if time.monotonic() > end:
            sys.exit("the board goes on running")
        port.look(0.2)
    port.close()


def main():
    if len(sys.argv) != 2 or sys.argv[1].startswith("-"):
        sys.exit(__doc__)
    sys.stdout.reconfigure(line_buffering=True)  # into a file too
    folder, bench = sys.argv[1], os.path.join(OUT, "bench.bin")
    for file in (os.path.join(folder, "boot.img"), bench):
        if not os.path.exists(file):
            sys.exit(f"no {file}: tools/rpi4/build.sh makes it")
    loaded = os.path.join(OUT, "install")
    os.makedirs(loaded, exist_ok=True)
    env = dict(os.environ, INITFS=idle_system(folder))
    subprocess.run([os.path.join(ROOT, "tools", "rpi4", "bootimg.sh"), bench, loaded], check=True, env=env)

    to_usb()
    print("loading the bench, with the new system")
    try:
        subprocess.run(["rpiboot", "-d", loaded], check=True, timeout=90, stdout=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        sys.exit("the board doesn't wait on USB. Unplug it and plug it in again: the old system starts")
    port = Port(BENCH)
    if not port.wait_for(rb"bench [0-9a-f]+: EL", 60):
        sys.exit("the bench doesn't start. Does the board ask for a signature? Then it takes SIGN_KEY")
    port.type("W")
    done = port.wait_for(rb"sd install: (done|stopped)", 120)
    for line in port.said.decode("latin1").splitlines():
        if re.search(r"idle|written|refused|failed", line):
            print(line)
    if not done or done[1] != b"done":
        sys.exit("the new system isn't written. Any start is the old one")
    print("starting it once")
    port.type("t")
    port.close()

    log = Port(LOG)
    if not log.wait_for(rb"boot complete", 300):
        sys.exit("no \"boot complete\" in 5 minutes. Unplug the board and plug it in: the old system starts")
    print("boot complete; it is kept once it has worked for 30 s")
    kept = log.wait_for(rb"user:[0-9a-f]+: update: (?!on trial)([^\r\n]+)[\r\n]", 60)
    print(kept[1].decode("latin1") if kept else "it wasn't kept in a minute: the next start is the old system")
    sys.exit(0 if kept and b"kept: system" in kept[1] else 1)


if __name__ == "__main__":
    main()
