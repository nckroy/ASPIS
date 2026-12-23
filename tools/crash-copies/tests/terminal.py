# SPDX-FileCopyrightText: 2026 Nicole Roy
# SPDX-License-Identifier: MPL-2.0
"""Runs a program in a pseudo-terminal and types into it, for tool.rs.

    python3 -I terminal.py <octets in hex> <program> <arguments>...

The octets are sent at once when the program says its first word, as a paste
or a password manager does. Five lines come out: how the program ended, what
the terminal showed, what was left in it for the next program to read, both in
hex, and the terminal's settings before and after."""

import os
import pty
import select
import subprocess
import sys
import termios
import time

# A Mac's kernel sets this itself when a terminal goes back to whole lines: it
# looks at its queue again. It isn't a setting. Python has no name for it.
PENDIN = 0x20000000 if sys.platform == "darwin" else 0


def settings(terminal):
    now = termios.tcgetattr(terminal)
    now[3] &= ~PENDIN
    return now


typed, program = bytes.fromhex(sys.argv[1]), sys.argv[2:]
master, terminal = pty.openpty()
before = settings(terminal)
child = subprocess.Popen(
    program, stdin=terminal, stdout=terminal, stderr=terminal, start_new_session=True
)
end = time.monotonic() + 120
shown = b""


def show(seconds):
    """Takes what the terminal shows. Says whether there was anything."""
    global shown
    if not select.select([master], [], [], seconds)[0]:
        return False
    shown += os.read(master, 4096)
    return True


while child.poll() is None:
    if time.monotonic() > end:
        child.kill()
        sys.exit("the program doesn't end")
    if show(0.05) and typed:
        os.write(master, typed)
        typed = b""
while show(0.2):
    pass
after = settings(terminal)

# What the shell would read now, whether a line's end is there or not.
now = termios.tcgetattr(terminal)
now[3] &= ~(termios.ICANON | termios.ECHO)
now[6][termios.VMIN], now[6][termios.VTIME] = 0, 2
termios.tcsetattr(terminal, termios.TCSANOW, now)
left = b""
while octets := os.read(terminal, 4096):
    left += octets
print(child.returncode, shown.hex(), left.hex(), before, after, sep="\n")
