<!-- SPDX-FileCopyrightText: 2026 Timothy Middelkoop -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# ASPIS on a Raspberry Pi 4 without UEFI

These scripts make an SD card that a Raspberry Pi 4 starts ASPIS from ([0006](../../docs/decisions/0006-uefi-boot-image.md), rule 6). They are for a Mac.

**Tried on two boards** on 2026-12-30: a Raspberry Pi 400, and a Raspberry Pi 4 Model B Rev 1.5 with 2 GB. Not tried: a bootloader with the settings that a board is sold with.

## What starts what

The Pi's bootloader, in the board's EEPROM, loads `boot.img` from the card. In it are the Pi's firmware (`start4.elf`), Trusted Firmware-A (`bl31.bin`), which starts and stops the cores, ASPIS's loader (`boot/rpi4`), which carries the kernel, and the initial image. The firmware is Raspberry Pi's and closed. `firmware.sh` fetches it, and `tfa.sh` builds Trusted Firmware-A from source, both pinned.

## Make a card

You need what [CONTRIBUTING.md](../../CONTRIBUTING.md#building-and-testing) names, an SD card of 32 GB or more, a USB-C cable that carries data, and:

```text
brew install aarch64-elf-gcc make mtools
```

1. **Build.** This makes the test build and the [bench](#the-bench) in `build/rpi4`. Without `test` it is the production build.

   ```text
   tools/rpi4/build.sh test
   ```

   `tfa.sh` stops if your compiler gives another `bl31.bin` than ours did, and says how to accept it.
2. **Find the card,** and make its contents. This only reads the card.

   ```text
   diskutil list external physical
   tools/rpi4/card.py disk5 recovery=build/rpi4/bench a=build/rpi4/aspis-test normal=a
   ```

3. **Write it** with the command that the last step printed. It asks for your password, and **everything on the card is lost.**

## Start it

1. Put the card into the board, and connect the board's USB-C port to the Mac. That is its power too. A screen shows the kernel's messages.
2. After about 15 s the Mac has two new serial ports. The names are the test build's:

   | Port | What it is |
   |---|---|
   | `/dev/cu.usbmodemaspis1` | The log, from the kernel's first line, and the boot monitor: type `help` |
   | `/dev/cu.usbmodemaspis3` | The console, where programs ask a person ([0110](../../docs/decisions/0110-a-console-on-a-serial-line-and-the-unlock-service.md), proposed) |

   A production build has the console alone, as `/dev/cu.usbmodemaspis1`. `screen` opens a port, and so does `tio`.
3. **At the console, type a new passphrase, twice.** Then ASPIS formats its store on the card, and the log says "boot complete". Later starts ask once.

`reboot` in the boot monitor shuts down in order. A production build takes no commands: unplug it.

**If nothing comes,** the first messages are on the serial port at pins 8 and 10 of the header (115200 baud, 3.3 V): the firmware's, Trusted Firmware-A's and the loader's. With a USB serial adapter there, `tio --baudrate 115200 /dev/cu.usbserial-*` shows them. If the bootloader itself says that it finds nothing to boot, it may be too old for a card like this, or have other settings. Raspberry Pi Imager writes a card that updates it.

## Put a new system on that card

```text
brew install rpiboot
tools/rpi4/build.sh test
tools/rpi4/install.py build/rpi4/aspis-test
```

**The card stays in the board, and its store stays as it is.** `install.py` has ASPIS shut down, loads the bench over the USB-C cable, and the bench writes the new system beside the one that runs. ASPIS starts it once and keeps it if it works ([0111](../../docs/decisions/0111-a-shared-card-and-keeping-a-system-that-works.md), proposed). Until then any other start is the old system.

It needs the settings below, and the test build on the board. `install.py --help` says what to do with a production build.

## The bootloader's settings

The Pi's bootloader keeps its settings in the board's EEPROM. A card needs none of these, and `install.py` needs the two boot orders:

```ini
[all]
BOOT_UART=1
BOOT_ORDER=0x31
[partition=62]
BOOT_ORDER=0xf3
PARTITION=0
```

- **`BOOT_UART=1`:** the bootloader logs on the header's serial port.
- **`BOOT_ORDER=0x31`,** read from the right: the SD card, then wait on USB for Raspberry Pi's `rpiboot`.
- **`[partition=62]`:** there is no such partition. `reboot usb` in the boot monitor, and `u` at the bench, leave that number for the bootloader, which then waits on USB though a card is in. The section comes last, since it goes on to the end.
- **`ASPIS_PASSPHRASE=...`** in `[all]` opens the store without a person ([below](#a-passphrase-that-the-board-keeps)).

Raspberry Pi OS shows the settings with `rpi-eeprom-config`, and changes them with `sudo rpi-eeprom-config --edit`. Keep a copy of the old ones first. Our Raspberry Pi 400 has these settings with `SIGNED_BOOT=1`, `BOOT_ORDER=0xf31` and `MAX_RESTARTS=0`, and got them with the tools of Raspberry Pi's `usbboot`.

## A passphrase that the board keeps

Without it a person types the passphrase at each start. A board that has it in its bootloader's settings starts alone ([0110](../../docs/decisions/0110-a-console-on-a-serial-line-and-the-unlock-service.md), rule 5, proposed). It is off unless somebody sets it.

- **To set it,** add the line `ASPIS_PASSPHRASE=` with the passphrase to the settings above, in `[all]`. A new disk still asks a person, twice.
- **To remove it,** take the line out in the same way. The next start asks again.
- **It protects a card that is taken alone,** and nothing else. Whoever has the board can read the settings. And without `SIGNED_BOOT=1` it is enough to have the card for a while: a changed system on it can read the passphrase at its next start in the board.

## The bench

`bench/` is a program in C that runs in place of ASPIS, to learn a device before its driver is written. No part of it is in ASPIS's images, and CI doesn't build it. On the card it is the recovery system: it starts if neither system does. It is a serial port too, `/dev/cu.usbmodemaspisbench1`, and what a key does it says itself.

**`E` erases the card, `P` partitions it and `W` writes to it, at once and without a question.** `s` only reads. `W` is for `install.py`, which loads the bench with a system beside it.

## What to know

- **The USB number, `1209:0001`, is for private tests** (pid.codes). ASPIS needs one of its own before anything with this port is released.
- **Nothing is checked before ASPIS's loader** unless the board asks for signatures: `SIGNED_BOOT=1` in the bootloader's settings, and `SIGN_KEY` for `bootimg.sh`. The loader always checks the initial image.
- **`reboot usb`** in the boot monitor is for a bootloader with a setting for it, `[partition=62]` ([above](#the-bootloaders-settings)). Without it `reboot usb` wasn't tried.
