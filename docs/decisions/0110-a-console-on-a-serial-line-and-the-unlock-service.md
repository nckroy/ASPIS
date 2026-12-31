<!-- SPDX-FileCopyrightText: 2026 Timothy Middelkoop -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0110. A console on a serial line, and the unlock service

- **Status:** Proposed
- **Date:** 2026-12-30

## Context

[0097](0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md) has a person type the disk's passphrase at each start. The boot stub asks, before the kernel runs. That record weighed the other place, a program that asks once ASPIS's own drivers run, and says what kept it from that: ASPIS had no input of its own, and storage would have to wait. The code would be isolated.

A Raspberry Pi 4 without UEFI changes both sides of this:

- **There is no firmware to lean on.** The loader brought its own drivers for the SD card and the random number generator, and a heap of 288 MiB, for the prompt alone. All of it ran with full privilege, and ASPIS then started the same hardware again.
- **There is an input.** The USB-C port that powers the board is a serial port of the computer at the other end, by a driver in user space.

A console for programs has a danger of its own. Any program that can write there could draw a prompt that looks like the real one. On the screen, the attention key answers that ([0103](0103-display-svgs-surfaces-the-focus-and-the-pad.md)).

## Decision

1. **A serial line can have a console for programs,** `aspis.console/1` (`0x0239`). The line's driver serves it. So far that is the driver of the Raspberry Pi 4's USB-C port, in every build.
   - **One program at a time has the focus.** It alone gets what is typed, and its text alone goes out.
   - **Only the person moves the focus.** Control-] takes it from any program, and no program ever sees that key. The console then lists the programs, and a digit chooses one. A program gets the focus by itself only if nobody else is at the console.
   - **The console says who a program is,** by the role of its grant, which the boot manifest gives. The program doesn't say it.
   - **A program's text can't do anything to the terminal.** Of it, only printable ASCII, line ends, Backspace and tabs go out.
   - **What is typed isn't shown, kept or logged by the console.** It is cleared once the program has it, or once the focus or the person has gone. Nobody may debug the driver, and a shutdown clears its memory.
   - **A program's next run takes its place, and the focus if it had it.** If a program with the focus goes for good, a person has to press Enter before a key chooses another, since they may be typing still.
2. **The unlock service asks for the passphrase once the node runs,** where the initial image has it (`unlock`). It is a program without privileges.
   - What it asks, what it does with each disk and what goes into the page is 0097's, rules 2 to 5 and 7, by the same library.
   - It gets the page for the disk's key, a grant to read the disk, one for the console, and one for random numbers. It has no way to write to the disk.
   - The boot asks nobody then. It hands over the page all the same, of zeros, since only a page of the boot's is kept out of the caches and cleared last in a shutdown (0097, rules 6 and 8).
   - It reports once the page is as it stays: filled, or empty for want of anything to unlock. That is a condition of the manifest's, and the storage server waits for it. Its entry comes last, since whatever comes after it waits for the person too.
   - A new run finds the page filled and has nothing to do. One that was asking begins anew.
   - It begins anew too when the person leaves the console, or when some of what they typed was lost: whoever comes next doesn't go on with a phrase that somebody else began.
3. **Its memory passes the limit of what a shutdown clears** ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 8). The derivation takes 256 MiB. The manifest's check 43 gives this one program 320 MiB. It gives the memory back before it reports. From the first try up to then a shutdown has that much to clear. On a Raspberry Pi 400 that took 6 s.
4. **An image without the program boots as before:** the boot stub asks. No image for UEFI has it. The Raspberry Pi 4's loader can't ask, and refuses an image that has storage without this program.
5. **A machine may keep the passphrase itself,** so that its node starts without a person. That departs from what the project owner decided for every node (0097, Context), so it is a choice for one machine: whoever sets that machine up writes the passphrase into the settings of its own bootloader.
   - On a Raspberry Pi 4 without UEFI that is a line `ASPIS_PASSPHRASE=` in the EEPROM. The firmware leaves a copy of the settings in memory, and the loader hands the line on, in the page for the disk's key, behind the storage server's part.
   - The unlock service tries it first, and asks a person if it is wrong. It never sets up a new disk with it.
   - It is cleared from the page once that is as it stays. The firmware's copy lies in memory that no program gets.
   - **It protects a disk that is taken alone, and nothing else.** Whoever has the machine can read it. A key in the chip's one-time memory, behind a boot that takes only signed images, would come the same way, and would protect more.

## Consequences

- **What was tried on a Raspberry Pi 400** (2026-12-30): a wrong passphrase and a right one, on a volume that the loader's prompt had made; the service, the console's driver and storage each started again, before and after; the attention key; and a shutdown after a wrong try. The question comes 5 s after the kernel's first line, and a try takes 8 to 9 s once the board's clocks have dropped.
- **Less runs with full privilege before the kernel** on a Raspberry Pi 4: neither the partition table's reader, nor the derivation, nor the cipher, nor the driver of the random number generator.
- **A node runs before anybody has typed.** Its programs are up, its watchdog works, and it can say on its log what it waits for. It stores nothing, so whatever needs storage waits.
- **A person needs the console's line,** and nothing else will do: a prompt at the kernel's own serial port is gone with the loader's.
- **The computer at the other end sees the passphrase.** So it was with a serial line.
- **The driver of the console sees it too,** and could reach all memory by its device, as any driver of a device that nothing confines ([0007](0007-initial-hardware-targets.md), Consequences). It has no unsafe code.
- **Other ways to unlock have a place.** A key that the machine keeps, or one that another node hands over, would come to this service, and the disk's format has room for a second lock ([0077](0077-the-object-store-and-the-storage-servers.md), rule 10). None is decided.
- **Not decided:** whether an image for UEFI should ask so too, once ASPIS has a keyboard's driver there; and whether a production node gets an interpreter at such a console (D44).

## References

- [0007](0007-initial-hardware-targets.md), [0036](0036-qemu-configuration-and-test-builds.md), [0041](0041-boot-abi.md), [0042](0042-log-ring-and-panic-path.md), [0070](0070-the-object-id-format.md), [0073](0073-the-root-server-and-the-boot-manifest.md), [0075](0075-the-device-manager-the-smmuv3-and-dma.md), [0077](0077-the-object-store-and-the-storage-servers.md), [0097](0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), [0103](0103-display-svgs-surfaces-the-focus-and-the-pad.md)
- USB Class Definitions for Communications Devices 1.2, and its PSTN subclass 1.2
