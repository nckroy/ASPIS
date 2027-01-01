<!-- SPDX-FileCopyrightText: 2027 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# @NAME@, a preview

ASPIS is an operating system for 64-bit Arm machines, written from scratch in Rust: a microkernel, small servers around it, and windows modeled on Apollo's Domain/OS of the 1980s. This preview runs it in QEMU, a program that plays a whole computer in a window on yours.

## What this is, and what it isn't

It is made for looking: log in, move some windows, type some commands.

- **It has no security at all.** It is a test build, and everybody who has this zip has its keys.
- **Use no name and no passphrase that you use anywhere else.** What you type could be read on your computer.
- **Keep nothing in it.** Nothing that you store is safe, and no later version will read it.
- It isn't finished, and much is missing. The first real prerelease will be ASPIS SR β1.0.

## What you need

- **QEMU @OLDEST_MAJOR@.@OLDEST_MINOR@ or newer,** with a window and the UEFI firmware for 64-bit Arm:

  | System | Command |
  |---|---|
  | macOS, with [Homebrew](https://brew.sh) | `brew install qemu` |
  | Debian 13, Ubuntu 24.04, or newer | `sudo apt install qemu-system-arm qemu-system-gui qemu-efi-aarch64` |
  | Fedora | `sudo dnf install qemu-system-aarch64 edk2-aarch64` |

- 600 MB of disk space, and 1 GB of free memory.
- **Best: a Mac with an Apple processor.** There ASPIS runs on the processor itself, and the login is there in less than ten seconds. Everywhere else the processor is emulated, which is much slower. The start takes one to two minutes then, or longer on an older computer.

It was tried on one Mac, with QEMU 11.1, and in containers with Debian 13, Ubuntu 24.04 and Fedora on an Arm processor. Nobody has tried it on a PC or on Windows yet.

## Start it

In a terminal:

```text
unzip aspis-@VERSION@.zip
cd @FOLDER@
./aspis
```

If macOS refuses to run it because it was downloaded, type `sh aspis` instead of `./aspis`.

| Command | Does |
|---|---|
| `./aspis` | Starts ASPIS with a screen of 1280x1024 |
| `./aspis 1920x1200` | Another size. There are also 1920x1080, 1680x1050, 1600x900, 1440x900, 1280x800 and 1024x768 |
| `./aspis large` | The largest, 1920x1200 |
| `./aspis --window`, `./aspis --fullscreen` | In a window, or on the whole screen |
| `./aspis --new-realm` | Erases all that you did, after a question, and starts anew |
| `./aspis --help` | Shows all of this |

**The window on a Mac.** The script makes QEMU's window large if macOS lets your Terminal do that (System Settings, Privacy & Security, Accessibility), and else ASPIS fills the screen. Control-Option-G and then Command-F leave the full screen.

**On Linux** the window is as large as ASPIS's screen, and if that doesn't fit, ASPIS fills yours. Control-Alt-F leaves the full screen.

## The first login, step by step

1. **Click into the window,** so that all keys reach ASPIS. Control-Option-G gives the mouse back on a Mac, and Control-Alt-G on Linux.
2. **Type nothing at "Passphrase:"** on the first, black screen. It asks for the disk's passphrase, and the script types that.
3. Wait until the pad in the middle says "Press F12 to log in." If it also says that something is still starting, or isn't there yet, wait until that is gone. Then press **F12**. On a laptop that is often fn and F12. Type only when the two boxes are there.
4. Type `alice` and Enter.
5. Type this one-time code and Enter. The hyphens can be left out, and the script shows the code too:

   ```text
   @ALICES@
   ```

6. Choose a passphrase of 15 characters or more, and type it twice, each time with Enter. Five random words are good. **Remember it:** the code is good once.
7. Your first window opens. It is called a pad, and its last line, behind the `$`, takes commands. `alice` also gets a dark window, the Console, with the kernel's messages since the start. It takes no commands.

The next time it is F12, `alice`, and your passphrase. The keyboard is read as an American one.

## Ten things to try

Type each command in a pad, with Enter.

1. `help` lists the commands, and `help ld` explains one.
2. `ld /` lists the top directory. `crd /lab` makes a new one, and `obty /lab` says what it is.
3. `pst` shows what runs. Each line is a program of its own, and if one crashes, the others go on.
4. `pst | fpat -x running` hands the list on, and shows only the lines without "running".
5. `date -a` says what time it is, and how sure the node is of that.
6. `ld /nowhere` fails. `stcode` then explains the last error in full.
7. **Shift-F1** opens a second pad. Pull a window by its title to move it, and by a side or a corner to size it. F11 fills the screen with it, and F11 again puts it back.
8. **Shift-F9** lists the commands of the windows, and F10 closes that list again. `help keys` in a pad shows the function keys.
9. **F12**, arrow down, Enter locks the screen. F12 and your passphrase open it.
10. `lo` logs you out. Log in as `bob`, who may do less, and type `shut`: it is refused. His code for the first time is `@BOBS@`.

[Using ASPIS](https://github.com/nckroy/ASPIS/blob/@TAG@/docs/guide/using-aspis.md) describes all of it. Where it speaks of `cargo xtask`, it means the source code, which you don't need here.

## End it

As `alice`, type `shut`, and answer `y`. The passphrase that the question speaks of is the disk's: the script types it at the next start, as at every other. The window closes after some seconds. What you did stays in the folder `my-realm` for the next time.

Closing the window, or Control-C in the terminal, is like pulling the plug. The disk is made to survive that.

To get rid of everything, delete the folder `@FOLDER@`. The script puts nothing anywhere else, but for a small temporary file while ASPIS runs.

## Known limits

- **The largest screen is 1920x1200.** The size can't change while ASPIS runs, and neither can the size of the letters.
- **Emulation is slow:** the start, each login, and each first command.
- **There is no network.** `netstat` shows a link that is up and an address, but nothing is at the other end, and `logs` has a line about that every few seconds.
- There are directories and links, but no files with contents, no editor and no programs of your own.
- At most four pads take commands at the same time.
- You can't change a passphrase once you chose it.
- All times are in UTC.
- ASPIS can load other fonts, but the tool that puts them on its font disk is in the source code, and not here.
- **It has no last day that we know of.** With the clock set ten years ahead it still worked. If more than about 400 days have passed since the node last knew the date, it asks for the date after `alice`'s passphrase. Press Enter if what it shows is right.

## If something goes wrong

| What you see | What to do |
|---|---|
| "there is no qemu-system-aarch64 here", or no firmware | Install QEMU [as above](#what-you-need) |
| The window stays black, or says "Display output is not active." | For some seconds that is normal, and when emulated for a minute or two |
| It stays at "Passphrase:" | Click into the window, and type the disk's passphrase yourself: `@PHRASE@` |
| "That isn't right." | Check Caps Lock. The code is good once: after that, your own passphrase counts |
| "That code was already used." | You chose a passphrase before. Press F12 and log in with that one, or start anew with `./aspis --new-realm` |
| You forgot your passphrase | `./aspis --new-realm` starts anew |
| "ASPIS runs already", or "another QEMU has the disk open" | Another window has it open. Shut that one down |
| "This node was restored" | The disk was copied from an older state. `./aspis --new-realm` |
| It never starts on a Mac | `./aspis --emulated` |
| White text with "KERNEL PANIC" | ASPIS has crashed. Close the window, and start it again |

`my-realm/serial.txt` has ASPIS's own messages of the last run, and `my-realm/qemu.txt` QEMU's. With a report about a crash, send the first one. It has no passphrase in it.

`shasum -a 256 -c SHA256SUMS` in this folder checks whether the files are whole (on Linux `sha256sum -c SHA256SUMS`).

## Source code and licenses

ASPIS is free software under the Mozilla Public License 2.0 ([LICENSE](LICENSE)), without warranty. The source code of this preview is at <https://github.com/nckroy/ASPIS/tree/@TAG@>.

The disk image also has the work of others, such as GRUB, which is under the GNU General Public License, version 3 or later: see [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt). GRUB's source code is in [grub-source](grub-source).

This text is under CC BY 4.0 ([LICENSES/CC-BY-4.0.txt](LICENSES/CC-BY-4.0.txt)).
