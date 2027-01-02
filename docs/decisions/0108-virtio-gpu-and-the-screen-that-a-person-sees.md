<!-- SPDX-FileCopyrightText: 2026-2027 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0108. virtio-gpu, and the screen that a person sees

- **Status:** Accepted
- **Date:** 2026-12-31, updated 2027-01-01

## Context

`bootfb` draws on the framebuffer that the firmware set up, by copying each change with the CPU (central processing unit). On QEMU, the machine emulator that ASPIS is tested on, that is the `ramfb` device's framebuffer, of 1024 × 768 pixels at most. A large change can be seen half drawn, and each movement of the pointer is a frame. [0080](0080-the-display-driver-interface-and-the-console-handoff.md) fixed one interface for `bootfb` and for hardware drivers, and left four things to the first hardware driver, C48 of the [build plan](../design/build-plan.md): mode setting, flips, which memory a driver may give to its device, and whether it retires `ramfb`.

The project owner asked for graphics acceleration on 2026-12-30, after the test of dm, the window system, was very slow. This record is C48's first part, the driver of QEMU's `virtio-gpu-pci` in its 2D mode. **It draws nothing faster:** the device copies and shows pictures, and has no command that makes one. Rule 13 says what it brings, and what it doesn't.

**What the device does,** from QEMU 11.1.3's sources and from boots without a window. Each point shapes a rule.

- It works through its commands in order, and copies a client's pages into a picture of its own on the host (`TRANSFER_TO_HOST_2D`). After the answer it doesn't need the guest's memory for that picture.
- **It finds the pages once,** when memory is attached to a picture (`RESOURCE_ATTACH_BACKING`), and keeps the host's addresses. If the kernel ends the mapping in the IOMMU (input/output memory management unit) later, a copy still reads the old pages.
- It shows no picture whose memory was detached (`SET_SCANOUT` refuses it).
- The pointer's image must have 64 × 64 pixels. Another size is ignored without an error. A reset of the device doesn't hide the pointer.
- The size that it prefers follows the window of the person at the emulator.
- Its 2D mode has no command that copies inside a picture. So scrolled text is transferred again.
- **A window shows one screen of the machine at a time.** On a Mac, QEMU's window (its Cocoa display) begins with the screen of the first display device on the command line. Another one is shown only by hand (Control-Option and its number). The GTK window on Linux has a tab for each, in the same order. That was read in its sources, and nobody has seen it.
- The firmware draws on both screens. GRUB and the boot stub find `ramfb`'s framebuffer in either order of the devices, and the passphrase's prompt is on both screens. After the firmware, virtio-gpu's screen says "Display output is not active." until a driver shows something.

Claude chose what follows, but for what the project owner decided on 2026-12-31: a person's window starts at 1280 × 1024 (rule 2); the card may read the boot framebuffer's memory, and its driver starts in its turn (rules 2 and 11); the kernel keeps a driver's list of steps for the report of a crash (rule 10); and production is to have screens of up to 5120 × 2880 (rule 8). They accepted the record the same day.

## Decision

1. **`virtio-gpu` is a display driver in user space, and the first for hardware.** It serves `aspis.display/1` with one output. Its logic is `crates/virtio-gpu`, tested on the host against a modeled device that also lies. Its program is `programs/virtio-gpu`. The rules about claims, buffers and damage are `bootfb`'s, in one piece of code for both (`crates/display/src/claims.rs`).
2. **The window's machine has virtio-gpu before `ramfb`, and the driver shows there what the kernel draws, until somebody claims the display.** So nobody has to switch.
   - The device reads the boot framebuffer's memory by itself, through a mapping that lets it only read ([0075](0075-the-device-manager-the-smmuv3-and-dma.md), rule 4). It copies all of it every 100 ms, while the kernel draws. The CPU copies no pixel.
   - That needs a framebuffer in the driver's format (blue first), with nothing between its rows, of at most 3.7 MiB. Any other isn't shown, and the log says so.
   - After the claim the last copy stays until the client's first frame. A run of the driver that starts after a claim shows black, since the kernel's text is old then.
   - If somebody claims the kernel's framebuffer through `bootfb` instead, this screen goes black, and that memory is never copied again. Another client's pixels are there then.
   - Between the firmware's end and the driver's start the window says "Display output is not active." The serial line has everything.
   - **Only a machine whose image has the driver gets the device:** that of `cargo xtask run --window` with `--login`, `--dm` or `--show-screen`, and of the boot test's rows that ask for it. Among those are most of dm's and of the login's. Any other window shows `ramfb` as before.
   - **A person's screen has 1280 × 1024** in these three. `--resolution` takes every size of rule 8's table, and refuses others. `--no-gpu` leaves the device out, and then the screen has 1024 × 768 and no other size.
   - **What a person sees at the start,** in pictures that were taken on the hypervisor, with 2 seconds for the passphrase. QEMU gives the device the person's size from the start on (`xres` and `yres`), so the firmware has it too:

     | From | What the window shows | Size |
     |---|---|---|
     | 0 s | "Display output is not active." | 640 × 480 |
     | 0.1 s | The firmware, and the prompt for the disk's passphrase | 1280 × 1024 |
     | 2.8 s | "Display output is not active." | 1280 × 1024 |
     | 3.7 s | The kernel's text | 1024 × 768 |
     | 6.2 s | dm | 1280 × 1024 |

     So the picture gets narrower for the kernel's text, and wide again. That text is copied from the firmware's framebuffer, which has no more pixels.
   - **On a Mac the enlarged picture is soft,** by the option `zoom-interpolation` of QEMU's Cocoa display. `cargo xtask` asks QEMU first whether it has that, without opening a window. `--no-smooth` turns it off.
3. **The boot framebuffer is claimed through this driver, and never retired on QEMU.** `ramfb` is another screen, not the same memory scanned out in another way. So the kernel can still draw a panic's report there, and `bootfb` keeps its mapping.
4. **A frame is on the screen whole or not at all.** The driver keeps two pictures of the output's size on the host. `present` does this:
   1. It looks whether the buffer is still mapped for the device.
   2. The device copies into the picture that isn't on the screen what that one lacks: this frame's damage, and the last frame's. These are at most 16 rectangles. The driver waits for the answers.
   3. **It looks at the mapping again.** Only if it is still there does the screen get the new picture, by `SET_SCANOUT` and one `RESOURCE_FLUSH`.
   4. The frame counts as presented and its buffer as released, and `present` answers. So a buffer is never busy when the client hears back.
   - **If the mapping has gone, the picture is destroyed,** the old one stays on the screen, and the answer is `buffer_lost`. What the emulator read may have been another process's memory by then, so it is never shown.
   - The first frame after a claim or a new mode shows all of the buffer, whatever its damage says.
   - The method `flip` stays `not_supported`. It would scan out the client's own memory, which this device can't in its 2D mode.
5. **A client's memory goes back only after the device has let go of it:** the device has answered that it detached the memory, or it was reset. If it can't be reset, the driver keeps the memory, and its run ends.
6. **Which memory it takes.** An anonymous memory object that is no clone, in the output's one format (blue first), whose rows follow each other without a gap. Anything else is `bad_buffer`.
   - The mapping gives a page to each place that the client never wrote, at the client's cost. If the client's job hasn't the memory for them, the import is refused with `no_memory`. The kernel doesn't ask the memory server for more here, as it does for a page fault. So a client writes a word to each page before it imports the buffer, as Display SVG does.
   - All buffers together have 12 MiB of the device's addresses, and there are at most 4: one of 1920 × 1080, or four of 1024 × 768.
7. **The pointer is the device's own layer.** `set_pointer` gives its image, of at most 32 × 32 pixels with alpha, and `move_pointer` its place. Neither draws a frame.
   - One place at a time is on its way to the device. Of those that come meanwhile, only the last counts.
   - The pointer is hidden when a claim ends, at a mode change, when the driver stops, and after each reset of the device.
   - Display SVG uses the layer where an output has one. It hides the arrow before it presents, and moves it after. Where there is no layer, it draws the arrow into its picture, as before.
8. **The sizes come from a table of the driver's:** 1920 × 1200, 1920 × 1080, 1680 × 1050, 1600 × 900, 1440 × 900, 1280 × 1024, 1280 × 800 and 1024 × 768. No number of the device's becomes the size of a picture.
   - The output offers those that the device's EDID (extended display identification data) names, or all of them if it has none, and always the first mode.
   - The first mode is the one that the entry's environment names (`root.virtio-gpu.mode=1920x1080` on the kernel's command line), else the size of the firmware's framebuffer if the table has it, else 1024 × 768.
   - The driver reads the modes once, at its start, and never follows the size of a person's window.
   - `set_mode` answers once the screen has the new size and is black. The session's buffers have ended then. A wish for a refresh rate is left out.
   - **Production is to have screens of up to 5120 × 2880,** which is 5K (the project owner, 2026-12-31). *Decided, and nothing of it is built.* The table has to grow, and so has the room for buffers (rule 6): one buffer of that size takes 56.25 MiB, and all of them together have 12. What Display SVG and a shutdown need for it is in [0103](0103-display-svgs-surfaces-the-focus-and-the-pad.md), Consequences. Which sizes between 1920 × 1200 and that one come into the table is open.
9. **A device that hangs or lies is started anew once, and then the run ends.**
   - Each command has a number of its own that its answer must repeat. An answer of the wrong kind, length or number is a failure, as is none within 5 seconds.
   - A call of a client's takes at most 10 seconds, and 16 with the device's new start.
   - After a failure the driver resets the device and starts it again. The client has no claim and no buffers then. **Whichever of its calls comes next answers `output_gone`,** a repeated `claim` too, and after that it may claim again. So a client that only asks from time to time whether the output is still its own, as Display SVG does, never takes a new claim for its old one. The second failure within 60 seconds ends the run, and the root server starts the next one ([0082](0082-supervision-of-system-servers.md)).
10. **A panic's report is shown on this screen too, by steps that the driver leaves in the kernel** (`aspis.kernel.boot_framebuffer` 1.1, `on_panic`; [0042](0042-log-ring-and-panic-path.md), rule 7).
    - The driver hands the kernel a list of at most 38 writes and waits, for at most 4 pages of its device's registers. The kernel checks and copies it, and knows nothing of virtio. This driver's list has 31 steps. They reset the device and start it on two small queues that lie ready in a page of their own. The commands there show the boot framebuffer and hide the pointer.
    - **The panic path makes the steps last of all,** after the serial line, the panic region, the stop of the other cores and the framebuffer. So a list that fails loses nothing. Its waits take at most 100 ms together. If the framebuffer is retired, the report wasn't drawn, and the steps aren't made.
    - The call is refused for a device with no IOMMU before it that the kernel drives, since such a device could write anywhere after the panic. There, and before the driver's start, the report is on the serial line and on `ramfb`, the window's second screen. `cargo xtask run` says so when it sees a panic.
    - The list stays when the driver ends, until its next run replaces it. If the device's mappings have ended with the driver, the device shows nothing.
11. **The driver starts in its turn, not because its device was found.** Whoever draws waits for it, on a machine without the device too. There it is ready, has no output, and `bootfb` draws. None of its threads may wake by the time there. Until 2026-12-31 one did, and used the driver's whole 10% of a core for nothing: keys came late, and a typed passphrase could arrive changed. When a driver wakes up for the kernel's console is `Mirror` in `crates/virtio-gpu/src/screen.rs` now, which takes the output itself, and a host test holds that one without an output never does.
    - The device manager has a role for it, 8, the first virtio GPU, and starts no driver for that role.
    - On a machine without a PCIe (Peripheral Component Interconnect Express) bridge the PCIe driver is never ready. The boot then goes on once that driver's time has passed. The Raspberry Pi 4 that starts without UEFI is like that ([0006](0006-uefi-boot-image.md), rule 6): its device tree names no PCIe bridge, since ASPIS has no driver for the board's. Its image doesn't have this driver, and C63 must look at this again before it gets it.
    - It stops with the devices' drivers, within 1 second.
12. **Display SVG chooses its driver once in each of its runs:** virtio-gpu if that has an output, else `bootfb`. It never changes between them later, because its buffer has the output's size. A driver that ends is bound again.
    - Its heap has room for a screen of 1920 × 1200 with every limit reached. That takes up to 113 MiB with the letters' pictures ([0109](0109-fonts-are-bound-late.md)), instead of 78 at 1024 × 768 and 90 at 1280 × 1024. With the rest of the program it is some 133 MiB, 91 and 106. A table that is to allow that gives its row 138 MiB. The tables of a person's window do, for every size that `--resolution` takes: `dm`, `dm-clients`, `login-window` and `login-hostile`. So do the tables of the GPU's own rows. The others, such as `full-screen`, stay at 96. With 138 these tables pass the 160 MiB that production's shutdown may have to clear, `login-window` with 315 and `dm` with 201. A test build may have 320 ([0081](0081-shutdown-reboot-and-power.md), Consequences).
    - **The driver is on core 3, beside Display SVG,** with 10% of it: 2 ms in every 20. Until 2026-12-31 it was on core 1, where the programs of a login are now ([0113](0113-the-process-manager-and-a-logins-programs.md), proposed). It has priority 150, as Display SVG's thread that takes keys has, so the two take turns ([0051](0051-scheduling-timers-and-deadlines.md)). A key can wait for what the driver has left of its 2 ms. What that comes to is below, in Measurements.
13. **What it brings is said as it was measured** (below): larger screens, no frame that is seen half drawn, a pointer that costs no frame, and a cost for the driver that hardly grows with the picture. Speed comes from the hypervisor of the host's processor, with either driver, and from what Display SVG spends on drawing.
14. **Only test images have the driver so far.** It comes into production images with Display SVG. A production kernel has the two additions, the device's mapping of the framebuffer and `on_panic`, and nobody there calls them.

## The choices that were refused

**Which screen a person sees:**

| Choice | What a person sees | What it costs, or why not |
|---|---|---|
| **virtio-gpu first, with a copy of the kernel's console (rule 2)** | The firmware, a short "not active", the kernel's console, dm, and a panic's report | The kernel lets a device read one more kind of memory object. The driver copies 3 MiB ten times a second until the claim |
| `ramfb` first | Everything up to the claim, and then a picture that stands still | Nothing to build. But a person must know which keys lead to the other screen |
| virtio-gpu first, without the copy | "Not active" until Display SVG draws | Less code, and a start that looks broken |
| virtio-gpu alone | No kernel console, and no panic on any screen | Breaks [0009](0009-text-as-graphics-console.md), rule 2, and [0042](0042-log-ring-and-panic-path.md), rule 7 |
| Give `ramfb` another address or size, through QEMU's configuration device (fw_cfg) | One screen | No IOMMU stands before that device, so any memory could be shown. There is no layer for a pointer, and the host draws the whole screen at each refresh |

**How a panic is seen after a claim:**

| Choice | What a person sees | What it costs, or why not |
|---|---|---|
| **Steps that the driver leaves in the kernel (rule 10)** | The red report, in the same window | One method of the kernel's, and four pages of its addresses |
| Only a line of `cargo xtask` that names the second screen | The last picture, which looks alive | Nothing in the kernel. The line is there now too, for what the steps can't show |
| The kernel resets the device | "Display output is not active." | Nearly the same work, for less |
| A driver for virtio-gpu in the kernel | The report | A driver in the kernel |

**Smaller ones:**

- **Three pictures instead of two** would leave the one that has just gone off the screen alone for a frame. They cost 8 MiB more on the host at 1920 × 1080, and a third frame's damage for each copy. It is one constant, `RESOURCES`. See "no vertical synchronization" below.
- **Blob resources,** which let the host show the guest's memory with no copy, need a Linux host.
- **virtio-gpu's 3D mode** would let the host's graphics processor draw. The QEMU that Homebrew builds for the Mac doesn't have it.
- **A screen that follows the window's size** would need clients that can change theirs at any moment. There is none yet.

## Measurements

Taken on 2026-12-30 on the development Mac, which has 18 cores, by the boot test's rows `screen-times`, `gpu-times`, `gpu-times-large`, `screen-echo`, `gpu-echo` and `gpu-echo-large`. Each cell comes from 5 runs of 20 changes, in milliseconds: the middle of the runs' middle values, in parentheses the least and the greatest of these five, and then the worst of all 100 changes. **The Mac was shared with other work.** Its load was 3 to 13 under emulation, and 4 to 19 on the hypervisor.

**Two runs of one row can differ much.** For large changes the middle values of the five differ by up to 2.8 times, and under emulation those of a letter or a row of letters by up to 11 times. Under emulation the runs of the whole screen fall into a fast and a slow group, with either driver: two of `bootfb`'s five were as fast as virtio-gpu's best for the whole screen. So one run says little, and only large differences mean something.

Under QEMU's emulation of the processor:

| | `bootfb`, 1024 × 768 | virtio-gpu, 1024 × 768 | virtio-gpu, 1920 × 1080 |
|---|---|---|---|
| A letter, from the key to the screen | 5.1 (4.7–24), 79 | 4.4 (4.1–27), 72 | 5.6 (4.1–6.5), 87 |
| The same, while another client scrolls | 58 (51–78), 157 | 55 (46–100), 172 | 66 (51–82), 127 |
| A letter, from the client's change on | 4.3 (3.1–29), 53 | 4.1 (3.4–32), 54 | 3.7 (3.4–32), 90 |
| A row of 128 letters | 4.8 (3.9–43), 53 | 4.3 (3.8–5.0), 52 | 3.6 (3.5–5.0), 49 |
| A window of 1024 × 700 that scrolls | 101 (70–103), 132 | 78 (69–84), 152 | 54 (33–91), 111 |
| The whole screen | 80 (35–85), 111 | 37 (35–68), 133 | 59 (56–91), 176 |
| F12, until the pad is there | 63 (55–75), 109 | 36 (34–65), 132 | 34 (32–38), 70 |

On the hypervisor of macOS, with the drawing as it was on 2026-12-30:

| | `bootfb`, 1024 × 768 | virtio-gpu, 1024 × 768 | virtio-gpu, 1920 × 1080 |
|---|---|---|---|
| A letter, from the key to the screen | 1.3 (0.6–2.7), 83 | 1.2 (0.7–2.4), 60 | 0.7 (0.6–1.0), 41 |
| The same, while another client scrolls | 20 (17–32), 150 | 7.2 (3.7–11), 58 | 12 (6.8–14), 71 |
| A letter, from the client's change on | 0.4 (0.3–0.5), 15 | 0.6 (0.5–0.8), 88 | 0.6 (0.5–0.7), 31 |
| A row of 128 letters | 0.5 (0.4–0.6), 14 | 0.6 (0.5–0.8), 31 | 0.6 (0.6–0.8), 30 |
| A window of 1024 × 700 that scrolls | 2.3 (2.2–3.1), 3.4 | 2.5 (2.2–3.4), 5.0 | 3.1 (2.6–3.8), 25 |
| The whole screen | 1.7 (1.4–1.7), 2.0 | 1.7 (1.4–2.0), 27 | 2.9 (2.6–3.5), 6.3 |
| F12, until the pad is there | 1.4 (1.1–1.5), 1.7 | 1.4 (1.2–2.1), 28 | 2.5 (2.1–3.2), 5.7 |

**Since 2026-12-31 Display SVG draws less,** and moves the pixels of text that only moved ([0103](0103-display-svgs-surfaces-the-focus-and-the-pad.md), Consequences). The same rows on the hypervisor then, in 5 runs at a load of 2 to 5:

| | `bootfb`, 1024 × 768 | virtio-gpu, 1024 × 768 | virtio-gpu, 1920 × 1080 |
|---|---|---|---|
| A letter, from the key to the screen | 0.6 (0.6–0.8), 78 | 0.7 (0.6–0.8), 25 | 0.7 (0.7–1.1), 25 |
| The same, while another client scrolls | 4.9 (1.1–14), 189 | 0.8 (0.7–1.2), 40 | 1.3 (1.2–4.0), 46 |
| A letter, from the client's change on | 0.4 (0.4–0.5), 1.4 | 0.5 (0.5–1.2), 42 | 0.6 (0.5–2.4), 124 |
| A row of 128 letters | 0.5 (0.4–1.0), 1.5 | 0.6 (0.6–1.1), 13 | 0.6 (0.5–2.5), 4.4 |
| A window of 1024 × 700 that scrolls | 0.9 (0.9–2.1), 3.6 | 1.0 (1.0–1.3), 3.6 | 1.4 (1.2–2.0), 4.8 |
| The whole screen | 0.8 (0.8–1.4), 2.5 | 0.8 (0.8–1.1), 26 | 1.6 (1.3–3.2), 4.5 |
| F12, until the pad is there | 0.7 (0.7–1.2), 2.2 | 0.8 (0.7–1.5), 3.4 | 1.7 (1.0–2.6), 4.0 |

So the drawing brought more there than the driver.

**dm on a person's screen,** on 2026-12-31, by the rows `dm-times`, `dm-drag-times` and the same with `-gpu`. Each time is from the key or the movement to the last new picture, in milliseconds: the middle value and the worst. The Mac had other work, at a load of 5 to 9 for the card and of 8 to 11 for `bootfb`. Each cell is one run, and another run of the same row took from a third to 2.6 times as long. **So the two drivers can't be compared here,** and that has to be measured again, side by side on a quiet machine:

| | Hypervisor, virtio-gpu, 1280 × 1024 | Hypervisor, `bootfb`, 1024 × 768 | Emulated, virtio-gpu, 1280 × 1024 | Emulated, `bootfb`, 1024 × 768 |
|---|---|---|---|---|
| A letter | 53, 270 | 15, 139 | 137, 365 | 136, 230 |
| The answer of `ld /services` | 156, 841 | 140, 257 | 806, 940 | 475, 970 |
| `help`, a page that scrolls | 217, 422 | 187, 697 | 658, 802 | 918, 1,114 |
| The frame of a window that is pulled | 67, 232 | 50, 190 | 165, 262 | 492, 1,282 |
| A letter of another window as a pull begins | 38, 412 | 28, 193 | 185, 256 | Not measured: the row failed |

- A window that is pulled had 178 frames in 5 seconds on the hypervisor with the card, and 149 in emulation. Its inside isn't drawn again.
- A shutdown's own work after a login took 4.9 and 4.6 seconds in emulation with the card.
- In the row that failed nothing changed on the screen after a key, at the 15th time of 50. Earlier runs on the hypervisor ended the same way. The press of the button had most likely overtaken a key ([0106](0106-dm-pads-and-keys.md), rule 7, proposed), but those runs weren't traced.

**The driver's core makes no difference that can be seen.** On 2027-01-01 the rows `gpu-echo` and `gpu-echo-large` ran 5 times with the driver on core 3 and 5 times with it on core 1, as before its move. A letter, from the key to the screen, in milliseconds, each cell as above, at a load of 2 to 10:

| | Hypervisor, core 3 | Hypervisor, core 1 | Emulated, core 3 | Emulated, core 1 |
|---|---|---|---|---|
| 1024 × 768 | 0.7 (0.7–2.9), 51 | 0.8 (0.7–1.1), 55 | 5.3 (5.0–5.5), 64 | 4.8 (4.3–5.8), 67 |
| The same, while another client scrolls | 1.0 (0.8–1.1), 37 | 1.0 (0.7–2.9), 55 | 56 (47–89), 125 | 57 (43–68), 136 |
| 1920 × 1080 | 0.7 (0.7–0.8), 25 | 0.7 (0.6–2.8), 49 | 5.7 (4.4–7.2), 89 | 5.5 (4.7–24), 69 |
| The same, while another client scrolls | 1.1 (0.9–1.8), 37 | 1.2 (1.1–2.2), 30 | 55 (53–61), 105 | 53 (44–59), 98 |

These images have no key service. What its search for primes, which is on core 3 too, adds to that wasn't measured.

What follows compares the two drivers in the numbers of 2026-12-30.

- **The hypervisor makes the screen fast, and the driver doesn't.** At 1024 × 768, large changes are some 20 to 45 times as fast there, with either driver.
- **On the hypervisor this driver brings no speed.** At the same size single changes take as long as with `bootfb`, or 0.1 to 0.2 ms longer, because each command leaves the virtual machine.
- **There the worst single changes take longer with this driver:** 27 ms instead of 2.0 for the whole screen, 28 instead of 1.7 for the pad, 88 instead of 15 for a letter and 31 instead of 14 for a row. In a second experiment, of 2026-12-31, two of four runs had single changes of more than 20 ms, and with `bootfb` one of six. The driver's share isn't the cause: with 8 ms of each 20 ms instead of 2, both runs had some. In the one case whose steps were recorded, QEMU had answered within a millisecond, and the driver went on 24 ms later. Why it did so late isn't known.
- **Under emulation it brings a part, about a third for the whole screen.** These five runs say 37 ms instead of 80. All nine that were made of each driver, with three from before the driver's share had its present form and one of a later review, say 51 instead of 80. For the pad it is about the same part. A letter stays as it was.
- **Display SVG's own drawing is most of a large frame,** 19 to 28 ms of processor time under emulation. The driver's part is about 1 ms, where `bootfb`'s is about 3.
- A place of the pointer takes the driver 0.4 ms of processor time under emulation.

## Consequences

- **What no driver can promise on this emulator.** QEMU keeps the host's addresses of a client's pages (Context). So between a client's taking its memory away and the driver's detaching it, a copy may read pages that belong to another process by now. They are read into QEMU's own memory, on the host. The second look (rule 4) keeps them off the screen, and nothing is written. A device that asks the IOMMU for each access has no such gap.
- **There is no vertical synchronization.** `presented` says that the host has the frame, not that a person's screen shows it. On a Mac, QEMU hands a new picture to its window a little later, in another thread. Two frames within a few milliseconds could show a line of the wrong one. Nobody has seen that, and nobody has looked for it with the eye: every judgment so far is of QEMU's own pictures and its trace.
- **Neither window has been looked at with this driver.** The boot test's rows look at each screen by its name, without a window. What a Mac's window shows comes from QEMU's sources and from pictures of its first screen. By those sources it begins with 640 × 480 points, and fits each size of the screen into what a person has made of it. How the soft picture looks, nobody has seen either.
- **A client's memory is the first that a device reads in place** and that isn't a driver's own keep memory. [0075](0075-the-device-manager-the-smmuv3-and-dma.md) says for drivers that they keep their shared memory in their service job, because pages of a job that ended could still be read. Rules 4 and 5 are what stands in for that here.
- **A node without an IOMMU** shows the same pictures. But its device could read and write all of memory, as every device could there, and no panic is shown on this screen.
- **The kernel trusts the driver with one thing more:** when it panics, it writes to registers as the driver told it to. The driver could write there itself at any time, and what the device can reach is what is mapped for it. The kernel doesn't check that the registers and the device that a caller names belong together, so a driver with two devices could mislead it about which IOMMU stands before them.
- **A shutdown takes longer when all is in use.** The root server's own work took up to 6.1 seconds in the boot test `full-screen` ([0081](0081-shutdown-reboot-and-power.md), rule 5). A screen of 1920 × 1200 with every limit reached has more memory to clear. In the images of a whole node that people sit before it may use that much now (rule 12), but no run of theirs has reached it. Whoever brings Display SVG into production looks at both, and at 5K, which takes far more (rule 8). **Production would need** a higher bound than 160 MiB, the root server's 20 seconds looked at again, and 10% of a core for this driver.
- **Two interfaces wait to be published:** `aspis.display` 1.0, until 256 windows and the mouse are in ([0080](0080-the-display-driver-interface-and-the-console-handoff.md), rule 1), and `aspis.kernel.boot_framebuffer` 1.1, which waited for this record to be accepted. It can be published now.
- **Still open for C48:** drawing on the host's or the machine's graphics processor, vertical synchronization, more than one output, blob resources on a Linux host, and scanning out a client's own buffer. None has a date.
- **Owed:** the fuzz campaign and the review of coverage of the target `virtio-gpu-answers` ([0068](0068-the-fuzzing-and-differential-testing-gate.md)).

## References

- [0009](0009-text-as-graphics-console.md), rules 2, 4 and 5; [0010](0010-svg-core-primitive.md), rules 6 and 10; [0042](0042-log-ring-and-panic-path.md), rules 6 and 7; [0057](0057-memory-objects-and-the-pager-protocol.md), rule 8; [0073](0073-the-root-server-and-the-boot-manifest.md), rules 3 and 5; [0075](0075-the-device-manager-the-smmuv3-and-dma.md), rules 1 and 4; [0080](0080-the-display-driver-interface-and-the-console-handoff.md), rules 1 to 7; [0082](0082-supervision-of-system-servers.md), rules 2, 7 and 8; [0103](0103-display-svgs-surfaces-the-focus-and-the-pad.md), and [0106](0106-dm-pads-and-keys.md) (Proposed)
- [Build plan](../design/build-plan.md), C48; [node view §4](../design/node-components.md#4-graphics-and-the-console); [kernel specification, the boot framebuffer](../design/kernel-specification.md#the-boot-framebuffer)
- [VIRTIO 1.4, Committee Specification 01](https://docs.oasis-open.org/virtio/virtio/v1.4/cs01/virtio-v1.4-cs01.html) (8 April 2026), §5.7, the GPU device
- [QEMU's documentation of virtio-gpu](https://www.qemu.org/docs/master/system/devices/virtio/virtio-gpu.html), and the sources of QEMU 11.1.3: `hw/display/virtio-gpu.c`, `ui/cocoa.m`, `ui/gtk.c`, `ui/console.c`
