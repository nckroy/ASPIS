<!-- SPDX-FileCopyrightText: 2026-2027 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Contributing to ASPIS

ASPIS is an open-source microkernel operating system for ARM64, written in Rust and modeled on Apollo AEGIS / Domain/OS. It is being built, milestone by milestone, and isn't ready for use. The README says [what runs today](README.md#status), and the [build plan](docs/design/build-plan.md) what comes next.

Contributions are welcome: corrections to the research and designs, discussion of open decisions, and code that follows the build plan. This guide says how the project works, how to build and test it, and what a pull request needs.

Everyone who takes part follows the [code of conduct](CODE_OF_CONDUCT.md). Report security vulnerabilities privately, as [SECURITY.md](SECURITY.md) describes, not in a public issue.

## How the project works

- **Research, then design, then code.** The [research notes](docs/research/aegis-domain-os.md) come first. The design session turns them into decisions, architecture views and a [build plan](docs/design/build-plan.md) of chunks (C01…) and milestones (M1–M9, and MH for hardware and hardening). Code follows the plan.
- **Decisions are records.** Each architecture decision is an ADR in [docs/decisions/](docs/decisions/README.md), and the index there gives each record's status.
  - A new decision starts as a **Proposed** record. It is settled only when the project owner accepts it.
  - During the build phase, accepted records are edited in place, so each one says what is in force. Propose a change as an edit to the record in a pull request; merging it accepts the change. Git history records what changed and when.
  - The [design backlog](docs/design/design-backlog.md) lists the decisions still open, under the milestone each must be settled before. A good place to start a design discussion is an issue about one of them.
- **Larger code changes follow a chunk.** Before writing a lot of code, check the build plan for the chunk it belongs to and the decisions that chunk waits on. If a decision is still open, the code waits for it, or the pull request proposes the decision too.

## Building and testing

### What you need

- **Rust**, through [rustup](https://rustup.rs). `rust-toolchain.toml` pins the version, stable Rust with no nightly features but for the `std` of two programs ([0035](docs/decisions/0035-toolchain-image-linkage-and-esp-layout.md)), and rustup installs it, with both targets, on first use.
- **QEMU 11.1.3**, with the EDK2 firmware it ships ([0036](docs/decisions/0036-qemu-configuration-and-test-builds.md)).
  - On macOS: `brew install qemu`.
  - On Linux, build it from the signature-checked release tarball, as CI does. First install the build packages; on Debian or Ubuntu: `sudo apt install build-essential ninja-build pkg-config python3-venv libglib2.0-dev libpixman-1-dev libslirp-dev libpng-dev libfdt-dev flex bison bzip2`. Add `libgtk-3-dev` if you want `cargo xtask run --window`, which uses GTK on Linux. Then run `sh tools/ci/build-qemu.sh <prefix>` and put `<prefix>/bin` on your `PATH`.
- **mtools**, to build the EFI system partition image: `brew install mtools`, or `sudo apt install mtools`.
- **Docker**, to build GRUB 2.14 arm64-efi once, from its checked source: `cargo xtask grub`.
- **Optional, for model checking:** a Java runtime, 11 or later, for `cargo xtask tlc`, which fetches TLC itself and checks its hash. CI runs it only when a change touches `specs/`, `crates/ksched/`, `crates/kipc/`, `crates/kvm/`, `crates/kjob/`, `crates/kcap/`, `crates/kmem/`, `crates/call/`, `xtask/`, `.github/workflows/`, `.github/actions/`, `rust-toolchain.toml`, `Cargo.toml` or `Cargo.lock`.
- **Optional, for debugging:** LLDB, to attach to QEMU's gdbstub (the "Debugging" section below). On macOS it comes with Xcode's command-line tools; on Debian or Ubuntu, `sudo apt install lldb`. Without it, `cargo xtask test` skips its debugger case; CI installs it.
- **Optional, for the checks CI runs on licenses and documents:** [pipx](https://pipx.pypa.io) for REUSE, Python 3 for the grammars, and Node.js with Google Chrome for the diagrams. The next section has the commands.

### Commands

| Command | What it does |
|---|---|
| `cargo xtask build [--test-build]` | Builds `aspis.efi` and `initfs.img` into `build/production` or `build/test`. With `--rpi4` also a Raspberry Pi 4's `loader.bin` and `initfs.img`, into `rpi4/` there |
| `cargo xtask run [options]` | Boots in QEMU, through GRUB by default |
| `cargo xtask image [options]` | Writes `aspis.img`, a disk image with a partition table and an empty partition for what the node stores |
| `cargo xtask test` | Host tests, the production-image check, in-QEMU tests on two configurations, boots through GRUB, LLDB attached to QEMU's gdbstub, and a forced panic. `--host` runs only the first half, the host tests, and `--qemu` only the second, all the rest |
| `cargo xtask test --no-iommu` | The in-QEMU tests on machines without the SMMUv3, where a device uses bus addresses. The nightly runs it on `max-v3`; run it when you change DMA or MSI code |
| `cargo xtask lint` | `rustfmt` and `clippy` for every crate, each on the target it builds for |
| `cargo xtask matrix` | The nightly matrix: four CPU and GIC configurations, 1, 4 and 8 cores, 1 and 3 GiB, and a boot with the firmware at EL2, then the nightly rows of the boot test. `--shard i/7` runs what one of CI's seven jobs does |
| `cargo xtask check-production` | Fails if a production image holds test-only code, or a program with Rust's `std` that isn't on the list of those that may have it |
| `cargo xtask std-programs [--test-build]` | Builds the programs that have Rust's `std` and Cedar, today the policy decision point, into `build/production/programs` or `build/test/programs`. The first run also builds that `std`, from the toolchain's own source ([`third_party/rust-std`](third_party/rust-std/PATCHES.md)) |
| `cargo xtask fuzz <command>` | The fuzz targets: `install`, `build`, `replay`, `run`, `coverage` and more ([fuzz/README.md](fuzz/README.md)). Building them needs a C++ compiler, for libFuzzer |
| `cargo xtask fonts add\|list\|remove` | Writes the font disk, on which a person's own fonts come to the node of `run --window --login`, also while that runs ([Using ASPIS](docs/guide/using-aspis.md#try-a-font-of-your-own-first)) |
| `cargo xtask symbolize [<log>]` | Names the frames of a kernel panic's report, from a saved log or standard input, with functions, files and lines from the `kernel.elf` whose build ID the report prints |
| `cargo xtask tlc` | Model-checks the TLA+ specs in `specs/` with TLC, and validates the Rust's traces against them, in three shards of up to 10 minutes each; `--shard i/3` runs shard i alone |

Useful `run` options:

- `--window` shows the screen in a window. `--resolution 1024x768` has GRUB set that video mode first; QEMU's `ramfb` offers 1024×768 at most. With `--login`, `--dm` and `--show-screen` the machine has a virtio GPU, and the screen has 1280x1024 unless `--resolution` names [another size](#what-the-display-server-draws). `--no-gpu` leaves that device out. `--no-smooth` shows each pixel as a sharp square where a Mac's window is larger than the screen. The machine then has a USB keyboard, which the firmware reads for the disk's passphrase, and a virtio keyboard and tablet, for ASPIS's own driver. Only test images start that driver so far. With `--show-keys` too, such an image shows [which keys reach ASPIS](#which-keys-reach-aspis-on-a-mac), with `--show-screen` [what the display server draws](#what-the-display-server-draws), with `--dm` [the window manager](#the-window-manager), with windows and commands, and with `--login` [a login](#logging-in-at-the-screen) before those.
- `--accel auto|hvf|tcg` says who runs ASPIS's instructions, for `test`, `boot-test` and `matrix` too. `hvf` is Apple's Hypervisor framework, on which ASPIS runs at the speed of the Mac's own processor. `tcg` is QEMU's emulator, which works everywhere and is many times slower. `auto`, the default, takes the hypervisor if it can, and says which it took. [The section below](#where-aspis-runs-on-a-mac) says what a Mac does by itself.
- `--args "<kernel arguments>"` passes kernel arguments through GRUB, for example `--args "console.cell=32"` for the 32-pixel console. The grammar is in [grammars/kernel-args.abnf](grammars/kernel-args.abnf).
- `--config a72-v2|a72-v3|max-v2|max-v3` picks the CPU and GIC version. `--smp`, `--memory` and `--virtualization` set the cores, the memory and EL2 firmware.
- `--test-build` boots a test build, which runs the in-QEMU tests and exits. `--direct` boots `aspis.efi` straight from the firmware, without GRUB.
- `--gpt` boots a new disk image with a store partition, and `--disk <file>` one that exists, whose store stays between runs. **A production image on such a disk asks for the disk's passphrase at every start,** so it needs a terminal or `--window`. In a terminal you type it on the node's serial line. A test build's fixed passphrase is typed by `xtask`, unless you give `--ask-passphrase` to type yourself. Nobody can reset a forgotten one: everything on that disk is lost ([A forgotten passphrase](docs/design/a-forgotten-passphrase.md)).
- `--expect "<text>"`, `--screenshot <file>` and `--timeout <seconds>` script a run: it succeeds once the UART shows the text, and saves the screen as it does.
- `--gdb` starts QEMU stopped, waiting for a debugger, and `--gdb-port <port>` picks its port. The next section says how to use them.

No boot waits for the firmware's setup. If you want it, `ASPIS_QEMU_EXTRA="-boot splash-time=5000"` gives you 5 seconds to press Escape in the window.

### Where ASPIS runs on a Mac

On a Mac with an Apple processor, `run`, `test`, `boot-test` and `matrix` let ASPIS run on the Mac's own processor, through Apple's hypervisor, wherever a boot doesn't need another machine. Each boot says in one line where it runs, and the last lines count them. If QEMU can't use the hypervisor, the first line says so, and why.

- **GitHub emulates every boot,** and a change must pass there. To do the same on a Mac, for one command, use `--accel tcg`, and for all, set `ASPIS_ACCEL=tcg`. Do that when a test fails on GitHub and not on your Mac. On Linux, and wherever `CI` is set, everything is emulated anyway.
- **What stays emulated on a Mac:** the kernel's own tests on both of GitHub's configurations, the boots that are there for the GICv2 of the Raspberry Pi 4 or for the ITS (Interrupt Translation Service) of a GICv3, the matrix's grid of processors and interrupt controllers but for the one that is like a Mac, the attach of LLDB, and the rows that need something the hypervisor's machine lacks, or the time that emulation takes (`NOT_THERE` in [`xtask/src/accel.rs`](xtask/src/accel.rs)).
- **`--accel hvf`** wants the hypervisor for everything. What can't run there is then NOT RUN. The last line says how many that were, and the command has failed.
- **The hypervisor's machine is another one,** which `xtask` calls `host-v3`: Apple's processor, and a GICv3 without an Interrupt Translation Service. So `--config` and `--virtualization` don't go with it.
- **It shows other faults than emulation does,** since it has real caches, and cores that really run at the same time. If a test fails there and not in emulation, look for a missing barrier or a race before you blame the machine.
- **A test build says how it ended** in its last line, `test exit: 0`, because QEMU's own status is always 0 there.
- **With `--gdb`,** QEMU takes the processor's debug registers for the debugger, and breakpoints that ASPIS sets itself don't work. So `auto` emulates then.
- `cargo xtask boot-test pictures pictures-8-cores pictures-busy` compares 4,500 pictures of the screen with what the kernel drew, pixel by pixel. These rows run by their names alone.

**Boots run side by side** in `test`, `boot-test` and `matrix`, as many as two thirds of the machine's cores and half of its memory take, and none starts beside another while the machine is busy. A boot on the hypervisor counts with half of its cores, since they sleep most of the time. `--jobs N` or `ASPIS_JOBS=N` sets the number, and `--jobs 1` makes one after the other.

- The log of a boot is shown whole once it has ended. Until then it is `build/boot-test/run-<name>/log`.
- A row that measures times runs alone, after the others.
- **A boot that misses a time limit beside others, on a busy machine, is made again, alone.** Both results are reported, the first log is kept as `log.beside`, and the last line of the command names the boot. Please read that log: a rare hang looks the same. If the machine had cores to spare, or if the log shows any other fault, the boot has failed at once. On GitHub it always has.

### Which keys reach ASPIS on a Mac

macOS keeps some keys for itself, QEMU takes others, and only then does ASPIS get what is left. F12 matters most: it is to be the key that always leads to the real login ([0100](docs/decisions/0100-input-from-keyboards-and-pointers.md), rule 7). What arrived on one Mac on 2026-12-25, with macOS 27.3 and QEMU 11.1.3:

- **F1 to F12 alone, and with Shift:** always.
- **F1 to F12 with Control or Option:** all of them, but only while QEMU has captured the mouse. Otherwise Control gave F2 to F7 at most, and Option none.

**Click into the window to capture the mouse. Control-Option-G lets it go.** `--window` asks QEMU for all keys (`full-grab=on`), for which macOS wants a permission: System Settings, Privacy & Security, Accessibility, for the terminal program that you start `cargo xtask` from. Without it QEMU warns, "Could not create event tap, system key combos will not be captured.", and the second line above doesn't hold.

Only a person at the window can find out what another Mac does, in about a minute:

```text
cargo xtask run --window --show-keys
```

This boots a test image that shows each key it gets, in the window and in the terminal, with its number and with the modifiers that are held. It asks for no passphrase. **Type none and no other secret: all that is pressed is logged.**

1. Wait until the terminal shows `devices: 2`, and click into the window.
2. Press F1 to F12, one after another.
3. Do the same with Shift held, then with Control, then with Option. On a laptop, do all of it once more with fn held.
4. Hold a letter for about five seconds, and let go. How often it was repeated, and how fast, is shown when it goes up.
5. Close the window. Send the terminal's lines with `test-input:`, or only say which keys were missing.

| What you see for F5 with Shift | What it means |
|---|---|
| `F5 with Shift (0x3e)` | The key arrives, with its modifier |
| `F5 (0x3e)` | The key arrives, but macOS or QEMU kept the modifier |
| Nothing new, and the Mac did something, such as change the brightness or show the desktop | macOS took the key. Try it with fn. Or turn on "Use F1, F2, etc. keys as standard function keys" in the Mac's keyboard settings, and look among its keyboard shortcuts for one that has the key |
| Nothing new, and nothing happened | The key got lost on the way. Click into the window and press it again. If a letter shows and this key doesn't, please report the key |
| A line that begins with `slow:` | A held key is repeated nearly as slowly as ASPIS allows. Please report it: from 2 seconds on, ASPIS would take a repeat for a new press |

Some keys are expected not to arrive:

- *Read in QEMU's code, not tried:* Control and Option with G, or with 1 to 9, are QEMU's own.
- *Neither read nor tried:* what happens to combinations with Command. Other programs on the Mac may take keys as well.

`cargo xtask boot-test show-keys` boots the same image without a window, and types at it through QEMU's monitor. It shows that ASPIS handles the keys, and says nothing about the Mac.

### What the display server draws

Display SVG, the server that has the screen, is in test images only so far ([0103](docs/decisions/0103-display-svgs-surfaces-the-focus-and-the-pad.md)). To look at it, and to type and point at it:

```text
cargo xtask run --window --show-screen
```

The machine has a virtio GPU, as those of `--dm` and `--login` below have. Its driver is in test images alone ([0108](docs/decisions/0108-virtio-gpu-and-the-screen-that-a-person-sees.md)). Two options are for it, with each of the three:

- `--resolution 1920x1080` gives it that size. Without this option it has 1280x1024. The others are 1920x1200, 1680x1050, 1600x900, 1440x900, 1280x800 and 1024x768. Pulling the window larger doesn't change the size, only how large each pixel is.
- `--no-gpu` leaves the device out, so that you can compare. Everything is then drawn on the firmware's framebuffer, `ramfb`, of 1024x768.

**This is a test image: type no real passphrase, in the pad neither.** It asks for none at the start. A program of the tests draws all but the kernel's text, and stands in for the window manager.

1. The firmware's screen comes first. Then the window may say "Display output is not active." until the GPU's driver runs. After that it shows the kernel's console. After some seconds one picture takes its place. At the top is a teal bar that says "Press F12 to begin." Under it a purple strip is where the kernel's title and logo were. Below, the kernel's text goes on on its dark ground, and a green and a red window in orange frames lie over it at the right.
2. **Click into QEMU's window, so that it catches the mouse.** ASPIS gets every key only while it has it. On a Mac the terminal program also needs the Accessibility permission for this ([which keys reach ASPIS](#which-keys-reach-aspis-on-a-mac)). **Control-Option-G lets the mouse go.**
3. **Press F12.** On a laptop, hold fn for this and for every function key, unless the Mac's settings say otherwise. Both windows and the kernel's text vanish, and a pad comes. Wait until it says "Ready: type, then press Enter." Letters before that are dropped. After it each letter is a dot. **Enter** leads back to the windows, whatever was typed, and the bar says how many letters there were.
4. Move the mouse. The pointer is a red arrow with a white outline. The GPU has a layer for it, so a movement draws nothing. It goes after a second without a movement, or when you type.
5. Click the green or the red window, and type. Only the window that you clicked last shows the red block, which is the text cursor, and gets the letters. Backspace and Enter work. A small yellow mark is beside what you clicked.
6. Press F1 to F11, alone and with Shift. The bar names each, and no window gets it.
7. Press F12 in the middle of a line. The pad comes again, and after Enter the line is as you left it.
8. Close QEMU's window to end it.

**The machine has two screens, and the window shows one.** The GPU's is the first. `ramfb`'s is the second: on a Mac, press Control-Option-2 for it, or take it from QEMU's View menu, and Control-Option-1 for the first again. On Linux it is Control-Alt-2, or a tab, which nobody has tried. The second screen has the kernel's console as it was when Display SVG took over.

**If the kernel panics,** the machine halts and the window stays. The report is in the terminal, on the second screen, and on the GPU's too if its driver had started before. `cargo xtask` says so in one line.

Please report a letter in the wrong window, a missing dot, an arrow that stays, a key that does nothing, a picture that doesn't come or has a black part, and one that is seen half drawn: a line across the screen with the old picture on one side of it. Send the terminal's lines with it. They have counts and function keys, and nothing that you typed.

`cargo xtask boot-test screen-typing gpu-pointer` runs the same image without a window, types, clicks and points through QEMU's monitor, and checks what comes of it. The first run has no GPU, and the second has one. So they show that ASPIS does the right thing with the keys, and say nothing about the Mac.

### The window manager

dm, the window manager, runs in test images only so far, with the shell's commands in its windows ([0106](docs/decisions/0106-dm-pads-and-keys.md), proposed). To use it:

```text
cargo xtask run --window --dm
```

**This is a test image. Nobody is logged in, and everybody has the keys of its realm: type no passphrase, and nothing that nobody may read.** It makes a new disk at each start, whose passphrase `xtask` types, and nothing on it stays. So it takes no `--disk`, and it needs 4 cores, which it has by itself. The terminal says all of this too.

1. Click into QEMU's window. On a Mac the terminal program needs the Accessibility permission for this ([which keys reach ASPIS](#which-keys-reach-aspis-on-a-mac)). Control-Option-G lets the mouse go.
2. Wait until the pad in the middle says "Press F12." Press F12, and then Enter. On a laptop, hold fn for every function key.
3. The first pad opens. Type `help`, `ld`, `pst`, `obty /` or `netstat`, each with Enter. The bar at the top shows a date in February 2027, since the test's certificates begin then.
4. Shift-F1 opens another pad, F2 goes to the next window, and Shift-F9 shows help. Pull a window by its title to move it, and by a side, a corner or the sign in its lower right corner to size it. Escape gives that up. [Using ASPIS](docs/guide/using-aspis.md#2-windows-and-pads) has all the keys. Four shells run at a time, so a fifth pad says that it waits for one.
5. Close QEMU's window to end it, or press Control-C in the terminal.

Please report a letter that is missing or in the wrong window, a window that is drawn wrongly, a key that does nothing, and whatever feels slow. [0106](docs/decisions/0106-dm-pads-and-keys.md#consequences) has what was measured.

`cargo xtask boot-test dm dm-look dm-drag dm-large dm-shell-ends dm-hang dm-restart dm-hostile` runs the same programs without a window, types and clicks through QEMU's monitor, and reads the screen's pictures. These rows run at night in CI, so whoever changes `crates/dm`, `crates/shell`, `crates/process-manager`, `crates/display-svg` or their programs runs them by name, on a Mac with `--accel hvf` too. `dm-times`, `dm-times-gpu` and `dm-times-small` measure how long a letter and a page take, and `dm-drag-times` and `dm-drag-times-gpu` how fast a window follows the mouse. They judge nothing.

### Logging in at the screen

```text
cargo xtask run --window --login
```

This starts a node of a trial realm, with windows, shells and a login ([Using ASPIS](docs/guide/using-aspis.md#try-it-first)). It founds the realm the first time, keeps it in `build/login-realm/`, and says in the terminal what to type. **It is a test image, whose keys everybody has: use no passphrase that you use elsewhere.**

- `--letters 20` has dm write in letters of 20 pixels, and not 15. It takes 12 to 40, and goes with `--dm` too.
- **Fonts are read while ASPIS runs** ([0109](docs/decisions/0109-fonts-are-bound-late.md)). `cargo xtask fonts add <file>` puts one on the font disk, `build/login-realm/fonts.img`, which the node has as a second disk and can't write. `--font-disk <file>` gives it another one, and `cargo xtask fonts` writes that with `--disk <file>`. The command refuses to write to any file that isn't a font disk.
- `cargo xtask boot-test login-window-loads` loads a font that the test makes, and reads the screen with it. `login-window-fonts` logs in while the font service ends. Whoever changes `crates/fonts`, `crates/text` or `programs/font-service` runs both, and `screen-fonts` and `screen-fonts-check`.

`cargo xtask boot-test login-window-command` does the same without a window, and logs in through QEMU's monitor. `login-window` and the other rows that begin so test the login, the lock and the logout, and `login-window-drag` windows that the mouse pulls. So do `logout-ends-all`, ten logouts of two people with shells that hang or die, and `programs-restart`, in which the process manager ends again and again. They run at night in CI, so whoever changes `crates/login`, `crates/dm`, `crates/provider`, `crates/process-manager` or their programs runs them by name, with `--accel hvf` too on a Mac. Each founds a realm first, and all that are named in one command share it. After a change to a sentence of the pad, `cargo test -p aspis-login --test texts` compares the guide with it.

### Debugging

`cargo xtask run --gdb` boots the same images as any other run, with QEMU's gdbstub waiting for a debugger ([0061](docs/decisions/0061-debugging.md), rule 1). The gdbstub is QEMU's server for GDB's remote serial protocol, which LLDB speaks too.

- **Starting.** `cargo xtask run --gdb` takes the other `run` options, such as `--test-build`, `--config` and `--smp`. QEMU starts stopped, before the firmware's first instruction, and listens on `127.0.0.1:1234`. `--gdb-port <port>` picks another port, for a second run at once: each port gets its own run directory, such as `build/run-production-a72-v2-4c-1G-gdb1234/`. Nothing reaches the UART until the debugger continues. The run has no time limit unless `--timeout` sets one, and it can't take `--expect`, `--require`, `--reject` or `--screenshot`. Ctrl-C in xtask's terminal stops QEMU.
- **Attaching.** xtask writes `attach.lldb` and `attach.gdb` into the run directory, such as `build/run-production-a72-v2-4c-1G-gdb1234/`, and prints how to run them. In another terminal, run `lldb -s <run directory>/attach.lldb`, then set breakpoints and `continue`. LLDB's `process kill` ends QEMU.
  - The file loads `build/<flavor>/kernel.elf` at its link address, with `target modules load --file kernel.elf --slide 0`. The kernel is a static PIE (a position-independent executable), and without that line LLDB never places it, so no breakpoint resolves.
  - For GDB, run `gdb -x <run directory>/attach.gdb`. On macOS, use `brew install aarch64-elf-gdb` and `aarch64-elf-gdb`. The GDB file is untested; CI tests the LLDB file.
- **The gdbstub has no authentication.** A client can run any code in the guest, so xtask listens on the loopback address alone, never on every interface as QEMU's `-s` does.
- **Where the kernel is.** Once its MMU (memory management unit) is on, the kernel runs at its link address, where the debugger has its symbols. Before that, `_start` runs at the physical address the stub prints, as in `aspis stub: kernel at 0x79400000, ...`. To stop on the kernel's first instruction, break there by address: `breakpoint set -a 0x79400000`.
- **Cores.** Each core is a thread of one process. A stop stops every core, and `continue` resumes them all. Cores that haven't started yet sit at address 0. `--smp 1` makes stepping simpler.
- **Breakpoints are QEMU's own.** QEMU runs with its Tiny Code Generator (TCG), and there a breakpoint, hardware (`breakpoint set -H`) or software, writes no guest memory and uses none of the guest's debug registers. So it never takes a slot ASPIS gives user threads. It matches a virtual address in every address space: a breakpoint at a user address stops every process with code there.
- **Single steps** run with interrupts and timers masked. `process plugin packet send Qqemu.sstep=0x5` lets interrupts in; `qqemu.sstep` reads the setting.
- **Physical memory.** `process plugin packet send Qqemu.PhyMemMode:1` makes the debugger's memory accesses use physical addresses, and `Qqemu.PhyMemMode:0` switches back.
- **A system that's already running.** Without `--gdb`, QEMU's monitor command `gdbserver tcp:127.0.0.1:1234` starts the gdbstub; give such a run a long `--timeout`. xtask gives QEMU no human monitor, but the run directory's socket for the QEMU Machine Protocol (QMP), `qmp.sock`, takes it through QMP's `human-monitor-command`.
- **User programs.** Each program's ELF (Executable and Linkable Format) file is `build/<flavor>/programs/<name>.elf`, linked at address 0. Load it where it runs: `target modules add <file>`, then `target modules load --file <name>.elf --slide <base>`. The root server's base is `0x400000`; every other program's is in its startup block's IMAGE record.
- **LLDB on Linux.** Run it as your own user, not as root. LLDB 18 as root takes the gdbstub's process ID, 1, for the host's own first process, and replaces the kernel's target with that program's, so no breakpoint finds `kernel_main`.
- **Panics.** A kernel panic prints the kernel's build ID and each frame as an offset from the kernel's start. Save the UART output and run `cargo xtask symbolize <log>`, or pipe it in: it finds the build's `kernel.elf` by its ID and prints each frame's function, inlined functions, file and line. `cargo xtask symbolize --elf <file> [--base <hex>] <address>…` names a user program's addresses.
- **Crash dumps.** `cargo xtask test --keep-core` runs the in-QEMU tests once on `a72-v2` and keeps the crash dump the test root program writes of a crashed child, as `build/test/core-1.elf`, an ELF core file. Load it with the child's ELF file at its load base, which the dump's ASPIS process note records, 0x400000 here: `target create --core build/test/core-1.elf build/test/programs/test-child.elf`, then `target modules load --file test-child.elf --slide 0x400000`.
- **User threads, from inside ASPIS.** A debugger process debugs another process's threads through their capabilities: `aspis.kernel.thread` 1.1 reads and writes registers and sets hardware breakpoints, watchpoints and single steps, and `aspis.kernel.address_space` 1.1 reads and writes memory ([kernel specification](docs/design/kernel-specification.md#debugger-access-to-threads-and-memory)). Before M4 only a test build's test code gets them. A single step clears the exclusive monitor, so stepping through a load-exclusive and store-exclusive loop (`LDXR` and `STXR`) never ends, as on Linux: set a breakpoint after the loop instead.

### The checks CI runs

CI runs eight jobs on every pull request, the host tests as four shards in parallel, the tests in QEMU as four, the fuzz targets as two parts and model checking as three shards. `cargo xtask lint`, `cargo xtask test`, `cargo xtask fuzz` and `cargo xtask tlc` cover six of them, the Rust lints, the tests, the fuzz targets and model checking. The tests are three of these jobs: the host tests and the tests in QEMU run at the same time, and "Host and QEMU tests", the check that `main` requires, passes when both have. Model checking runs only when a change touches `specs/`, `crates/ksched/`, `crates/kipc/`, `crates/kvm/`, `crates/kjob/`, `crates/kcap/`, `crates/kmem/`, `crates/call/`, `xtask/`, `.github/workflows/`, `.github/actions/`, `rust-toolchain.toml`, `Cargo.toml` or `Cargo.lock`, and is skipped otherwise. The tests in QEMU include an attach of LLDB to QEMU's gdbstub, for which CI installs `lldb`; without `lldb` on your `PATH`, `cargo xtask test` skips that case and says so, except in CI, where it fails. They also check that the forced panic's report carries the kernel's build ID and a backtrace, and that `cargo xtask symbolize` names the backtrace's functions and files. When a pull request changes only Markdown files and `docs/`, CI skips the lints, the tests, the fuzz targets and the reproducibility check, and runs only the document checks. A change to documents or file headers needs the others too. From the repository root:

| CI job | Run it yourself |
|---|---|
| rustfmt and clippy | `cargo xtask lint` |
| Host tests (shard i/4) | `cargo xtask test --host --shard i/4`, or all four with `cargo xtask test --host` |
| Tests in QEMU (shard i/4) | `cargo xtask test --qemu --shard i/4`, or all four with `cargo xtask test --qemu` |
| Host and QEMU tests | `cargo xtask test`, which runs both. On a Mac, with `--accel tcg` for GitHub's machines |
| Fuzz targets | `cargo xtask fuzz install && cargo xtask fuzz build && cargo xtask fuzz replay`, then `cargo xtask fuzz smoke --base main` and, with a Python that has `abnf==2.9.1` in `ASPIS_PYTHON`, `cargo xtask fuzz differential --self-test` and `cargo xtask fuzz differential --seed 0 --cases 300` |
| Model checking (shard i/3) | `cargo xtask tlc --shard i/3`, or all three with `cargo xtask tlc`, with Java 11 or later |
| Licenses (REUSE) | `pipx run --spec 'reuse[charset-normalizer]==6.3.0' reuse lint` |
| Sign-offs | `sh tools/ci/check-dco.sh main HEAD` |
| Grammars and their vectors | `python3 -m venv ~/.venvs/abnf && ~/.venvs/abnf/bin/pip install abnf==2.9.1`, then `~/.venvs/abnf/bin/python -I tools/ci/check-grammars.py grammars` |
| Diagrams | `npm install --no-save --prefix ~/.cache/aspis-mermaid mermaid@latest puppeteer-core@25`, then `git ls-files -z '*.md' \| NODE_PATH=~/.cache/aspis-mermaid/node_modules xargs -0 node tools/ci/check-mermaid.js`. Set `CHROME_PATH` if Chrome isn't at its usual path |
| Reproducible images | Left to CI: `tools/ci/reproducible.sh` builds a second time as another user, with `sudo` |

## Conventions

[CLAUDE.md](CLAUDE.md) has the project's full working rules. The ones every change needs:

### Code

- **Rust on the pinned stable toolchain**, with no nightly features. The only exception is the `std` of two programs, the policy decision point and the policy service ([0035](docs/decisions/0035-toolchain-image-linkage-and-esp-layout.md), rule 1). `cargo xtask std-programs` builds it. Never set `RUSTC_BOOTSTRAP` yourself: `xtask` refuses to start with it.
- **Those two programs have a workspace of their own,** `std-programs/`, with its own `Cargo.lock`. A crate that is in both lock files, or in `fuzz/Cargo.lock`, has one version. A test says which one differs.
- **Every source file starts with two SPDX tags**, in its comment syntax ([0023](docs/decisions/0023-copyright-notices.md), [0033](docs/decisions/0033-contributions-docs-license-and-notice-years.md)):

  ```rust
  // SPDX-FileCopyrightText: 2026 Your Name
  // SPDX-License-Identifier: MPL-2.0
  ```

- **Dependencies** must be under MIT, Apache-2.0, BSD, 0BSD, Zlib, Unicode-3.0 or MPL-2.0. One library is an exception, by name: `compiler_builtins`, Rust's own support library. Fonts may also be under OFL-1.1, and code never is ([0008](docs/decisions/0008-mpl-2.0-license.md), rule 4). The kernel and the core servers take no GPL-only dependency.
- **Libraries the kernel uses are `no_std`**, don't allocate unless a feature asks them to, and never panic on untrusted input.
- **A crate with a `tests/` directory sets `autotests = false`** and declares each file in it as a `[[test]]` in its `Cargo.toml`. Do both when you add a crate's first integration test.
- **A new crate is added to the package lists** in `cargo xtask test` and `cargo xtask lint` (`xtask/src/main.rs`), or CI won't test or lint it.
- **Protocols and machine-read formats have an ABNF grammar** in `grammars/`, with test vectors that CI checks ([0013](docs/decisions/0013-abnf-for-protocols-and-calls.md)). ABNF never describes the language people type at a command line ([0031](docs/decisions/0031-abnf-is-not-a-command-language.md)).

### Documents

- **American English**, plain short sentences, and links that are relative and resolve.
- **Every Markdown file starts with two tags:** `<!-- SPDX-FileCopyrightText: 2026 Your Name -->` and `<!-- SPDX-License-Identifier: CC-BY-4.0 -->`.
- **Diagrams are Mermaid**, in the Markdown that uses them, with the C4 model for context diagrams ([0024](docs/decisions/0024-diagrams-mermaid-and-c4.md)). Check that a diagram renders in the newest stable Mermaid before calling it done; CI checks every diagram.
- **Decision records follow the existing ones:** a title `# NNNN. The decision in a few words`, status and date lines, then Context, Decision (numbered rules), Consequences and References.

## Licensing and copyright

A contribution is licensed under the license of the files it changes or adds: MPL-2.0 for code, CC BY 4.0 for documents ([0033](docs/decisions/0033-contributions-docs-license-and-notice-years.md), rule 1). ASPIS asks for no contributor license agreement and no assignment, and you keep your copyright.

- When your change to a file is copyrightable, add your own `SPDX-FileCopyrightText` line to it. A file you create names you.
- A notice names its years as a range, from the year the holder first published the file to the latest year that holder changed it, such as `2026-2027 Your Name` (rule 4).
- Third-party material keeps its own notices: quotations, code copied from elsewhere, and test vectors from standards.

## Commits and pull requests

`main` is protected. Every change reaches it through a pull request:

1. **Branch from `main`.**
2. **Sign off every commit** with `git commit -s`. The sign-off certifies the Developer Certificate of Origin, below. The name in it identifies you; anonymous contributions aren't accepted.
3. **Push your branch and open a pull request.** CI runs eight jobs, model checking as three shards, and all must pass on a branch that's up to date with `main`:
   - licenses (REUSE), sign-offs, grammars and their vectors, and diagrams;
   - `rustfmt` and `clippy`;
   - host tests, and tests in QEMU, with a third job that passes when both have;
   - the fuzz targets: every target built, its seeds, regressions and cached corpus replayed, the targets the change touches fuzzed, and the ABNF differential ([0068](docs/decisions/0068-the-fuzzing-and-differential-testing-gate.md));
   - model checking, when the change touches the specs or the code their traces come from ([0068](docs/decisions/0068-the-fuzzing-and-differential-testing-gate.md), rule 10);
   - reproducible images: two builds, in different directories and as different users, must give the same `aspis.efi` and `initfs.img` ([0038](docs/decisions/0038-reproducible-builds-and-provenance.md)).
4. **The project owner merges by rebase**, so history stays linear.

Keep a pull request to one change, and say in its description which records and chunks it touches.

## Developer Certificate of Origin

A sign-off on a commit (`Signed-off-by: Your Name <you@example.com>`) certifies that you can make the contribution under the project's licenses. It certifies the Developer Certificate of Origin 1.1, quoted here as published at <https://developercertificate.org/>:

<!-- SPDX-SnippetBegin -->
<!-- SPDX-SnippetCopyrightText: 2004, 2006 The Linux Foundation and its contributors -->
<!-- SPDX-License-Identifier: LicenseRef-DCO -->

```text
Developer Certificate of Origin
Version 1.1

Copyright (C) 2004, 2006 The Linux Foundation and its contributors.

Everyone is permitted to copy and distribute verbatim copies of this
license document, but changing it is not allowed.


Developer's Certificate of Origin 1.1

By making a contribution to this project, I certify that:

(a) The contribution was created in whole or in part by me and I
    have the right to submit it under the open source license
    indicated in the file; or

(b) The contribution is based upon previous work that, to the best
    of my knowledge, is covered under an appropriate open source
    license and I have the right under that license to submit that
    work with modifications, whether created in whole or in part
    by me, under the same open source license (unless I am
    permitted to submit under a different license), as indicated
    in the file; or

(c) The contribution was provided directly to me by some other
    person who certified (a), (b) or (c) and I have not modified
    it.

(d) I understand and agree that this project and the contribution
    are public and that a record of the contribution (including all
    personal information I submit with it, including my sign-off) is
    maintained indefinitely and may be redistributed consistent with
    this project or the open source license(s) involved.
```

<!-- SPDX-SnippetEnd -->
