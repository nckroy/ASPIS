// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `cargo xtask`: builds ASPIS's images, assembles the ESP and runs QEMU.
//!
//! ```text
//! cargo xtask build [--test-build]          aspis.efi, initfs.img and the
//!                                           user programs
//! cargo xtask build --rpi4 [--test-build]   the same, and the initfs.img and
//!                                           the loader of a Raspberry Pi 4
//!                                           without UEFI
//! cargo xtask image [options]               build, and write the disk image,
//!                                           build/<flavor>/aspis.img
//!                                           (`image`'s module docs)
//! cargo xtask erase-node <disk> [--whole]   erase what a node stored on a
//!                                           disk image: asks first, and
//!                                           nobody can undo it
//!                                           (`erase_node`'s module docs)
//! cargo xtask found --test-build            found a realm on a new disk, for
//!                   [--disk <disk>]         a person at a terminal
//!                                           (`found`'s module docs)
//! cargo xtask run [options]                 boot in QEMU
//! cargo xtask test [--host [--shard i/4] | --qemu [--shard i/4]
//!                   | --keep-core | --no-iommu]
//!                                           host tests, then QEMU tests
//!                                           (--host: the first half, which
//!                                           is the grammars, the interfaces
//!                                           and the host crates' tests,
//!                                           and with --shard one job's part
//!                                           of it;
//!                                           --qemu: the second half, which
//!                                           is the images' checks and all
//!                                           that boots them, and with
//!                                           --shard one job's part of it;
//!                                           --keep-core: the in-QEMU
//!                                           tests once, keeping the test
//!                                           root program's crash dump in
//!                                           build/test/core-1.elf).
//!                                           --accel and --jobs as below
//! cargo xtask check-production              no test code in production images,
//!                                           and the test images hold what
//!                                           that check looks for
//! cargo xtask boot-test [<run>...]          the root server's boot test: the
//!     [--accel hvf|tcg|auto] [--jobs N]     runs named, or all (`boot_test`);
//!                                           N side by side (`side_by_side`),
//!                                           on a Mac mostly on Apple's
//!                                           hypervisor (`accel`)
//! cargo xtask matrix [--shard i/7]          the nightly QEMU matrix, with the
//!                                           same two options
//! cargo xtask lint                          no log line in a package that
//!                                           holds secrets but `fixed!`'s
//!                                           (`log_lint`), rustfmt and clippy,
//!                                           every target, and the no_std
//!                                           crates built for a target
//!                                           without std
//! cargo xtask grammars                      every grammar and its vectors,
//!                                           with the Rust checker
//! cargo xtask idl [--write]                 idlc check over interfaces/:
//!                                           locks, compatibility, the
//!                                           generated grammars and vectors,
//!                                           and idl-rt's aspis.rpc binding
//!                                           (--write regenerates them;
//!                                           a stale aspis.rpc binding
//!                                           never blocks this, since
//!                                           idlc builds idl-rt without it)
//! cargo xtask std-programs [--test-build]   the programs with Rust's std
//!                                           and Cedar, and that std
//!                                           (`std_lib`'s module docs)
//! cargo xtask fuzz-dict                     a libFuzzer dictionary per
//!                                           grammar, in build/fuzz/dict
//! cargo xtask tlc [--nightly] [--shard i/3] the TLA+ specs in specs/, with
//!     [--list]                              TLC, and trace validation of
//!                                           ksched's, kipc's, kvm's and
//!                                           kjob's traces: the three
//!                                           per-change
//!                                           shards, or shard i (--nightly:
//!                                           the nightly's three shards, or
//!                                           shard i; --list: print what
//!                                           would run)
//! cargo xtask grub                          GRUB 2.14 arm64-efi, in Docker
//! cargo xtask fuzz <command>                the fuzz targets (fuzz/README.md)
//! cargo xtask crash-copies <command>        the encrypted copies of crashed
//!                                           servers' memory in eschatology, the
//!                                           partition of a node's disk or of an
//!                                           image that is set aside for them:
//!                                           list, open or erase
//!                                           (`tools/crash-copies`)
//! cargo xtask fonts add <file>...           checks fonts, and puts them on the
//!                                           font disk of `run --login`, also
//!                                           while the node runs. Nothing is
//!                                           built for it
//! cargo xtask fonts list                    what is on that disk
//! cargo xtask fonts remove <name>...        takes files off it
//!     [--disk <file>]                       another font disk (`font_disk`)
//! cargo xtask time-servers [options]        checks the list of public time
//!                                           servers; it asks them only with
//!                                           --ask-real-servers
//!                                           (tools/time-servers)
//! cargo xtask symbolize [--elf <file>]      a kernel panic's frames, from a
//!     [<log> | -]                           log, by the build ID it names;
//!                                           or, with --elf and addresses,
//!                                           a user program's
//!                                           (`symbolize`'s module docs)
//! ```
//!
//! `run` options:
//!
//! ```text
//! --test-build            boot a test build
//! --direct                boot aspis.efi from the firmware, without GRUB
//! --config a72-v2|max-v3  the QEMU configuration (ADR 0036, rule 3)
//! --accel auto|hvf|tcg    Apple's hypervisor, which runs ASPIS at the speed of
//!                         the Mac's own processor, or emulation (`accel`).
//!                         auto, the default, takes the hypervisor if it can,
//!                         and says which it took. ASPIS_ACCEL has another
//! --args "<args>"         kernel arguments, through GRUB
//! --expect "<text>"       stop with success once the UART shows <text>
//! --require "<text>"      fail if --expect matches before <text> showed
//!                         (may be given more than once)
//! --reject "<text>"       fail at once if the UART shows <text>; repeatable
//! --images <dir>          boot aspis.efi and initfs.img from <dir>
//! --screenshot <file>     save the screen (PNG) when --expect matches
//! --timeout <seconds>     give up after this long (default 120; with
//!                         --gdb, none)
//! --smp <n>               cores (default 4)
//! --memory <size>         memory (default 1G)
//! --virtualization        the firmware runs at EL2
//! --no-iommu              a machine without the SMMUv3
//! --network nobody|user|none|peer  a cable that leads nowhere (the default),
//!                         QEMU's user network, no network card, or the link
//!                         peer's routers and nodes. An image with
//!                         `network-time` gets no user network: over that it
//!                         would ask public time servers (`way_out`)
//! --ask-real-servers      let a production image ask them after all. For the
//!                         project owner alone, by hand
//! --resolution <w>x<h>    GRUB sets this video mode (ramfb: up to 1024x768).
//!                         With --login, --dm and --show-screen it is the
//!                         virtio GPU's size, 1280x1024 by itself and up to
//!                         1920x1200, and ramfb keeps 1024x768
//! --window                show the screen in a window, with a USB keyboard,
//!                         which the firmware reads for the disk's passphrase,
//!                         and a virtio keyboard and tablet for ASPIS
//! --no-smooth             with --window, on a Mac: when the window is larger than
//!                         the screen, show each pixel as a square. Without it
//!                         the enlarged picture is soft
//! --show-keys             with --window: boot a test image that shows each
//!                         key it gets, in the window and here, and how fast
//!                         the host repeats one. Everything pressed is logged,
//!                         so type no passphrase. CONTRIBUTING.md says what to
//!                         press. No time limit unless --timeout gives one
//! --show-screen           with --window: boot a test image with Display SVG,
//!                         whose window manager is a stand-in: a bar, two
//!                         windows and the kernel's log, which take keys and
//!                         clicks. It says what to press. No time limit unless
//!                         --timeout gives one
//! --no-gpu                with --login, --dm or --show-screen, whose machine
//!                         has a virtio GPU: one without it, to compare the
//!                         two. Its screen has 1024x768. On either a panic
//!                         halts the machine, so that the window stays
//! --dm                    with --window: boot a test image with dm, the
//!                         window manager, and a shell in its first pad.
//!                         Nobody logs in: whoever sits there is the
//!                         administrator of a realm whose keys everybody has.
//!                         It says what to press. The disk is new at each
//!                         start. No time limit unless --timeout gives one
//! --login                 with --window: boot a trial realm on whose screen
//!                         you log in, with a name and a one-time code or a
//!                         passphrase. It is founded the first time, and kept
//!                         in build/login-realm. Everybody has its keys. It
//!                         says what to type. No time limit unless --timeout
//!                         gives one
//! --new-realm             with --login: erase that realm, and found another.
//!                         The font disk stays
//! --font-disk <file>      with --login: the disk with fonts to load, which
//!                         `cargo xtask fonts` writes. Without it that is
//!                         build/login-realm/fonts.img. It is made if it isn't
//!                         there, and the node can only read it
//! --letters <pixels>      with --dm or --login: how large all letters are, from
//!                         12 to 40, and 15 without it. dm takes smaller ones
//!                         if its pad for passphrases wouldn't fit on the
//!                         screen
//! --ask-passphrase        the terminal is the node's serial line, so that you
//!                         can type the disk's passphrase; Ctrl-C ends the
//!                         run, and there is no time limit unless --timeout
//!                         gives one. A production image that asks needs
//!                         this, and gets it by itself on a terminal. A test
//!                         build's gets the tests' phrase without it (the
//!                         `phrase` module)
//! --gpt                   boot a disk image as `cargo xtask image` writes
//!                         it, with a partition table and an empty store
//!                         partition, not the ESP alone. One of 1 GiB or more
//!                         has eschatology too (`image`'s module docs)
//! --store-size <MiB>      the store partition's size (default 64); implies
//!                         --gpt
//! --disk <file>           boot this disk image, which `cargo xtask image`
//!                         or an earlier run wrote, with other --args. The
//!                         images on it are booted, so --test-build must
//!                         say what they are; what it writes stays
//! --disk-serial <text>    the boot disk's serial number, at most 20 letters,
//!                         digits and hyphens, or none for an empty text. By
//!                         itself a disk has one made from its file's path
//! --gdb                   start stopped, with QEMU's gdbstub on
//!                         127.0.0.1:1234, write attach.lldb and attach.gdb
//!                         into the run directory and print how to attach
//!                         (ADR 0061, rule 1; the `gdb` module). Not with
//!                         --expect, --require, --reject or --screenshot
//! --gdb-port <port>       the gdbstub's port; implies --gdb
//! ```

mod accel;
mod boot_test;
mod dm_screens;
mod echo;
mod erase_node;
mod esp;
mod font_disk;
mod font_text;
mod fonts;
mod found;
mod fuzz;
mod fuzz_dict;
mod fuzz_kernel;
mod gdb;
mod gpu;
mod grammars;
mod idl;
mod image;
mod keys;
mod ksyms;
mod letters;
mod library;
mod lines;
mod link_peer;
mod log_lint;
mod login_memory;
mod login_window;
mod names_kept;
mod notice;
mod pad_check;
mod phrase;
mod pictures;
mod power;
mod ppm;
mod programs;
mod qemu;
mod root_key;
mod rpc_peer;
mod screen_text;
mod screens;
mod secret_packages;
mod side_by_side;
mod slot;
mod std_choices;
mod std_lib;
mod store_disk;
mod symbolize;
mod tlc;
mod took;
mod typed;
#[cfg(test)]
mod versions;
mod way_out;
#[cfg(test)]
mod years;

use std::{
    collections::BTreeSet,
    env, fs,
    path::{Path, PathBuf},
    process::{Command, exit},
};

use side_by_side::Boot;

/// The workspace root.
pub fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

pub fn build_dir() -> PathBuf {
    root().join("build")
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Flavor {
    Production,
    Test,
}

impl Flavor {
    pub fn name(self) -> &'static str {
        match self {
            Flavor::Production => "production",
            Flavor::Test => "test",
        }
    }

    pub fn out(self) -> PathBuf {
        build_dir().join(self.name())
    }

    /// Test builds use their own target directory (ADR 0036, rule 6).
    fn target_dir(self) -> PathBuf {
        match self {
            Flavor::Production => root().join("target"),
            Flavor::Test => build_dir().join("target-test"),
        }
    }
}

pub fn fail(msg: impl AsRef<str>) -> ! {
    found::clear_up();
    // The terminal may be gone, and `eprintln!` would panic then.
    let _ = std::io::Write::write_fmt(
        &mut std::io::stderr(),
        format_args!("xtask: {}\n", msg.as_ref()),
    );
    exit(1)
}

pub fn run_cmd(cmd: &mut Command) {
    let status = cmd
        .status()
        .unwrap_or_else(|e| fail(format!("{cmd:?}: {e}")));
    if !status.success() {
        fail(format!("{:?} failed: {status}", cmd.get_program()));
    }
}

fn main() {
    std_lib::refuse_switch();
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first() else {
        eprintln!(
            "usage: cargo xtask build|image|erase-node|found|run|test|check-production|boot-test|std-programs|matrix|lint|grammars|idl|fuzz-dict|fuzz|tlc|grub|crash-copies|fonts|symbolize|time-servers [options]"
        );
        exit(2)
    };
    let rest = &args[1..];
    let flavor = if rest.iter().any(|a| a == "--test-build") {
        Flavor::Test
    } else {
        Flavor::Production
    };
    match cmd.as_str() {
        "build" => {
            build(flavor);
            if rest.iter().any(|a| a == "--rpi4") {
                raspberry_pi_4(flavor);
            }
        }
        "image" => image::run(rest),
        "erase-node" => erase_node::run(rest),
        "found" => found::run(rest),
        "run" => {
            let mut opts = qemu::Options::parse(rest);
            opts.accelerate();
            if opts.dm {
                eprintln!("{}", boot_test::DM_BUILDS);
            }
            // It builds by itself. Nobody else has the realm as long as it runs.
            let _realm = opts.login.then(|| login_window::show(&mut opts));
            if !opts.login {
                build(opts.flavor);
            }
            if opts.show_keys {
                boot_test::show_keys(&mut opts);
            }
            if opts.show_screen {
                boot_test::show_screen(&mut opts);
            }
            if opts.dm {
                boot_test::show_dm(&mut opts);
            }
            phrase::prepare(&mut opts).unwrap_or_else(|e| fail(e));
            let code = qemu::run(&opts);
            exit(code);
        }
        "test" => match Tests::parse(&for_all(rest)) {
            Ok(Tests::Halves(halves)) => test(&halves),
            Ok(Tests::KeepCore) => keep_core(),
            Ok(Tests::NoIommu) => no_iommu(),
            Err(e) => fail(e),
        },
        "check-production" => {
            build(Flavor::Production);
            check_production();
            // The test images hold what the check looks for, so the pair
            // is checked without QEMU.
            build(Flavor::Test);
            check_test_markers();
            let image = fuzz_kernel::image(&aspis_kfuzz::plan::Plan::default());
            check_test_programs(&image, "fuzz-worker", false).unwrap_or_else(|e| fail(e));
        }
        "boot-test" => boot_test::run(&for_all(rest)),
        side_by_side::COMMAND => side_by_side::one(rest, one_boot),
        "std-programs" => {
            // The lists first, if they are to be written anew.
            if rest.iter().any(|a| a == "--write") {
                std_lib::sysroot(true);
            }
            programs::build(flavor, programs::STD_PROGRAMS);
        }
        "grub" => {
            grub();
        }
        "matrix" => match shard(&for_all(rest), boot_test::NIGHT_SHARDS) {
            Ok(shard) => matrix(shard),
            Err(e) => fail(format!(
                "{e}\nusage: cargo xtask matrix [--shard i/7] [--accel hvf|tcg|auto] [--jobs N]"
            )),
        },
        "lint" => lint(),
        "grammars" => grammars::check(),
        "idl" => idl::check(rest.iter().any(|a| a == "--write")),
        "fuzz-dict" => fuzz_dict::write(),
        "fuzz" if rest.first().is_some_and(|a| a == "kernel") => fuzz_kernel::run(&rest[1..]),
        "fuzz" => fuzz::run(rest),
        "tlc" => tlc::run(rest),
        "crash-copies" => crash_copies(rest),
        "fonts" => font_disk::run(rest),
        "symbolize" => symbolize::run(rest),
        "time-servers" => time_servers(rest),
        other => fail(format!("unknown command {other}")),
    }
}

/// Takes out of the arguments what says how a command's boots are made: on which
/// machines, and how many at once.
fn for_all(args: &[String]) -> Vec<String> {
    side_by_side::for_all(&accel::for_all(args))
}

/// What `test` runs: everything, or one part by its option.
#[derive(Clone, PartialEq, Eq, Debug)]
enum Tests {
    Halves(Vec<Half>),
    KeepCore,
    NoIommu,
}

impl Tests {
    /// An error for anything else: everything takes half an hour and starts
    /// QEMU, so a typing error must not mean that.
    fn parse(args: &[String]) -> Result<Self, String> {
        match args {
            [option] if option == "--keep-core" => Ok(Self::KeepCore),
            [option] if option == "--no-iommu" => Ok(Self::NoIommu),
            _ => halves(args).map(Self::Halves),
        }
    }
}

/// The commit's time, so builds are reproducible (ADR 0038, rule 1).
/// A `SOURCE_DATE_EPOCH` already set wins, so a build without `.git` can
/// match one with it.
fn source_date_epoch() -> String {
    if let Ok(epoch) = env::var("SOURCE_DATE_EPOCH")
        && !epoch.is_empty()
    {
        return epoch;
    }
    Command::new("git")
        .args(["log", "-1", "--format=%ct"])
        .current_dir(root())
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "0".into())
}

/// What a set of target flags ([`rustflags`]) builds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Code {
    /// The kernel: a static position-independent executable (ADR 0035,
    /// rule 2), with frame pointers, so its panic path can walk the frame
    /// records for a backtrace (ADR 0061, rule 2; kernel specification
    /// K68). Only the kernel takes them: user programs keep `.eh_frame`,
    /// which debuggers and core files unwind them with. A test kernel has
    /// debug assertions and overflow checks on, its own and its crates'
    /// (ADR 0036, rule 6; C71).
    Kernel,
    /// The stub, the kernel interface library and the user programs: no
    /// relocation model forced (the library's and the programs' come from
    /// the config's target flags; `library`'s and `programs`' module
    /// docs), and no frame pointers.
    Other,
}

/// Flags for one target: remapped paths (ADR 0038, rule 1), the kernel's
/// relocation model and frame pointers ([`Code::Kernel`]), the test-build
/// switch, and the test kernel's checks (ADR 0036, rule 6).
fn rustflags(flavor: Flavor, code: Code) -> String {
    let home = env::var("CARGO_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env::var("HOME").unwrap()).join(".cargo"));
    let mut f = vec![
        format!("--remap-path-prefix={}=/aspis", root().display()),
        format!("--remap-path-prefix={}=/cargo", home.display()),
    ];
    // With the rust-src component installed, rustc writes the standard
    // library's paths as the local sysroot's, not as `/rustc/<commit>`.
    // Map them back, so an image is the same with or without rust-src.
    if let Some(m) = sysroot_src_remap() {
        f.push(m);
    }
    if code == Code::Kernel {
        f.push("-Crelocation-model=pie".into());
        f.push("-Cforce-frame-pointers=yes".into());
    }
    if flavor == Flavor::Test {
        f.push("--cfg=aspis_test_build".into());
        // The kernel's alone: the kernel interface library is one build for
        // both flavors (ADR 0059, rule 3). The release profile turns neither
        // on.
        if code == Code::Kernel {
            f.push("-Cdebug-assertions=on".into());
            f.push("-Coverflow-checks=on".into());
        }
    }
    f.join(" ")
}

/// `--remap-path-prefix=<sysroot>/lib/rustlib/src/rust=/rustc/<commit>`,
/// for the pinned toolchain, or `None` if rustc can't say.
fn sysroot_src_remap() -> Option<String> {
    let rustc = || {
        let mut c = Command::new(env::var("RUSTC").unwrap_or_else(|_| "rustc".into()));
        c.current_dir(root());
        c
    };
    let out = |c: &mut Command| {
        c.output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| String::from_utf8(o.stdout).ok())
    };
    let sysroot = out(rustc().args(["--print", "sysroot"]))?;
    let commit = out(rustc().arg("-vV"))?
        .lines()
        .find_map(|l| l.strip_prefix("commit-hash: ").map(str::to_string))?;
    Some(format!(
        "--remap-path-prefix={}/lib/rustlib/src/rust=/rustc/{}",
        sysroot.trim(),
        commit.trim()
    ))
}

fn cargo(flavor: Flavor) -> Command {
    let mut c = Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    c.current_dir(root())
        .env("SOURCE_DATE_EPOCH", source_date_epoch())
        .env("CARGO_TARGET_DIR", flavor.target_dir())
        .env(
            "CARGO_TARGET_AARCH64_UNKNOWN_NONE_RUSTFLAGS",
            rustflags(flavor, Code::Kernel),
        )
        .env(
            "CARGO_TARGET_AARCH64_UNKNOWN_UEFI_RUSTFLAGS",
            rustflags(flavor, Code::Other),
        );
    c
}

/// The glyph atlases, from the pinned fonts (ADR 0034, ADR 0046), and the
/// logo.
fn atlases() -> PathBuf {
    let out = build_dir().join("atlas");
    fs::create_dir_all(&out).unwrap();
    let fonts = root().join("assets/fonts");
    fonts::verified(&fonts).unwrap_or_else(|e| fail(e));
    run_cmd(
        Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
            .current_dir(root())
            .args([
                "run",
                "--locked",
                "--quiet",
                "--release",
                "-p",
                "atlas",
                "--",
                "--font",
            ])
            .arg(fonts.join("NotoSansMono-Regular.ttf"))
            // The fallbacks, in the order to try them (ADR 0034, rule 1).
            .arg("--fallback")
            .arg(fonts.join("NotoSansMath-Regular.ttf"))
            .arg("--fallback")
            .arg(fonts.join("NotoSansSymbols-Regular.ttf"))
            .arg("--out")
            .arg(&out),
    );
    // The boot logo, at the size of each atlas (ADR 0009, rule 3).
    run_cmd(
        Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
            .current_dir(root())
            .args([
                "run",
                "--locked",
                "--quiet",
                "--release",
                "-p",
                "logo",
                "--",
                "--svg",
            ])
            .arg(root().join("assets/logo/aspis-boot.svg"))
            .arg("--out")
            .arg(&out),
    );
    out
}

/// The boot manifest's record in a flavor's output directory.
const BOOT_MANIFEST: &str = "boot-manifest.bin";

/// Runs `tools/crash-copies`, in a release build, since it works a passphrase
/// through Argon2id. It is a program of its own because `xtask` builds no
/// cryptography but SHA-3 (ADR 0069, rule 2). It runs in the caller's
/// directory, where the files are that its arguments name.
fn crash_copies(args: &[String]) -> ! {
    let status = Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .args(["run", "--locked", "--quiet", "--release", "--manifest-path"])
        .arg(root().join("Cargo.toml"))
        .args(["-p", "crash-copies", "--"])
        .args(args)
        .status()
        .unwrap_or_else(|e| fail(format!("crash-copies: {e}")));
    exit(status.code().unwrap_or(1))
}

/// Runs `tools/boot-manifest` (ADR 0073, rule 1) on a flavor's built
/// `programs`, which its checks read, and returns the record it wrote to
/// `build/<flavor>/boot-manifest.bin`. A test image's manifest has no
/// entries: its root server is a test program, not the one that reads it.
/// The boot test's images have manifests of their own (`boot_test`).
///
/// The tool is a process, as the atlas's is, so that `xtask` doesn't link
/// `aspis-interfaces`: `cargo xtask idl` must build when an interface
/// doesn't.
fn boot_manifest(flavor: Flavor, programs: &[programs::Built]) -> Vec<u8> {
    let options: &[&str] = match flavor {
        Flavor::Production => &[],
        Flavor::Test => &["--empty", "--test"],
    };
    manifest_with(&flavor.out(), options, programs)
}

/// Runs the tool with these options, and returns the record that it wrote in
/// `out`.
fn manifest_with(out: &Path, options: &[&str], programs: &[programs::Built]) -> Vec<u8> {
    let out = out.join(BOOT_MANIFEST);
    let mut tool = Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    tool.current_dir(root())
        .args(["run", "--locked", "--quiet", "--release"])
        .args(["-p", "boot-manifest", "--", "--out"])
        .arg(&out)
        .args(options);
    for p in programs {
        let mut arg = std::ffi::OsString::from(format!("{}=", p.entry));
        arg.push(&p.file);
        tool.arg(arg);
    }
    run_cmd(&mut tool);
    fs::read(&out).unwrap_or_else(|e| fail(format!("{}: {e}", out.display())))
}

/// The record [`boot_manifest`] wrote for a flavor's build.
fn read_boot_manifest(flavor: Flavor) -> Vec<u8> {
    let path = flavor.out().join(BOOT_MANIFEST);
    fs::read(&path).unwrap_or_else(|e| {
        fail(format!(
            "no {} build's {}: {e}",
            flavor.name(),
            path.display()
        ))
    })
}

/// Whether an initial image has an executable entry of the root server's
/// reserved name, which the kernel starts (ADR 0037, rule 3).
fn check_root_server(image: &initfs::Image<'_>) -> Result<(), String> {
    match image.entry(initfs::ROOT_SERVER_NAME) {
        Some(e) if e.kind == initfs::Kind::Executable => Ok(()),
        _ => Err(format!(
            "the initial image has no executable entry named {}",
            initfs::ROOT_SERVER_NAME
        )),
    }
}

/// The octets of an initial image (ADR 0037) with the boot manifest's
/// record and the built programs, each an executable entry ([`programs`]'
/// module docs), and with `data`, each a data entry: its name and its octets. A
/// production image without a root server is refused (ADR 0073, rule 10).
fn initfs_image(
    flavor: Flavor,
    manifest: Vec<u8>,
    programs: &[programs::Built],
    data: Vec<fonts::Data>,
) -> Result<Vec<u8>, String> {
    let mut b = initfs::Builder::new(initfs::DEFAULT_ALIGNMENT);
    b.manifest(manifest);
    for (name, octets) in data {
        b.add(name, initfs::Kind::Data, octets)
            .map_err(|e| format!("initfs: {name}: {e}"))?;
    }
    for p in programs {
        let data = fs::read(&p.file).map_err(|e| format!("{}: {e}", p.file.display()))?;
        b.add(p.entry, initfs::Kind::Executable, data)
            .map_err(|e| format!("initfs: {}: {e}", p.entry))?;
    }
    let img = b.build().map_err(|e| format!("initfs: {e:?}"))?;
    if flavor == Flavor::Production {
        let image = initfs::Image::parse(&img).map_err(|e| format!("initfs: {e}"))?;
        check_root_server(&image)?;
    }
    Ok(img)
}

/// Builds `initfs.img` in `out` ([`initfs_image`]), and returns it.
fn initfs(
    out: &Path,
    flavor: Flavor,
    manifest: Vec<u8>,
    programs: &[programs::Built],
    data: Vec<fonts::Data>,
) -> Vec<u8> {
    let img = initfs_image(flavor, manifest, programs, data).unwrap_or_else(|e| fail(e));
    fs::write(out.join("initfs.img"), &img).unwrap();
    img
}

/// Builds `aspis.efi` and `initfs.img` into `build/<flavor>/`, with the
/// kernel interface library they embed and the user programs, in this
/// order: the library, the kernel, the kernel's symbol table and build ID,
/// the programs, the boot manifest, the initial image, the stub (ADR 0035,
/// rule 3; ADR 0061, rule 2).
pub fn build(flavor: Flavor) -> PathBuf {
    side_by_side::only_the_parent("build an image");
    let out = flavor.out();
    fs::create_dir_all(&out).unwrap();
    let atlas = atlases();

    // 1. The kernel interface library (ADR 0059, rule 3): one build, the
    // same for both flavors, checked and flattened into build/library.
    let library = library::build();
    for f in [library::BIN, library::ELF] {
        fs::copy(library.join(f), out.join(f)).unwrap();
    }

    // 2. The kernel (ADR 0035, rule 2), which embeds the library.
    run_cmd(
        cargo(flavor)
            .args(["build", "--locked", "--release", "-p", "aspis-kernel"])
            .args(["--target", "aarch64-unknown-none"])
            .env("ASPIS_ATLAS_DIR", &atlas)
            .env("ASPIS_KERNEL_INTERFACE", &library),
    );
    let kernel = flavor
        .target_dir()
        .join("aarch64-unknown-none/release/aspis-kernel");
    fs::copy(&kernel, out.join("kernel.elf")).unwrap();
    library::check_embedded(&out.join("kernel.elf"), &library);

    // 2b. The kernel's panic symbol table and build ID, `kernel.syms` and
    // `kernel.build-id`, from the linked kernel.elf (ADR 0061, rule 2;
    // `ksyms`' module docs).
    ksyms::write(&out);

    // 3. The user programs (ADR 0035, rule 5), linked with `-z text`
    // under the `user` profile's fat LTO, into build/<flavor>/programs.
    let built = programs::build(flavor, programs::programs(flavor));

    // 4. The boot manifest, and the initial image, with it and the
    // programs, and its digest (ADR 0040, rule 1).
    let manifest = boot_manifest(flavor, &built);
    let img = initfs(&out, flavor, manifest, &built, Vec::new());
    let digest = initfs::image_digest(&img);
    fs::write(out.join("initfs.sha512"), digest).unwrap();

    // 5. The stub, which embeds the kernel, its panic symbol table and the
    // initial image's digest, then signing (not yet: C64).
    stub(flavor, &out.join("initfs.sha512"), &out.join("aspis.efi"));
    eprintln!(
        "xtask: built {} aspis.efi ({} KiB) and initfs.img ({} KiB) in {}",
        flavor.name(),
        fs::metadata(out.join("aspis.efi")).unwrap().len() / 1024,
        img.len() / 1024,
        out.display()
    );
    out
}

/// Builds what starts a Raspberry Pi 4 without UEFI (`boot/rpi4`) into
/// `build/<flavor>/rpi4/`: the initial image and its digest, and the loader,
/// `loader.bin`, which carries that digest and the kernel. The image has
/// production's table, but for the disk's driver, and a test build's has the
/// boot monitor too. The kernel is the flavor's own.
fn raspberry_pi_4(flavor: Flavor) {
    let out = flavor.out().join("rpi4");
    fs::create_dir_all(&out).unwrap();
    let built = programs::build(flavor, &programs::raspberry_pi_4());
    let options: &[&str] = match flavor {
        Flavor::Production => &["--rpi4"],
        Flavor::Test => &["--rpi4", "--test"],
    };
    let manifest = manifest_with(&out, options, &built);
    let img = initfs(&out, flavor, manifest, &built, Vec::new());
    let digest = out.join("initfs.sha512");
    fs::write(&digest, initfs::image_digest(&img)).unwrap();
    raspberry_pi_4_loader(flavor, &digest, &out);
    eprintln!(
        "xtask: built the Raspberry Pi 4's {} initfs.img and loader.bin in {}",
        flavor.name(),
        out.display()
    );
}

/// Builds the Raspberry Pi 4's loader, for the initial image whose digest is
/// in the file `digest`, as `loader.bin` in `out`. It carries the kernel
/// without debug information, `kernel.elf` there, since the Pi's firmware
/// loads all of it.
///
/// Its own code is the same in both flavors. A test kernel starts the root
/// server only with `test.boot`, and without `test.on-panic=halt` it ends a
/// panic in a call for QEMU. The arguments are always set, so none come from
/// the caller's environment (ADR 0038, rule 1).
fn raspberry_pi_4_loader(flavor: Flavor, digest: &Path, out: &Path) {
    let arguments = match flavor {
        Flavor::Production => "",
        Flavor::Test => "test.boot test.on-panic=halt",
    };
    let kernel = out.join("kernel.elf");
    run_cmd(
        Command::new(llvm_tool("llvm-objcopy"))
            .arg("--strip-debug")
            .arg(flavor.out().join("kernel.elf"))
            .arg(&kernel),
    );
    // A folder of its own: the other builds for this target set other flags.
    let target = root().join("target/rpi4");
    run_cmd(
        Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
            .current_dir(root())
            .env("SOURCE_DATE_EPOCH", source_date_epoch())
            .env("CARGO_TARGET_DIR", &target)
            .env(
                "CARGO_TARGET_AARCH64_UNKNOWN_NONE_RUSTFLAGS",
                rustflags(Flavor::Production, Code::Other),
            )
            .args(["build", "--locked", "--release", "-p", "aspis-rpi4"])
            .args(["--features", "loader"])
            .args(["--target", "aarch64-unknown-none"])
            .env("ASPIS_KERNEL_ELF", &kernel)
            .env("ASPIS_INITFS_DIGEST", digest)
            .env("ASPIS_COMMAND_LINE", arguments),
    );
    run_cmd(
        Command::new(llvm_tool("llvm-objcopy"))
            .args(["-O", "binary"])
            .arg(target.join("aarch64-unknown-none/release/aspis-rpi4"))
            .arg(out.join("loader.bin")),
    );
}

/// A tool of the pinned toolchain's component `llvm-tools`.
fn llvm_tool(name: &str) -> PathBuf {
    let print = |arg: &str| {
        Command::new(env::var("RUSTC").unwrap_or_else(|_| "rustc".into()))
            .current_dir(root())
            .args(["--print", arg])
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| fail(format!("rustc --print {arg}")))
    };
    PathBuf::from(print("sysroot"))
        .join("lib/rustlib")
        .join(print("host-tuple"))
        .join("bin")
        .join(name)
}

/// Builds the stub of a flavor whose kernel is built, for the initial image
/// whose digest is in the file `digest`, and copies it to `to`.
fn stub(flavor: Flavor, digest: &Path, to: &Path) {
    let out = flavor.out();
    run_cmd(
        cargo(flavor)
            .args(["build", "--locked", "--release", "-p", "aspis-stub"])
            .args(["--target", "aarch64-unknown-uefi"])
            .env("ASPIS_KERNEL_ELF", out.join("kernel.elf"))
            .env("ASPIS_KERNEL_SYMBOLS", out.join(ksyms::SYMS))
            .env("ASPIS_INITFS_DIGEST", digest),
    );
    let stub = flavor
        .target_dir()
        .join("aarch64-unknown-uefi/release/aspis-stub.efi");
    fs::copy(&stub, to).unwrap_or_else(|e| fail(format!("{}: {e}", stub.display())));
}

/// GRUB 2.14 arm64-efi, built in Docker (ADR 0036, rule 1).
/// `ASPIS_GRUB_EFI` names a `BOOTAA64.EFI` built elsewhere, as CI does.
pub fn grub() -> PathBuf {
    if let Ok(path) = env::var("ASPIS_GRUB_EFI") {
        return PathBuf::from(path);
    }
    let out = build_dir().join("grub/BOOTAA64.EFI");
    if out.exists() {
        return out;
    }
    fs::create_dir_all(out.parent().unwrap()).unwrap();
    run_cmd(
        Command::new("docker")
            .args(["build", "-t", "aspis-grub:2.14"])
            .arg(root().join("tools/grub")),
    );
    let id = Command::new("docker")
        .args(["create", "aspis-grub:2.14"])
        .output()
        .unwrap_or_else(|e| fail(format!("docker: {e}")));
    let id = String::from_utf8(id.stdout).unwrap().trim().to_string();
    run_cmd(
        Command::new("docker")
            .args(["cp", &format!("{id}:/BOOTAA64.EFI")])
            .arg(&out),
    );
    run_cmd(Command::new("docker").args(["rm", &id]));
    out
}

/// `aspis-rt`'s test trap module's marker (C17b), which every test-build
/// user program that links aspis-rt carries in a loaded segment, kept by
/// `#[used]` whether or not the program can reach the trap.
const RT_TEST_MARKER: &[u8] = b"ASPIS-RT-TESTING";

/// The boot monitor's marker (C19; ADR 0073, rule 11), which the root
/// server's test build carries in a loaded segment.
const MONITOR_MARKER: &[u8] = b"ASPIS-BOOT-MONITOR";

/// The marks of a root server whose monitor can make it panic and hang (C73;
/// `programs/root-server/src/monitor.rs`).
const PANIC_MARKER: &[u8] = b"ASPIS-MONITOR-PANIC";
const HANG_MARKER: &[u8] = b"ASPIS-MONITOR-HANG";

/// The mark of a root server that can be told to shut down before any entry
/// starts (C72; `programs/root-server/src/supervise.rs`).
const EARLY_OFF_MARKER: &[u8] = b"ASPIS-EARLY-OFF";

/// The mark of a root server that can be told to leave a run alone that the
/// memory server has cut off (C73; the same file).
const LEAVE_CUT_OFF_MARKER: &[u8] = b"ASPIS-LEAVE-CUT-OFF";

/// The mark of a watchdog's driver that can be told to refuse a long time (C73;
/// `programs/watchdog/src/main.rs`).
const WATCHDOG_MOST_MARKER: &[u8] = b"ASPIS-WATCHDOG-MOST";

/// The marker of the weak cost for a guess of a passphrase (C22;
/// `aspis_seal::cost::WEAK_COST_MARKER`), which the boot stub's test build
/// carries in a loaded section: a disk that it locks can be opened by
/// guessing.
const WEAK_COST_MARKER: &[u8] = aspis_seal::cost::WEAK_COST_MARKER;

/// The marker of the storage server's start with random numbers that a test
/// knows, the disk's key too (C22; `aspis_storage::test_start`), which the
/// server's test build carries in a loaded segment.
const DISK_KEY_MARKER: &[u8] = b"ASPIS-TEST-DISKKEY";
/// The same of a build whose store takes a test's authority for the IDs of
/// its objects (`aspis_storage::test_start::AUTHORITY`).
const AUTHORITY_MARKER: &[u8] = b"ASPIS-TEST-AUTHORITY";
/// The name of the kernel argument that gives the server such numbers,
/// `root.storage.test-random`. It is no marker: a server that has it reads it.
const TEST_RANDOM: &[u8] = b"test-random";

/// The marker of a name service that takes the node's authority from the
/// kernel's command line (C23b; `programs/name-service/src/authority.rs`), and
/// so of one whose directories are stored without a key service.
const TEST_NODE_MARKER: &[u8] = b"ASPIS-TEST-NODE";

/// The marker of the entropy service's seed hook (ADR 0036, rule 7; ADR 0076,
/// rule 13; `aspis_entropy::hook::MARKER`), which the service's test build
/// carries in a loaded segment: with the hook, all "randomness" comes from a
/// seed that somebody chose.
const SEED_HOOK_MARKER: &[u8] = b"ASPIS-ENTROPY-HOOK";

/// The marker of the time service's hook (ADR 0036, rule 7; ADR 0088, rule
/// 10; `aspis_time::hook::MARKER`), which the service's test build carries in
/// a loaded segment: with the hook, the kernel's command line stands for the
/// administrator who vouches for the clock, or makes the clock wrong.
const TIME_HOOK_MARKER: &[u8] = b"ASPIS-TIME-HOOK!";

/// The marker of the policy decision point's hash key that everybody knows
/// (C26a; `std-programs/pdp/src/fixed.rs`), which its test build carries in a
/// loaded segment. `programs::build` checks that, and that no other has it.
pub const FIXED_KEY_MARKER: &[u8] = b"ASPIS-PDP-FIXED-KEY";

/// The marker of the realm of the tests that its test build knows (C32;
/// `std-programs/pdp/src/realm.rs`), checked the same way.
pub const TEST_REALM_MARKER: &[u8] = b"ASPIS-PDP-TEST-REALM";

/// The marker of the program that serves that realm, and signs for it with keys
/// that everybody has (C32; `aspis_test_tree::MARKER`).
const TEST_TREE_MARKER: &[u8] = b"ASPIS-TEST-TREE-KEYS";

/// The marker of the flows of the IP server's test clients (ADR 0089, rule
/// 13; `aspis_net::policy::TEST_FLOWS`), which the server's test build says
/// at its start.
const TEST_FLOWS_MARKER: &[u8] = b"ASPIS-TEST-FLOWS";

/// The marker of the boot tests' time servers (C34c;
/// `programs/network-time/src/test_servers.rs`), which the test build of
/// `network-time` says at its start.
const TIME_SERVERS_MARKER: &[u8] = b"ASPIS-TEST-TIME-SERVERS";

/// What the names of those servers end with: no name on the internet does (RFC
/// 6761).
const TEST_NAMES: &[u8] = b"example.test";

/// The roots of those servers' certificates. Whoever has their key, and it is
/// public, could set the clock of a node that trusts them.
const TEST_ROOTS: [&[u8]; 3] = [
    include_bytes!("../../programs/network-time/roots/test-a.der"),
    include_bytes!("../../programs/network-time/roots/test-b.der"),
    include_bytes!("../../programs/network-time/roots/test-c.der"),
];

/// One of the real servers, whose name is in production's `network-time` and in
/// no test's.
const REAL_SERVER: &[u8] = b"nts.netnod.se";

/// The roots of the real servers' certificates (`aspis_public_cert::roots`).
const REAL_ROOTS: [&[u8]; 3] = [
    include_bytes!("../../crates/public-cert/roots/isrg-root-x1.der"),
    include_bytes!("../../crates/public-cert/roots/harica-tls-rsa-root-ca-2021.der"),
    include_bytes!("../../crates/public-cert/roots/digicert-global-root-g2.der"),
];
/// The marker of the key service's stock of test keys, whose private halves
/// everybody has (C25; `programs/key-service/src/test_keys.rs`).
const TEST_KEYS_MARKER: &[u8] = b"ASPIS-TEST-KEYS!";
/// What the key service's seal of the genesis slot hashes first (ADR 0086, rule
/// 6; `aspis_seal::shared::label`): for `iv`, which only sealing needs, and for
/// the body's key. **A production key service must have both** where it loads
/// them ([`seals_its_slot`]).
const SLOT_LABELS: [&[u8]; 2] = [b"aspis-seal/1 slot iv\0", b"aspis-seal/1 slot body key\0"];
/// The marker of a network server that is a node of the test realm, with a key
/// that everybody knows (C29; `programs/network-server/src/test_identity.rs`),
/// at its start.
const TEST_IDENTITY_MARKER: &[u8] = b"ASPIS-TEST-IDENT";
/// The marker of the boot test's server of the input devices' drivers, which
/// logs what is typed (C86; `programs/test-input`), at its start.
const TEST_INPUT_MARKER: &[u8] = b"ASPIS-TEST-INPUT";
/// The marker of a Display SVG that takes keys from a boot test's stand-in for
/// the keyboard's driver (C45a; `programs/display-svg/src/input.rs`), and of a
/// shell that has lines of the tests' own (C87; `programs/shell/src/seam.rs`).
const TEST_SEAM_MARKER: &[u8] = b"ASPIS-TEST-SEAM!";
/// The marker of a dm that lets whoever sits at the screen be an administrator
/// (C46a; `programs/dm/src/test_person.rs`), at its start.
const TEST_PERSON_MARKER: &[u8] = b"ASPIS-TEST-DM-PERSON!";
/// That of a dm which a kernel argument tells which node it is on
/// (`programs/dm/src/login.rs`).
const TEST_DM_NODE_MARKER: &[u8] = b"ASPIS-TEST-DM-NODE!";

/// The marker of the realm's provider (C38; `programs/provider`). It isn't test
/// code. But no production image may have it as long as ASPIS has no enterprise
/// number, and no program there founds a realm (ADR 0083, rule 9).
const PROVIDER_MARKER: &[u8] = b"ASPIS-REALM-PROVIDER";
/// That of a provider that ends at a point that a boot test asks for
/// (`programs/provider/src/dies.rs`).
const PROVIDER_DIES_MARKER: &[u8] = b"ASPIS-PROVIDER-DIES";
/// That of a provider that makes a second person with a code that everybody can
/// read (`programs/provider/src/guest.rs`).
const PROVIDER_GUEST_MARKER: &[u8] = b"ASPIS-PROVIDER-GUEST!";

/// The marker in ASPIS's build of Rust's `std` itself (C26a; ADR 0090, rule 3;
/// `third_party/rust-std/aspis/pal.rs`): in what each of
/// [`programs::STD_PROGRAMS`] loads, and in nothing else. It isn't one of the
/// [`TEST_MARKERS`], since a production image may hold those programs.
pub const STD_MARKER: &[u8] = b"ASPIS-STD-1";

/// The markers of the programs, which are in an `initfs.img` and in no
/// kernel image.
const PROGRAM_MARKERS: [&[u8]; 26] = [
    RT_TEST_MARKER,
    MONITOR_MARKER,
    PANIC_MARKER,
    HANG_MARKER,
    EARLY_OFF_MARKER,
    LEAVE_CUT_OFF_MARKER,
    WATCHDOG_MOST_MARKER,
    DISK_KEY_MARKER,
    SEED_HOOK_MARKER,
    AUTHORITY_MARKER,
    TEST_NODE_MARKER,
    FIXED_KEY_MARKER,
    TEST_FLOWS_MARKER,
    TIME_HOOK_MARKER,
    TIME_SERVERS_MARKER,
    TEST_RANDOM,
    TEST_KEYS_MARKER,
    TEST_IDENTITY_MARKER,
    TEST_REALM_MARKER,
    TEST_TREE_MARKER,
    TEST_INPUT_MARKER,
    TEST_SEAM_MARKER,
    PROVIDER_DIES_MARKER,
    PROVIDER_GUEST_MARKER,
    TEST_PERSON_MARKER,
    TEST_DM_NODE_MARKER,
];

/// The markers of the boot stub, which are in `aspis.efi` alone.
const STUB_MARKERS: [&[u8]; 1] = [WEAK_COST_MARKER];

/// The test build's marker, the test trap's (C12), the EL0 test
/// programs' (C12), fuzz mode's (C71), the kernel arguments `test.power`'s
/// (C72) and `test.panic=reset`'s (C73), `aspis-rt`'s test trap module's
/// ([`RT_TEST_MARKER`]), the boot monitor's ([`MONITOR_MARKER`]), those of its
/// `panic` and `hang` ([`PANIC_MARKER`], [`HANG_MARKER`]), the early
/// shutdown's ([`EARLY_OFF_MARKER`]), that of a cut-off that is left alone
/// ([`LEAVE_CUT_OFF_MARKER`]), that of a watchdog that refuses a long time
/// ([`WATCHDOG_MOST_MARKER`]), the known disk key's ([`DISK_KEY_MARKER`]), the seed hook's ([`SEED_HOOK_MARKER`]), the test
/// authority's ([`AUTHORITY_MARKER`]), the test node's ([`TEST_NODE_MARKER`]),
/// the argument that a known key comes from ([`TEST_RANDOM`]), the weak cost's
/// ([`WEAK_COST_MARKER`]), the fixed hash key's ([`FIXED_KEY_MARKER`]), the
/// test flows' ([`TEST_FLOWS_MARKER`]), the time hook's ([`TIME_HOOK_MARKER`]),
/// the tests' time servers' ([`TIME_SERVERS_MARKER`]), the test keys'
/// ([`TEST_KEYS_MARKER`]), the test identity's ([`TEST_IDENTITY_MARKER`]), the
/// test realm's ([`TEST_REALM_MARKER`]), that of the program that serves it
/// ([`TEST_TREE_MARKER`]), that of the server that logs what is typed
/// ([`TEST_INPUT_MARKER`]), that of a display server that takes keys from a
/// test, and of a shell with a test's lines ([`TEST_SEAM_MARKER`]), that of a
/// provider that ends where a test asks for it ([`PROVIDER_DIES_MARKER`]), and
/// of one that makes a person for a test ([`PROVIDER_GUEST_MARKER`]), that of a
/// dm whose windows anybody may open ([`TEST_PERSON_MARKER`]), and that of one
/// which an argument tells its node ([`TEST_DM_NODE_MARKER`]): production images
/// hold none of them.
const TEST_MARKERS: [&[u8]; 33] = [
    b"ASPIS-TEST-BUILD",
    b"ASPIS-TEST-TRAP!",
    b"ASPIS-USER-TESTS",
    b"ASPIS-FUZZ-MODE!",
    b"ASPIS-TEST-POWER",
    b"ASPIS-TEST-RESET",
    RT_TEST_MARKER,
    MONITOR_MARKER,
    PANIC_MARKER,
    HANG_MARKER,
    EARLY_OFF_MARKER,
    LEAVE_CUT_OFF_MARKER,
    WATCHDOG_MOST_MARKER,
    DISK_KEY_MARKER,
    SEED_HOOK_MARKER,
    AUTHORITY_MARKER,
    TEST_NODE_MARKER,
    TEST_RANDOM,
    WEAK_COST_MARKER,
    FIXED_KEY_MARKER,
    TEST_FLOWS_MARKER,
    TIME_HOOK_MARKER,
    TIME_SERVERS_MARKER,
    TEST_KEYS_MARKER,
    TEST_IDENTITY_MARKER,
    TEST_REALM_MARKER,
    TEST_TREE_MARKER,
    TEST_INPUT_MARKER,
    TEST_SEAM_MARKER,
    PROVIDER_DIES_MARKER,
    PROVIDER_GUEST_MARKER,
    TEST_PERSON_MARKER,
    TEST_DM_NODE_MARKER,
];

/// The octets of 1.3.6.1.4.1.32473 in an object identifier: the enterprise
/// number that RFC 5612 reserves for documentation, which aspis-x509's
/// tests use because ASPIS has none of its own yet (ADR 0083, rule 9). No
/// production image holds them.
///
/// It isn't one of the [`TEST_MARKERS`], which are texts, so
/// [`check_test_markers`] looks for it itself, in three programs of test
/// images: the network server with a test identity (C29), in its CA's
/// certificate, the authorization service's test build (C30a) and the stand-in
/// for that service (C32). The tests' clients of the authorization service and
/// the policy decision point's test build are built with the number too.
const EXAMPLE_NUMBER: [u8; 8] = [0x2b, 0x06, 0x01, 0x04, 0x01, 0x81, 0xfd, 0x59];

/// What a record of a realm's recovery key in the open would begin with. The
/// ceremony wrote one before it encrypted what it hands over
/// (`crates/ceremony/src/disk.rs`). **Nothing may hold it again,** and no test
/// image does.
const OPEN_KEY: &[u8] = b"ASPISCEY";
/// What the ceremony's answers and its encrypted hand-over begin with. Of a
/// production build's programs, the ceremony alone may hold them.
const CEREMONY_AREAS: [&[u8]; 2] = [b"ASPISCEA", b"ASPISCEH"];
/// The words with which a build that has no enterprise number refuses to found
/// a realm (`programs/ceremony/src/rounds.rs`).
const NO_REALM: &[u8] = b"This build can't found a realm.";

/// The keys of `crates/x509`'s tests, private halves included. The nodes of the
/// boot test have them (C29), and nobody else may.
const X509_TEST_KEYS: &str = include_str!("../../crates/x509/tests/data/keys.json");

/// The first 32 octets of each public key in [`X509_TEST_KEYS`]: the seed of
/// its ML-DSA matrix, which no two keys share. A certificate holds them, and
/// so does whatever checks its own private key against its public one.
fn x509_test_keys() -> Vec<[u8; 32]> {
    let keys = X509_TEST_KEYS.split("\"public\": \"").skip(1);
    let octet = |hex: &str, i: usize| u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok();
    keys.map(|hex| std::array::from_fn(|i| octet(hex, i).expect("a public key in hexadecimal")))
        .collect()
}

/// `svc #n` as the images hold it: little-endian, at a 4-byte-aligned
/// offset.
fn svc(n: u16) -> [u8; 4] {
    (0xd400_0001u32 | u32::from(n) << 5).to_le_bytes()
}

/// `svc #0x7e57`, the test trap's instruction (C12).
fn svc_trap() -> [u8; 4] {
    svc(kabi::TRAP)
}

/// `svc #0x1f01`, the test builds' UART read (C19a; kernel specification
/// K92).
fn svc_uart() -> [u8; 4] {
    svc(kabi::TEST_UART_READ)
}

/// The parts of an image that are loaded, where [`check_production`] looks
/// for the test trap's `svc` and a semihosting `hlt`: an ELF file's
/// allocated sections; a PE image's sections, with the kernel ELF its
/// `.kernel` section carries (ADR 0035) read as an ELF file; anything else
/// whole. The EL0 test programs are read-only data, so data is searched
/// too; only what is never loaded, such as the kernel's DWARF, is left
/// out, since a word of it may hold either instruction's encoding by
/// chance. So is the stub's `.ksyms` section, the panic symbol table (ADR
/// 0061, rule 2): the kernel reads it as data and never runs it, and its
/// 32-octet build ID, a digest, could hold either encoding by chance.
fn loaded(bytes: &[u8]) -> Vec<&[u8]> {
    let u16_at = |o: usize| {
        bytes
            .get(o..o + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
    };
    let u32_at = |o: usize| {
        bytes
            .get(o..o + 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    };
    let u64_at = |o: usize| {
        bytes
            .get(o..o + 8)
            .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
    };
    fn bad<T>() -> T {
        fail("an image's headers are malformed: check-production can't read them")
    }
    if bytes.starts_with(b"\x7fELF") {
        // ELF64: the section headers' offset, size and count.
        let shoff = u64_at(0x28).unwrap_or_else(bad) as usize;
        let shentsize = u16_at(0x3a).unwrap_or_else(bad) as usize;
        let shnum = u16_at(0x3c).unwrap_or_else(bad) as usize;
        let mut code = Vec::new();
        for i in 0..shnum {
            let h = shoff + i * shentsize;
            let kind = u32_at(h + 4).unwrap_or_else(bad);
            let flags = u64_at(h + 8).unwrap_or_else(bad);
            let (off, size) = (
                u64_at(h + 0x18).unwrap_or_else(bad) as usize,
                u64_at(h + 0x20).unwrap_or_else(bad) as usize,
            );
            // SHF_ALLOC, and not SHT_NOBITS.
            if flags & 0x2 != 0 && kind != 8 {
                code.push(bytes.get(off..off + size).unwrap_or_else(bad));
            }
        }
        code
    } else if bytes.starts_with(b"MZ") {
        let pe = u32_at(0x3c).unwrap_or_else(bad) as usize;
        if bytes.get(pe..pe + 4) != Some(&b"PE\0\0"[..]) {
            bad::<()>();
        }
        let n = u16_at(pe + 6).unwrap_or_else(bad) as usize;
        let table = pe + 24 + u16_at(pe + 20).unwrap_or_else(bad) as usize;
        let mut code = Vec::new();
        for i in 0..n {
            let h = table + 40 * i;
            let name = bytes.get(h..h + 8).unwrap_or_else(bad);
            let size = u32_at(h + 16).unwrap_or_else(bad) as usize;
            let off = u32_at(h + 20).unwrap_or_else(bad) as usize;
            let raw = bytes.get(off..off + size).unwrap_or_else(bad);
            if name == b".ksyms\0\0" {
                continue;
            }
            if name == b".kernel\0" {
                if !raw.starts_with(b"\x7fELF") {
                    fail("aspis.efi's .kernel section holds no ELF");
                }
                code.extend(loaded(raw));
            } else {
                code.push(raw);
            }
        }
        code
    } else {
        vec![bytes]
    }
}

/// Whether some part of `code` holds the instruction `insn` at a 4-byte
/// aligned offset in it.
fn holds(code: &[&[u8]], insn: [u8; 4]) -> bool {
    code.iter().any(|c| c.as_chunks::<4>().0.contains(&insn))
}

/// The file data of an initial-image program's `PT_LOAD`s, where
/// [`check_production`] looks for test instructions, as `aspis-elf` plans
/// them; or the whole entry when `aspis-elf` refuses it, so the check
/// fails closed. The rest of the file, such as debugging information, is
/// never loaded, and a word of it may hold either instruction's encoding
/// by chance. ASPIS's link starts every `PT_LOAD` on a page in the file
/// (`programs::check`), so the 4-byte-aligned words [`holds`] reads are
/// the segment's instruction words.
fn program_loaded(data: &[u8]) -> Vec<&[u8]> {
    match aspis_elf::plan(data) {
        Ok(plan) => plan
            .segments()
            .iter()
            .map(|s| {
                let (at, len) = (s.offset as usize, s.filesz as usize);
                // `plan` checked that every segment's file data is in
                // the file.
                &data[at..at + len]
            })
            .collect(),
        Err(_) => vec![data],
    }
}

/// The parts of `initfs.img` [`check_production`] scans for test
/// instructions: each executable entry's loaded file data
/// ([`program_loaded`]), and every other entry whole. The header and the
/// table hold no code. An image `initfs` refuses fails the check.
fn initfs_loaded(bytes: &[u8]) -> Result<Vec<&[u8]>, String> {
    let image = initfs::Image::parse(bytes).map_err(|e| format!("initfs.img: {e}"))?;
    let mut parts = Vec::new();
    for e in image.entries() {
        if e.kind == initfs::Kind::Executable {
            parts.extend(program_loaded(e.data));
        } else {
            parts.push(e.data);
        }
    }
    Ok(parts)
}

/// Whether `bytes` holds `marker` anywhere.
fn has_marker(bytes: &[u8], marker: &[u8]) -> bool {
    bytes.windows(marker.len()).any(|w| w == marker)
}

/// Checks a test image's programs, the tests' or the kernel-call fuzzer's:
/// its `root-server` entry, and `child`, the program it spawns, each carry
/// [`RT_TEST_MARKER`] in what they load, and the root server the
/// test trap's `svc` too, where [`check_production`]'s scan of
/// `initfs.img` would find them. The child reports through its exit
/// status, not the trap, so it holds no `svc` of it. With `reads_uart`,
/// the root server holds the UART read's `svc` too, as the test root
/// program does; the kernel-call fuzzer's supervisor never reads.
fn check_test_programs(bytes: &[u8], child: &str, reads_uart: bool) -> Result<(), String> {
    let image = initfs::Image::parse(bytes).map_err(|e| format!("initfs.img: {e}"))?;
    for name in [initfs::ROOT_SERVER_NAME, child] {
        let e = image
            .entry(name)
            .ok_or_else(|| format!("the test initfs.img has no {name} entry"))?;
        aspis_elf::plan(e.data).map_err(|err| format!("{name}: aspis-elf refuses it: {err}"))?;
        let loaded = program_loaded(e.data);
        if !loaded.iter().any(|l| has_marker(l, RT_TEST_MARKER)) {
            return Err(format!(
                "the test {name} lacks {} in a loaded segment: check-production can't see it",
                String::from_utf8_lossy(RT_TEST_MARKER)
            ));
        }
        if name == initfs::ROOT_SERVER_NAME && !holds(&loaded, svc_trap()) {
            return Err(format!(
                "the test {name} lacks the test trap's svc: check-production can't see it"
            ));
        }
        if name == initfs::ROOT_SERVER_NAME && reads_uart && !holds(&loaded, svc_uart()) {
            return Err(format!(
                "the test {name} lacks the UART read's svc: check-production can't see it"
            ));
        }
    }
    Ok(())
}

/// Checks that the root server of a boot test's image has the boot monitor,
/// as [`check_production`] would find it in a production image: its marker,
/// and the UART read's `svc`.
fn check_monitor(bytes: &[u8]) -> Result<(), String> {
    let image = initfs::Image::parse(bytes).map_err(|e| format!("initfs.img: {e}"))?;
    let e = image
        .entry(initfs::ROOT_SERVER_NAME)
        .ok_or("the boot test's initfs.img has no root server")?;
    let loaded = program_loaded(e.data);
    for marker in [MONITOR_MARKER, EARLY_OFF_MARKER] {
        if !loaded.iter().any(|l| has_marker(l, marker)) {
            return Err(format!(
                "the boot test's root server lacks {} in a loaded segment: check-production \
                 can't see it",
                String::from_utf8_lossy(marker)
            ));
        }
    }
    if !holds(&loaded, svc_uart()) {
        return Err(
            "the boot test's root server lacks the UART read's svc: check-production can't see it"
                .into(),
        );
    }
    Ok(())
}

/// Checks that the program `name` of a boot test's image holds `marker`, as
/// [`check_production`] would find it in a production image: the seed hook's
/// in the entropy service, the time hook's in the time service, the test
/// flows' in the IP server, the test identity's in the network server (C29),
/// and the fixed hash key's in the policy decision point (C26a), whose `std` must be where the check of an image sees it, too ([`only_listed_programs_have_std`]).
/// The test entries may hold one too, so the program itself is looked at.
fn check_marked(bytes: &[u8], name: &str, marker: &[u8]) -> Result<(), String> {
    let image = initfs::Image::parse(bytes).map_err(|e| format!("initfs.img: {e}"))?;
    let e = image
        .entry(name)
        .ok_or_else(|| format!("the boot test's initfs.img has no {name}"))?;
    if program_loaded(e.data).iter().any(|l| has_marker(l, marker)) {
        return Ok(());
    }
    Err(format!(
        "the boot test's {name} lacks {} in a loaded segment: check-production can't see it",
        String::from_utf8_lossy(marker)
    ))
}

/// Checks that `network-time` of a boot test's image has the tests' servers and
/// their roots, where [`production_image`] would find them in a production
/// image, and that it has none of the real ones: no test may ask those.
fn check_time_servers(bytes: &[u8]) -> Result<(), String> {
    let name = programs::NETWORK_TIME.entry;
    for marker in [TIME_SERVERS_MARKER, TEST_NAMES] {
        check_marked(bytes, name, marker)?;
    }
    let image = initfs::Image::parse(bytes).map_err(|e| format!("initfs.img: {e}"))?;
    let e = image.entry(name).ok_or("it was there")?;
    let loaded = program_loaded(e.data);
    let has = |octets: &[u8]| loaded.iter().any(|l| has_marker(l, octets));
    if !TEST_ROOTS.iter().all(|r| has(r)) {
        return Err(format!(
            "the boot test's {name} lacks a root of the tests: check-production can't see it"
        ));
    }
    if has(REAL_SERVER) || REAL_ROOTS.iter().any(|r| has(r)) {
        return Err(format!("the boot test's {name} knows a real time server"));
    }
    Ok(())
}

/// Checks that `network-time` of a production image has the real servers and
/// their roots. What the tests have is refused in every image
/// ([`production_image`]).
fn asks_the_real_servers(bytes: &[u8]) -> Result<(), String> {
    let image = initfs::Image::parse(bytes).map_err(|e| format!("initfs.img: {e}"))?;
    let name = programs::NETWORK_TIME.entry;
    let Some(e) = image.entry(name) else {
        return Err(format!("initfs.img has no {name}"));
    };
    let loaded = program_loaded(e.data);
    let has = |octets: &[u8]| loaded.iter().any(|l| has_marker(l, octets));
    if has(REAL_SERVER) && REAL_ROOTS.iter().all(|r| has(r)) {
        return Ok(());
    }
    Err(format!("{name} lacks a real time server, or a root of one"))
}

/// Checks that the storage server of the boot test's image holds
/// [`DISK_KEY_MARKER`], [`AUTHORITY_MARKER`] and [`TEST_RANDOM`], where
/// [`check_production`] would find them in a production image.
fn check_storage(bytes: &[u8]) -> Result<(), String> {
    let name = programs::STORAGE_SERVER.entry;
    program_has(
        bytes,
        name,
        &[DISK_KEY_MARKER, AUTHORITY_MARKER, TEST_RANDOM],
    )
}

/// The same of the name service with stored directories, and
/// [`TEST_NODE_MARKER`].
fn check_names(bytes: &[u8]) -> Result<(), String> {
    program_has(bytes, programs::NAME_SERVICE.entry, &[TEST_NODE_MARKER])
}

/// Checks that the program `name` of a boot test's image holds these markers,
/// each in a loaded segment.
fn program_has(bytes: &[u8], name: &str, markers: &[&[u8]]) -> Result<(), String> {
    let image = initfs::Image::parse(bytes).map_err(|e| format!("initfs.img: {e}"))?;
    let e = image
        .entry(name)
        .ok_or_else(|| format!("the boot test's initfs.img has no {name}"))?;
    aspis_elf::plan(e.data).map_err(|err| format!("{name}: aspis-elf refuses it: {err}"))?;
    let loaded = program_loaded(e.data);
    for marker in markers {
        if !loaded.iter().any(|l| has_marker(l, marker)) {
            return Err(format!(
                "the test {name} lacks {} in a loaded segment: check-production can't see it",
                String::from_utf8_lossy(marker)
            ));
        }
    }
    Ok(())
}

/// Checks that the test build's stub, in `aspis.efi`, has the weak cost's
/// marker in a section that is loaded, where [`check_production`] would find
/// it in a production image.
fn check_stub(aspis_efi: &[u8]) -> Result<(), String> {
    for marker in STUB_MARKERS {
        if !loaded(aspis_efi).iter().any(|l| has_marker(l, marker)) {
            return Err(format!(
                "the test aspis.efi lacks {} in a loaded section: check-production can't see it",
                String::from_utf8_lossy(marker)
            ));
        }
    }
    Ok(())
}

/// Fails if an image has the passphrase that the tests type, or one of the
/// wrong ones, in octets or in UTF-16. No image may, a test image neither:
/// only this tool has them.
fn no_phrase(name: &str, bytes: &[u8]) -> Result<(), String> {
    for phrase in [phrase::FIXED].into_iter().chain(phrase::WRONG) {
        let wide: Vec<u8> = phrase.encode_utf16().flat_map(u16::to_le_bytes).collect();
        if has_marker(bytes, phrase.as_bytes()) || has_marker(bytes, &wide) {
            return Err(format!("{name} holds a passphrase of the tests"));
        }
    }
    Ok(())
}

/// Checks that the test images hold what [`check_production`] looks for,
/// so a change in the images' format can't make that check pass unseen.
fn check_test_markers() {
    let out = Flavor::Test.out();
    for name in ["aspis.efi", "kernel.elf"] {
        let bytes = fs::read(out.join(name)).unwrap();
        no_phrase(name, &bytes).unwrap_or_else(|e| fail(e));
        // The programs' markers are in initfs.img, not here.
        let kernels = |m: &&[u8]| !PROGRAM_MARKERS.contains(m) && !STUB_MARKERS.contains(m);
        for marker in TEST_MARKERS.into_iter().filter(kernels) {
            if !has_marker(&bytes, marker) {
                fail(format!(
                    "the test {name} lacks the test marker {}: check-production can't see it",
                    String::from_utf8_lossy(marker)
                ));
            }
        }
        if !holds(&loaded(&bytes), svc_trap()) {
            fail(format!(
                "the test {name} lacks the test trap's svc: check-production can't see it"
            ));
        }
    }
    check_stub(&fs::read(out.join("aspis.efi")).unwrap()).unwrap_or_else(|e| fail(e));
    let initfs = fs::read(out.join("initfs.img")).unwrap();
    no_phrase("initfs.img", &initfs).unwrap_or_else(|e| fail(e));
    for child in ["test-child", "test-call"] {
        check_test_programs(&initfs, child, true).unwrap_or_else(|e| fail(e));
    }
    // The test images' root server is another program, so the monitor is in
    // the boot test's, and in the Raspberry Pi 4's.
    check_monitor(&boot_test::empty_image()).unwrap_or_else(|e| fail(e));
    raspberry_pi_4(Flavor::Test);
    let images = raspberry_pi_4_images(Flavor::Test).unwrap_or_else(|e| fail(e));
    for (name, bytes) in &images {
        let checked = match *name {
            "initfs.img" => check_monitor(bytes),
            "kernel.elf" if !holds(&loaded(bytes), svc_trap()) => {
                Err("the test kernel.elf lacks the test trap's svc".into())
            }
            _ => Ok(()),
        };
        checked.unwrap_or_else(|e| fail(format!("the Raspberry Pi 4's: {e}")));
    }
    let net = boot_test::net_image();
    for (name, marker) in [
        ("entropy-service", SEED_HOOK_MARKER),
        ("ip-server", TEST_FLOWS_MARKER),
    ] {
        check_marked(&net, name, marker).unwrap_or_else(|e| fail(e));
    }
    check_marked(&boot_test::time_image(), "time-service", TIME_HOOK_MARKER)
        .unwrap_or_else(|e| fail(e));
    check_time_servers(&boot_test::nts_image()).unwrap_or_else(|e| fail(e));
    for image in [boot_test::input_image(), boot_test::show_keys_image()] {
        check_marked(&image, "test-input", TEST_INPUT_MARKER).unwrap_or_else(|e| fail(e));
    }
    let name = programs::DISPLAY_SVG.entry;
    check_marked(&boot_test::screen_image(), name, TEST_SEAM_MARKER).unwrap_or_else(|e| fail(e));
    let name = programs::SHELL.entry;
    check_marked(&boot_test::shell_image(), name, TEST_SEAM_MARKER).unwrap_or_else(|e| fail(e));
    let dm = boot_test::dm_image();
    for marker in [TEST_PERSON_MARKER, TEST_TREE_MARKER] {
        check_marked(&dm, programs::DM.entry, marker).unwrap_or_else(|e| fail(e));
    }
    let dm = boot_test::login_window_image();
    let name = programs::DM.entry;
    check_marked(&dm, name, TEST_DM_NODE_MARKER).unwrap_or_else(|e| fail(e));
    if check_marked(&dm, name, TEST_PERSON_MARKER).is_ok() {
        fail("the dm of the image login-window lets anybody in");
    }
    let store = boot_test::store_image();
    check_storage(&store).unwrap_or_else(|e| fail(e));
    check_names(&boot_test::names_image()).unwrap_or_else(|e| fail(e));
    no_phrase("store-start's initfs.img", &store).unwrap_or_else(|e| fail(e));
    let keys = boot_test::keys_image();
    let key_service = programs::KEY_SERVICE.entry;
    check_marked(&keys, key_service, TEST_KEYS_MARKER).unwrap_or_else(|e| fail(e));
    let rpc = boot_test::rpc_image();
    let name = programs::NETWORK_SERVER.entry;
    check_marked(&rpc, name, TEST_IDENTITY_MARKER).unwrap_or_else(|e| fail(e));
    check_marked(&rpc, name, &EXAMPLE_NUMBER).unwrap_or_else(|e| fail(e));
    let held = |k: &[u8; 32]| check_marked(&rpc, name, k).is_ok();
    // Its CA's, its own and the other nodes', and its root's.
    if x509_test_keys().iter().filter(|k| held(k)).count() < 3 {
        fail("the boot test's network-server lacks the test keys: check-production can't see them");
    }
    let authz = programs::AUTHZ_SERVER.entry;
    check_marked(&boot_test::authz_image(), authz, &EXAMPLE_NUMBER).unwrap_or_else(|e| fail(e));
    let founding = boot_test::founding_image();
    let ceremony = programs::CEREMONY.entry;
    for mark in [&EXAMPLE_NUMBER, CEREMONY_AREAS[0], CEREMONY_AREAS[1]] {
        check_marked(&founding, ceremony, mark).unwrap_or_else(|e| fail(e));
    }
    if has_marker(&founding, OPEN_KEY) {
        fail("the image that founds a realm holds the mark of a recovery key in the open");
    }
    let pdp = boot_test::pdp_image();
    for (name, marker) in [
        ("pdp", FIXED_KEY_MARKER),
        ("pdp", TEST_REALM_MARKER),
        ("pdp", STD_MARKER),
        ("test-tree", TEST_TREE_MARKER),
        ("test-tree", &EXAMPLE_NUMBER),
    ] {
        check_marked(&pdp, name, marker).unwrap_or_else(|e| fail(e));
    }
    let enforce = boot_test::enforce_image();
    for name in ["test-entry", "test-tree"] {
        check_marked(&enforce, name, TEST_TREE_MARKER).unwrap_or_else(|e| fail(e));
    }
    let login = boot_test::login_image();
    let provider = programs::PROVIDER.entry;
    for (name, marker) in [
        (provider, PROVIDER_MARKER),
        (provider, PROVIDER_DIES_MARKER),
        (provider, PROVIDER_GUEST_MARKER),
        (provider, &EXAMPLE_NUMBER),
        ("test-entry", TEST_TREE_MARKER),
    ] {
        check_marked(&login, name, marker).unwrap_or_else(|e| fail(e));
    }
    eprintln!("xtask: the test images hold what check-production looks for");
}

/// Fails if a production image holds test-only code (ADR 0036, rule 8):
/// any of the [`TEST_MARKERS`], the [`EXAMPLE_NUMBER`] or a key of
/// [`x509_test_keys`] anywhere in it, or
/// the test trap's `svc #0x7e57`, the UART read's `svc #0x1f01` or a
/// semihosting call (`hlt #0xf000`) in what it loads ([`loaded`], and for
/// `initfs.img`, [`initfs_loaded`]). Fails too if it has a passphrase of the
/// tests ([`no_phrase`]), or a name or a root of the tests' time servers
/// ([`TEST_NAMES`], [`TEST_ROOTS`]), or if `initfs.img` has no root server (ADR
/// 0073, rule 10) or no real time server ([`asks_the_real_servers`]).
///
/// **The production builds of the key service (C25), of the authorization
/// service (C30a), of Display SVG (C45a) and its font service (C44a), of the shell
/// (C87), of the ceremony (C35) and of dm (C46a) are checked too,** though no
/// production image has them yet. Wherever the key service is, it must seal its
/// record ([`seals_its_slot`]), and the ceremony must refuse to found a realm.
///
/// **The realm's provider (C38) must not be in a production image,** by its
/// name or by [`PROVIDER_MARKER`]. Its production build is checked by itself: it
/// has the marker, and nothing of a test.
///
/// **The Raspberry Pi 4's images are checked too,** which this builds: its
/// `initfs.img`, and its loader with the kernel in it
/// ([`raspberry_pi_4_images`]).
fn check_production() {
    let out = Flavor::Production.out();
    for name in ["aspis.efi", "kernel.elf", "initfs.img"] {
        let bytes = fs::read(out.join(name)).unwrap();
        production_image(name, &bytes).unwrap_or_else(|e| fail(e));
        if name == "initfs.img" {
            asks_the_real_servers(&bytes).unwrap_or_else(|e| fail(e));
        }
    }
    let to_come = [
        programs::KEY_SERVICE,
        programs::AUTHZ_SERVER,
        programs::DISPLAY_SVG,
        programs::FONT_SERVICE,
        programs::SHELL,
        programs::PROCESS_MANAGER,
        programs::CEREMONY,
        programs::DM,
    ];
    for p in programs::build(Flavor::Production, &to_come) {
        let bytes = fs::read(&p.file).unwrap();
        production_image(p.entry, &bytes).unwrap_or_else(|e| fail(e));
        if p.entry == programs::CEREMONY.entry && !has_marker(&bytes, NO_REALM) {
            fail("the ceremony of a production build doesn't say that it founds no realm");
        }
    }
    for p in programs::build(Flavor::Production, &[programs::PROVIDER]) {
        let bytes = fs::read(&p.file).unwrap();
        provider_to_come(&bytes).unwrap_or_else(|e| fail(e));
    }
    raspberry_pi_4(Flavor::Production);
    let images = raspberry_pi_4_images(Flavor::Production).unwrap_or_else(|e| fail(e));
    for (name, bytes) in &images {
        let checked = production_image(name, bytes).and_then(|()| match *name {
            "initfs.img" => asks_the_real_servers(bytes),
            _ => Ok(()),
        });
        checked.unwrap_or_else(|e| fail(format!("the Raspberry Pi 4's: {e}")));
    }
    eprintln!("xtask: production images hold no test code");
}

/// [`check_production`]'s check of the provider's production build, which is in
/// no image. Its marker must be where the program loads it, or the check of the
/// images would be blind.
fn provider_to_come(program: &[u8]) -> Result<(), String> {
    let name = programs::PROVIDER.entry;
    let mut loaded = program_loaded(program).into_iter();
    if !loaded.any(|l| has_marker(l, PROVIDER_MARKER)) {
        return Err(format!("the program {name} lacks its marker"));
    }
    holds_no_test(name, program)
}

/// Fails if a production image has the realm's provider ([`check_production`]).
fn no_provider(name: &str, bytes: &[u8]) -> Result<(), String> {
    let why = "which no production image may have yet";
    if has_marker(bytes, PROVIDER_MARKER) {
        return Err(format!("{name} holds the realm's provider, {why}"));
    }
    if name == "initfs.img" {
        let image = initfs::Image::parse(bytes).map_err(|e| format!("{name}: {e}"))?;
        let provider = programs::PROVIDER.entry;
        if image.entry(provider).is_some() {
            return Err(format!("{name} has an entry \"{provider}\", {why}"));
        }
    }
    Ok(())
}

/// What a Raspberry Pi 4 starts of a flavor, as [`raspberry_pi_4`] built it, for
/// [`production_image`]: the initial image, the kernel, and the loader's own octets
/// before and after that kernel. The loader is a raw file, in which nothing says
/// what is loaded, so the kernel in it is looked at as the ELF file that it is.
fn raspberry_pi_4_images(flavor: Flavor) -> Result<[(&'static str, Vec<u8>); 4], String> {
    let out = flavor.out().join("rpi4");
    let read = |name: &str| fs::read(out.join(name)).map_err(|e| format!("rpi4/{name}: {e}"));
    let (loader, kernel) = (read("loader.bin")?, read("kernel.elf")?);
    let (before, after) = around(&loader, &kernel)
        .ok_or("the Raspberry Pi 4's loader.bin doesn't carry its kernel.elf")?;
    Ok([
        ("initfs.img", read("initfs.img")?),
        ("loader.bin, before its kernel", before.to_vec()),
        ("loader.bin, after its kernel", after.to_vec()),
        ("kernel.elf", kernel),
    ])
}

/// What is before and after the first place where `bytes` has `part`.
fn around<'a>(bytes: &'a [u8], part: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
    // Only where the first octets are right is the rest compared: both are large.
    let head = part.get(..64)?;
    let starts = |at: &usize| bytes[*at..].starts_with(head) && bytes[*at..].starts_with(part);
    let at = (0..bytes.len().checked_sub(part.len())? + 1).find(starts)?;
    Some((&bytes[..at], &bytes[at + part.len()..]))
}

/// [`check_production`]'s check of one image.
fn production_image(name: &str, bytes: &[u8]) -> Result<(), String> {
    no_provider(name, bytes)?;
    holds_no_test(name, bytes)
}

/// The same but for the provider.
fn holds_no_test(name: &str, bytes: &[u8]) -> Result<(), String> {
    let hlt_f000 = 0xd45e_0000u32.to_le_bytes();
    no_phrase(name, bytes)?;
    for marker in TEST_MARKERS {
        if has_marker(bytes, marker) {
            return Err(format!(
                "{name} holds the test marker {}",
                String::from_utf8_lossy(marker)
            ));
        }
    }
    if has_marker(bytes, &EXAMPLE_NUMBER) {
        return Err(format!(
            "{name} holds 1.3.6.1.4.1.32473, the enterprise number for documentation"
        ));
    }
    if has_marker(bytes, OPEN_KEY) {
        return Err(format!(
            "{name} holds the mark of a realm's recovery key in the open"
        ));
    }
    let of_the_ceremony = CEREMONY_AREAS.iter().any(|area| has_marker(bytes, area));
    if of_the_ceremony && name != programs::CEREMONY.entry {
        return Err(format!("{name} holds a part of the realm ceremony"));
    }
    if x509_test_keys().iter().any(|k| has_marker(bytes, k)) {
        return Err(format!("{name} holds a key of crates/x509's tests"));
    }
    if has_marker(bytes, TEST_NAMES) {
        return Err(format!("{name} holds the name of a test's time server"));
    }
    if TEST_ROOTS.iter().any(|r| has_marker(bytes, r)) {
        return Err(format!("{name} holds the root of a test's time server"));
    }
    let code = if name == "initfs.img" {
        initfs_loaded(bytes)?
    } else {
        loaded(bytes)
    };
    if holds(&code, hlt_f000) {
        return Err(format!("{name} holds a semihosting call"));
    }
    if holds(&code, svc_trap()) {
        return Err(format!("{name} holds the test trap's svc"));
    }
    if holds(&code, svc_uart()) {
        return Err(format!("{name} holds the test builds' UART read's svc"));
    }
    if name == "initfs.img" {
        let image = initfs::Image::parse(bytes).map_err(|e| format!("{name}: {e}"))?;
        check_root_server(&image)?;
        only_listed_programs_have_std(&image)?;
        let key_service = image.entry(programs::KEY_SERVICE.entry);
        key_service.map_or(Ok(()), |e| seals_its_slot(e.name, e.data))?;
    } else if name == programs::KEY_SERVICE.entry {
        seals_its_slot(name, bytes)?;
    }
    if name != "initfs.img" && has_marker(bytes, STD_MARKER) {
        return Err(format!(
            "{name} has Rust's std, which only Cedar's two programs may"
        ));
    }
    Ok(())
}

/// Whether a key service has what seals the genesis slot (C25). The linker
/// leaves out what nothing calls, so one that wrote its record in the open
/// would have no label for `iv`, and one that never opened a sealed slot none
/// for the body's key. It shows that the program seals, and not that it seals
/// each time: that `Slot::encode` of `aspis-keys` is the only way to the
/// octets of a slot is for that crate, and what is on a disk for the boot test
/// (`slot`).
fn seals_its_slot(name: &str, program: &[u8]) -> Result<(), String> {
    let loaded = program_loaded(program);
    let lacks = |label: &&[u8]| !loaded.iter().any(|l| has_marker(l, label));
    match SLOT_LABELS.into_iter().find(lacks) {
        Some(label) => Err(format!(
            "{name} would write the node's keys in the open: it lacks \"{}\"",
            String::from_utf8_lossy(&label[..label.len() - 1])
        )),
        None => Ok(()),
    }
}

/// Whether each of [`programs::STD_PROGRAMS`] in an image has ASPIS's build of
/// `std`, and nothing else does (ADR 0090, rule 3). A listed program without
/// it fails too, or this check could see nothing and nobody would know. It
/// must load the marker, and in every other entry the marker is refused
/// wherever it is.
fn only_listed_programs_have_std(image: &initfs::Image<'_>) -> Result<(), String> {
    for e in image.entries() {
        let program = e.kind == initfs::Kind::Executable;
        if program && programs::STD_PROGRAMS.iter().any(|p| p.entry == e.name) {
            if !program_loaded(e.data)
                .iter()
                .any(|l| has_marker(l, STD_MARKER))
            {
                return Err(format!("{} lacks the marker of ASPIS's std", e.name));
            }
        } else if has_marker(e.data, STD_MARKER) {
            return Err(format!(
                "{} has Rust's std, and isn't one of Cedar's programs",
                e.name
            ));
        }
    }
    Ok(())
}

/// The cfgs that make RustCrypto's and dalek's crates use their portable
/// software backends. `aarch64-unknown-none` can't detect CPU features at
/// run time, so there SHA-2, SHA-3, AES and POLYVAL run in software, while
/// a host detects the CPU's instructions and uses them. (On aarch64,
/// ChaCha20 takes NEON at compile time; forcing its software backend too
/// covers the rest of its code.) curve25519-dalek is forced to `serial`,
/// the backend `aarch64-unknown-none` uses, so an x86_64 host doesn't run
/// its AVX2 backend instead. The fuzz build uses the same cfgs less
/// ChaCha20's, the backends `aarch64-unknown-none` ships on an aarch64
/// host (on x86_64, ChaCha20 still picks AVX2 or SSE2 at run time)
/// (`fuzz_gate::harness::CRYPTO_SHIPPED_BACKENDS`; the fuzz workspace's
/// `tests/targets.rs` checks that the two agree).
const CRYPTO_SOFT_BACKENDS: &str = "--cfg sha2_backend=\"soft\" --cfg keccak_backend=\"soft\" \
     --cfg aes_backend=\"soft\" --cfg polyval_backend=\"soft\" \
     --cfg chacha20_backend=\"soft\" --cfg poly1305_backend=\"soft\" \
     --cfg curve25519_dalek_backend=\"serial\"";

/// What a build of aspis-names adds to the names and the resolver: the name
/// service takes the first, a program the second, and the tests of the client
/// against the real server take both (ADR 0078). `kept` is the server with a
/// node's store, which the name service takes in a test build. The runs over
/// many crates build it with none.
const NAMES_FEATURES: [&str; 4] = ["server", "client", "server,client", "kept"];

/// aspis-names's tests with each of its features.
fn names_tests() {
    for features in NAMES_FEATURES {
        run_cmd(
            Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
                .current_dir(root())
                .args(["test", "--locked", "--quiet", "-p", "aspis-names"])
                .args(["--features", features]),
        );
    }
}

/// aspis-net and aspis-ip-server with the two flows of `network-time` (C34c),
/// as the IP server of every image has them. The tests that need them are those
/// named `time_*`. All others are of the build without them, so the runs over
/// many crates leave the feature off.
const TIME_FLOWS: [&str; 6] = [
    "-p",
    "aspis-net",
    "-p",
    "aspis-ip-server",
    "--features",
    "aspis-ip-server/time-flows",
];

/// Lints aspis-net and aspis-ip-server with those flows, and builds them
/// without std. Then it lints the IP server's program without them, which no
/// image has: the lint of all programs is with them.
fn lint_time_flows() {
    let cargo = || {
        let mut c = Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
        c.current_dir(root());
        c
    };
    run_cmd(
        cargo()
            .args(["clippy", "--locked", "--lib", "--test", "time_*"])
            .args(TIME_FLOWS)
            .args(["--", "-D", "warnings"]),
    );
    run_cmd(
        cargo()
            .args(["build", "--locked", "--target", "aarch64-unknown-none"])
            .args(TIME_FLOWS)
            .env("CARGO_TARGET_DIR", build_dir().join("target-nostd")),
    );
    run_cmd(
        cargo()
            .args(["clippy", "--locked", "--profile", "user"])
            .args(["--target", "aarch64-unknown-none"])
            .args(["-p", "aspis-ip-server-program"])
            .args(["--", "-D", "warnings"])
            .env(
                "CARGO_TARGET_DIR",
                build_dir().join("target-clippy-programs-production"),
            )
            .env(
                "CARGO_TARGET_AARCH64_UNKNOWN_NONE_RUSTFLAGS",
                rustflags(Flavor::Production, Code::Other),
            ),
    );
}

/// `cargo xtask time-servers`: looks after the list of public time servers
/// and the roots of their certificates (C34c). It is a program of its own,
/// `tools/time-servers`, so xtask isn't built with aspis-crypto's `outside`.
///
/// It is run by hand before a release, and is no part of `test`, `lint` or
/// CI: their result mustn't depend on other people's machines. It opens no
/// connection without `--ask-real-servers`.
fn time_servers(args: &[String]) {
    let status = Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .current_dir(root())
        .args(["run", "--locked", "--quiet", "-p", "time-servers", "--"])
        .args(args)
        .status()
        .unwrap_or_else(|e| fail(format!("tools/time-servers: {e}")));
    exit(status.code().unwrap_or(1));
}

/// aspis-crypto's host tests beyond the default run (ADR 0069, rule 7):
/// without `alloc`, which changes how the lattice key state is stored and
/// which `composite` and `argon2`, default families, turn on; with every feature; and
/// with the software backends forced, which the known answers otherwise
/// never reach on a host that has the CPU features. The last two add the
/// opt-in features `quic` and `outside`, so their vectors run too; the
/// default run checks the crate without them.
fn crypto_tests() {
    let cargo = || {
        let mut c = Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
        c.current_dir(root());
        c
    };
    run_cmd(
        cargo()
            .args(["test", "--locked", "--quiet", "-p", "aspis-crypto"])
            .args(["--no-default-features", "--features"])
            .arg(crypto_families_without_alloc()),
    );
    run_cmd(
        cargo()
            .args(["test", "--locked", "--quiet", "-p", "aspis-crypto"])
            .args(["--features", "alloc,quic,outside"]),
    );
    eprintln!("xtask: aspis-crypto with the software backends");
    run_cmd(
        cargo()
            .args(["test", "--locked", "--quiet", "-p", "aspis-crypto"])
            .args(["--features", "quic,outside"])
            .env("RUSTFLAGS", CRYPTO_SOFT_BACKENDS)
            .env("CARGO_TARGET_DIR", build_dir().join("target-crypto-soft")),
    );
}

/// What the drivers, the time service, the IP server and the network server say
/// in every production boot, before the boot is complete or after it, and what
/// the root server says once it has armed the watchdog.
const DRIVERS_READY: [&str; 12] = [
    "pcie: ready: 4 functions, scanned in ",
    "virtio-blk: ready: ",
    "virtio-net: ready: the link is up, behind an IOMMU",
    "watchdog: ready: the watchdog is not armed",
    "power-key: ready: ",
    // The hardware clock's driver found the service, and the service trusts
    // no clock that nobody vouched for (ADR 0088).
    "pl031: the time service takes the clock's readings",
    "time run 1 reports waiting, detail 1, for an operator",
    // The firmware's mode. This one is no driver of the device manager's: it
    // starts in its turn, after the bus's (C24). In a production image
    // nothing claims the display yet (ADR 0080, Consequences), the driver at
    // its start included.
    "bootfb: ready: output 0 is 800x600, the kernel draws",
    "the watchdog is armed for 60000 ms, by watchdog run 1",
    // Its link-local one. No router is there: the card's cable leads nowhere.
    "ip-server: has the address fe80::",
    // It has no identity before C36 (C29).
    "network-server: ready: ",
    "network-server run 1 reports waiting, detail 0, for its identity",
];

/// How a production node ends when its power key is pressed, which is the only
/// end that it has but for a power cut. This is what one with a store says (ADR
/// 0081): its servers finish, the storage server among them, whose volume then
/// has all that was committed, and the memory of the two that hold secrets is
/// cleared. The nightly production boots end so too
/// ([`boot_test::for_matrix`]).
const KEY_ENDS: [&str; 14] = [
    "shutdown: off, reason 2 (the power key), asked for by power-key; ",
    "shutdown: network-time: finished, after ",
    "shutdown: ip-server: finished, after ",
    "shutdown: time: finished, after ",
    "shutdown: names: finished, after ",
    "storage: the volume is finished, generation ",
    "shutdown: storage: finished, after ",
    "shutdown: storage's memory is cleared, after ",
    "shutdown: bootfb: finished, after ",
    "shutdown: virtio-blk: finished, after ",
    "pcie: every function is off for good",
    "shutdown: pcie: finished, after ",
    "shutdown: entropy's memory is cleared, after ",
    "9 finished, 0 unfinished, 0 no answer, 0 bad answer, 0 not running; ",
];

/// The same of one without a store. Its storage server has ended long ago, so
/// nobody is asked, and all others finish.
const KEY_ENDS_STORELESS: [&str; 12] = [
    "shutdown: off, reason 2 (the power key), asked for by power-key; ",
    "shutdown: network-time: finished, after ",
    "shutdown: ip-server: finished, after ",
    "shutdown: time: finished, after ",
    "shutdown: names: finished, after ",
    "shutdown: storage: not running, after ",
    "shutdown: bootfb: finished, after ",
    "shutdown: virtio-blk: finished, after ",
    "pcie: every function is off for good",
    "shutdown: pcie: finished, after ",
    "shutdown: entropy's memory is cleared, after ",
    "8 finished, 0 unfinished, 0 no answer, 0 bad answer, 1 not running; ",
];

/// The same of one without any disk: the disk's driver never started either.
const KEY_ENDS_DISKLESS: [&str; 12] = [
    "shutdown: off, reason 2 (the power key), asked for by power-key; ",
    "shutdown: network-time: finished, after ",
    "shutdown: ip-server: finished, after ",
    "shutdown: time: finished, after ",
    "shutdown: names: finished, after ",
    "shutdown: storage: not running, after ",
    "shutdown: bootfb: finished, after ",
    "shutdown: virtio-blk: not running, after ",
    "pcie: every function is off for good",
    "shutdown: pcie: finished, after ",
    "shutdown: entropy's memory is cleared, after ",
    "7 finished, 0 unfinished, 0 no answer, 0 bad answer, 2 not running; ",
];

/// The two halves of `cargo xtask test`. CI runs each in a job of its own, at
/// the same time (`.github/workflows/ci.yml`), so whatever is added to the
/// tests of a change goes into one of the two, and then CI runs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Half {
    /// [`host_tests`], or one shard of them.
    Host(Option<usize>),
    /// [`qemu_tests`], or one shard of it.
    Qemu(Option<usize>),
}

const TEST_USAGE: &str = "usage: cargo xtask test [--host [--shard i/4] | --qemu [--shard i/4] \
                          | --keep-core | --no-iommu] [--accel hvf|tcg|auto] [--jobs N]";

/// The jobs that CI gives the host tests, to run at the same time
/// ([`host_tests`]).
const HOST_SHARDS: usize = 4;

/// The shard that `--shard i/4` names: a job's part of a command that `of` jobs
/// share, as [`boot_test::SHARDS`] do the rows of the boot test. None for all
/// of it.
fn shard(args: &[String], of: usize) -> Result<Option<usize>, String> {
    match args {
        [] => Ok(None),
        [flag, i] if flag == "--shard" => tlc::parse_shard(i, of).map(Some),
        _ => Err(format!("unknown arguments: {}", args.join(" "))),
    }
}

/// The halves that `cargo xtask test` runs with these arguments. It refuses
/// what it doesn't know, so a mistyped half isn't both.
fn halves(args: &[String]) -> Result<Vec<Half>, String> {
    match args {
        [] => Ok(vec![Half::Host(None), Half::Qemu(None)]),
        [half, rest @ ..] if half == "--host" => {
            let shard = shard(rest, HOST_SHARDS).map_err(|e| format!("{e}\n{TEST_USAGE}"))?;
            Ok(vec![Half::Host(shard)])
        }
        [half, rest @ ..] if half == "--qemu" => {
            let shard = shard(rest, boot_test::SHARDS).map_err(|e| format!("{e}\n{TEST_USAGE}"))?;
            Ok(vec![Half::Qemu(shard)])
        }
        _ => Err(TEST_USAGE.into()),
    }
}

/// The tests of a change, or half of them.
fn test(halves: &[Half]) {
    let all = match halves {
        [Half::Host(None)] => "host tests".into(),
        [Half::Host(Some(i))] => format!("shard {i} of the host tests"),
        [Half::Qemu(None)] => "the images' checks and the tests in QEMU".into(),
        [Half::Qemu(Some(i))] => format!("shard {i} of the tests in QEMU"),
        _ => String::from("all tests"),
    };
    let mut last = format!("{all} passed");
    for half in halves {
        match half {
            Half::Host(shard) => host_tests(*shard),
            // The last half, whose boots may have less to say than that.
            Half::Qemu(shard) => last = qemu_tests(*shard, &all),
        }
    }
    eprintln!("xtask: {last}");
}

/// The grammars, the interfaces, and every test that runs on the host. The
/// first that fails ends it. It needs no QEMU or GRUB, but xtask's own tests
/// need mtools.
///
/// CI runs them in four jobs. Shards 1 and 2 are the product workspace's, and
/// shards 3 and 4 those that build in folders of their own.
fn host_tests(shard: Option<usize>) {
    if shard.is_none_or(|i| i == 1) {
        product_tests();
    }
    if shard.is_none_or(|i| i == 2) {
        services_tests();
    }
    if shard.is_none_or(|i| i == 3) {
        fuzz_tests();
    }
    if shard.is_none_or(|i| i == 4) {
        std_and_oracle_tests();
    }
}

/// The grammars, the interfaces, and the host tests of the kernel's crates, the
/// runtime, the calls, the IDL, the boot, the drivers, the object store and the
/// tools.
fn product_tests() {
    // The grammars and their vectors, with the Rust checker (ADR 0062,
    // rule 8), then the interfaces, their locks and generated files (ADR
    // 0067, rules 7 and 9).
    grammars::check();
    idl::check(false);
    // Host tests for the crates that build on the host. aspis-svg's have the
    // console's real letters, and fail without them (C44).
    let atlas = atlases();
    run_cmd(
        Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
            .current_dir(root())
            .env("ASPIS_ATLAS_DIR", &atlas)
            .args(["test", "--locked", "--quiet"])
            .args([
                "-p",
                "aspis-rpi4",
                "-p",
                "bootinfo",
                "-p",
                "kargs",
                "-p",
                "kmem",
                "-p",
                "kcap",
                "-p",
                "kirq",
                "-p",
                "aspis-ksmmu",
                "-p",
                "ksched",
                "-p",
                "kipc",
                "-p",
                "kvm",
                "-p",
                "kjob",
                "-p",
                "kmsg",
                "-p",
                "kabi",
                "-p",
                "aspis-kil-format",
                "-p",
                "kinterface",
                "-p",
                "klog",
                "-p",
                "aspis-version",
                "-p",
                "aspis-ksyms",
                "-p",
                "aspis-panic-record",
                "-p",
                "aspis-kdebug",
                "-p",
                "aspis-core-dump",
                "-p",
                "aspis-kfuzz",
                "-p",
                "aspis-rt",
                "-p",
                "aspis-elf",
                "-p",
                "aspis-startup-block",
                "-p",
                "aspis-spawn",
                "-p",
                "aspis-boot",
                "-p",
                "aspis-devices",
                "-p",
                "aspis-driver",
                "-p",
                "aspis-sdcard",
                "-p",
                "aspis-pci",
                "-p",
                "aspis-virtio",
                "-p",
                "aspis-virtio-gpu",
                "-p",
                "aspis-memory",
                "-p",
                "aspis-pager",
                "-p",
                "aspis-entropy",
                "-p",
                "aspis-random",
                "-p",
                "aspis-display",
                "-p",
                "aspis-raster",
                "-p",
                "aspis-font-info",
                "-p",
                "aspis-fonts",
                "-p",
                "aspis-svg",
                "-p",
                "aspis-text",
                "-p",
                "aspis-input",
                "-p",
                "aspis-pad",
                "-p",
                "aspis-words",
                "-p",
                "aspis-commands",
                "-p",
                "aspis-shell",
                "-p",
                "aspis-store",
                "-p",
                "aspis-storage",
                "-p",
                "aspis-gpt",
                "-p",
                "aspis-power-loss",
                "-p",
                "initfs",
                "-p",
                "glyph-atlas",
                "-p",
                "atlas",
                "-p",
                "logo",
                "-p",
                "abnf",
                "-p",
                "idl-rt",
                "-p",
                "aspis-call",
                "-p",
                "aspis-session",
                "-p",
                "aspis-manager",
                "-p",
                "aspis-names",
                "-p",
                "idl",
                "-p",
                "idlc",
                "-p",
                "aspis-interfaces",
                "-p",
                "idl-fixtures",
                "-p",
                "xtask",
            ]),
    );
    // The same pictures from the code that programs link, which is built at
    // another level (C44).
    run_cmd(
        Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
            .current_dir(root())
            .env("ASPIS_ATLAS_DIR", &atlas)
            .args(["test", "--locked", "--quiet", "--release"])
            .args(["-p", "aspis-svg", "--test", "picture", "--test", "console"]),
    );
    // aspis-rt's allocator, which only a program with a heap turns on (C25).
    // The run above tests the crate without it.
    run_cmd(
        Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
            .current_dir(root())
            .args(["test", "--locked", "--quiet", "-p", "aspis-rt"])
            .args(["--features", "heap"]),
    );
    // Owned values (ADR 0067, rule 10), a library feature of the
    // generated crates, and the boot manifest's tool, which uses it: in the
    // run above it would turn the feature on for every crate there.
    run_cmd(
        Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
            .current_dir(root())
            .args(["test", "--locked", "--quiet", "-p", "aspis-interfaces"])
            .args(["-p", "boot-manifest"])
            .args(["--features", "aspis-interfaces/alloc"]),
    );
}

/// The product workspace's other host tests: those of its keys, network and
/// services, and the ones that need commands of their own, since they turn
/// on features which the others are tested without.
fn services_tests() {
    // aspis-display-svg's have the console's real letters (C45a).
    let atlas = atlases();
    run_cmd(
        Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
            .current_dir(root())
            .env("ASPIS_ATLAS_DIR", &atlas)
            .args(["test", "--locked", "--quiet"])
            .args([
                "-p",
                "aspis-crypto",
                "-p",
                "aspis-object-id",
                "-p",
                "aspis-seal",
                "-p",
                "aspis-unlock",
                "-p",
                "aspis-x509",
                "-p",
                "aspis-tree",
                "-p",
                "aspis-authzen",
                "-p",
                "aspis-token",
                "-p",
                "aspis-enforce",
                "-p",
                "aspis-checked-names",
                "-p",
                "aspis-node-manager",
                "-p",
                "aspis-time",
                "-p",
                "aspis-keys",
                "-p",
                "aspis-key-sessions",
                "-p",
                "aspis-ceremony",
                "-p",
                "aspis-registry",
                "-p",
                "aspis-provider",
                "-p",
                "aspis-provider-sessions",
                "-p",
                "aspis-node-identity",
                "-p",
                "aspis-authz",
                "-p",
                "aspis-authz-sessions",
                "-p",
                "authz-replay",
                "-p",
                "first-login",
                "-p",
                "aspis-tree-replica",
                "-p",
                "aspis-policy",
                "-p",
                "aspis-crash-copy",
                "-p",
                "crash-copies",
                "-p",
                "aspis-net",
                "-p",
                "aspis-ip-server",
                "-p",
                "aspis-log",
                "-p",
                "aspis-log-service",
                "-p",
                "aspis-network-server",
                "-p",
                "aspis-display-svg",
                "-p",
                "aspis-dm",
                "-p",
                "aspis-login",
                "-p",
                "pad-check",
                "-p",
                "aspis-test-tree",
            ]),
    );
    names_tests();
    // The network server's flows for the time from public servers (C34c).
    run_cmd(
        Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
            .current_dir(root())
            .args(["test", "--locked", "--quiet", "--test", "time_*"])
            .args(TIME_FLOWS),
    );
    crypto_tests();
    // QUIC and TLS between nodes, the engine over them, and the other node of
    // the boot test (C29), on their own as in `lint`.
    run_cmd(
        Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
            .current_dir(root())
            .args(["test", "--locked", "--quiet"])
            .args(["-p", "aspis-quic", "-p", "aspis-quic-std"])
            .args(["-p", "aspis-tls"])
            .args(["-p", "aspis-rpc", "-p", "aspis-rpc-trial"])
            .args(["-p", "rpc-peer"]),
    );
    // Public certificates, the time from public servers, and the tool that
    // looks after their list (C34c), on their own as in `lint`. The tool's
    // tests ask `openssl s_server` on this machine, and nobody else.
    run_cmd(
        Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
            .current_dir(root())
            .args(["test", "--locked", "--quiet"])
            .args(PUBLIC_SERVER_PACKAGES),
    );
}

/// The host tests of the fuzz targets and their harness.
fn fuzz_tests() {
    // The fuzz targets' seeds and regressions, through their entry
    // functions without libFuzzer, and the harness's own tests (ADR 0068,
    // rule 7), and Cedar's judgment of the generated schemas (ADR 0085,
    // rule 12). None of these crates depends on libFuzzer, so this builds
    // no C++ of its own.
    run_cmd(
        fuzz::cargo()
            .args([
                "test",
                "--locked",
                "--quiet",
                "--manifest-path",
                fuzz::MANIFEST,
            ])
            .args(["-p", "fuzz-gate", "-p", "fuzz-alloc", "-p", "fuzz-cedar"])
            .arg("--target-dir")
            .arg(fuzz::host_target_dir()),
    );
}

/// The host tests of the programs with `std`, and those of the fuzz workspace
/// that hold a crate of ASPIS's to somebody else's.
fn std_and_oracle_tests() {
    // The programs with `std`, and what they share: the policy engine with
    // its limits, and `std`'s locks (C26a).
    programs::std_test();
    // The path validator against a second one, certval (ADR 0083). It is a
    // command of its own because certval turns on features of crates that
    // the tests above check as ASPIS ships them, and Cargo unites the
    // features of the packages it builds together.
    run_cmd(
        fuzz::cargo()
            .args(["test", "--locked", "--quiet", "--manifest-path"])
            .arg(fuzz::MANIFEST)
            .args(["-p", "x509-oracle", "--target-dir"])
            .arg(fuzz::host_target_dir()),
    );
    // aspis-quic against the published quinn-proto, and its heap (C29). It
    // is a command of its own for the same reason: it builds quinn-proto
    // and aspis-crypto with its own features.
    run_cmd(
        fuzz::cargo()
            .args(["test", "--locked", "--quiet", "--manifest-path"])
            .arg(fuzz::MANIFEST)
            .args(["-p", "quinn-oracle", "--target-dir"])
            .arg(fuzz::host_target_dir()),
    );
    // aspis-network-time's TLS against rustls's own server half, and its
    // heap, and the whole client with the IP server's logic and the clock, over
    // a modeled link to five servers (C34c). It is a command of its own for
    // the same reason: it brings aspis-crypto's `outside` and aspis-net's
    // `time-flows`.
    run_cmd(
        fuzz::cargo()
            .args(["test", "--locked", "--quiet", "--manifest-path"])
            .arg(fuzz::MANIFEST)
            .args(["-p", "nts-peer", "--target-dir"])
            .arg(fuzz::host_target_dir()),
    );
}

/// Both flavors' images with their checks, and everything that boots them. A
/// boot that fails doesn't keep the next from running. Shard 1 is all of that
/// but the boot test's rows of shards 2 to 4, which have those alone. It gives
/// the last line of the command, which says that `all` passed.
fn qemu_tests(shard: Option<usize>, all: &str) -> String {
    if shard.is_some_and(|i| i != 1) {
        build(Flavor::Test);
        return side_by_side::all_of(&boot_test::for_test(shard), all);
    }
    build(Flavor::Production);
    check_production();
    build(Flavor::Test);
    check_test_markers();
    // Both flavors embed the same library, byte for byte (ADR 0059, rule
    // 3): each kernel's section was checked against the build it made, and
    // this compares the two kernels' sections with each other.
    library::same_in_both(
        &Flavor::Production.out().join("kernel.elf"),
        &Flavor::Test.out().join("kernel.elf"),
    );
    let mut boots = other_boots(&[TESTS_PLAIN, TESTS_WITH_PAGES]);
    // The second also on the hypervisor, whose GIC and CPU are another
    // machine's.
    if accel::machines() == accel::Machines::Each {
        boots.extend(other_boots(&[TESTS_ON_THE_HOST]));
    }
    boots.extend(other_boots(&[PRODUCTION_PLAIN, PRODUCTION_WITH_STORE]));
    // The root server's own boot test (C19).
    boots.extend(boot_test::for_test(shard));
    boots.extend(other_boots(&[
        FUZZ_REGRESSIONS,
        LLDB_ATTACHES,
        QUOTED_ARGUMENTS,
        FORCED_PANIC,
        PANIC_CLAIMED,
        PANIC_RETIRED,
        CORRUPT_ROOT,
        NO_ROOT,
    ]));
    side_by_side::all_of(&boots, all)
}

/// These boots, which are no rows, with what they need besides the build of each
/// flavor.
fn other_boots(names: &[&str]) -> Vec<Boot> {
    let of = |name: &&str| boot_of(name).unwrap_or_else(|| fail(format!("no boot {name}")));
    for name in names {
        match *name {
            TESTS_WITH_PAGES | TESTS_ON_THE_HOST => with_key_pages(),
            CORRUPT_ROOT => corrupt_root_server(),
            NO_ROOT => without_root_server(),
            FUZZ_REGRESSIONS => fuzz_kernel::build_for_test(),
            _ => {}
        }
    }
    names.iter().map(of).collect()
}

/// Those of these names that are such boots, for `cargo xtask boot-test`, with
/// all that they need built but the test build.
pub fn other_boots_named(names: &[String]) -> Vec<Boot> {
    let names = names.iter().map(String::as_str);
    let names: Vec<&str> = names.filter(|name| boot_of(name).is_some()).collect();
    let mut boots = names.iter().filter_map(|name| boot_of(name));
    if boots.any(|b| b.ships) {
        build(Flavor::Production);
    }
    other_boots(&names)
}

/// The boots of `test` that aren't rows of the boot test, by their names. No row
/// has one of these.
const TESTS_PLAIN: &str = "tests-a72-v2";
const TESTS_WITH_PAGES: &str = "tests-max-v3";
const TESTS_ON_THE_HOST: &str = "tests-host-v3";
const PRODUCTION_PLAIN: &str = "production-a72-v2";
const PRODUCTION_WITH_STORE: &str = "production-max-v3";
const FUZZ_REGRESSIONS: &str = "fuzz-regressions";
const LLDB_ATTACHES: &str = "lldb-attaches";
const QUOTED_ARGUMENTS: &str = "quoted-arguments";
const FORCED_PANIC: &str = "forced-panic";
const PANIC_CLAIMED: &str = "forced-panic-claimed";
const PANIC_RETIRED: &str = "forced-panic-retired";
const CORRUPT_ROOT: &str = "corrupt-root";
const NO_ROOT: &str = "no-root";
/// Those of `test --no-iommu`, and of the matrix before its number.
const NO_IOMMU: [&str; 2] = ["tests-no-iommu-a72-v2", "tests-no-iommu-max-v3"];
const MATRIX: &str = "matrix-";

/// What the parent has to know of such a boot.
fn boot_of(name: &str) -> Option<Boot> {
    use accel::Need::{Nothing, Rather};
    // In emulation the kernel's tests keep both configurations, since only there
    // they see a GICv2, an ITS and `RNDR`.
    const BOTH: accel::Need = Rather("the kernel's tests need both of GitHub's machines");
    const GICV2: accel::Need = Rather(boot_test::FOR_THE_GICV2);
    let (what, config, need) = match name {
        TESTS_PLAIN => ("in-QEMU tests", "a72-v2", BOTH),
        TESTS_WITH_PAGES => ("in-QEMU tests with the pages for keys", "max-v3", BOTH),
        TESTS_ON_THE_HOST => ("in-QEMU tests with the pages for keys", "max-v3", Nothing),
        PRODUCTION_PLAIN => (
            "production boot through GRUB, without a store",
            "a72-v2",
            GICV2,
        ),
        PRODUCTION_WITH_STORE => (
            "production boot through GRUB, with a store",
            "max-v3",
            Nothing,
        ),
        // On max-v3 (ADR 0068, rule 13).
        FUZZ_REGRESSIONS => ("the kernel-call fuzzer's regressions", "max-v3", Nothing),
        LLDB_ATTACHES => (
            "LLDB attaches through --gdb's attach.lldb",
            "a72-v2",
            Rather("LLDB needs the processor's debug registers"),
        ),
        QUOTED_ARGUMENTS => (
            "quoted kernel arguments through GRUB, and a narrow console",
            "a72-v2",
            Nothing,
        ),
        FORCED_PANIC => ("forced panic", "a72-v2", Nothing),
        PANIC_CLAIMED => ("forced panic on a claimed screen", "a72-v2", Nothing),
        PANIC_RETIRED => ("forced panic on a retired screen", "a72-v2", Nothing),
        CORRUPT_ROOT => (
            "a root server whose digest doesn't match",
            "a72-v2",
            Nothing,
        ),
        NO_ROOT => ("an initial image with no root server", "a72-v2", Nothing),
        _ if name == NO_IOMMU[0] => ("in-QEMU tests, with no IOMMU", "a72-v2", GICV2),
        _ if name == NO_IOMMU[1] => ("in-QEMU tests, with no IOMMU", "max-v3", Nothing),
        _ => return None,
    };
    Some(Boot {
        name: name.into(),
        what: what.into(),
        config: config.into(),
        need,
        cores: 4,
        memory_mib: 1024,
        // A boot that isn't here and should be fails (`side_by_side::has_built`).
        ships: [
            PRODUCTION_PLAIN,
            PRODUCTION_WITH_STORE,
            LLDB_ATTACHES,
            QUOTED_ARGUMENTS,
        ]
        .contains(&name),
        alone: None,
        unlike: None,
    })
}

/// Whether a boot of `test` that is no row has this name.
pub fn is_another_boot(name: &str) -> bool {
    boot_of(name).is_some()
}

/// Does the boot `name` in this process, whatever it is (`side_by_side`): gives
/// the words that are compared, or the names of what failed.
fn one_boot(name: &str) -> Result<Vec<String>, Vec<String>> {
    if let Some(done) = boot_test::one_boot(name) {
        return done;
    }
    let failed = match name {
        TESTS_PLAIN => kernels_tests("a72-v2", false),
        TESTS_WITH_PAGES | TESTS_ON_THE_HOST => kernels_tests("max-v3", true),
        PRODUCTION_PLAIN => production_boot("a72-v2", false),
        PRODUCTION_WITH_STORE => production_boot("max-v3", true),
        FUZZ_REGRESSIONS => match fuzz_kernel::regressions_for_test() {
            true => Vec::new(),
            false => vec!["the kernel-call fuzzer's regressions".into()],
        },
        // LLDB attaches to QEMU's gdbstub through the file `--gdb` writes, and
        // stops at a breakpoint in the kernel (ADR 0061, rule 1).
        LLDB_ATTACHES => failed_if("LLDB attach", gdb::lldb_case()),
        QUOTED_ARGUMENTS => quoted_arguments(),
        FORCED_PANIC => forced_panic(),
        PANIC_CLAIMED => panic_on("claimed", "panic: on the screen", whole_screen_report),
        PANIC_RETIRED => panic_on("retired", "panic: the screen is retired", untouched_screen),
        CORRUPT_ROOT => corrupt_root_case(),
        NO_ROOT => failed_if("no root server", no_root_server_case()),
        _ if name == NO_IOMMU[0] => without_iommu("a72-v2"),
        _ if name == NO_IOMMU[1] => without_iommu("max-v3"),
        _ => {
            let n = name.strip_prefix(MATRIX).and_then(|n| n.parse().ok());
            let run = n.and_then(|n: usize| matrix_runs().into_iter().nth(n.checked_sub(1)?));
            let Some(run) = run else {
                fail(format!("no boot is named {name}"));
            };
            let what = matrix_name(&run);
            match qemu::run(&run) {
                0 => Vec::new(),
                _ => vec![what],
            }
        }
    };
    match failed.is_empty() {
        true => Ok(Vec::new()),
        false => Err(failed),
    }
}

/// Says why `what` failed, if it did, and gives its name.
fn failed_if(what: &str, done: Result<(), String>) -> Vec<String> {
    match done {
        Ok(()) => Vec::new(),
        Err(e) => {
            eprintln!("xtask: {e}");
            vec![what.into()]
        }
    }
}

/// The test kernel's build ID, which its panic symbol table's test compares with
/// the record's, and its forced panic must print (ADR 0061, rule 2).
fn test_build_id() -> String {
    let id = fs::read_to_string(Flavor::Test.out().join("kernel.build-id"));
    let id = id.unwrap_or_else(|e| fail(format!("the test kernel's build ID: {e}")));
    id.trim().into()
}

/// The kernel's own tests. With `store`, the initial image has a storage server
/// and a key service, and the disk a new store partition. So the stub asks for a
/// passphrase, and there are both pages with keys (C22, C25). Without, there is
/// none. The boot test has the images with the first page alone.
fn kernels_tests(config: &str, store: bool) -> Vec<String> {
    let mut failed = Vec::new();
    let build_id = test_build_id();
    let (images, more) = match store {
        false => (None, ""),
        true => (
            Some(build_dir().join(KEY_PAGES)),
            " test.disk-key test.slot-key",
        ),
    };
    // The in-QEMU tests, which say how they ended (`accel::status`).
    // Five minutes, as the matrix allows: C12's tests run threads on
    // every core under TCG, beside whatever else the host runs.
    let mut opts = qemu::Options {
        flavor: Flavor::Test,
        config: config.into(),
        args: format!("test.build-id={build_id}{more}"),
        expect: None,
        timeout: Some(300),
        ..qemu::Options::default()
    };
    if store {
        opts.gpt = Some(image::DEFAULT_STORE_MIB);
        opts.script = phrase::first_start();
    }
    opts.images = images;
    // On the hypervisor there is one machine, and these are its two images.
    let on = match opts.hvf {
        true => format!("{} in place of {config}", opts.machine_name()),
        false => config.into(),
    };
    let (status, seen) = qemu::run_capturing(&opts);
    if status != 0 {
        failed.push(format!("in-QEMU tests on {on}"));
    }
    if let Some(line) = phrase::shown(&seen, &phrase::phrases(phrase::FIXED)) {
        qemu::failed_for_good();
        failed.push(format!("line {line} of the log on {on} has a passphrase"));
    }
    if let Err(e) = notice::among_the_tests(&seen) {
        eprintln!("xtask: {e}");
        failed.push(format!("the notice of the test image on {on}"));
    }
    failed
}

/// One of the production boots of every change, on a disk with a store or without.
fn production_boot(config: &str, store: bool) -> Vec<String> {
    let mut failed = Vec::new();
    // A production boot through GRUB: the kernel starts the root
    // server (K80), which starts every entry of the boot manifest
    // (ADR 0073). The boot doesn't wait for the drivers, which the
    // device manager asks for (ADR 0075).
    let opts = qemu::Options {
        flavor: Flavor::Production,
        config: config.into(),
        // With this argument a test build's time service trusts the
        // hardware clock. It means nothing to production's.
        args: match config {
            "max-v3" => "root.time.trust=1".into(),
            _ => String::new(),
        },
        also: DRIVERS_READY.iter().map(|&l| l.into()).collect(),
        reject: vec![
            "KERNEL PANIC".into(),
            "rebooting: ".into(),
            "time run 1 reports running".into(),
        ],
        // QEMU's budget minimums are the unmeasured ones, and the boot
        // log says so (ADR 0051, rule 1; kernel specification K94).
        require: vec![
            "linux,dummy-virt: at least 5 us left for a call, 5 us from dispatch to trap, \
             shortest budget 10 us; unmeasured"
                .into(),
            "root server: ".into(),
            "the SMMUv3 has its tables".into(),
            "ready memory run 1".into(),
            "ready device-manager run 1".into(),
            "ready bootfb run 1".into(),
            // These start once the entropy gate is open, the last of them
            // at the end. It asks for the time, and nobody is there: no
            // boot of this image has a way out (`way_out`).
            "ready names run 1".into(),
            "ready network-time run 1".into(),
            "ready time run 1".into(),
            "ready ip-server run 1".into(),
            "ready network-server run 1".into(),
        ],
        screenshot: Some(build_dir().join(format!("screen-{config}.png"))),
        // The display driver has the framebuffer mapped by now, and has
        // drawn nothing over the kernel's title and console. The version's
        // name and the notice can be read there. The picture can't show that the kernel still draws, since a claim repaints
        // nothing: `DRIVERS_READY` has the driver's own word for that.
        picture: Some(qemu::Picture {
            path: build_dir().join(format!("screen-{config}.ppm")),
            device: None,
            check: console_with_the_notice,
        }),
        // The only end that a production node has, but for a power cut.
        ends_by_key: match store {
            true => &KEY_ENDS,
            false => &KEY_ENDS_STORELESS,
        },
        ..qemu::Options::default()
    };
    let on = opts.machine_name().to_string();
    if let Err(e) = boot_test::production(opts, store) {
        eprintln!("xtask: the production boot on {on}: {e}");
        failed.push(format!("production boot on {on}"));
    }
    failed
}

/// A quoted value in a GRUB menu entry reaches the kernel intact
/// (ADR 0041, rule 5): GRUB rewrites it, and the stub undoes that. The
/// same boot has a console narrower than the notice, so the kernel must
/// lay the notice out for it (ADR 0101, rule 3). Letters this large leave
/// no room for all of it on this screen, so only the serial line is read.
fn quoted_arguments() -> Vec<String> {
    let mut failed = Vec::new();
    let opts = qemu::Options {
        flavor: Flavor::Production,
        config: "a72-v2".into(),
        args: "root.name=\"two words\" log.level=debug console.cell=32".into(),
        resolution: Some(SMALLEST_SCREEN.into()),
        expect: Some("the root server starts".into()),
        require: vec![
            "root.name is for the root server".into(),
            format!("console: framebuffer {SMALLEST_SCREEN}, cells 14x32, {NARROW}x"),
        ],
        reject: vec!["error at byte".into()],
        ..qemu::Options::default()
    };
    let (status, seen) = qemu::run_capturing(&opts);
    if status != 0 {
        failed.push("quoted kernel arguments".into());
    } else if let Err(e) = notice::on_a_narrow_console(&seen, NARROW) {
        eprintln!("xtask: {e}");
        failed.push("the notice on a narrow console".into());
    }
    failed
}

/// A forced panic reaches the UART and the framebuffer (M1's outcome),
/// and stops every other core, each of which waits for the kernel lock
/// the panicking core holds (ADR 0052, rule 4; kernel specification,
/// "Cross-core signals and TLB maintenance"). The count comes after
/// "KERNEL PANIC". Before it, the report names the kernel's build ID
/// and a backtrace through kernel_main, which `symbolize` turns into
/// source lines (ADR 0061, rule 2; kernel specification K68). After it,
/// a test build lists its recent system calls, which end the report
/// (C71): the kernel makes two before it panics, and [`recent_calls`]
/// checks them. The panic comes from a data abort at EL1
/// (`test.panic=fault`), so the report is the exception path's: the
/// exception's `elr` and `lr`, and a walk from the interrupted frame.
/// The plain `panic!` path's walk is checked in the kernel
/// (`debug::symbols`'s test). Nothing has claimed the screen, as in a
/// production image so far, and the picture must show the report below
/// the title (ADR 0042, rule 7), all of it, on the smallest screen.
fn forced_panic() -> Vec<String> {
    let mut failed = Vec::new();
    let build_id = &test_build_id();
    let on_screen = build_dir().join("screen-panic.ppm");
    let opts = qemu::Options {
        flavor: Flavor::Test,
        config: "a72-v2".into(),
        args: "test.panic=fault".into(),
        resolution: Some(SMALLEST_SCREEN.into()),
        // The report's last line, after the drawing.
        expect: Some("panic: on the screen".into()),
        require: vec![
            "end of the recent system calls".into(),
            "stopped 3 of 3 other cores".into(),
            format!("kernel build {build_id}"),
            "  elr +0x".into(),
            "  lr  +0x".into(),
            " kernel_main+0x".into(),
            format!("console: framebuffer {SMALLEST_SCREEN}, "),
        ],
        screenshot: Some(build_dir().join("screen-panic.png")),
        picture: Some(qemu::Picture {
            path: on_screen.clone(),
            device: None,
            check: last_words_below_the_title,
        }),
        ..qemu::Options::default()
    };
    let (status, seen) = qemu::run_capturing(&opts);
    if status != 0 {
        failed.push("forced panic".into());
    } else if let Err(e) = symbolized_panic(&seen) {
        eprintln!("xtask: {e}");
        failed.push("symbolize on the forced panic".into());
    } else if let Err(e) = recent_calls(&seen) {
        eprintln!("xtask: {e}");
        failed.push("the forced panic's recent calls".into());
    } else if let Err(e) = notice::on_the_serial_line(&seen) {
        eprintln!("xtask: {e}");
        failed.push("the notice before the forced panic".into());
    } else if let Err(e) = same_report_on_the_screen(&seen, &on_screen) {
        eprintln!("xtask: {e}");
        failed.push("the forced panic's report on the screen".into());
    }
    failed
}

/// An initial image whose root-server entry's digest doesn't match its
/// contents: the stub refuses it before the kernel (K80). A test build
/// waives the whole image's digest, so the entry's own check is the
/// one that refuses.
fn corrupt_root_case() -> Vec<String> {
    let mut failed = Vec::new();
    let opts = qemu::Options {
        flavor: Flavor::Test,
        config: "a72-v2".into(),
        images: Some(build_dir().join(CORRUPT_ROOT_IMAGES)),
        expect: Some("root-server's digest doesn't match".into()),
        reject: vec!["first light".into()],
        ..qemu::Options::default()
    };
    if qemu::run(&opts) != 0 {
        failed.push("corrupt root server".into());
    }
    failed
}

/// The background of a panic report: `kernel/src/console.rs`'s `PANIC_BG`.
const PANIC_BACKGROUND: [u8; 3] = [0x7a, 0x1c, 0x1c];
/// The title bar's color: `kernel/src/console.rs`'s `ACCENT`.
const TITLE_BACKGROUND: [u8; 3] = [0x3b, 0x6e, 0xa8];
/// The console's background: `kernel/src/console.rs`'s `BACKGROUND`.
const CONSOLE_BACKGROUND: [u8; 3] = [0x14, 0x18, 0x1f];
/// What the test kernel fills a screen with that something else has taken
/// over: `kernel/src/framebuffer.rs`'s `TEST_COLOR`.
const TEST_COLOR: [u8; 3] = [0x20, 0xd0, 0x60];

/// The kernel's title is at the top of the screen, which nobody else draws.
fn title_is_there(p: &ppm::Ppm) -> Result<(), String> {
    match p.row(0).iter().find(|c| **c != TITLE_BACKGROUND) {
        Some(c) => Err(format!(
            "the first row of pixels has {c:02x?}, not only the title's background"
        )),
        None => Ok(()),
    }
}

/// [`kernels_console`], with the version's name in the title and the whole
/// notice below it (ADR 0023, rule 5).
fn console_with_the_notice(p: &ppm::Ppm) -> Result<(), String> {
    kernels_console(p)?;
    notice::on_the_screen(p, &screen_text::Reader::built()?)
}

/// The smallest screen that QEMU's firmware sets up, in pixels.
const SMALLEST_SCREEN: &str = "640x480";
/// The columns of a console on it with the largest letters, 14 pixels wide.
const NARROW: usize = 45;

/// The picture in the file `path` has the whole report that `seen` has.
fn same_report_on_the_screen(seen: &str, path: &Path) -> Result<(), String> {
    let file = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let p = ppm::Ppm::parse(&file).map_err(|e| format!("{}: {e}", path.display()))?;
    notice::whole_report(seen, &p, &screen_text::Reader::built()?)
}

/// [`report_below_the_title`] with its last sentence, and nothing of the
/// notice. What comes before that sentence is
/// [`same_report_on_the_screen`]'s.
fn last_words_below_the_title(p: &ppm::Ppm) -> Result<(), String> {
    report_below_the_title(p)?;
    notice::gave_way_to_the_report(p, &screen_text::Reader::built()?)
}

/// The kernel's console is on the screen: its title, and below it a log on the
/// console's background. Whether the kernel still draws it, no picture shows.
fn kernels_console(p: &ppm::Ppm) -> Result<(), String> {
    title_is_there(p)?;
    if (0..p.height).any(|y| p.row(y).contains(&CONSOLE_BACKGROUND)) {
        return Ok(());
    }
    Err("no pixel has the console's background".into())
}

/// A panic on the kernel's own console leaves the title, and puts its report
/// on all that is below: nothing of the log's text is left there.
fn report_below_the_title(p: &ppm::Ppm) -> Result<(), String> {
    title_is_there(p)?;
    let of_report = |y: &usize| p.row(*y).iter().all(|c| *c == PANIC_BACKGROUND);
    let top = (0..p.height)
        .find(of_report)
        .ok_or("no row of pixels is the report's background")?;
    if !of_report(&(p.height - 1)) {
        return Err("the last row of pixels isn't the report's background".into());
    }
    let mut below = (top..p.height).flat_map(|y| p.row(y));
    if below.clone().any(|c| *c == CONSOLE_BACKGROUND) {
        return Err(format!(
            "the log's text is still there, below row {top}, where the report starts"
        ));
    }
    if below.all(|c| *c == PANIC_BACKGROUND) {
        return Err("nothing is written below the title".into());
    }
    Ok(())
}

/// A panic after a claim takes the whole screen: its first and last rows of
/// pixels are the report's background, and none of what was there is left.
fn whole_screen_report(p: &ppm::Ppm) -> Result<(), String> {
    for (which, y) in [("first", 0), ("last", p.height - 1)] {
        if let Some(c) = p.row(y).iter().find(|c| **c != PANIC_BACKGROUND) {
            return Err(format!(
                "the {which} row of pixels has {c:02x?}, not only the report's background"
            ));
        }
    }
    if let Some(at) = p.find(|c| c == TEST_COLOR) {
        return Err(format!("{at}: what was on the screen is still there"));
    }
    // And it is a report, not only a background.
    p.find(|c| c != PANIC_BACKGROUND)
        .map(|_| ())
        .ok_or_else(|| "nothing is written on the screen".into())
}

/// A panic after a retire draws nothing.
fn untouched_screen(p: &ppm::Ppm) -> Result<(), String> {
    match p.find(|c| c != TEST_COLOR) {
        None => Ok(()),
        Some(at) => Err(format!("{at}: something drew on a retired screen")),
    }
}

/// A forced panic after something else has taken the screen over (C24; ADR
/// 0042, rule 6): after a claim the report is on the whole screen, and after
/// a retire on none of it. The UART has all of it in both.
fn panic_on(state: &str, line: &str, check: fn(&ppm::Ppm) -> Result<(), String>) -> Vec<String> {
    let file = |ext: &str| build_dir().join(format!("screen-panic-{state}.{ext}"));
    let opts = qemu::Options {
        flavor: Flavor::Test,
        config: "a72-v2".into(),
        args: format!("test.panic={state}"),
        // The report's last line.
        expect: Some(line.into()),
        require: vec![
            "KERNEL PANIC: forced by test.panic".into(),
            format!("kernel build {}", test_build_id()),
            " kernel_main+0x".into(),
            "stopped 3 of 3 other cores".into(),
            "end of the recent system calls".into(),
        ],
        screenshot: Some(file("png")),
        picture: Some(qemu::Picture {
            path: file("ppm"),
            device: None,
            check,
        }),
        ..qemu::Options::default()
    };
    match qemu::run(&opts) {
        0 => Vec::new(),
        _ => vec![format!("forced panic on a {state} screen")],
    }
}

/// `cargo xtask test --no-iommu`: the in-QEMU tests on a machine without an
/// SMMUv3, on the two per-change configurations (ADR 0075, rule 4). The SMMU's
/// own tests skip themselves there, and the test root program's device uses
/// bus addresses. The nightly matrix runs one such configuration.
fn no_iommu() {
    build(Flavor::Test);
    let last = side_by_side::all_of(&other_boots(&NO_IOMMU), "all tests with no IOMMU");
    eprintln!("xtask: {last}");
}

fn without_iommu(config: &str) -> Vec<String> {
    let opts = qemu::Options {
        flavor: Flavor::Test,
        config: config.into(),
        args: format!("test.build-id={}", test_build_id()),
        iommu: false,
        timeout: Some(300),
        ..qemu::Options::default()
    };
    match qemu::run(&opts) {
        0 => Vec::new(),
        _ => vec![format!("in-QEMU tests with no IOMMU on {config}")],
    }
}

/// `cargo xtask test --keep-core`, for developers (ADR 0061, rule 5;
/// kernel specification, "User crash dumps"): builds the test flavor, runs
/// the in-QEMU tests once on `a72-v2` with `test.keep-core`, so the
/// `root_server` test prints the test root program's R18 dump, reassembles
/// it into `build/test/core-1.elf`, and prints its program headers and
/// notes with the toolchain's `llvm-readobj`. Load it in LLDB with
/// `target create --core build/test/core-1.elf`, after the program's ELF.
fn keep_core() {
    build(Flavor::Test);
    let any = accel::Need::Nothing;
    accel::begin("in-QEMU tests, keeping the crash dump", "a72-v2", any);
    let opts = qemu::Options {
        flavor: Flavor::Test,
        config: "a72-v2".into(),
        args: format!("test.build-id={} test.keep-core", test_build_id()),
        timeout: Some(300),
        ..qemu::Options::default()
    };
    let (status, seen) = qemu::run_capturing(&opts);
    if status != 0 {
        fail(format!("the in-QEMU tests failed: status {status}"));
    }
    let core = reassemble_core(&seen).unwrap_or_else(|e| fail(e));
    let path = Flavor::Test.out().join("core-1.elf");
    fs::write(&path, &core).unwrap_or_else(|e| fail(format!("{}: {e}", path.display())));
    eprintln!("xtask: {} octets in {}", core.len(), path.display());
    run_cmd(
        Command::new(llvm_tool("llvm-readobj"))
            .args(["--notes", "-l"])
            .arg(&path),
    );
}

/// The core file in the `core: <offset> <hex>` lines `test.keep-core`
/// prints, up to `core: end <size>` (`kernel/src/root_tests.rs`'s
/// `print_core`). Each line's offset must follow the last.
fn reassemble_core(text: &str) -> Result<Vec<u8>, String> {
    let mut core = Vec::new();
    for line in text.lines() {
        let Some(rest) = line.trim_end().strip_prefix("core: ") else {
            continue;
        };
        if let Some(size) = rest.strip_prefix("end ") {
            let size: usize = size
                .parse()
                .map_err(|_| format!("a bad core end line: {line}"))?;
            if size != core.len() {
                return Err(format!(
                    "the core's end says {size} octets, not {}",
                    core.len()
                ));
            }
            return Ok(core);
        }
        // A data line's offset is exactly 8 hex digits (root_tests.rs's
        // `print_core`); anything else is the kernel saying it has no core,
        // such as `core: none` or `core: bad program headers`.
        let data = rest
            .split_once(' ')
            .filter(|(at, _)| at.len() == 8 && at.bytes().all(|c| c.is_ascii_hexdigit()));
        let Some((at, hex)) = data else {
            return Err(format!("the kernel printed no core: {line}"));
        };
        let at = usize::from_str_radix(at, 16).map_err(|_| format!("a bad core line: {line}"))?;
        if at != core.len() || hex.len() % 2 != 0 {
            return Err(format!("a core line out of order or cut: {line}"));
        }
        for i in (0..hex.len()).step_by(2) {
            let b = u8::from_str_radix(&hex[i..i + 2], 16)
                .map_err(|_| format!("a bad core line: {line}"))?;
            core.push(b);
        }
    }
    Err("the UART showed no core's end".into())
}

/// Checks `symbolize` on the forced panic's report in `uart`: it finds
/// the test kernel by the build ID, with no warning, and names
/// `kernel_main`'s frame in `kernel/src/main.rs`: the exception's `lr`,
/// the call to `forced_fault`. LLVM may merge such a call with others and
/// give it line 0, so the line isn't required.
fn symbolized_panic(uart: &str) -> Result<(), String> {
    // The whole UART log: boot lines before the report hold `+0x` words
    // of their own, such as the root server's entry offset, which
    // `symbolize` names against no kernel, and with no warning.
    if !uart.contains("KERNEL PANIC") {
        return Err("the forced panic printed no report".into());
    }
    let out = symbolize::log(uart, None);
    if let Some(w) = out.warnings.first() {
        return Err(format!("symbolize on the forced panic: {w}"));
    }
    let main_rs = root().join("kernel/src/main.rs").display().to_string();
    let named = out
        .text
        .lines()
        .any(|l| l.trim_start().starts_with("kernel_main at ") && l.contains(&main_rs));
    if !named {
        return Err(format!(
            "symbolize didn't name kernel_main in {main_rs}:\n{}",
            out.text
        ));
    }
    eprintln!("xtask: symbolize names the forced panic's frames");
    Ok(())
}

/// Checks the forced panic's recent system calls in `uart` (C71): the
/// list's last two lines are the two calls the kernel ran before it
/// panicked (`kernel/src/testing/ring.rs`, `before_forced_panic`), the
/// wait that blocked with no status, and the refused read with its
/// registers and its status.
fn recent_calls(uart: &str) -> Result<(), String> {
    const WANT: [&str; 2] = [
        ", 0xc71, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0) hasn't returned",
        " eventcount/read(0xc71000000000000, 0xc711, 0xc712, 0xc713, 0xc714, 0xc715, 0xc716, 0xc717) = 0x4 invalid_capability",
    ];
    let calls: Vec<&str> = uart
        .lines()
        .skip_while(|l| !l.starts_with("recent system calls, oldest first"))
        .skip(1)
        .take_while(|l| !l.starts_with("end of the recent system calls"))
        .collect();
    let shown = calls.len() >= 2
        && calls[calls.len() - 2..]
            .iter()
            .zip(WANT)
            .all(|(l, want)| l.trim_end().ends_with(want));
    if !shown {
        return Err(format!(
            "the forced panic's recent calls don't end with the two it made:\n{}",
            calls.join("\n")
        ));
    }
    eprintln!("xtask: the forced panic shows its last calls");
    Ok(())
}

/// A copy of the test images in `build/test-corrupt-root/`, whose
/// initial image's `root-server` entry has one octet of its recorded
/// digest flipped, so the table still parses and the entry's contents
/// don't match it.
fn corrupt_root_server() {
    let from = Flavor::Test.out();
    let out = build_dir().join(CORRUPT_ROOT_IMAGES);
    fs::create_dir_all(&out).unwrap();
    fs::copy(from.join("aspis.efi"), out.join("aspis.efi")).unwrap();
    let mut img = fs::read(from.join("initfs.img")).unwrap();
    let at = {
        let image = initfs::Image::parse(&img).unwrap_or_else(|e| fail(format!("initfs.img: {e}")));
        let e = image
            .entry(initfs::ROOT_SERVER_NAME)
            .unwrap_or_else(|| fail("the test initfs.img has no root-server entry"));
        e.digest.as_ptr() as usize - img.as_ptr() as usize
    };
    img[at] ^= 0xff;
    let image =
        initfs::Image::parse(&img).unwrap_or_else(|e| fail(format!("the corrupt copy: {e}")));
    let entry = image.entry(initfs::ROOT_SERVER_NAME);
    if entry.is_none_or(|e| e.verify()) {
        fail("the corrupt copy's root-server entry still verifies");
    }
    fs::write(out.join("initfs.img"), &img).unwrap();
}

/// Where the parent puts the images that `test` changes, for the boots of them.
const CORRUPT_ROOT_IMAGES: &str = "test-corrupt-root";
const NO_ROOT_IMAGES: &str = "test-no-root";
const KEY_PAGES: &str = "test-disk-key";

/// The kernel's words for an initial image with no `root-server` entry.
const NO_ROOT_SERVER: &str = "KERNEL PANIC: the initial image has no root-server entry";

/// Boots the test kernel with an initial image that has no `root-server`
/// entry ([`without_root_server`]): the stub finds none, and the kernel
/// panics before it runs a test (ADR 0073, rule 10; C19a). The production
/// kernel panics in the same place. A test kernel's panic ends QEMU with
/// status 101.
fn no_root_server_case() -> Result<(), String> {
    let opts = qemu::Options {
        flavor: Flavor::Test,
        config: "a72-v2".into(),
        images: Some(build_dir().join(NO_ROOT_IMAGES)),
        reject: vec!["root server: ".into()],
        ..qemu::Options::default()
    };
    match qemu::run_capturing(&opts) {
        (101, seen) if seen.contains(NO_ROOT_SERVER) => Ok(()),
        (101, _) => Err(format!("the kernel panicked without \"{NO_ROOT_SERVER}\"")),
        (status, _) => Err(format!("status {status} instead of a panic's 101")),
    }
}

/// A copy of the test images in `build/test-no-root/`, whose initial image
/// holds every entry but `root-server`. A test build's stub waives the
/// whole image's digest.
fn without_root_server() {
    let from = Flavor::Test.out();
    let out = build_dir().join(NO_ROOT_IMAGES);
    fs::create_dir_all(&out).unwrap();
    fs::copy(from.join("aspis.efi"), out.join("aspis.efi")).unwrap();
    let img = fs::read(from.join("initfs.img")).unwrap();
    let img = drop_root_server(&img).unwrap_or_else(|e| fail(format!("initfs.img: {e}")));
    fs::write(out.join("initfs.img"), img).unwrap();
}

/// A copy of the test images in `build/test-disk-key/`, whose initial image
/// also has executables named `storage-server` and `key-service` (C22, C25).
/// Whatever is in them, the boot stub then asks for the disk's passphrase, and
/// gives a page for the disk's key and one for the key of the genesis slot.
/// Nobody runs them: each is the test child.
fn with_key_pages() {
    let from = Flavor::Test.out();
    let out = build_dir().join(KEY_PAGES);
    fs::create_dir_all(&out).unwrap();
    fs::copy(from.join("aspis.efi"), out.join("aspis.efi")).unwrap();
    let img = fs::read(from.join("initfs.img")).unwrap();
    let img = add_servers(&img).unwrap_or_else(|e| fail(format!("initfs.img: {e}")));
    fs::write(out.join("initfs.img"), img).unwrap();
}

/// The initial image `img` with its `test-child` as `storage-server` and
/// `key-service` too.
fn add_servers(img: &[u8]) -> Result<Vec<u8>, String> {
    let image = initfs::Image::parse(img).map_err(|e| e.to_string())?;
    let child = image.entry("test-child").ok_or("it has no test-child")?;
    let mut b = initfs::Builder::new(initfs::DEFAULT_ALIGNMENT);
    for e in image.entries() {
        if e.kind == initfs::Kind::Manifest {
            b.manifest(e.data.to_vec());
        } else {
            b.add(e.name, e.kind, e.data.to_vec())
                .map_err(|e| e.to_string())?;
        }
    }
    for name in [initfs::STORAGE_SERVER_NAME, initfs::KEY_SERVICE_NAME] {
        b.add(name, child.kind, child.data.to_vec())
            .map_err(|e| e.to_string())?;
    }
    b.build().map_err(|e| e.to_string())
}

/// The initial image `img` without its `root-server` entry.
fn drop_root_server(img: &[u8]) -> Result<Vec<u8>, String> {
    let image = initfs::Image::parse(img).map_err(|e| e.to_string())?;
    if image.entry(initfs::ROOT_SERVER_NAME).is_none() {
        return Err("it has no root-server entry to leave out".into());
    }
    let mut b = initfs::Builder::new(initfs::DEFAULT_ALIGNMENT);
    for e in image.entries() {
        if e.kind == initfs::Kind::Manifest {
            b.manifest(e.data.to_vec());
        } else if e.name != initfs::ROOT_SERVER_NAME {
            b.add(e.name, e.kind, e.data.to_vec())
                .map_err(|e| e.to_string())?;
        }
    }
    b.build().map_err(|e| e.to_string())
}

/// The nightly matrix (ADR 0036, rule 4): each CPU with each GIC, at 1, 4
/// and 8 cores and 1 and 3 GiB, running the in-QEMU tests; then one run
/// with the firmware at EL2, which tests the stub's path from EL2 to EL1,
/// and one with no IOMMU, where devices use bus addresses (ADR 0075, rule 4).
/// Then the boot test's nightly runs.
/// Shard 1 is all of that but the boot test's rows of shards 2 and 3, which
/// have those alone.
fn matrix(shard: Option<usize>) {
    build(Flavor::Test);
    let runs = if shard.is_none_or(|i| i == 1) {
        matrix_runs()
    } else {
        Vec::new()
    };
    let all = runs.len();
    let boots = runs.iter().zip(1..).map(|(o, n)| Boot {
        name: format!("{MATRIX}{n}"),
        what: format!("matrix {n}/{all}: {}", matrix_name(o)),
        config: o.config.clone(),
        // What this grid tests is the machine. Only the CPU and the GIC that
        // are most like the Mac's go to its hypervisor.
        need: match (o.config.as_str(), o.virtualization) {
            ("max-v3", false) => accel::Need::Nothing,
            _ => accel::Need::Rather("it is there for its configuration"),
        },
        cores: o.smp,
        memory_mib: side_by_side::mib(&o.memory),
        ships: false,
        alone: None,
        unlike: None,
    });
    let mut boots: Vec<Boot> = boots.collect();
    boots.extend(boot_test::for_matrix(shard));
    let all = format!("all {all} matrix runs and the boot test's");
    eprintln!("xtask: {}", side_by_side::all_of(&boots, &all));
}

/// A run of the matrix, in words.
fn matrix_name(o: &qemu::Options) -> String {
    format!(
        "{}, {} cores, {}{}{}",
        o.config,
        o.smp,
        o.memory,
        if o.virtualization { ", EL2" } else { "" },
        if o.iommu { "" } else { ", no IOMMU" }
    )
}

/// The matrix's runs of the in-QEMU tests.
fn matrix_runs() -> Vec<qemu::Options> {
    let mut runs = Vec::new();
    for config in ["a72-v2", "a72-v3", "max-v2", "max-v3"] {
        for smp in [1, 4, 8] {
            for memory in ["1G", "3G"] {
                runs.push(qemu::Options {
                    flavor: Flavor::Test,
                    config: config.into(),
                    smp,
                    memory: memory.into(),
                    timeout: Some(300),
                    ..qemu::Options::default()
                });
            }
        }
    }
    runs.push(qemu::Options {
        flavor: Flavor::Test,
        config: "max-v3".into(),
        virtualization: true,
        timeout: Some(300),
        ..qemu::Options::default()
    });
    runs.push(qemu::Options {
        flavor: Flavor::Test,
        config: "max-v3".into(),
        iommu: false,
        timeout: Some(300),
        ..qemu::Options::default()
    });
    runs
}

/// aspis-crypto's default families, each a cargo feature (ADR 0069, rule
/// 2). They are its default features, and [`check_crypto_families`] fails
/// lint if the two lists differ.
const CRYPTO_FAMILIES: &[&str] = &[
    "sha3",
    "sha2",
    "aead",
    "x25519",
    "ed25519",
    "ml-kem",
    "ml-dsa",
    "composite",
    "hybrid",
    "argon2",
    "sealed",
];

/// aspis-crypto's opt-in families, which no default includes: `quic`, the
/// only way to reach AES-128-GCM (ADR 0069, rule 2), and `outside`, what
/// public servers use and ASPIS itself doesn't (C34c). Lint checks each
/// alone, as it does the default ones.
const CRYPTO_OPT_IN: &[&str] = &["quic", "outside"];

/// What deals with public servers (C34c): the crate that checks their
/// certificates, the one that asks them for the time, the library of the
/// program that will, with its TLS, and the tool behind `cargo xtask
/// time-servers`. They are checked in commands of their own,
/// because the crates turn on aspis-crypto's `outside`, which would come to
/// every crate built beside them.
const PUBLIC_SERVER_PACKAGES: [&str; 8] = [
    "-p",
    "aspis-public-cert",
    "-p",
    "aspis-nts",
    "-p",
    "aspis-network-time",
    "-p",
    "time-servers",
];

/// The default families that build without `alloc`, as cargo's `--features`
/// takes them: all but `composite`, whose RSA half needs a heap, and
/// `argon2`, whose memory is on one (ADR 0069, rule 2).
fn crypto_families_without_alloc() -> String {
    CRYPTO_FAMILIES
        .iter()
        .copied()
        .filter(|f| !["composite", "argon2"].contains(f))
        .collect::<Vec<_>>()
        .join(",")
}

/// The crates that would bring std or a source of randomness into
/// aspis-crypto (ADR 0069, rule 1). `rand_core`, which holds only traits,
/// is allowed. The tree is taken for `aarch64-unknown-none`, so `libc`,
/// `wasi` and `windows-sys` match only if a crate depends on them
/// unconditionally: on a host, `cpufeatures` takes `libc` legitimately.
const CRYPTO_FORBIDDEN: &[&str] = &[
    "getrandom",
    "rand",
    "rand_chacha",
    "rand_hc",
    "rand_os",
    "libc",
    "wasi",
    "windows-sys",
];

/// Fails if [`CRYPTO_FAMILIES`] isn't aspis-crypto's `default` feature list,
/// in crates/crypto/Cargo.toml, or if a feature other than `default` and
/// `alloc` is in neither it nor [`CRYPTO_OPT_IN`], so no family skips the
/// per-family lint. An opt-in family in `default` fails too.
fn check_crypto_families() {
    let manifest = fs::read_to_string(root().join("crates/crypto/Cargo.toml"))
        .unwrap_or_else(|e| fail(format!("crates/crypto/Cargo.toml: {e}")));
    let features: Vec<&str> = manifest
        .lines()
        .skip_while(|l| l.trim() != "[features]")
        .skip(1)
        .take_while(|l| !l.trim_start().starts_with('['))
        .filter(|l| !l.trim_start().starts_with('#'))
        .filter_map(|l| l.split_once('=').map(|(name, _)| name.trim()))
        .collect();
    for feature in &features {
        let known = ["default", "alloc"].contains(feature)
            || CRYPTO_FAMILIES.contains(feature)
            || CRYPTO_OPT_IN.contains(feature);
        if !known {
            fail(format!(
                "aspis-crypto's feature {feature:?} is in neither xtask's CRYPTO_FAMILIES nor CRYPTO_OPT_IN"
            ));
        }
    }
    for family in CRYPTO_OPT_IN {
        if !features.contains(family) {
            fail(format!(
                "aspis-crypto has no feature {family:?}, which xtask's CRYPTO_OPT_IN names"
            ));
        }
    }
    let default = manifest
        .lines()
        .find_map(|l| l.trim().strip_prefix("default = ["))
        .and_then(|l| l.strip_suffix(']'))
        .unwrap_or_else(|| fail("crates/crypto/Cargo.toml has no one-line default feature list"));
    let listed: Vec<&str> = default
        .split(',')
        .map(|f| f.trim().trim_matches('"'))
        .filter(|f| !f.is_empty())
        .collect();
    if listed != CRYPTO_FAMILIES {
        fail(format!(
            "aspis-crypto's default features {listed:?} differ from xtask's CRYPTO_FAMILIES {CRYPTO_FAMILIES:?}"
        ));
    }
}

/// The manifests allowed to turn on aspis-crypto's `quic` feature, and so
/// reach AES-128 (ADR 0003, rule 4; ADR 0069, rule 2). The fuzz harness,
/// `fuzz/gate`, builds aspis-crypto with it, so the `crypto-` targets
/// open AES-128-GCM and the differential compares AES-128-GCM and the AES
/// masks with libcrux (rule 8); the fuzz workspace is its own build, so
/// the feature reaches no product crate. `crates/quic` is QUIC itself (C29):
/// Initial packets are under AES-128-GCM, with keys that anyone can derive.
/// aspis-rpc uses that crate, so it is built and tested beside it alone.
const CRYPTO_QUIC_USERS: &[&str] = &["crates/quic/Cargo.toml", "fuzz/gate/Cargo.toml"];

/// Fails if a manifest outside [`CRYPTO_QUIC_USERS`] turns on aspis-crypto's
/// `quic` feature. Cargo merges features across a build, so naming `quic`
/// anywhere can bring AES-128 to every crate built beside it.
fn check_crypto_quic_users() {
    for path in manifests_naming("aspis-crypto", "quic") {
        if path != "crates/crypto/Cargo.toml" && !CRYPTO_QUIC_USERS.contains(&path.as_str()) {
            fail(format!(
                "{path} may turn on aspis-crypto's `quic` feature, which reaches AES-128; \
                 only the manifests in xtask's CRYPTO_QUIC_USERS may (ADR 0069, rule 2)"
            ));
        }
    }
}

/// The crates whose `testing` feature has the store's test key, each with
/// the manifests, besides those of tests, that may turn it on. The fuzz
/// workspace is its own build, so the feature reaches no program.
/// aspis-storage's turns on aspis-store's ([`STORE_TESTING_FORWARD`]), so
/// nobody else may turn that one on either.
const STORE_TESTING_USERS: &[(&str, &[&str])] = &[
    ("aspis-store", &["fuzz/gate/Cargo.toml"]),
    ("aspis-storage", &[]),
];

/// The one feature that may turn on aspis-store's `testing`: a manifest, and
/// the line in it. The rest of that manifest is checked as any other.
const STORE_TESTING_FORWARD: (&str, &str) = (
    "crates/storage/Cargo.toml",
    "testing = [\"aspis-store/testing\"]",
);

/// This tool's own manifest names aspis-store, and turns on the `testing`
/// feature of another crate in this line. The rest of it is checked as any
/// other.
const STORE_BESIDE_TESTING: (&str, &str) = (
    "xtask/Cargo.toml",
    "aspis-seal = { workspace = true, features = [\"passphrase\", \"testing\"] }",
);

/// Fails if a manifest that [`STORE_TESTING_USERS`] doesn't name turns on
/// aspis-store's `testing` feature or aspis-storage's, but for its tests.
/// The feature has the test key, and numbers that can be given again, which
/// would open what a disk has. Cargo merges features across a build, so one
/// program that named it would bring both to every program beside it.
fn check_store_testing_users() {
    let manifests = grammars::tracked(&["*Cargo.toml"]);
    for path in manifests
        .iter()
        .filter(|p| Path::new(p).file_name().is_some_and(|n| n == "Cargo.toml"))
    {
        let text =
            fs::read_to_string(root().join(path)).unwrap_or_else(|e| fail(format!("{path}: {e}")));
        if let Some(package) = store_testing_refused(path, &text) {
            fail(format!(
                "{path} may turn on {package}'s `testing` feature outside its tests, \
                 which has a known key and numbers that repeat; only the manifests in \
                 xtask's STORE_TESTING_USERS may"
            ));
        }
    }
}

/// The package of [`STORE_TESTING_USERS`] whose `testing` feature this
/// manifest may turn on, and must not.
fn store_testing_refused(path: &str, manifest: &str) -> Option<&'static str> {
    let allowed = [STORE_TESTING_FORWARD, STORE_BESIDE_TESTING];
    let kept = |line: &&str| !allowed.contains(&(path, line.trim()));
    let manifest: String = manifest
        .lines()
        .filter(kept)
        .flat_map(|l| [l, "\n"])
        .collect();
    let mut packages = STORE_TESTING_USERS.iter();
    let refused = |(package, users): &&(&str, &[&str])| {
        !users.contains(&path) && turns_on(&manifest, package, "testing")
    };
    packages.find(refused).map(|(package, _)| *package)
}

/// The manifests that may turn on aspis-storage's feature `test-start`
/// outside their tests, and only under [`TEST_START_ONLY_IN`].
const TEST_START_USERS: &[&str] = &["programs/storage-server/Cargo.toml"];

/// The table of a manifest whose dependencies only a test build has.
const TEST_START_ONLY_IN: &str = "[target.'cfg(aspis_test_build)'.dependencies]";

/// Fails if a manifest turns on aspis-storage's `test-start`, but for those
/// of [`TEST_START_USERS`] in a test build: every random number, and so the
/// disk's key, follows from the kernel's arguments with it.
fn check_test_start_users() {
    for path in grammars::tracked(&["*Cargo.toml"]) {
        if Path::new(&path)
            .file_name()
            .is_none_or(|n| n != "Cargo.toml")
        {
            continue;
        }
        let text =
            fs::read_to_string(root().join(&path)).unwrap_or_else(|e| fail(format!("{path}: {e}")));
        if test_start_refused(&path, &text) {
            fail(format!(
                "{path} may turn on aspis-storage's `test-start` feature outside its tests, \
                 with which the disk's key is known; only the manifests in xtask's \
                 TEST_START_USERS may, for a test build alone"
            ));
        }
    }
}

/// Whether this manifest may turn on `test-start`, and must not. The crate's
/// own manifest never names the crate. So there the feature's name in quotes
/// is enough, outside its tests: another feature that turns it on, such as
/// `default`.
fn test_start_refused(path: &str, manifest: &str) -> bool {
    let own = path == "crates/storage/Cargo.toml";
    let package = if own { "" } else { "aspis-storage" };
    if !TEST_START_USERS.contains(&path) {
        return turns_on(manifest, package, "test-start");
    }
    turns_on(&but_test_builds(manifest), package, "test-start")
}

/// A manifest without the table of what only a test build has
/// ([`TEST_START_ONLY_IN`]).
fn but_test_builds(manifest: &str) -> String {
    let mut in_a_test = false;
    let others = manifest.lines().filter(|line| {
        if line.trim_start().starts_with('[') {
            in_a_test = line.trim() == TEST_START_ONLY_IN;
        }
        !in_a_test
    });
    others.flat_map(|l| [l, "\n"]).collect()
}

/// Whether a manifest may turn on this feature of this package for
/// something else than tests. It reads the manifest as text and errs on the
/// side of yes, as [`check_crypto_quic_users`] does.
fn turns_on(manifest: &str, package: &str, feature: &str) -> bool {
    let mut for_tests = false;
    let forwards = ["/", "?/"].map(|between| format!("{package}{between}{feature}"));
    let quoted = format!("\"{feature}\"");
    let (mut names_package, mut names_feature) = (false, false);
    for line in manifest.lines() {
        let line = line.split_once('#').map_or(line, |(code, _)| code);
        // TOML takes either quote.
        let line = line.replace('\'', "\"");
        if line.trim_start().starts_with('[') {
            for_tests = line.contains("dev-dependencies");
        }
        if for_tests {
            continue;
        }
        if forwards.iter().any(|f| line.contains(f)) {
            return true;
        }
        names_package |= line.contains(package) && !line.contains("name =");
        names_feature |= line.contains(&quoted);
    }
    names_package && names_feature
}

/// The manifests that name aspis-seal, and have a `testing` feature of other
/// crates beside it, with each line of theirs that names aspis-seal. None of
/// them turns on aspis-seal's.
const SEAL_BESIDE_TESTING: (&[&str], &[&str]) = (
    &[
        "crates/storage/Cargo.toml",
        "crates/unlock/Cargo.toml",
        "crates/rt/Cargo.toml",
    ],
    &[
        "aspis-seal.workspace = true",
        "aspis-seal = { path = \"../seal\", features = [\"crash\"] }",
        "aspis-seal = { workspace = true, features = [\"passphrase\"] }",
    ],
);

/// Whether this manifest is one of [`SEAL_BESIDE_TESTING`]'s, and says of
/// aspis-seal only what that one may.
fn names_seal_harmlessly(path: &str, manifest: &str) -> bool {
    let (beside, lines) = SEAL_BESIDE_TESTING;
    let names = |line: &&str| !line.trim_start().starts_with('#') && line.contains("aspis-seal");
    let mut named = manifest.lines().filter(names);
    beside.contains(&path) && named.all(|line| lines.contains(&line.trim()))
}

/// Whether the manifest `path` may turn on aspis-seal's `testing` feature:
/// its own, the fuzz targets', and this tool's, which opens the disks of the
/// tests. None is in an image.
fn may_test_seal(path: &str) -> bool {
    ["crates/seal/Cargo.toml", "xtask/Cargo.toml"].contains(&path) || path.starts_with("fuzz/")
}

/// The boot stub's manifest, which may turn it on for a test build alone
/// ([`TEST_START_ONLY_IN`]): its disks have the weak cost.
const SEAL_IN_TEST_BUILDS: &str = "boot/stub/Cargo.toml";

/// Whether this manifest turns on aspis-seal's `testing` feature only where
/// [`SEAL_IN_TEST_BUILDS`] may.
fn seals_in_test_builds(path: &str, manifest: &str) -> bool {
    let others = but_test_builds(manifest);
    path == SEAL_IN_TEST_BUILDS && !names_feature(&others, "aspis-seal", "testing")
}

/// The manifests that may turn it on for their own tests alone. In the
/// provider's libraries a login's hash has the disk's weak cost (C38), so that
/// there is one weak cost and not two. In the ceremony's the first
/// administrator logs in at that provider (C35), and so do people in the login
/// pad's tests (C46a).
const SEAL_IN_OWN_TESTS: &[&str] = &[
    "crates/ceremony/Cargo.toml",
    "crates/login/Cargo.toml",
    "crates/provider-sessions/Cargo.toml",
    "crates/provider/Cargo.toml",
];

/// Whether this manifest turns on aspis-seal's `testing` feature only where
/// [`SEAL_IN_OWN_TESTS`] may.
fn seals_in_own_tests(path: &str, manifest: &str) -> bool {
    let others = without_dev_dependencies(manifest);
    SEAL_IN_OWN_TESTS.contains(&path) && !names_feature(&others, "aspis-seal", "testing")
}

/// Fails if a manifest that none of [`may_test_seal`],
/// [`seals_in_test_builds`] and [`seals_in_own_tests`] allows turns on
/// aspis-seal's `testing` feature: its cost for a guess of a passphrase stops
/// nobody.
fn check_seal_testing_users() {
    for path in manifests_naming("aspis-seal", "testing") {
        let text =
            fs::read_to_string(root().join(&path)).unwrap_or_else(|e| fail(format!("{path}: {e}")));
        let may = may_test_seal(&path)
            || seals_in_test_builds(&path, &text)
            || seals_in_own_tests(&path, &text);
        if !may && !names_seal_harmlessly(&path, &text) {
            fail(format!(
                "{path} may turn on aspis-seal's `testing` feature; only crates/seal, fuzz/ and \
                 xtask may, boot/stub for a test build alone, and crates/ceremony, crates/login, \
                 crates/provider and crates/provider-sessions for their own tests"
            ));
        }
    }
}

/// The repository's manifests that may turn on `package`'s feature
/// `feature`, as [`names_feature`] finds them.
fn manifests_naming(package: &str, feature: &str) -> BTreeSet<String> {
    let mut manifests = grammars::tracked(&["*Cargo.toml"]);
    manifests.retain(|path| {
        Path::new(path)
            .file_name()
            .is_some_and(|n| n == "Cargo.toml")
            && names_feature(
                &fs::read_to_string(root().join(path))
                    .unwrap_or_else(|e| fail(format!("{path}: {e}"))),
                package,
                feature,
            )
    });
    manifests
}

/// Whether the manifest `text` may turn on `package`'s feature `feature`.
///
/// It reads the manifest as text, so it errs on the side of saying so: it
/// does if the manifest forwards `<package>/<feature>` (or
/// `<package>?/<feature>`), or if it names the package at all and has the
/// feature's name as a string outside a comment. A manifest that is found
/// only because another crate has a feature of that name goes on the
/// allowed list.
fn names_feature(text: &str, package: &str, feature: &str) -> bool {
    let holds = |what: &str| {
        text.lines()
            .map(|l| l.split_once('#').map_or(l, |(code, _)| code))
            .any(|l| l.contains(what))
    };
    holds(&format!("{package}/{feature}"))
        || holds(&format!("{package}?/{feature}"))
        || (holds(package) && holds(&format!("\"{feature}\"")))
}

/// The manifests allowed to turn on aspis-crypto's `outside` feature: AES-SIV,
/// RSA signatures alone and X25519 alone, which servers outside a realm use.
/// Each is weaker than ADR 0003 asks for, and only the time from public
/// servers may rest on them (C34c). `crates/public-cert` checks those
/// servers' certificates, `crates/nts` the tags of their answers, and
/// `crates/network-time` speaks TLS with them. The fuzz harness builds
/// aspis-crypto with it, so the `crypto-` targets reach it, and `nts-peer` is
/// such a server; the fuzz workspace is its own build.
const CRYPTO_OUTSIDE_USERS: &[&str] = &[
    "crates/public-cert/Cargo.toml",
    "crates/nts/Cargo.toml",
    "crates/network-time/Cargo.toml",
    "fuzz/gate/Cargo.toml",
    "fuzz/nts-peer/Cargo.toml",
];

/// Whether the manifest `path` may turn on aspis-crypto's `outside` feature:
/// its own, which has it, and those of [`CRYPTO_OUTSIDE_USERS`].
fn may_use_outside(path: &str) -> bool {
    path == "crates/crypto/Cargo.toml" || CRYPTO_OUTSIDE_USERS.contains(&path)
}

/// Fails if a manifest that [`may_use_outside`] doesn't allow turns on
/// aspis-crypto's `outside` feature. Cargo merges features across a build,
/// so naming it anywhere can bring it to every crate built beside it.
fn check_crypto_outside_users() {
    for path in manifests_naming("aspis-crypto", "outside") {
        if !may_use_outside(&path) {
            fail(format!(
                "{path} may turn on aspis-crypto's `outside` feature, which is weaker than ADR \
                 0003 asks for; only the manifests in xtask's CRYPTO_OUTSIDE_USERS may"
            ));
        }
    }
    let users = outside_dependents();
    if let Some(user) = users.iter().find(|user| !may_depend_on_outside(user)) {
        fail(format!(
            "{user} depends on {}, and so turns on aspis-crypto's `outside` feature, which is \
             weaker than ADR 0003 asks for; only the packages in xtask's OUTSIDE_DEPENDENTS may",
            OUTSIDE_LIBRARIES.join(" or "),
        ));
    }
    eprintln!(
        "xtask: {} turn on aspis-crypto's `outside`, and no other package does",
        users.join(", ")
    );
}

/// The libraries that turn on aspis-crypto's `outside`. Whatever depends on
/// one of them turns it on too, without naming it.
const OUTSIDE_LIBRARIES: [&str; 3] = ["aspis-public-cert", "aspis-nts", "aspis-network-time"];

/// The packages that may do so: the three themselves, the program
/// `network-time`, which is built by a command of its own
/// (`programs::apart`), and the tool behind `cargo xtask time-servers`. The
/// fuzz workspace is a build of its own, and isn't looked at.
const OUTSIDE_DEPENDENTS: [&str; 5] = [
    "aspis-public-cert",
    "aspis-nts",
    "aspis-network-time",
    "aspis-network-time-program",
    "time-servers",
];

fn may_depend_on_outside(package: &str) -> bool {
    OUTSIDE_DEPENDENTS.contains(&package)
}

/// The workspace's packages that depend on one of [`OUTSIDE_LIBRARIES`], by
/// way of others too, in any kind of dependency and with every feature on.
/// It asks cargo, so a new way to write a manifest changes nothing.
fn outside_dependents() -> Vec<String> {
    let mut args = vec!["--workspace", "--all-features", "--target", "all"];
    args.extend(["-e", "normal,build,dev"]);
    for library in OUTSIDE_LIBRARIES {
        args.extend(["-i", library]);
    }
    cargo_tree(&args)
}

/// Whether the manifest `path` may turn on aspis-public-cert's `test-chains`
/// feature: its own, for its tests, and the fuzz workspace's.
fn may_test_public_cert(path: &str) -> bool {
    path == "crates/public-cert/Cargo.toml" || path.starts_with("fuzz/")
}

/// Fails if a manifest that [`may_test_public_cert`] doesn't allow turns on
/// aspis-public-cert's `test-chains` feature: it has a verifier that takes
/// any signature check.
fn check_public_cert_testing_users() {
    for path in manifests_naming("aspis-public-cert", "test-chains") {
        if !may_test_public_cert(&path) {
            fail(format!(
                "{path} may turn on aspis-public-cert's `test-chains` feature; only \
                 crates/public-cert and fuzz/ may"
            ));
        }
    }
}

/// Whether the manifest `path` may turn on aspis-x509's `testing` feature:
/// its own, for its tests, and the fuzz workspace's, which reach no
/// product crate.
fn may_test_x509(path: &str) -> bool {
    path == "crates/x509/Cargo.toml" || path.starts_with("fuzz/")
}

/// Whether the manifest `path` may turn on aspis-token's `testing` feature:
/// its own, for its tests, and the fuzz workspace's.
fn may_test_token(path: &str) -> bool {
    path == "crates/token/Cargo.toml" || path.starts_with("fuzz/")
}

/// Manifests that name aspis-token and have the feature `testing` of other
/// crates: aspis-provider's and aspis-provider-sessions' tests take
/// aspis-seal's (C38), as aspis-login's do (C46a), and aspis-enforce's and aspis-pdp-check's take
/// aspis-session's (C39a), as aspis-rt's do for the shell (C87). Each must
/// leave aspis-token without features ([`without_features`]).
const TOKEN_BESIDE_TESTING: &[&str] = &[
    "crates/ceremony/Cargo.toml",
    "crates/enforce/Cargo.toml",
    "crates/login/Cargo.toml",
    "crates/provider-sessions/Cargo.toml",
    "crates/provider/Cargo.toml",
    "crates/rt/Cargo.toml",
    "std-programs/pdp-check/Cargo.toml",
];

/// Whether this manifest is one of [`TOKEN_BESIDE_TESTING`]'s, and turns on
/// nothing of aspis-token.
fn names_token_harmlessly(path: &str, manifest: &str) -> bool {
    TOKEN_BESIDE_TESTING.contains(&path) && without_features(manifest, "aspis-token")
}

/// Fails if a manifest that [`may_test_token`] doesn't allow turns on
/// aspis-token's `testing` feature: it has a checker that takes a stand-in
/// for signatures (ADR 0099, rule 1).
fn check_token_testing_users() {
    for path in manifests_naming("aspis-token", "testing") {
        let text =
            fs::read_to_string(root().join(&path)).unwrap_or_else(|e| fail(format!("{path}: {e}")));
        if !may_test_token(&path) && !names_token_harmlessly(&path, &text) {
            fail(format!(
                "{path} may turn on aspis-token's `testing` feature; only crates/token and fuzz/ \
                 may"
            ));
        }
    }
}

/// Manifests that name aspis-x509 and have the feature `testing` of other
/// crates: aspis-rpc's tests take aspis-call's and aspis-session's, and the
/// peer of the boot test runs on aspis-session's (C29); aspis-key-sessions'
/// (C25), aspis-authz-sessions' (C30a), aspis-pdp-check's and
/// aspis-tree-replica's (C32) take aspis-session's, aspis-token has one of its
/// own (C37a), aspis-provider's and aspis-provider-sessions' tests and
/// aspis-ceremony's take aspis-seal's (C38, C35), aspis-login's take three
/// (C46a), aspis-log-service's take aspis-store's (C74a), aspis-enforce's take
/// aspis-call's (C39a), aspis-rt's aspis-session's, for the shell (C87), and
/// xtask has aspis-seal's and aspis-net's, and aspis-x509 for its own tests
/// (C35). Each must leave
/// aspis-x509 without features ([`without_features`]), but for the number for
/// examples, which has a list of its own ([`X509_EXAMPLE_USERS`]).
const X509_BESIDE_TESTING: &[&str] = &[
    "crates/authz-sessions/Cargo.toml",
    "crates/ceremony/Cargo.toml",
    "crates/enforce/Cargo.toml",
    "crates/key-sessions/Cargo.toml",
    "crates/log-service/Cargo.toml",
    "crates/login/Cargo.toml",
    "crates/provider-sessions/Cargo.toml",
    "crates/provider/Cargo.toml",
    "crates/rpc/Cargo.toml",
    "crates/rt/Cargo.toml",
    "crates/token/Cargo.toml",
    "crates/tree-replica/Cargo.toml",
    "std-programs/pdp-check/Cargo.toml",
    "tools/rpc-peer/Cargo.toml",
    "xtask/Cargo.toml",
];

/// The one feature of aspis-x509 that [`without_features`] lets pass.
const ONLY_EXAMPLE: &str = "features = [\"example-number\"]";

/// Whether the manifest `text` names `package` only as `package = ...`, each
/// on one line and without a word about features, but for exactly
/// [`ONLY_EXAMPLE`]. As [`names_feature`] does, it errs on the side of
/// saying no.
fn without_features(text: &str, package: &str) -> bool {
    text.lines()
        .map(|l| l.split_once('#').map_or(l, |(code, _)| code))
        .filter(|l| l.contains(package))
        .map(|l| l.replacen(ONLY_EXAMPLE, "", 1))
        // An optional dependency in a feature's list, which names no feature
        // of the package's.
        .filter(|l| l.trim().trim_end_matches(',') != format!("\"dep:{package}\""))
        .all(|l| {
            let value = l.strip_prefix(package).map(str::trim_start);
            let value = value.and_then(|v| v.strip_prefix('=')).map(str::trim);
            value.is_some_and(|v| v.starts_with('{') && v.ends_with('}') && !v.contains("features"))
        })
}

/// Fails if a manifest that [`may_test_x509`] doesn't allow turns on
/// aspis-x509's `testing` feature: it has the enterprise number for
/// documentation, and a path validator that takes any signature check (ADR
/// 0083, rule 9).
fn check_x509_testing_users() {
    for path in manifests_naming("aspis-x509", "testing") {
        let beside = X509_BESIDE_TESTING.contains(&path.as_str())
            && fs::read_to_string(root().join(&path))
                .is_ok_and(|text| without_features(&text, "aspis-x509"));
        if !may_test_x509(&path) && !beside {
            fail(format!(
                "{path} may turn on aspis-x509's `testing` feature; only crates/x509 and fuzz/ may"
            ));
        }
    }
}

/// The manifests that may turn on aspis-x509's `example-number` feature,
/// besides the fuzz workspace's: its own, and those of the tests and test
/// builds that make or check a realm's certificates (C35's, C30a's
/// and C29's; ADR 0083, rule 9). Not all of them are there yet.
///
/// Cargo gives a feature to every program of one build. This one holds the
/// number alone, so a program that gets it that way gets nothing that could
/// weaken it. `check-production` refuses an image that holds the number.
const X509_EXAMPLE_USERS: &[&str] = &[
    "crates/x509/Cargo.toml",
    "crates/ceremony/Cargo.toml",
    "crates/authz/Cargo.toml",
    "crates/authz-sessions/Cargo.toml",
    "crates/tree-replica/Cargo.toml",
    "crates/policy/Cargo.toml",
    "crates/registry/Cargo.toml",
    "crates/node-identity/Cargo.toml",
    "crates/provider-sessions/Cargo.toml",
    "crates/login/Cargo.toml",
    "crates/log-service/Cargo.toml",
    "crates/rpc/Cargo.toml",
    "programs/ceremony/Cargo.toml",
    "programs/authz-server/Cargo.toml",
    "programs/provider/Cargo.toml",
    "programs/test-entry/Cargo.toml",
    "programs/test-tree/Cargo.toml",
    "std-programs/pdp/Cargo.toml",
    "std-programs/pdp-check/Cargo.toml",
    "std-programs/policy-service/Cargo.toml",
    "programs/network-server/Cargo.toml",
    "tools/authz-replay/Cargo.toml",
    "tools/rpc-peer/Cargo.toml",
    "xtask/Cargo.toml",
];

/// The libraries of [`X509_EXAMPLE_USERS`] that programs link, and a crate of
/// tests, which may turn the feature on for their own tests alone.
const X509_EXAMPLE_TESTS: &[&str] = &[
    "crates/ceremony/Cargo.toml",
    "crates/authz/Cargo.toml",
    "crates/authz-sessions/Cargo.toml",
    "crates/tree-replica/Cargo.toml",
    "crates/policy/Cargo.toml",
    "crates/registry/Cargo.toml",
    "crates/node-identity/Cargo.toml",
    "crates/provider-sessions/Cargo.toml",
    "crates/login/Cargo.toml",
    "crates/log-service/Cargo.toml",
    "crates/rpc/Cargo.toml",
    "std-programs/pdp-check/Cargo.toml",
    "std-programs/policy-service/Cargo.toml",
    "tools/authz-replay/Cargo.toml",
];

/// Whether the manifest `path` with this `text` may turn on aspis-x509's
/// `example-number` feature, as it does.
fn may_use_example_number(path: &str, text: &str) -> bool {
    if path.starts_with("fuzz/") {
        return true;
    }
    X509_EXAMPLE_USERS.contains(&path)
        && (!X509_EXAMPLE_TESTS.contains(&path)
            || !names_feature(
                &without_dev_dependencies(text),
                "aspis-x509",
                "example-number",
            ))
}

/// The manifest `text` without its tables of dev-dependencies.
fn without_dev_dependencies(text: &str) -> String {
    let mut dev = false;
    text.lines()
        .filter(|line| {
            if line.trim_start().starts_with('[') {
                dev = line.contains("dev-dependencies");
            }
            !dev
        })
        .flat_map(|line| [line, "\n"])
        .collect()
}

/// Fails if a manifest that [`may_use_example_number`] doesn't allow turns
/// on aspis-x509's `example-number` feature.
fn check_x509_example_users() {
    for path in manifests_naming("aspis-x509", "example-number") {
        let text =
            fs::read_to_string(root().join(&path)).unwrap_or_else(|e| fail(format!("{path}: {e}")));
        if !may_use_example_number(&path, &text) {
            fail(format!(
                "{path} may turn on aspis-x509's `example-number` feature; only fuzz/ and the \
                 manifests in xtask's X509_EXAMPLE_USERS may, and a library there for its tests \
                 alone (ADR 0083, rule 9)"
            ));
        }
    }
}

/// Fails if aspis-crypto's tree, with every feature, for the target
/// without std, holds a crate of [`CRYPTO_FORBIDDEN`] (ADR 0069, rule 1).
fn crypto_dependencies() {
    let count = no_std_tree(
        "aspis-crypto",
        &["--all-features"],
        CRYPTO_FORBIDDEN,
        "ADR 0069, rule 1",
    );
    eprintln!("xtask: aspis-crypto's {count} crates bring in no std or randomness");
}

/// The crates that aspis-x509 must not bring in besides
/// [`CRYPTO_FORBIDDEN`] (ADR 0083, rules 2 and 12): `sha1`, which
/// x509-cert's `builder` feature takes; `cms`, whose format ASPIS writes
/// and reads itself; and `certval`, the oracle, which is the fuzz
/// workspace's alone.
const X509_FORBIDDEN: &[&str] = &["sha1", "cms", "certval"];

/// Fails if aspis-x509's tree, as a program links it, holds a crate of
/// [`CRYPTO_FORBIDDEN`] or [`X509_FORBIDDEN`].
fn x509_dependencies() {
    let forbidden = [CRYPTO_FORBIDDEN, X509_FORBIDDEN].concat();
    let count = no_std_tree("aspis-x509", &[], &forbidden, "ADR 0083, rule 2");
    eprintln!("xtask: aspis-x509's {count} crates bring in no std, randomness or other X.509 code");
}

/// The crates that aspis-quic must not bring in (ADR 0008, rule 4; ADR
/// 0069, rules 1 and 2): other cryptography, and the system's randomness.
/// `rand` isn't here, unlike in [`CRYPTO_FORBIDDEN`]: quinn-proto draws
/// packet number gaps from it, seeded by its caller.
const QUIC_FORBIDDEN: &[&str] = &[
    "getrandom",
    "ring",
    "untrusted",
    "aws-lc-rs",
    "aws-lc-sys",
    "rustls-webpki",
];

/// Fails if aspis-quic's tree, for the target without std, holds a crate of
/// [`QUIC_FORBIDDEN`], or if the lock file names one of those that are other
/// cryptography, which nothing in the product may bring in.
fn quic_dependencies() {
    let count = no_std_tree("aspis-quic", &[], QUIC_FORBIDDEN, "ADR 0069, rules 1 and 2");
    let lock = fs::read_to_string(root().join("Cargo.lock"))
        .unwrap_or_else(|e| fail(format!("Cargo.lock: {e}")));
    for name in QUIC_FORBIDDEN.iter().filter(|name| **name != "getrandom") {
        if lock.contains(&format!("name = \"{name}\"\n")) {
            fail(format!("Cargo.lock names {name} (ADR 0069, rule 2)"));
        }
    }
    eprintln!("xtask: aspis-quic's {count} crates bring in no other cryptography or randomness");
}

/// Fails if the tree of aspis-public-cert, aspis-nts or aspis-network-time,
/// as a program links it, holds a crate of [`CRYPTO_FORBIDDEN`],
/// [`X509_FORBIDDEN`] or [`QUIC_FORBIDDEN`]: every signature, tag and hash is
/// aspis-crypto's (ADR 0069, rule 2).
fn public_server_dependencies() {
    let forbidden = [CRYPTO_FORBIDDEN, X509_FORBIDDEN, QUIC_FORBIDDEN].concat();
    for package in OUTSIDE_LIBRARIES {
        let count = no_std_tree(package, &[], &forbidden, "ADR 0069, rule 2");
        eprintln!(
            "xtask: {package}'s {count} crates bring in no std, randomness or other cryptography"
        );
    }
}

/// The number of crates `package` depends on, built with the arguments
/// `features` for the target without std. Fails if one of them is
/// `forbidden`, which `rule` says.
fn no_std_tree(package: &str, features: &[&str], forbidden: &[&str], rule: &str) -> usize {
    let mut args = vec!["-p", package, "--target", "aarch64-unknown-none"];
    args.extend(["-e", "normal"]);
    args.extend(features);
    let mut crates = cargo_tree(&args);
    crates.retain(|name| name != package);
    let found: Vec<&str> = crates
        .iter()
        .map(String::as_str)
        .filter(|name| forbidden.contains(name))
        .collect();
    if !found.is_empty() {
        fail(format!(
            "{package} depends on {} ({rule})",
            found.join(", ")
        ));
    }
    crates.len()
}

/// Fails if anything a production image is built from depends on
/// aspis-kfuzz, the kernel fuzzer's programs, which are for test builds
/// only (ADR 0036, rule 8). The Raspberry Pi 4's image has all of production's
/// programs, and its own.
///
/// It doesn't look for aspis-public-cert or aspis-nts, which `network-time`
/// links (C34c).
fn production_dependencies() {
    let mut args = vec!["-e", "normal,build", "--target", "all"];
    let programs = programs::raspberry_pi_4();
    for p in ["aspis-stub", "aspis-kernel", "aspis-kernel-interface"]
        .into_iter()
        .chain(programs.iter().map(|p| p.package))
    {
        args.extend(["-p", p]);
    }
    // The Raspberry Pi 4's loader, which is a library without this.
    args.extend(["-p", "aspis-rpi4", "--features", "aspis-rpi4/loader"]);
    let crates = cargo_tree(&args);
    if crates.iter().any(|name| name == "aspis-kfuzz") {
        fail("a production image depends on aspis-kfuzz, which is for test builds only");
    }
    eprintln!(
        "xtask: none of the production images' {} crates is the kernel fuzzer's",
        crates.len()
    );
}

/// The names of the crates in `cargo tree`'s answer, sorted.
fn cargo_tree(args: &[&str]) -> Vec<String> {
    let out = Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .current_dir(root())
        .args(["tree", "--locked", "--prefix", "none"])
        .args(args)
        .output()
        .unwrap_or_else(|e| fail(format!("cargo tree: {e}")));
    if !out.status.success() {
        fail(format!(
            "cargo tree failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let mut crates: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .map(str::to_owned)
        .collect();
    crates.sort_unstable();
    crates.dedup();
    crates
}

/// rustfmt and clippy over every crate, each for the target it builds for.
fn lint() {
    log_lint::check();
    let cargo = || {
        let mut c = Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
        c.current_dir(root());
        c
    };
    run_cmd(cargo().args(["fmt", "--all", "--check"]));
    run_cmd(cargo().args(["clippy", "--locked", "--all-targets"]).args([
        "-p",
        "aspis-rpi4",
        "-p",
        "bootinfo",
        "-p",
        "kargs",
        "-p",
        "kmem",
        "-p",
        "kcap",
        "-p",
        "kirq",
        "-p",
        "aspis-ksmmu",
        "-p",
        "ksched",
        "-p",
        "kipc",
        "-p",
        "kvm",
        "-p",
        "kjob",
        "-p",
        "kmsg",
        "-p",
        "kabi",
        "-p",
        "aspis-kil-format",
        "-p",
        "kinterface",
        "-p",
        "klog",
        "-p",
        "aspis-version",
        "-p",
        "aspis-ksyms",
        "-p",
        "aspis-panic-record",
        "-p",
        "aspis-kdebug",
        "-p",
        "aspis-core-dump",
        "-p",
        "aspis-kfuzz",
        "-p",
        "aspis-rt",
        "-p",
        "aspis-elf",
        "-p",
        "aspis-startup-block",
        "-p",
        "aspis-spawn",
        "-p",
        "aspis-boot",
        "-p",
        "aspis-devices",
        "-p",
        "aspis-driver",
        "-p",
        "aspis-sdcard",
        "-p",
        "aspis-pci",
        "-p",
        "aspis-virtio",
        "-p",
        "aspis-virtio-gpu",
        "-p",
        "aspis-memory",
        "-p",
        "aspis-pager",
        "-p",
        "aspis-entropy",
        "-p",
        "aspis-random",
        "-p",
        "aspis-display",
        "-p",
        "aspis-raster",
        "-p",
        "aspis-font-info",
        "-p",
        "aspis-fonts",
        "-p",
        "aspis-svg",
        "-p",
        "aspis-text",
        "-p",
        "aspis-display-svg",
        "-p",
        "aspis-dm",
        "-p",
        "aspis-login",
        "-p",
        "aspis-input",
        "-p",
        "aspis-pad",
        "-p",
        "aspis-words",
        "-p",
        "aspis-commands",
        "-p",
        "aspis-shell",
        "-p",
        "aspis-process-manager",
        "-p",
        "initfs",
        "-p",
        "glyph-atlas",
        "-p",
        "atlas",
        "-p",
        "logo",
        "-p",
        "abnf",
        "-p",
        "idl-rt",
        "-p",
        "aspis-call",
        "-p",
        "aspis-session",
        "-p",
        "aspis-manager",
        "-p",
        "aspis-names",
        "-p",
        "idl",
        "-p",
        "idlc",
        "-p",
        "aspis-interfaces",
        "-p",
        "idl-fixtures",
        "-p",
        "aspis-crypto",
        "-p",
        "aspis-object-id",
        "-p",
        "aspis-store",
        "-p",
        "aspis-storage",
        "-p",
        "aspis-seal",
        "-p",
        "aspis-unlock",
        "-p",
        "aspis-gpt",
        "-p",
        "aspis-power-loss",
        "-p",
        "aspis-x509",
        "-p",
        "aspis-tree",
        "-p",
        "aspis-authzen",
        "-p",
        "aspis-token",
        "-p",
        "aspis-enforce",
        "-p",
        "aspis-checked-names",
        "-p",
        "aspis-node-manager",
        "-p",
        "aspis-time",
        "-p",
        "aspis-keys",
        "-p",
        "aspis-key-sessions",
        "-p",
        "aspis-ceremony",
        "-p",
        "aspis-registry",
        "-p",
        "aspis-provider",
        "-p",
        "aspis-provider-sessions",
        "-p",
        "aspis-node-identity",
        "-p",
        "aspis-authz",
        "-p",
        "aspis-authz-sessions",
        "-p",
        "authz-replay",
        "-p",
        "first-login",
        "-p",
        "aspis-tree-replica",
        "-p",
        "aspis-policy",
        "-p",
        "aspis-crash-copy",
        "-p",
        "crash-copies",
        "-p",
        "aspis-net",
        "-p",
        "aspis-ip-server",
        "-p",
        "aspis-log",
        "-p",
        "aspis-log-service",
        "-p",
        "aspis-network-server",
        "-p",
        "aspis-test-tree",
        "-p",
        "xtask",
        "--",
        "-D",
        "warnings",
    ]));
    // aspis-rt with its allocator, on the host and as a program links it
    // (C25).
    run_cmd(
        cargo()
            .args(["clippy", "--locked", "--all-targets", "-p", "aspis-rt"])
            .args(["--features", "heap", "--", "-D", "warnings"]),
    );
    run_cmd(
        cargo()
            .args(["clippy", "--locked", "--target", "aarch64-unknown-none"])
            .args(["-p", "aspis-rt", "--features", "heap"])
            .args(["--", "-D", "warnings"])
            .env("CARGO_TARGET_DIR", build_dir().join("target-nostd")),
    );
    // aspis-object-id without its `authority` feature, as the IDL runtime
    // builds it: parsing and printing IDs take no cryptography (ADR 0070,
    // rule 11).
    run_cmd(
        cargo()
            .args([
                "clippy",
                "--locked",
                "--all-targets",
                "-p",
                "aspis-object-id",
            ])
            .args(["--no-default-features", "--", "-D", "warnings"]),
    );
    // aspis-names with each of its features: nothing is left unused, and each
    // builds without std.
    for features in NAMES_FEATURES {
        run_cmd(
            cargo()
                .args(["clippy", "--locked", "--all-targets", "-p", "aspis-names"])
                .args(["--features", features, "--", "-D", "warnings"]),
        );
        run_cmd(
            cargo()
                .args(["build", "--locked", "--target", "aarch64-unknown-none"])
                .args(["-p", "aspis-names", "--features", features])
                .env("CARGO_TARGET_DIR", build_dir().join("target-nostd")),
        );
    }
    lint_time_flows();
    // aspis-tree without its records and signed roots, and with each alone,
    // as a reader of proofs or a follower of roots builds it (C27).
    for features in ["", "record", "root"] {
        run_cmd(
            cargo()
                .args(["clippy", "--locked", "--all-targets", "-p", "aspis-tree"])
                .args(["--no-default-features", "--features", features])
                .args(["--", "-D", "warnings"]),
        );
        run_cmd(
            cargo()
                .args(["check", "--locked", "--target", "aarch64-unknown-none"])
                .args(["-p", "aspis-tree", "--no-default-features"])
                .args(["--features", features])
                .env("CARGO_TARGET_DIR", build_dir().join("target-nostd")),
        );
    }
    // Each crypto family alone, as a user such as the IDL compiler builds
    // it (ADR 0069, rule 2): every target still compiles, nothing is left
    // unused, and the family alone builds without std.
    check_crypto_families();
    check_crypto_quic_users();
    check_store_testing_users();
    check_test_start_users();
    check_seal_testing_users();
    check_crypto_outside_users();
    check_x509_testing_users();
    check_public_cert_testing_users();
    check_token_testing_users();
    check_x509_example_users();
    for family in CRYPTO_FAMILIES.iter().chain(CRYPTO_OPT_IN) {
        run_cmd(
            cargo()
                .args(["clippy", "--locked", "--all-targets", "-p", "aspis-crypto"])
                .args(["--no-default-features", "--features", family])
                .args(["--", "-D", "warnings"]),
        );
        run_cmd(
            cargo()
                .args(["check", "--locked", "--target", "aarch64-unknown-none"])
                .args(["-p", "aspis-crypto", "--no-default-features"])
                .args(["--features", family])
                .env("CARGO_TARGET_DIR", build_dir().join("target-nostd")),
        );
    }
    run_cmd(
        cargo()
            .args(["clippy", "--locked", "--all-targets"])
            .args([
                "-p",
                "idl-rt",
                "-p",
                "aspis-interfaces",
                "-p",
                "idl-fixtures",
                "-p",
                "aspis-crypto",
                "-p",
                "boot-manifest",
            ])
            .args([
                "--features",
                "idl-rt/alloc,aspis-interfaces/alloc,idl-fixtures/alloc,aspis-crypto/alloc,aspis-crypto/quic,aspis-crypto/outside",
            ])
            .args(["--", "-D", "warnings"]),
    );
    // aspis-seal as a program links it, without its `testing` feature, which
    // its own tests turn on in the run above (C25).
    run_cmd(
        cargo()
            .args(["clippy", "--locked", "--target", "aarch64-unknown-none"])
            .args(["-p", "aspis-seal", "--", "-D", "warnings"])
            .env("CARGO_TARGET_DIR", build_dir().join("target-nostd")),
    );
    // Without its default feature too, as the storage server takes it: the
    // disk's lock and its page alone, which need no heap. And that server's
    // logic, which brings in no more of aspis-seal than that, with and
    // without the start of its test build. Each is on its own here, since
    // Cargo merges the features of all that it builds at once.
    for what in [
        &["-p", "aspis-seal", "--no-default-features"][..],
        &["-p", "aspis-storage"],
        &["-p", "aspis-storage", "--features", "test-start"],
    ] {
        for (command, more) in [("clippy", &["--", "-D", "warnings"][..]), ("build", &[])] {
            run_cmd(
                cargo()
                    .args([command, "--locked", "--target", "aarch64-unknown-none"])
                    .args(what)
                    .args(more)
                    .env("CARGO_TARGET_DIR", build_dir().join("target-nostd")),
            );
        }
    }
    // aspis-quic, aspis-tls beneath it, what it takes from std, and
    // aspis-rpc, the frames, the translation and the engine of the network
    // server, which uses it, and rpc-peer, the boot test's other node, with
    // aspis-rpc-trial, what it and the node in QEMU run (C29).
    // They are commands of their own because aspis-quic turns on
    // aspis-crypto's `quic`, which would bring AES-128 to every crate
    // checked beside it.
    run_cmd(
        cargo()
            .args(["clippy", "--locked", "--all-targets"])
            .args(["-p", "aspis-quic", "-p", "aspis-quic-std"])
            .args(["-p", "aspis-tls"])
            .args(["-p", "aspis-rpc", "-p", "aspis-rpc-trial"])
            .args(["-p", "rpc-peer", "--", "-D", "warnings"]),
    );
    run_cmd(
        cargo()
            .args(["build", "--locked", "--target", "aarch64-unknown-none"])
            .args(["-p", "aspis-quic", "-p", "aspis-quic-std"])
            .args(["-p", "aspis-tls"])
            .args(["-p", "quinn-proto", "-p", "aspis-rpc"])
            .args(["-p", "aspis-rpc-trial"])
            .env("CARGO_TARGET_DIR", build_dir().join("target-nostd")),
    );
    // Public certificates, the time from public servers and their tool
    // (C34c), on their own for the same reason.
    run_cmd(
        cargo()
            .args(["clippy", "--locked", "--all-targets"])
            .args(PUBLIC_SERVER_PACKAGES)
            .args(["--", "-D", "warnings"]),
    );
    run_cmd(
        cargo()
            .args(["clippy", "--locked", "--target", "aarch64-unknown-none"])
            .args(["-p", "aspis-public-cert", "-p", "aspis-nts"])
            .args(["-p", "aspis-network-time"])
            .args(["--", "-D", "warnings"])
            .env("CARGO_TARGET_DIR", build_dir().join("target-nostd")),
    );
    run_cmd(
        cargo()
            .args(["build", "--locked", "--target", "aarch64-unknown-none"])
            .args(["-p", "aspis-public-cert", "-p", "aspis-nts"])
            .args(["-p", "aspis-network-time"])
            .env("CARGO_TARGET_DIR", build_dir().join("target-nostd")),
    );
    // aspis-raster, aspis-svg, the three crates of fonts, aspis-pad, aspis-words,
    // aspis-commands, aspis-shell and aspis-login as a program links them: the
    // run above has them with `std`, for their own tests (C44, C46, C87).
    run_cmd(
        cargo()
            .args(["clippy", "--locked", "--target", "aarch64-unknown-none"])
            .args(["-p", "aspis-raster", "-p", "aspis-svg", "-p", "aspis-pad"])
            .args([
                "-p",
                "aspis-font-info",
                "-p",
                "aspis-fonts",
                "-p",
                "aspis-text",
            ])
            .args(["-p", "aspis-words", "-p", "aspis-commands"])
            .args(["-p", "aspis-shell", "-p", "aspis-login"])
            .args(["--", "-D", "warnings"])
            .env("CARGO_TARGET_DIR", build_dir().join("target-nostd")),
    );
    // aspis-x509 as a program links it, without its `testing` feature,
    // which its own tests turn on in the run above (C28).
    run_cmd(
        cargo()
            .args(["clippy", "--locked", "--target", "aarch64-unknown-none"])
            .args(["-p", "aspis-x509", "--", "-D", "warnings"])
            .env("CARGO_TARGET_DIR", build_dir().join("target-nostd")),
    );
    // aspis-seal with the key pair for crash copies, as the boot stub is to
    // link it. Its tests, in the run above, turn that on too.
    run_cmd(
        cargo()
            .args(["clippy", "--locked", "--target", "aarch64-unknown-none"])
            .args(["-p", "aspis-seal", "--features", "crash"])
            .args(["--", "-D", "warnings"])
            .env("CARGO_TARGET_DIR", build_dir().join("target-nostd")),
    );
    // The crates the catalog and generated bindings run are no_std (ADR
    // 0067, rule 11), and so are ksched, kipc, kvm, kjob, kmsg, kabi and
    // klog, the kernel's: build them for a target without std, so a
    // dependency that pulls std in fails here, not later. So is aspis-crypto, with and without alloc (ADR 0069,
    // rule 2), aspis-object-id (ADR 0070, rule 11), aspis-rt, the
    // runtime user programs link (ADR 0059, rule 1), aspis-elf, the load
    // policy spawners and the boot stub share (K79), and
    // aspis-startup-block, the startup block's format that spawners and
    // the runtime share (K65), and aspis-spawn, the spawn engine the root
    // server and the process manager run (C17b), and aspis-ksyms, the
    // panic symbol table's reader the kernel and the stub run,
    // aspis-kdebug, the kernel's debugging logic, and aspis-core-dump,
    // the core writer and reader a fault handler runs (C70), and
    // aspis-call, the call protocol every server and client runs (C18),
    // aspis-session, which runs it over kernel IPC (C18),
    // and aspis-kfuzz, the kernel fuzzer's programs, which its root server and
    // workers run (C71), aspis-boot, the root server's boot logic (C19),
    // aspis-ksmmu, the kernel's SMMUv3 logic (C20a), aspis-store, the object
    // store the storage server runs, aspis-storage, that server's logic, and
    // aspis-gpt, which it finds its partition with (C22), aspis-devices,
    // aspis-pci and aspis-virtio, the device manager's, the PCIe driver's and
    // the virtio drivers', and aspis-driver, which all of them share (C20b),
    // aspis-virtio-gpu, the logic of a virtio GPU's driver (C48),
    // aspis-sdcard, which the Raspberry Pi 4's loader and driver run a card with,
    // aspis-memory, the memory server's policy, and aspis-pager, the pagers'
    // sweep (C83), aspis-manager, what object managers share, aspis-names, the
    // name service's logic (C23), aspis-entropy, the entropy service's logic,
    // with the seed hook that test builds turn on, aspis-random, its clients'
    // (C21), aspis-display, a display driver's (C24), aspis-raster, the
    // drawing library, and aspis-svg, the document that it draws, aspis-fonts,
    // which reads font files, aspis-text, the letters of fonts in a document, and
    // aspis-font-info, what the two tell each other (C44),
    // aspis-display-svg, the display server's logic (C45a), aspis-input, that
    // of keyboards and pointers (C86), aspis-pad, the text in the display
    // manager's windows, aspis-words, the language of commands (C46),
    // aspis-dm, the display manager's logic (C46a), aspis-commands, the
    // shell's commands that ask a server, and aspis-shell, what the shell's two
    // threads do (C87),
    // aspis-seal, how a node's keys are sealed, without its `testing` feature
    // (C25), aspis-unlock, what
    // the stub does with the disk's passphrase (C22), aspis-panic-record, what
    // the kernel's panic path writes with (C73), aspis-x509, the X.509
    // library, without its `testing` feature (C28), aspis-tree, the
    // authorization tree, which the authorization service and every node's
    // replica run (C27), aspis-authzen, with which every manager asks the
    // policy decision point (C31), aspis-time, the clock's logic and the time
    // service's client (C34a), with its hook, aspis-keys, the key service's
    // records and logic, and aspis-key-sessions, what it asks of its two
    // servers (C25), aspis-ceremony, how a node founds a realm (C35),
    // aspis-registry, what a node proves to get its certificate (C36),
    // aspis-provider, the logic of accounts and logins (C38), and
    // aspis-provider-sessions, what it serves and what it asks of its servers,
    // aspis-login, the login pad and its client of that (C46a),
    // aspis-node-identity, a node's own side of that (C36), aspis-authz, the
    // authorization service's logic, aspis-authz-sessions, what it serves and
    // what it asks of its servers, and aspis-tree-replica, a node's copy of
    // the tree (C30a), aspis-policy, what the policy decision point and the
    // policy service share without the policy engine (C32, C33),
    // aspis-net, a node's IPv6 and UDP, without its `testing` feature (C75),
    // aspis-ip-server, the IP server's logic (C75), without its own,
    // aspis-network-server, what the network server is beside its engine
    // (C29a), aspis-token, the realm's signed tokens, without its own (C37),
    // aspis-enforce, what a manager does with them, aspis-node-manager, what
    // the node manager does, and aspis-checked-names, the name service's check
    // of people (C39a), and aspis-version, the version's name, which
    // the kernel shows (ADR 0101).
    run_cmd(
        cargo()
            .args(["build", "--locked", "--target", "aarch64-unknown-none"])
            .args(["-p", "abnf", "-p", "idl-rt", "-p", "idl", "-p", "ksched"])
            .args(["-p", "kipc", "-p", "kvm", "-p", "kjob", "-p", "kmsg"])
            .args(["-p", "kabi", "-p", "aspis-kil-format", "-p", "kinterface"])
            .args(["-p", "klog", "-p", "aspis-ksyms", "-p", "aspis-kdebug"])
            .args(["-p", "aspis-version"])
            .args(["-p", "aspis-panic-record"])
            .args(["-p", "aspis-interfaces", "-p", "aspis-crypto"])
            .args(["-p", "aspis-object-id", "-p", "aspis-rt", "-p", "aspis-elf"])
            .args(["-p", "aspis-startup-block", "-p", "aspis-spawn"])
            .args(["-p", "aspis-core-dump", "-p", "aspis-call"])
            .args(["-p", "aspis-session", "-p", "aspis-manager"])
            .args(["-p", "aspis-names"])
            .args(["-p", "aspis-kfuzz", "-p", "aspis-boot", "-p", "aspis-ksmmu"])
            .args(["-p", "aspis-store", "-p", "aspis-storage"])
            .args(["-p", "aspis-gpt"])
            .args(["-p", "aspis-devices", "-p", "aspis-pci"])
            .args(["-p", "aspis-virtio", "-p", "aspis-driver"])
            .args(["-p", "aspis-virtio-gpu"])
            .args(["-p", "aspis-sdcard"])
            .args(["-p", "aspis-memory", "-p", "aspis-pager"])
            .args(["-p", "aspis-entropy", "-p", "aspis-random"])
            .args(["-p", "aspis-display", "-p", "aspis-seal"])
            .args(["-p", "aspis-raster", "-p", "aspis-svg"])
            .args(["-p", "aspis-font-info", "-p", "aspis-fonts", "-p", "aspis-text"])
            .args(["-p", "aspis-display-svg", "-p", "aspis-input"])
            .args(["-p", "aspis-pad", "-p", "aspis-words", "-p", "aspis-dm"])
            .args(["-p", "aspis-login"])
            .args(["-p", "aspis-commands", "-p", "aspis-shell"])
            .args(["-p", "aspis-process-manager"])
            .args(["-p", "aspis-unlock"])
            .args(["-p", "aspis-x509", "-p", "aspis-tree", "-p", "aspis-keys"])
            .args(["-p", "aspis-key-sessions"])
            .args(["-p", "aspis-authzen", "-p", "aspis-authz"])
            .args(["-p", "aspis-authz-sessions"])
            .args(["-p", "aspis-token", "-p", "aspis-enforce"])
            .args(["-p", "aspis-node-manager", "-p", "aspis-checked-names"])
            .args(["-p", "aspis-ceremony", "-p", "aspis-registry"])
            .args(["-p", "aspis-provider", "-p", "aspis-provider-sessions"])
            .args(["-p", "aspis-node-identity"])
            .args(["-p", "aspis-tree-replica", "-p", "aspis-policy"])
            .args(["-p", "aspis-time"])
            .args(["-p", "aspis-net"])
            .args(["-p", "aspis-ip-server"])
            .args(["-p", "aspis-network-server"])
            .args([
                "--features",
                "aspis-interfaces/alloc,aspis-crypto/alloc,aspis-core-dump/reader,aspis-entropy/hook,aspis-time/hook,aspis-enforce/client",
            ])
            .env("CARGO_TARGET_DIR", build_dir().join("target-nostd")),
    );
    // aspis-object-id without `authority` too (ADR 0070, rule 11), on its
    // own: naming it in the build below would turn `authority` on for the
    // crates there that take it without.
    run_cmd(
        cargo()
            .args(["check", "--locked", "--target", "aarch64-unknown-none"])
            .args(["-p", "aspis-object-id", "--no-default-features"])
            .env("CARGO_TARGET_DIR", build_dir().join("target-nostd")),
    );
    // Without `alloc`: the generated bindings, aspis-crash-copy, which the
    // copier of a crashed server's memory is to run without a heap, and
    // aspis-log, which a server also logs with when its heap is full.
    run_cmd(
        cargo()
            .args(["build", "--locked", "--target", "aarch64-unknown-none"])
            .args(["-p", "idl-rt", "-p", "aspis-interfaces"])
            .args(["-p", "aspis-crash-copy", "-p", "aspis-log"])
            .args(["-p", "aspis-log-service"])
            .env("CARGO_TARGET_DIR", build_dir().join("target-nostd")),
    );
    // aspis-crypto without `alloc`, on its own: its default families turn
    // it on, through `composite` and `argon2`.
    run_cmd(
        cargo()
            .args(["build", "--locked", "--target", "aarch64-unknown-none"])
            .args(["-p", "aspis-crypto", "--no-default-features", "--features"])
            .arg(crypto_families_without_alloc())
            .env("CARGO_TARGET_DIR", build_dir().join("target-nostd")),
    );
    // The fuzz workspace: the harness, the allocator and the targets.
    // Checking the targets builds libFuzzer's C++ once.
    run_cmd(fuzz::cargo().args(["fmt", "--all", "--check", "--manifest-path", fuzz::MANIFEST]));
    run_cmd(
        fuzz::cargo()
            .args(["clippy", "--locked", "--manifest-path", fuzz::MANIFEST])
            .args(["--workspace", "--all-targets", "--target-dir"])
            .arg(fuzz::host_target_dir())
            .args(["--", "-D", "warnings"]),
    );
    programs::std_lint();
    crypto_dependencies();
    x509_dependencies();
    quic_dependencies();
    public_server_dependencies();
    production_dependencies();
    // The kernel and the stub need the build's inputs: lint against them.
    let out = build(Flavor::Production);
    let atlas = build_dir().join("atlas");
    for flavor in [Flavor::Production, Flavor::Test] {
        run_cmd(
            cargo()
                .args([
                    "clippy",
                    "--locked",
                    "-p",
                    "aspis-kernel",
                    "--target",
                    "aarch64-unknown-none",
                ])
                .args(["--", "-D", "warnings"])
                .env("ASPIS_ATLAS_DIR", &atlas)
                .env("ASPIS_KERNEL_INTERFACE", build_dir().join("library"))
                .env(
                    "CARGO_TARGET_DIR",
                    build_dir().join(format!("target-clippy-{}", flavor.name())),
                )
                .env(
                    "CARGO_TARGET_AARCH64_UNKNOWN_NONE_RUSTFLAGS",
                    rustflags(flavor, Code::Kernel),
                ),
        );
    }
    // The kernel interface library, as it is built: for EL0, with the
    // production flavor's flags and the PIE relocation model the config
    // gives the target (`library`'s module docs).
    run_cmd(
        cargo()
            .args(["clippy", "--locked", "-p", "aspis-kernel-interface"])
            .args(["--target", "aarch64-unknown-none", "--", "-D", "warnings"])
            .env(
                "CARGO_TARGET_DIR",
                build_dir().join("target-clippy-library"),
            )
            .env(
                "CARGO_TARGET_AARCH64_UNKNOWN_NONE_RUSTFLAGS",
                rustflags(Flavor::Production, Code::Other),
            ),
    );
    // The user programs, as they are built: for EL0, with each flavor's
    // flags, the `user` profile, and the link flags their build scripts
    // give (`programs`' module docs). aspis-rt too, in both flavors, even
    // with no program: its entry point, exit trap and start are target
    // code, and its test trap module exists only in test builds
    // (`cfg(aspis_test_build)`). The time service reads the build's date.
    // `network-time`, the network server, the authorization service, its client
    // and its stand-in, the ceremony, the managers that check tokens, that
    // client with one of those managers, and the dm of the tests that shows
    // tokens each on its own, as they are built (`programs::apart`).
    for (flavor, list) in [Flavor::Production, Flavor::Test]
        .into_iter()
        .flat_map(|flavor| {
            let mut groups = programs::apart(programs::programs(flavor));
            groups.push(vec![programs::AUTHZ_SERVER]);
            groups.push(vec![programs::CEREMONY]);
            groups.push(vec![programs::PROVIDER]);
            groups.push(vec![programs::DM]);
            if flavor == Flavor::Test {
                groups.push(vec![programs::NETWORK_TIME]);
                groups.push(vec![programs::TEST_TREE]);
                groups.push(vec![programs::TEST_ENTRY_ENFORCE]);
                groups.push(vec![programs::NODE_MANAGER]);
                groups.push(vec![programs::NAME_SERVICE_PEOPLE]);
                groups.push(vec![programs::NETWORK_SERVER]);
                groups.push(vec![programs::NETWORK_SERVER_NODE]);
                groups.push(vec![programs::TEST_ENTRY_AUTHZ]);
                groups.push(vec![programs::TEST_ENTRY_CHAIN]);
                groups.push(vec![programs::TEST_DM_KEYS]);
                groups.push(vec![programs::TEST_ENTRY_LOGIN]);
                groups.push(vec![programs::DM_TRIAL]);
            }
            groups
                .into_iter()
                .enumerate()
                .map(move |(i, g)| ((flavor, i), g))
        })
    {
        let (flavor, group) = flavor;
        let mut c = cargo();
        c.args(["clippy", "--locked", "--profile", "user"])
            .args(["--target", "aarch64-unknown-none", "-p", "aspis-rt"])
            .env("SOURCE_DATE_EPOCH", source_date_epoch())
            .env("ASPIS_ATLAS_DIR", &atlas)
            .env(
                "CARGO_TARGET_DIR",
                build_dir().join(format!("target-clippy-programs-{}", flavor.name())),
            )
            .env(
                "CARGO_TARGET_AARCH64_UNKNOWN_NONE_RUSTFLAGS",
                rustflags(flavor, Code::Other),
            );
        for p in &list {
            c.args(["-p", p.package]);
        }
        if group == 0 {
            // The Raspberry Pi 4's own, which no list of the others has.
            for p in programs::RASPBERRY_PI_4 {
                c.args(["-p", p.package]);
            }
            // It has no heap, and no list of production's.
            c.args(["-p", programs::PROCESS_MANAGER.package]);
        }
        programs::turn_on(&mut c, flavor, &list);
        if flavor == Flavor::Test && group == 0 {
            let more = programs::KERNEL_FUZZ
                .iter()
                .chain(programs::BOOT_TEST_MEMORY)
                .chain(programs::DEVICE_TEST)
                .chain(programs::ENTROPY_TEST)
                .chain(programs::STORE_TEST)
                .chain(programs::DISPLAY_TEST)
                .chain(programs::GPU_TEST)
                .chain(programs::PICTURE_TEST)
                .chain(programs::NAMES_TEST)
                .chain(programs::NET_TEST)
                .chain(programs::TIME_TEST)
                .chain(programs::CLOCK_TEST)
                .chain(programs::RPC_TEST)
                .filter(|p| !p.has_heap());
            for p in more {
                c.args(["-p", p.package]);
            }
            for list in [programs::NET_TEST, programs::TIME_TEST] {
                for f in programs::features(flavor, list) {
                    c.args(["--features", f]);
                }
            }
        }
        run_cmd(c.args(["--", "-D", "warnings"]));
        if group > 0 {
            continue;
        }
        // Those with a heap that no list above has (`programs::apart`).
        let heap: Vec<_> = match flavor {
            Flavor::Production => vec![
                programs::KEY_SERVICE,
                programs::DISPLAY_SVG,
                programs::FONT_SERVICE,
                programs::SHELL,
            ],
            Flavor::Test => programs::KEYS_TEST
                .iter()
                .chain(programs::PICTURE_TEST)
                .chain(programs::SCREEN_TEST_MEMORY)
                .chain(programs::SHELL_TEST)
                .copied()
                .filter(programs::Program::has_heap)
                .collect(),
        };
        let mut c = cargo();
        c.arg("clippy")
            .env("ASPIS_ATLAS_DIR", &atlas)
            .env(
                "CARGO_TARGET_DIR",
                build_dir().join(format!("target-clippy-programs-{}", flavor.name())),
            )
            .env(
                "CARGO_TARGET_AARCH64_UNKNOWN_NONE_RUSTFLAGS",
                rustflags(flavor, Code::Other),
            );
        run_cmd(programs::packages(&mut c, flavor, &heap).args(["--", "-D", "warnings"]));
    }
    run_cmd(
        cargo()
            .args([
                "clippy",
                "--locked",
                "-p",
                "aspis-stub",
                "--target",
                "aarch64-unknown-uefi",
            ])
            .args(["--", "-D", "warnings"])
            .env("ASPIS_KERNEL_ELF", out.join("kernel.elf"))
            .env("ASPIS_KERNEL_SYMBOLS", out.join(ksyms::SYMS))
            .env("ASPIS_INITFS_DIGEST", out.join("initfs.sha512"))
            .env(
                "CARGO_TARGET_DIR",
                build_dir().join("target-clippy-production"),
            ),
    );
    // The Raspberry Pi 4's loader, whose library is linted above.
    run_cmd(
        cargo()
            .args(["clippy", "--locked", "-p", "aspis-rpi4"])
            .args(["--features", "loader", "--bins"])
            .args(["--target", "aarch64-unknown-none"])
            .args(["--", "-D", "warnings"])
            .env("ASPIS_KERNEL_ELF", out.join("kernel.elf"))
            .env("ASPIS_INITFS_DIGEST", out.join("initfs.sha512"))
            .env(
                "CARGO_TARGET_DIR",
                build_dir().join("target-clippy-production"),
            ),
    );
    eprintln!("xtask: lint clean");
}

#[cfg(test)]
mod tests {
    use super::*;
    use aspis_elf::writer::{Writer, layout};

    /// A command that makes one of these alone builds production's images first, or
    /// it would boot those of an older build.
    #[test]
    fn what_boots_productions_images_says_so() {
        for (name, ships) in [
            (PRODUCTION_PLAIN, true),
            (PRODUCTION_WITH_STORE, true),
            (LLDB_ATTACHES, true),
            (QUOTED_ARGUMENTS, true),
            (TESTS_PLAIN, false),
            (TESTS_WITH_PAGES, false),
            (TESTS_ON_THE_HOST, false),
            (FUZZ_REGRESSIONS, false),
            (FORCED_PANIC, false),
            (PANIC_CLAIMED, false),
            (PANIC_RETIRED, false),
            (CORRUPT_ROOT, false),
            (NO_ROOT, false),
            (NO_IOMMU[0], false),
            (NO_IOMMU[1], false),
        ] {
            assert_eq!(boot_of(name).map(|b| b.ships), Some(ships), "{name}");
        }
    }

    #[test]
    fn a_part_is_found_where_it_is() {
        let part: Vec<u8> = (0..100).collect();
        let all = [&[7; 30][..], &part[..70], &part, &[9; 5]].concat();
        let (before, after) = around(&all, &part).unwrap();
        assert_eq!((before.len(), after), (100, &[9; 5][..]));
        assert_eq!(around(&part, &part), Some((&[][..], &[][..])));
        assert_eq!(around(&part[1..], &part), None);
        assert_eq!(around(&all[..190], &part), None);
    }

    #[test]
    fn a_test_run_is_both_halves_or_the_named_one() {
        let args = |args: &[&str]| args.iter().map(|&a| a.into()).collect::<Vec<String>>();
        let halves = |of: &[&str]| super::halves(&args(of)).ok();
        let all = vec![Half::Host(None), Half::Qemu(None)];
        assert_eq!(halves(&[]), Some(all));
        assert_eq!(halves(&["--host"]), Some(vec![Half::Host(None)]));
        assert_eq!(halves(&["--qemu"]), Some(vec![Half::Qemu(None)]));
        for i in 1..=boot_test::SHARDS {
            let named = format!("{i}/{}", boot_test::SHARDS);
            let of = ["--qemu", "--shard", &named];
            assert_eq!(halves(&of), Some(vec![Half::Qemu(Some(i))]));
            assert_eq!(shard(&args(&of[1..]), boot_test::SHARDS), Ok(Some(i)));
        }
        for i in 1..=boot_test::NIGHT_SHARDS {
            let of = format!("{i}/{}", boot_test::NIGHT_SHARDS);
            let named = shard(&args(&["--shard", &of]), boot_test::NIGHT_SHARDS);
            assert_eq!(named, Ok(Some(i)));
        }
        for i in 1..=HOST_SHARDS {
            let of = ["--host", "--shard", &format!("{i}/{HOST_SHARDS}")];
            assert_eq!(halves(&of), Some(vec![Half::Host(Some(i))]));
        }
        assert_eq!(shard(&[], 2), Ok(None));
        for refused in [
            &["--quemu"][..],
            &["host"],
            &["--host", "--qemu"],
            &["--host", "--shard"],
            &["--host", "--shard", "5/4"],
            &["--host", "--shard", "1/2"],
            &["--host", "--shard", "1/4", "--qemu"],
            &["--shard", "1/2"],
            &["--qemu", "--shard"],
            &["--qemu", "--shard", "5/4"],
            &["--qemu", "--shard", "1/3"],
            &["--qemu", "--shard", "1/4", "--host"],
        ] {
            assert_eq!(halves(refused), None, "{refused:?}");
        }
        assert!(shard(&args(&["1/2"]), 2).is_err());
    }

    /// A job of `ci.yml`: its lines, from its key to the next job's.
    fn job<'y>(yml: &'y str, key: &str) -> Vec<&'y str> {
        let is_key =
            |l: &str| l.starts_with("  ") && !l.starts_with("   ") && !l.starts_with("  #");
        let mut lines = yml.lines().skip_while(|l| *l != format!("  {key}:"));
        let first = lines.next();
        let rest = lines.take_while(|l| !is_key(l));
        first.into_iter().chain(rest).map(str::trim).collect()
    }

    /// CI runs both halves of the tests of a change, and the check that the
    /// main branch requires, "Host and QEMU tests", is the job that needs
    /// both and always runs: a check that is skipped passes.
    #[test]
    fn ci_runs_both_halves_of_the_tests() {
        let yml = fs::read_to_string(root().join(".github/workflows/ci.yml")).unwrap();
        for (key, half, of) in [
            ("host-tests", "--host", HOST_SHARDS),
            ("qemu-tests", "--qemu", boot_test::SHARDS),
        ] {
            let job = job(&yml, key);
            let runs = job.iter().filter(|l| l.contains("cargo xtask test"));
            let runs: Vec<_> = runs.filter(|l| !l.starts_with('#')).collect();
            assert_eq!(runs.len(), 1, "{key}: {runs:?}");
            assert!(
                runs[0].contains(&format!("cargo xtask test {half} ")),
                "{key}"
            );
            assert!(runs[0].contains(&sharded(of)), "{key}: {}", runs[0]);
            // A step that fails fails the job.
            assert!(
                !job.iter().any(|l| l.starts_with("continue-on-error")),
                "{key}"
            );
        }
        let both = job(&yml, "test");
        for line in [
            "name: Host and QEMU tests",
            "needs: [changes, host-tests, qemu-tests]",
            "if: ${{ always() }}",
            "CODE: ${{ needs.changes.outputs.code }}",
            "HOST: ${{ needs.host-tests.result }}",
            "QEMU: ${{ needs.qemu-tests.result }}",
            "run: sh tools/ci/tests-passed.sh \"$CODE\" \"Host tests\" \"$HOST\" \
             \"Tests in QEMU\" \"$QEMU\"",
        ] {
            assert!(both.contains(&line), "the job `test` lacks `{line}`");
        }
        assert_eq!(yml.matches("name: Host and QEMU tests\n").count(), 1);
    }

    /// The fuzzing of a change is two jobs, and "Fuzz targets", the check that
    /// stands for them, is the one that needs both and always runs.
    /// Between them they do all that the one job did.
    #[test]
    fn ci_runs_both_halves_of_the_fuzzing() {
        let yml = fs::read_to_string(root().join(".github/workflows/ci.yml")).unwrap();
        let fuzz = job(&yml, "fuzz");
        assert!(fuzz.contains(&"part: [replay, change]") && fuzz.contains(&"fail-fast: false"));
        let only = |part: &str| format!("if: matrix.part == '{part}'");
        let conditions = fuzz.iter().filter(|l| l.contains("matrix.part =="));
        assert_eq!(conditions.count(), 3);
        for (command, part) in [
            ("cargo xtask fuzz replay", "replay"),
            ("cargo xtask fuzz differential --seed", "replay"),
            ("cargo xtask fuzz smoke", "change"),
        ] {
            let at = fuzz
                .iter()
                .position(|l| l.contains(command))
                .expect(command);
            let before = fuzz[..at].iter().rev();
            let last = before.clone().position(|l| l.contains("if: matrix.part"));
            // The step's own condition, and not one of a step before.
            let mut step = before.take(last.expect(command) + 1);
            let steps = step.clone().filter(|l| l.starts_with("- ")).count();
            assert!(steps <= 1, "{command}: {steps}");
            assert!(
                step.next_back().unwrap().ends_with(&only(part)),
                "{command}"
            );
        }
        for both in ["cargo xtask fuzz install", "cargo xtask fuzz build"] {
            assert!(fuzz.contains(&&*format!("- run: {both}")), "{both}");
        }
        let passed = job(&yml, "fuzz-passed");
        for line in [
            "name: Fuzz targets",
            "needs: [changes, fuzz]",
            "if: ${{ always() }}",
            "CODE: ${{ needs.changes.outputs.code }}",
            "FUZZ: ${{ needs.fuzz.result }}",
            "run: sh tools/ci/tests-passed.sh \"$CODE\" \"Fuzz targets\" \"$FUZZ\"",
        ] {
            assert!(passed.contains(&line), "`fuzz-passed` lacks `{line}`");
        }
        assert_eq!(yml.matches("name: Fuzz targets\n").count(), 1);
    }

    /// The step's part of a command that takes its shard, of so many, from the
    /// job's matrix.
    fn sharded(of: usize) -> String {
        format!(" --shard ${{{{ matrix.shard }}}}/{of} ")
    }

    /// Both workflows have a job for each shard of the boot test's rows, and
    /// `ci.yml` for each of the host tests. One that fails cancels no other. A
    /// job with a matrix has succeeded only if each of them has, so the
    /// required check waits for them all.
    #[test]
    fn ci_has_a_job_for_every_shard() {
        let (boots, nights) = (boot_test::SHARDS, boot_test::NIGHT_SHARDS);
        for (file, key, runs, of) in [
            (
                "ci.yml",
                "host-tests",
                "cargo xtask test --host",
                HOST_SHARDS,
            ),
            ("ci.yml", "qemu-tests", "cargo xtask test --qemu", boots),
            ("nightly.yml", "matrix", "cargo xtask matrix", nights),
        ] {
            let numbers: Vec<String> = (1..=of).map(|i| i.to_string()).collect();
            let shards = format!("shard: [{}]", numbers.join(", "));
            let yml = fs::read_to_string(root().join(".github/workflows").join(file)).unwrap();
            let job = job(&yml, key);
            assert!(job.contains(&&*shards), "{file}: no `{shards}`");
            assert!(job.contains(&"fail-fast: false"), "{file}");
            // Nothing takes one of them out of the matrix, or adds to it.
            let odd = |l: &&&str| l.starts_with("exclude:") || l.starts_with("include:");
            assert!(!job.iter().any(|l| odd(&l)), "{file}");
            let step = format!("{runs}{}", sharded(of));
            let ends = |l: &&&str| format!("{l} ").contains(&step);
            assert_eq!(job.iter().filter(ends).count(), 1, "{file}: no `{step}`");
        }
    }

    /// The script passes only if each half succeeded, or was skipped for a
    /// change of documents alone.
    #[test]
    fn a_half_that_did_not_pass_fails_the_required_check() {
        let results = ["success", "skipped", "failure", "cancelled", ""];
        for code in ["true", "false", ""] {
            for host in results {
                for qemu in results {
                    let mut c = Command::new("sh");
                    c.current_dir(root()).arg("tools/ci/tests-passed.sh");
                    let out = c.args([code, "host", host, "QEMU", qemu]).output().unwrap();
                    let passed = |r| r == "success" || (r == "skipped" && code == "false");
                    let want = passed(host) && passed(qemu);
                    assert_eq!(out.status.success(), want, "{code:?} {host:?} {qemu:?}");
                }
            }
        }
        // Without a result there is nothing to pass on.
        for few in [
            &["true"][..],
            &["true", "host"],
            &["true", "host", "success", "QEMU"],
        ] {
            let mut c = Command::new("sh");
            c.current_dir(root()).arg("tools/ci/tests-passed.sh");
            assert!(!c.args(few).output().unwrap().status.success(), "{few:?}");
        }
    }

    /// `test` runs everything only when nothing else is asked for.
    #[test]
    fn test_refuses_what_it_does_not_know() {
        let parse = |line: &str| {
            let args: Vec<String> = line.split_whitespace().map(String::from).collect();
            Tests::parse(&args).ok()
        };
        assert_eq!(
            parse(""),
            Some(Tests::Halves(vec![Half::Host(None), Half::Qemu(None)]))
        );
        let host = |shard| Some(Tests::Halves(vec![Half::Host(shard)]));
        assert_eq!(parse("--host"), host(None));
        assert_eq!(parse("--host --shard 2/4"), host(Some(2)));
        let qemu = |shard| Some(Tests::Halves(vec![Half::Qemu(shard)]));
        assert_eq!(parse("--qemu"), qemu(None));
        assert_eq!(parse("--qemu --shard 2/4"), qemu(Some(2)));
        assert_eq!(parse("--keep-core"), Some(Tests::KeepCore));
        assert_eq!(parse("--no-iommu"), Some(Tests::NoIommu));
        for wrong in [
            "--help",
            "--hots",
            "host",
            "--host --no-iommu",
            "--host --host",
        ] {
            assert_eq!(parse(wrong), None, "{wrong}");
        }
    }

    /// A picture of rows of one color each, and one pixel of another.
    fn picture(rows: &[[u8; 3]], (x, y, c): (usize, usize, [u8; 3])) -> ppm::Ppm {
        let mut file = format!("P6\n4 {}\n255\n", rows.len()).into_bytes();
        let pixels = rows
            .iter()
            .enumerate()
            .flat_map(|(i, row)| (0..4).flat_map(move |j| if (j, i) == (x, y) { c } else { *row }));
        file.extend(pixels);
        ppm::Ppm::parse(&file).unwrap()
    }

    #[test]
    fn a_panics_picture_is_judged_by_its_state() {
        const T: [u8; 3] = TITLE_BACKGROUND;
        const L: [u8; 3] = CONSOLE_BACKGROUND;
        const P: [u8; 3] = PANIC_BACKGROUND;
        const C: [u8; 3] = TEST_COLOR;
        let ink = [0xd8, 0xde, 0xe9];
        // While the kernel draws: the title, the logo, and the report below.
        let kernel = |rows: &[[u8; 3]], pixel| report_below_the_title(&picture(rows, pixel));
        assert_eq!(kernel(&[T, L, P, P, P], (1, 3, ink)), Ok(()));
        for (rows, pixel) in [
            // Nothing drawn, or no text.
            ([T, L, L, L, L], (1, 3, ink)),
            ([T, L, P, P, P], (0, 1, ink)),
            // The report over the title, or not down to the last row.
            ([P, P, P, P, P], (1, 3, ink)),
            ([T, L, P, P, L], (1, 3, ink)),
            // The log's text still there.
            ([T, L, P, L, P], (1, 3, ink)),
            ([T, L, P, P, P], (1, 3, L)),
        ] {
            assert!(kernel(&rows, pixel).is_err(), "{rows:02x?} {pixel:02x?}");
        }
        // A boot that goes well.
        let console = |rows: &[[u8; 3]]| kernels_console(&picture(rows, (1, 1, ink)));
        assert_eq!(console(&[T, L, L]), Ok(()));
        for rows in [[C, L, L], [L, L, L], [T, C, C], [C, C, C]] {
            assert!(console(&rows).is_err(), "{rows:02x?}");
        }
        // After a claim, and after a retire.
        let claimed = |rows: &[[u8; 3]], pixel| whole_screen_report(&picture(rows, pixel));
        assert_eq!(claimed(&[P, P, P], (1, 1, ink)), Ok(()));
        for (rows, pixel) in [
            ([P, P, P], (1, 1, P)),
            ([P, P, P], (1, 1, C)),
            ([T, P, P], (1, 1, ink)),
            ([P, P, C], (1, 1, ink)),
        ] {
            assert!(claimed(&rows, pixel).is_err(), "{rows:02x?} {pixel:02x?}");
        }
        assert_eq!(untouched_screen(&picture(&[C, C], (0, 0, C))), Ok(()));
        assert!(untouched_screen(&picture(&[C, C], (3, 1, P))).is_err());
    }

    /// Tests may turn on the store's `testing`, and nothing else may, however
    /// the manifest says it.
    #[test]
    fn a_program_with_the_stores_test_key_is_found() {
        let yes = [
            "[dependencies]\naspis-store = { workspace = true, features = [\"testing\"] }\n",
            "[dependencies.aspis-store]\nfeatures = [\n  \"testing\",\n]\n",
            "[dependencies]\naspis-store.workspace = true\n[features]\nx = [\"aspis-store/testing\"]\n",
            "[dev-dependencies]\na = \"1\"\n[build-dependencies]\naspis-store = { path = \"s\", features = [\"testing\"] }\n",
        ];
        for manifest in yes {
            assert!(turns_on(manifest, "aspis-store", "testing"), "{manifest}");
        }
        let no = [
            "[package]\nname = \"aspis-store\"\n[features]\ntesting = []\n[dev-dependencies]\naspis-store = { path = \".\", features = [\"testing\"] }\n",
            "[dependencies]\naspis-store.workspace = true # not \"testing\"\n",
            "[dependencies]\naspis-call = { workspace = true, features = [\"testing\"] }\n",
        ];
        for manifest in no {
            assert!(!turns_on(manifest, "aspis-store", "testing"), "{manifest}");
        }
    }

    /// The storage server's `testing` turns on the store's, so nobody else
    /// may turn it on either. Its manifest may have that one line, and
    /// nothing else that does it.
    #[test]
    fn the_stores_test_key_has_no_way_round() {
        let (path, line) = STORE_TESTING_FORWARD;
        let read = |path| fs::read_to_string(root().join(path)).unwrap();
        let real = read(path);
        assert!(real.lines().any(|l| l == line), "{path} has no such line");
        assert_eq!(store_testing_refused(path, &real), None);
        // The line does it, and only that manifest may have it.
        let server = "programs/storage-server/Cargo.toml";
        assert_eq!(store_testing_refused(server, &real), Some("aspis-store"));
        for (from, to) in [
            (
                line,
                "default = [\"testing\"]\ntesting = [\"aspis-store/testing\"]",
            ),
            (line, "testing = []\nmodels = [\"aspis-store/testing\"]"),
            (
                "aspis-store.workspace = true\n",
                "aspis-store = { workspace = true, features = [\"testing\"] }\n",
            ),
        ] {
            assert_eq!(real.matches(from).count(), 1, "{from}");
            let changed = real.replacen(from, to, 1);
            let is = store_testing_refused(path, &changed);
            assert_eq!(is, Some("aspis-store"), "{to}");
        }

        // This tool may have aspis-seal's, and not the store's.
        let (xtask, line) = STORE_BESIDE_TESTING;
        let real = fs::read_to_string(root().join(xtask)).unwrap();
        assert!(real.lines().any(|l| l == line), "{xtask} has no such line");
        assert_eq!(store_testing_refused(xtask, &real), None);
        for more in [
            "[dependencies.aspis-store]\nfeatures = [\"testing\"]",
            "[features]\nx = [\"aspis-store/testing\"]",
        ] {
            let is = store_testing_refused(xtask, &format!("{real}\n{more}\n"));
            assert_eq!(is, Some("aspis-store"), "{more}");
        }

        let product =
            "[dependencies]\naspis-storage = { workspace = true, features = [\"testing\"] }";
        let forward = "[features]\ntesting = [\"aspis-storage/testing\"]";
        let tests = "[dependencies]\naspis-storage.workspace = true\n[dev-dependencies]\n\
                     aspis-storage = { workspace = true, features = [\"testing\"] }";
        for path in [server, "crates/boot/Cargo.toml", "fuzz/gate/Cargo.toml"] {
            for text in [product, forward] {
                let is = store_testing_refused(path, text);
                assert_eq!(is, Some("aspis-storage"), "{path}: {text}");
            }
            assert_eq!(store_testing_refused(path, tests), None, "{path}");
        }
        // The fuzz targets have the store's, and so has nobody in a program.
        let store = product.replace("aspis-storage", "aspis-store");
        assert_eq!(store_testing_refused("fuzz/gate/Cargo.toml", &store), None);
        for path in [server, path] {
            assert_eq!(store_testing_refused(path, &store), Some("aspis-store"));
        }
    }

    #[test]
    fn a_kept_core_is_reassembled_from_its_lines() {
        let text = "boot\ncore: 00000000 7f454c46\nother\ncore: 00000004 0201\ncore: end 6\n";
        assert_eq!(
            reassemble_core(text),
            Ok(vec![0x7f, b'E', b'L', b'F', 2, 1])
        );
        assert!(reassemble_core("core: 00000000 7f45\ncore: 00000004 00\n").is_err());
        assert!(reassemble_core("core: 00000000 7f45\ncore: end 3\n").is_err());
        assert!(reassemble_core("core: none\n").is_err());
        let e = reassemble_core("core: bad program headers\n").unwrap_err();
        assert!(e.starts_with("the kernel printed no core"), "{e}");
        assert!(reassemble_core("core: 00000000 7f45\n").is_err());
    }

    /// An initial image with one executable entry, the root server.
    fn image_with(program: Vec<u8>) -> Vec<u8> {
        let mut b = initfs::Builder::new(initfs::MIN_ALIGNMENT);
        b.manifest(b"manifest".to_vec());
        b.add(initfs::ROOT_SERVER_NAME, initfs::Kind::Executable, program)
            .unwrap();
        b.build().unwrap()
    }

    /// The production check of `initfs.img` scans an executable's loaded
    /// file data, a refused executable whole, and fails closed on an image
    /// `initfs` refuses.
    #[test]
    fn the_production_check_of_the_initial_image() {
        let svc = svc_trap();
        let hlt = 0xd45e_0000u32.to_le_bytes();
        let clean = Writer::program().build();
        assert_eq!(production_image("initfs.img", &image_with(clean)), Ok(()));

        // The trap's svc in the code segment: found.
        let mut w = Writer::program();
        w.patch(layout::TEXT + 0x40, &svc);
        let e = production_image("initfs.img", &image_with(w.build())).unwrap_err();
        assert!(e.contains("test trap's svc"), "{e}");

        // The UART read's svc too.
        let mut w = Writer::program();
        w.patch(layout::TEXT + 0x40, &svc_uart());
        let e = production_image("initfs.img", &image_with(w.build())).unwrap_err();
        assert!(e.contains("UART read's svc"), "{e}");
        assert_eq!(svc_uart(), 0xd403_e021u32.to_le_bytes());

        // Outside every PT_LOAD's file data, as debugging information may
        // hold it by chance: not loaded, so not found.
        let mut w = Writer::program();
        w.patch(layout::DATA + 0x800, &svc);
        w.patch(layout::DATA + 0x804, &hlt);
        assert_eq!(
            production_image("initfs.img", &image_with(w.build())),
            Ok(())
        );

        // An executable aspis-elf refuses is scanned whole.
        let mut w = Writer::program();
        w.dynamic.push((aspis_elf::DT_TEXTREL, 0));
        w.patch(layout::DATA + 0x800, &svc);
        let refused = w.build();
        assert!(aspis_elf::plan(&refused).is_err());
        let e = production_image("initfs.img", &image_with(refused)).unwrap_err();
        assert!(e.contains("test trap's svc"), "{e}");
        let mut junk = vec![0u8; 64];
        junk[16..20].copy_from_slice(&hlt);
        let e = production_image("initfs.img", &image_with(junk)).unwrap_err();
        assert!(e.contains("semihosting"), "{e}");

        // A data entry is scanned whole.
        let mut b = initfs::Builder::new(initfs::MIN_ALIGNMENT);
        b.manifest(svc.to_vec());
        let e = production_image("initfs.img", &b.build().unwrap()).unwrap_err();
        assert!(e.contains("test trap's svc"), "{e}");

        // A marker anywhere, loaded or not.
        let mut w = Writer::program();
        w.patch(layout::DATA + 0x900, RT_TEST_MARKER);
        let e = production_image("initfs.img", &image_with(w.build())).unwrap_err();
        assert!(e.contains("ASPIS-RT-TESTING"), "{e}");
        let mut w = Writer::program();
        w.patch(layout::DATA + 0x900, MONITOR_MARKER);
        let e = production_image("initfs.img", &image_with(w.build())).unwrap_err();
        assert!(e.contains("ASPIS-BOOT-MONITOR"), "{e}");
        // Every one of them, in a kernel image too.
        for marker in TEST_MARKERS {
            let e = production_image("kernel.elf", marker).unwrap_err();
            assert!(e.contains("holds the test marker"), "{e}");
        }

        // The realm's provider, by its marker anywhere or as an entry. Its own
        // build is right with the marker, and only with it.
        let mut w = Writer::program();
        w.patch(layout::TEXT + 0x40, PROVIDER_MARKER);
        let provider = w.build();
        let e = production_image("initfs.img", &image_with(provider.clone())).unwrap_err();
        assert!(e.contains("holds the realm's provider"), "{e}");
        let e = production_image("kernel.elf", PROVIDER_MARKER).unwrap_err();
        assert!(e.contains("holds the realm's provider"), "{e}");
        assert_eq!(provider_to_come(&provider), Ok(()));
        let e = provider_to_come(&Writer::program().build()).unwrap_err();
        assert!(e.contains("lacks its marker"), "{e}");
        let mut w = Writer::program();
        w.patch(layout::TEXT + 0x40, PROVIDER_MARKER);
        w.patch(layout::DATA + 0x900, PROVIDER_DIES_MARKER);
        let e = provider_to_come(&w.build()).unwrap_err();
        assert!(e.contains("ASPIS-PROVIDER-DIES"), "{e}");
        let text = include_str!("../../programs/provider/src/main.rs");
        assert!(text.contains("b\"ASPIS-REALM-PROVIDER\""));
        let text = include_str!("../../programs/provider/src/guest.rs");
        assert!(text.contains("b\"ASPIS-PROVIDER-GUEST!\""));
        let text = include_str!("../../programs/provider/src/dies.rs");
        assert!(text.contains("b\"ASPIS-PROVIDER-DIES\""));

        // A phrase of the tests, as text or as the firmware's characters.
        for phrase in [phrase::FIXED].into_iter().chain(phrase::WRONG) {
            let wide = phrase.encode_utf16().flat_map(u16::to_le_bytes).collect();
            for octets in [phrase.as_bytes().to_vec(), wide] {
                let mut w = Writer::program();
                w.patch(layout::DATA + 0x900, &octets);
                let e = production_image("initfs.img", &image_with(w.build())).unwrap_err();
                assert_eq!(e, "initfs.img holds a passphrase of the tests");
            }
        }

        // The entropy service's seed hook, by the marker it really has.
        let mut w = Writer::program();
        w.patch(layout::DATA + 0x900, SEED_HOOK_MARKER);
        let e = production_image("initfs.img", &image_with(w.build())).unwrap_err();
        assert!(e.contains("ASPIS-ENTROPY-HOOK"), "{e}");
        let hook = include_str!("../../crates/entropy/src/hook.rs");
        assert!(hook.contains("*b\"ASPIS-ENTROPY-HOOK\""));
        // The time service's, the same way.
        let mut w = Writer::program();
        w.patch(layout::DATA + 0x900, TIME_HOOK_MARKER);
        let e = production_image("initfs.img", &image_with(w.build())).unwrap_err();
        assert!(e.contains("ASPIS-TIME-HOOK!"), "{e}");
        let hook = include_str!("../../crates/time/src/hook.rs");
        assert!(hook.contains("*b\"ASPIS-TIME-HOOK!\""));
        // And the test flows', by theirs.
        let mut w = Writer::program();
        w.patch(layout::DATA + 0x900, TEST_FLOWS_MARKER);
        let e = production_image("initfs.img", &image_with(w.build())).unwrap_err();
        assert!(e.contains("ASPIS-TEST-FLOWS"), "{e}");
        let policy = include_str!("../../crates/net/src/policy.rs");
        assert!(policy.contains("Some(\"ASPIS-TEST-FLOWS\")"));
        // The variable that divides the server's limits of time is read only
        // where that marker is.
        let server = include_str!("../../programs/ip-server/src/main.rs");
        assert_eq!(server.matches("p.text(\"hurry\")").count(), 1);
        let (_, hurry) = server.split_once("fn hurry(p: ").unwrap();
        assert!(
            hurry
                .split_once("\n}\n")
                .unwrap()
                .0
                .contains("p.text(\"hurry\")")
        );
        assert!(server.contains("#[cfg(feature = \"test-flows\")]\nfn hurry(p: "));

        // The network server's test identity: its marker, and each key of the
        // tests, without the rest of a certificate.
        let mut w = Writer::program();
        w.patch(layout::DATA + 0x900, TEST_IDENTITY_MARKER);
        let e = production_image("initfs.img", &image_with(w.build())).unwrap_err();
        assert!(e.contains("ASPIS-TEST-IDENT"), "{e}");
        let identity = include_str!("../../programs/network-server/src/test_identity.rs");
        assert!(identity.contains("*b\"ASPIS-TEST-IDENT\""));
        let keys = x509_test_keys();
        assert!(keys.len() >= 5, "{}", keys.len());
        for key in keys {
            let mut w = Writer::program();
            w.patch(layout::DATA + 0x900, &key);
            let e = production_image("initfs.img", &image_with(w.build())).unwrap_err();
            assert!(e.contains("a key of crates/x509's tests"), "{e}");
        }

        // The time servers of the tests, by the marker, by a name, and by each
        // of their roots.
        let servers = include_str!("../../programs/network-time/src/test_servers.rs");
        assert!(servers.contains("MARKER: &str = \"ASPIS-TEST-TIME-SERVERS\";"));
        assert_eq!(servers.matches(".example.test\"").count(), 5);
        let mut octets: Vec<(&[u8], &str)> = vec![
            (TIME_SERVERS_MARKER, "ASPIS-TEST-TIME-SERVERS"),
            (b"three.example.test", "the name of a test's time server"),
        ];
        for (n, root) in ('a'..).zip(TEST_ROOTS) {
            assert!(servers.contains(&format!("../roots/test-{n}.der")));
            octets.push((root, "the root of a test's time server"));
        }
        assert_eq!(servers.matches("include_bytes!").count(), TEST_ROOTS.len());
        for (octets, says) in octets {
            let image = image_that_asks("network-time", &[octets]);
            let e = production_image("initfs.img", &image).unwrap_err();
            assert!(e.contains(says), "{e}");
        }

        // The policy decision point's fixed hash key, the same way.
        let mut w = Writer::program();
        w.patch(layout::DATA + 0x900, FIXED_KEY_MARKER);
        let e = production_image("initfs.img", &image_with(w.build())).unwrap_err();
        assert!(e.contains("ASPIS-PDP-FIXED-KEY"), "{e}");
        let pdp = include_str!("../../std-programs/pdp/src/fixed.rs");
        assert!(pdp.contains("*b\"ASPIS-PDP-FIXED-KEY\""));

        // The realm of the tests, and the program that serves it.
        for (marker, source) in [
            (
                TEST_REALM_MARKER,
                include_str!("../../std-programs/pdp/src/realm.rs"),
            ),
            (
                TEST_TREE_MARKER,
                include_str!("../../programs/test-tree/src/lib.rs"),
            ),
        ] {
            let mut w = Writer::program();
            w.patch(layout::DATA + 0x900, marker);
            let e = production_image("initfs.img", &image_with(w.build())).unwrap_err();
            let text = str::from_utf8(marker).unwrap();
            assert!(e.contains(text), "{e}");
            assert!(source.contains(&format!("*b\"{text}\"")), "{text}");
        }

        // ASPIS's `std`, by the marker it really has, isn't a test's marker.
        let pal = include_str!("../../third_party/rust-std/aspis/pal.rs");
        assert!(pal.contains("*b\"ASPIS-STD-1\""));
        assert!(!TEST_MARKERS.contains(&STD_MARKER));

        // The enterprise number for documentation, inside a certificate
        // policy, say, or as a constant of a program's.
        let mut w = Writer::program();
        w.patch(layout::DATA + 0x900, &EXAMPLE_NUMBER);
        let planted = image_with(w.build());
        let e = production_image("initfs.img", &planted).unwrap_err();
        assert!(e.contains("32473"), "{e}");
        // Its neighbor isn't it.
        let mut neighbor = EXAMPLE_NUMBER;
        neighbor[7] += 1;
        let mut w = Writer::program();
        w.patch(layout::DATA + 0x900, &neighbor);
        assert_eq!(
            production_image("initfs.img", &image_with(w.build())),
            Ok(())
        );

        // The mark of a recovery key in the open, wherever it is, and those of
        // the ceremony's other areas anywhere but in its own program.
        let mut w = Writer::program();
        w.patch(layout::DATA + 0x900, OPEN_KEY);
        let planted = w.build();
        for name in [programs::CEREMONY.entry, "kernel.elf"] {
            let e = production_image(name, &planted).unwrap_err();
            assert!(e.contains("recovery key in the open"), "{e}");
        }
        let e = production_image("initfs.img", &image_with(planted)).unwrap_err();
        assert!(e.contains("recovery key in the open"), "{e}");
        for area in CEREMONY_AREAS {
            let mut w = Writer::program();
            w.patch(layout::DATA + 0x900, area);
            let planted = w.build();
            let its_own = production_image(programs::CEREMONY.entry, &planted);
            assert_eq!(its_own, Ok(()));
            let e = production_image("initfs.img", &image_with(planted)).unwrap_err();
            assert!(e.contains("a part of the realm ceremony"), "{e}");
        }
        assert!(
            include_str!("../../programs/ceremony/src/rounds.rs")
                .contains(str::from_utf8(NO_REALM).unwrap())
        );

        // An image initfs refuses.
        let e = production_image("initfs.img", b"ASPISIMG but not one").unwrap_err();
        assert!(e.starts_with("initfs.img: "), "{e}");
    }

    /// An image whose one program has these octets. As no ELF file is around
    /// them, all of it counts as loaded.
    fn image_that_asks(name: &str, what: &[&[u8]]) -> Vec<u8> {
        let mut b = initfs::Builder::new(initfs::MIN_ALIGNMENT);
        b.manifest(b"manifest".to_vec());
        b.add(name, initfs::Kind::Executable, what.join(&0))
            .unwrap();
        b.build().unwrap()
    }

    /// Production's `network-time` has a real server's name and every root of
    /// the list. A test's has its own servers and nothing of those. Each check
    /// sees what is missing, and what is too much.
    #[test]
    fn an_image_has_the_time_servers_that_it_should() {
        let image = image_that_asks;
        let real = [&[REAL_SERVER][..], &REAL_ROOTS].concat();
        let theirs = [&[TIME_SERVERS_MARKER, TEST_NAMES][..], &TEST_ROOTS].concat();
        assert_eq!(asks_the_real_servers(&image("network-time", &real)), Ok(()));
        assert_eq!(check_time_servers(&image("network-time", &theirs)), Ok(()));
        for n in 0..real.len() {
            let mut some = real.clone();
            let one = some.remove(n);
            assert!(asks_the_real_servers(&image("network-time", &some)).is_err());
            let more = [&theirs[..], &[one]].concat();
            let e = check_time_servers(&image("network-time", &more)).unwrap_err();
            assert!(e.contains("knows a real time server"), "{e}");
        }
        for n in 0..theirs.len() {
            let mut some = theirs.clone();
            some.remove(n);
            assert!(check_time_servers(&image("network-time", &some)).is_err());
        }
        // Another program's don't count.
        assert!(asks_the_real_servers(&image("time-service", &real)).is_err());
        assert!(check_time_servers(&image("time-service", &theirs)).is_err());

        // xtask doesn't link the list, so it reads it.
        let roots = include_str!("../../crates/public-cert/src/roots.rs");
        for file in [
            "isrg-root-x1",
            "harica-tls-rsa-root-ca-2021",
            "digicert-global-root-g2",
        ] {
            assert!(roots.contains(&format!("include_bytes!(\"../roots/{file}.der\")")));
        }
        let all = roots.matches("include_bytes!(").count();
        assert_eq!(all, REAL_ROOTS.len());
        let servers = include_str!("../../crates/public-cert/src/servers.rs");
        assert!(servers.contains(std::str::from_utf8(REAL_SERVER).unwrap()));
    }

    /// Cedar's programs have ASPIS's `std`, and nothing else does (ADR 0090,
    /// rule 3).
    #[test]
    fn an_image_has_std_in_cedars_programs_alone() {
        let program = |at: Option<u64>| {
            let mut w = Writer::program();
            if let Some(at) = at {
                w.patch(at, STD_MARKER);
            }
            w.build()
        };
        let (loaded, unloaded) = (Some(layout::RELRO + 0x40), Some(layout::DATA + 0x900));
        let image = |root, other: Option<(&str, Vec<u8>)>| {
            let mut b = initfs::Builder::new(initfs::MIN_ALIGNMENT);
            b.manifest(b"manifest".to_vec());
            b.add(
                initfs::ROOT_SERVER_NAME,
                initfs::Kind::Executable,
                program(root),
            )
            .unwrap();
            if let Some((name, data)) = other {
                b.add(name, initfs::Kind::Executable, data).unwrap();
            }
            production_image("initfs.img", &b.build().unwrap())
        };
        assert_eq!(image(None, None), Ok(()));
        assert_eq!(image(None, Some(("pdp", program(loaded)))), Ok(()));
        // A listed one without it, or with it where nothing loads it.
        for at in [None, unloaded] {
            let e = image(None, Some(("pdp", program(at)))).unwrap_err();
            assert_eq!(e, "pdp lacks the marker of ASPIS's std");
        }
        // A stray one, loaded or not.
        for at in [loaded, unloaded] {
            let e = image(None, Some(("pdp-2", program(at)))).unwrap_err();
            assert!(e.starts_with("pdp-2 has Rust's std"), "{e}");
            let e = image(at, Some(("pdp", program(loaded)))).unwrap_err();
            assert!(e.starts_with("root-server has Rust's std"), "{e}");
        }
        // Data isn't one of Cedar's programs, whatever its name.
        let mut b = initfs::Builder::new(initfs::MIN_ALIGNMENT);
        b.manifest(STD_MARKER.to_vec());
        b.add(
            initfs::ROOT_SERVER_NAME,
            initfs::Kind::Executable,
            program(None),
        )
        .unwrap();
        let e = production_image("initfs.img", &b.build().unwrap()).unwrap_err();
        assert!(e.contains("has Rust's std"), "{e}");
        // The kernel and the stub.
        for name in ["kernel.elf", "aspis.efi"] {
            let e = production_image(name, STD_MARKER).unwrap_err();
            assert!(e.starts_with(&format!("{name} has Rust's std")), "{e}");
        }
    }

    /// A production key service without the seal is refused, by itself and in an
    /// image. The labels are those of the seal.
    #[test]
    fn a_production_key_service_seals_its_slot() {
        let name = programs::KEY_SERVICE.entry;
        let [iv, body_key] = SLOT_LABELS;
        let (loaded, unloaded) = (layout::RELRO + 0x40, layout::DATA + 0x900);
        let program = |labels: &[(u64, &[u8])]| {
            let mut w = Writer::program();
            for (at, label) in labels {
                w.patch(*at, label);
            }
            w.build()
        };
        let both = |program: Vec<u8>| {
            let alone = production_image(name, &program);
            let mut b = initfs::Builder::new(initfs::MIN_ALIGNMENT);
            b.manifest(b"manifest".to_vec());
            for (name, data) in [
                (initfs::ROOT_SERVER_NAME, Writer::program().build()),
                (name, program),
            ] {
                b.add(name, initfs::Kind::Executable, data).unwrap();
            }
            assert_eq!(production_image("initfs.img", &b.build().unwrap()), alone);
            alone
        };
        let good = [(loaded, iv), (loaded + 0x40, body_key)];
        assert_eq!(both(program(&good)), Ok(()));
        for (labels, lacks) in [
            (&[][..], "slot iv"),
            (&good[..1], "slot body key"),
            (&good[1..], "slot iv"),
            (&[good[0], (unloaded, body_key)], "slot body key"),
        ] {
            let e = both(program(labels)).unwrap_err();
            assert!(e.contains(&format!("\"aspis-seal/1 {lacks}\"")), "{e}");
        }
        // Another program needs none.
        assert_eq!(production_image("storage-server", &program(&[])), Ok(()));

        let seal = include_str!("../../crates/seal/src/shared.rs");
        for label in SLOT_LABELS {
            let text = String::from_utf8_lossy(&label[..label.len() - 1]);
            assert!(seal.contains(&format!("b\"{text}\\0\";")), "{text}");
        }
    }

    /// A production image must have a root server, an executable of the
    /// reserved name (ADR 0073, rule 10): both the build's step and the
    /// check of the finished image refuse one without it.
    #[test]
    fn a_production_image_has_a_root_server() {
        let why = "no executable entry named root-server";
        let clean = Writer::program().build();
        // The finished image: no entry, and a program of another name. The
        // builder refuses the reserved name for anything but a program.
        let image = |name: Option<&str>| {
            let mut b = initfs::Builder::new(initfs::MIN_ALIGNMENT);
            b.manifest(b"manifest".to_vec());
            if let Some(name) = name {
                b.add(name, initfs::Kind::Executable, clean.clone())
                    .unwrap();
            }
            b.build().unwrap()
        };
        for name in [None, Some("root-servers")] {
            let e = production_image("initfs.img", &image(name)).unwrap_err();
            assert!(e.contains(why), "{name:?}: {e}");
        }

        // The build's step. A test image isn't held to it.
        let file = build_dir().join("xtask-test-root-server.elf");
        fs::create_dir_all(build_dir()).unwrap();
        fs::write(&file, &clean).unwrap();
        let built = |entry| programs::Built {
            entry,
            file: file.clone(),
        };
        let make = |flavor, programs: &[programs::Built]| {
            initfs_image(flavor, b"manifest".to_vec(), programs, Vec::new())
        };
        for programs in [vec![], vec![built("root-servers")]] {
            let e = make(Flavor::Production, &programs).unwrap_err();
            assert!(e.contains(why), "{e}");
            assert!(make(Flavor::Test, &programs).is_ok());
        }
        let img = make(Flavor::Production, &[built(initfs::ROOT_SERVER_NAME)]).unwrap();
        assert_eq!(production_image("initfs.img", &img), Ok(()));
        fs::remove_file(&file).unwrap();
    }

    /// The test image's check: each test program carries the marker in
    /// what it loads, and the test root program the trap's svc too.
    #[test]
    fn the_test_programs_check() {
        let program = |marker_at: u64, svc_at: u64| {
            let mut w = Writer::program();
            w.patch(marker_at, RT_TEST_MARKER);
            w.patch(svc_at, &svc_trap());
            w.build()
        };
        let image = |root: Vec<u8>, child: Vec<u8>| {
            let mut b = initfs::Builder::new(initfs::MIN_ALIGNMENT);
            b.manifest(Vec::new());
            b.add(initfs::ROOT_SERVER_NAME, initfs::Kind::Executable, root)
                .unwrap();
            b.add("test-child", initfs::Kind::Executable, child)
                .unwrap();
            b.build().unwrap()
        };
        let good = program(layout::RELRO + 0x40, layout::TEXT + 0x10);
        assert_eq!(
            check_test_programs(&image(good.clone(), good.clone()), "test-child", false),
            Ok(())
        );

        // The UART read's svc is asked for only of a program that reads.
        let e = check_test_programs(&image(good.clone(), good.clone()), "test-child", true)
            .unwrap_err();
        assert!(e.contains("root-server lacks the UART read's svc"), "{e}");
        let mut w = Writer::program();
        w.patch(layout::RELRO + 0x40, RT_TEST_MARKER);
        w.patch(layout::TEXT + 0x10, &svc_trap());
        w.patch(layout::TEXT + 0x14, &svc_uart());
        assert_eq!(
            check_test_programs(&image(w.build(), good.clone()), "test-child", true),
            Ok(())
        );

        // The marker past every segment's file data isn't loaded.
        let unloaded = program(layout::DATA + 0x800, layout::TEXT + 0x10);
        let e =
            check_test_programs(&image(good.clone(), unloaded), "test-child", false).unwrap_err();
        assert!(e.contains("test-child lacks ASPIS-RT-TESTING"), "{e}");
        let no_svc = program(layout::RELRO + 0x40, layout::DATA + 0x800);
        let e = check_test_programs(&image(no_svc, good.clone()), "test-child", false).unwrap_err();
        assert!(e.contains("root-server lacks the test trap's svc"), "{e}");
        // The child reports through its exit status: no svc is needed.
        let no_svc = program(layout::RELRO + 0x40, layout::DATA + 0x800);
        assert_eq!(
            check_test_programs(&image(good.clone(), no_svc), "test-child", false),
            Ok(())
        );

        let mut b = initfs::Builder::new(initfs::MIN_ALIGNMENT);
        b.manifest(Vec::new());
        b.add(initfs::ROOT_SERVER_NAME, initfs::Kind::Executable, good)
            .unwrap();
        let e = check_test_programs(&b.build().unwrap(), "test-child", false).unwrap_err();
        assert!(e.contains("no test-child entry"), "{e}");
    }

    /// The boot test's image: its root server carries the monitor's marker
    /// in what it loads, and the UART read's svc.
    #[test]
    fn the_monitors_check() {
        let with = |early: &[u8], marker_at: u64, svc_at: u64| {
            let mut w = Writer::program();
            w.patch(marker_at, MONITOR_MARKER);
            w.patch(marker_at + 0x20, early);
            w.patch(svc_at, &svc_uart());
            w.build()
        };
        let program = |marker_at, svc_at| with(EARLY_OFF_MARKER, marker_at, svc_at);
        let image = |name: &str, program: Vec<u8>| {
            let mut b = initfs::Builder::new(initfs::MIN_ALIGNMENT);
            b.manifest(Vec::new());
            b.add(name, initfs::Kind::Executable, program).unwrap();
            b.build().unwrap()
        };
        let (rodata, text) = (layout::RELRO + 0x40, layout::TEXT + 0x10);
        let unloaded = layout::DATA + 0x800;
        let check = |marker_at, svc_at| {
            check_monitor(&image(initfs::ROOT_SERVER_NAME, program(marker_at, svc_at)))
        };
        assert_eq!(check(rodata, text), Ok(()));
        let e = check(unloaded, text).unwrap_err();
        assert!(e.contains("lacks ASPIS-BOOT-MONITOR"), "{e}");
        let without = with(b"another", rodata, text);
        let e = check_monitor(&image(initfs::ROOT_SERVER_NAME, without)).unwrap_err();
        assert!(e.contains("lacks ASPIS-EARLY-OFF"), "{e}");
        let e = check(rodata, unloaded).unwrap_err();
        assert!(e.contains("lacks the UART read's svc"), "{e}");
        let e = check_monitor(&image("test-entry", program(rodata, text))).unwrap_err();
        assert!(e.contains("no root server"), "{e}");
    }

    /// The boot test's image with the IP server: the entropy service itself
    /// carries the seed hook's marker in what it loads, and the IP server the
    /// test flows'. That of the time service, its hook's. And that of the
    /// trial, the policy decision point's fixed key.
    #[test]
    fn the_check_of_a_programs_marker() {
        let image = |name: &str, marker_at: u64, marker: &[u8]| {
            let mut w = Writer::program();
            w.patch(marker_at, marker);
            let mut b = initfs::Builder::new(initfs::MIN_ALIGNMENT);
            b.manifest(Vec::new());
            b.add(name, initfs::Kind::Executable, w.build()).unwrap();
            b.build().unwrap()
        };
        let (rodata, unloaded) = (layout::RELRO + 0x40, layout::DATA + 0x800);
        for (name, marker) in [
            ("entropy-service", SEED_HOOK_MARKER),
            ("ip-server", TEST_FLOWS_MARKER),
            ("time-service", TIME_HOOK_MARKER),
            ("pdp", FIXED_KEY_MARKER),
            ("pdp", TEST_REALM_MARKER),
            ("pdp", STD_MARKER),
            ("test-tree", TEST_TREE_MARKER),
        ] {
            let check = |n, at| check_marked(&image(n, at, marker), name, marker);
            assert_eq!(check(name, rodata), Ok(()));
            let e = check(name, unloaded).unwrap_err();
            let lacks = format!("lacks {}", String::from_utf8_lossy(marker));
            assert!(e.contains(&lacks), "{e}");
            let e = check("test-entry", rodata).unwrap_err();
            assert!(e.contains(&format!("has no {name}")), "{e}");
        }
    }

    /// The image with no root server keeps every other entry, and an image
    /// without one is refused.
    #[test]
    fn the_image_without_a_root_server() {
        let mut b = initfs::Builder::new(initfs::DEFAULT_ALIGNMENT);
        b.manifest(b"manifest".to_vec());
        for (name, kind) in [
            ("child", initfs::Kind::Executable),
            (initfs::ROOT_SERVER_NAME, initfs::Kind::Executable),
            ("plan", initfs::Kind::Data),
        ] {
            b.add(name, kind, name.as_bytes().to_vec()).unwrap();
        }
        let img = b.build().unwrap();
        let without = drop_root_server(&img).unwrap();
        let entries = |img: &[u8]| -> Vec<(String, initfs::Kind, Vec<u8>)> {
            let image = initfs::Image::parse(img).unwrap();
            image
                .entries()
                .map(|e| (e.name.to_string(), e.kind, e.data.to_vec()))
                .collect()
        };
        let mut want = entries(&img);
        want.retain(|(name, ..)| name != initfs::ROOT_SERVER_NAME);
        assert_eq!(entries(&without), want);
        assert_eq!(want.len(), 3);
        assert!(drop_root_server(&without).is_err());
    }

    #[test]
    fn a_manifest_that_turns_on_a_feature_is_found() {
        let names = |text| names_feature(text, "aspis-seal", "testing");
        assert!(names(
            "aspis-seal = { workspace = true, features = [\"testing\"] }"
        ));
        assert!(names("tests = [\"aspis-seal/testing\"]"));
        assert!(names("tests = [\"aspis-seal?/testing\"]"));
        assert!(names(
            "[dependencies.aspis-seal]\npath = \"x\"\nfeatures = [\"testing\"]"
        ));
        assert!(!names("aspis-seal.workspace = true # never \"testing\""));
        assert!(!names(
            "aspis-call = { path = \"x\", features = [\"testing\"] }"
        ));

        assert!(may_test_seal("crates/seal/Cargo.toml") && may_test_seal("fuzz/gate/Cargo.toml"));
        for refused in [
            "boot/stub/Cargo.toml",
            "crates/keys/Cargo.toml",
            "Cargo.toml",
        ] {
            assert!(!may_test_seal(refused), "{refused}");
        }
        // The check sees the crate's own manifest, so it isn't blind.
        assert!(manifests_naming("aspis-seal", "testing").contains("crates/seal/Cargo.toml"));
    }

    /// The stub's manifest has the weak cost for a test build, and it may
    /// have it nowhere else. Nobody else may have it there either.
    #[test]
    fn the_stub_has_the_weak_cost_in_test_builds_alone() {
        let path = SEAL_IN_TEST_BUILDS;
        let real = fs::read_to_string(root().join(path)).unwrap();
        assert!(manifests_naming("aspis-seal", "testing").contains(path));
        assert!(seals_in_test_builds(path, &real));
        assert!(!seals_in_test_builds("crates/unlock/Cargo.toml", &real));
        assert_eq!(real.matches(TEST_START_ONLY_IN).count(), 1);
        for table in [
            "[dependencies]",
            "[target.'cfg(not(aspis_test_build))'.dependencies]",
            "[target.'cfg(target_os = \"uefi\")'.dependencies]",
        ] {
            let changed = real.replacen(TEST_START_ONLY_IN, table, 1);
            assert!(!seals_in_test_builds(path, &changed), "{table}");
        }
        for more in [
            "[features]\nweak = [\"aspis-seal/testing\"]",
            "[dependencies.aspis-seal]\nfeatures = [\"testing\"]",
        ] {
            assert!(!seals_in_test_builds(path, &format!("{real}\n{more}\n")));
        }
    }

    /// The tests of the provider's libraries and of the ceremony have the weak
    /// cost, and none of the libraries does.
    #[test]
    fn three_libraries_have_the_weak_cost_in_their_own_tests_alone() {
        for path in SEAL_IN_OWN_TESTS {
            has_the_weak_cost_in_its_own_tests_alone(path);
        }
    }

    fn has_the_weak_cost_in_its_own_tests_alone(path: &str) {
        let real = fs::read_to_string(root().join(path)).unwrap();
        assert!(manifests_naming("aspis-seal", "testing").contains(path));
        assert!(seals_in_own_tests(path, &real));
        assert!(!may_test_seal(path) && !names_seal_harmlessly(path, &real));
        for other in ["crates/keys/Cargo.toml", "programs/provider/Cargo.toml"] {
            assert!(!seals_in_own_tests(other, &real), "{other}");
        }
        // The same line among what the library itself takes.
        let line = "aspis-seal = { workspace = true, features = [\"passphrase\", \"testing\"] }";
        assert_eq!(real.matches(line).count(), 1);
        let library = real.replacen("[dependencies]\n", &format!("[dependencies]\n{line}\n"), 1);
        assert!(library != real && !seals_in_own_tests(path, &library));
        let renamed = real.replacen("[dev-dependencies]", "[build-dependencies]", 1);
        assert!(renamed != real && !seals_in_own_tests(path, &renamed));
        for more in [
            "[features]\nweak = [\"aspis-seal/testing\"]",
            "[features]\nweak = [\"aspis-seal?/testing\"]",
            "[dependencies.aspis-seal]\nfeatures = [\"testing\"]",
            "[target.'cfg(unix)'.dependencies]\naspis-seal = { features = [\"testing\"] }",
        ] {
            assert!(
                !seals_in_own_tests(path, &format!("{real}\n{more}\n")),
                "{more}"
            );
        }
    }

    /// Some manifests name aspis-seal beside other crates' `testing`. As they
    /// are that is no harm, and with one more word it is.
    #[test]
    fn some_manifests_may_name_aspis_seal() {
        let (paths, lines) = SEAL_BESIDE_TESTING;
        let read = |path: &str| fs::read_to_string(root().join(path)).unwrap();
        for line in lines {
            assert!(paths.iter().any(|p| read(p).contains(line)), "{line}");
        }
        for path in paths {
            let real = read(path);
            assert!(manifests_naming("aspis-seal", "testing").contains(*path));
            assert!(names_seal_harmlessly(path, &real));
            assert!(!names_seal_harmlessly("crates/keys/Cargo.toml", &real));
            for more in [
                "aspis-seal = { workspace = true, features = [\"testing\"] }",
                "aspis-seal = { workspace = true, features = [\"passphrase\", \"testing\"] }",
                "tests = [\"aspis-seal/testing\"]",
                "tests = [\"aspis-seal?/testing\"]",
                "[dependencies.aspis-seal]\nfeatures = [\"testing\"]",
            ] {
                let text = format!("{real}\n{more}\n");
                assert!(!names_seal_harmlessly(path, &text), "{path}: {more}");
            }
        }
    }

    /// Only a test may start with a known disk key.
    #[test]
    fn a_manifest_that_turns_on_the_known_disk_key_is_found() {
        let own = "crates/storage/Cargo.toml";
        let real = fs::read_to_string(root().join(own)).unwrap();
        assert!(
            real.contains("test-start = ["),
            "the feature has another name"
        );
        // Its own tests turn it on, and that is allowed.
        assert!(real.contains("\"test-start\"]"));
        assert!(!test_start_refused(own, &real));
        let server = "programs/storage-server/Cargo.toml";
        let other = "programs/root-server/Cargo.toml";
        for refused in [
            "[dependencies]\naspis-storage = { workspace = true, features = [\"test-start\"] }",
            "[features]\ntest = [\"aspis-storage/test-start\"]",
            "[features]\ntest = [\"aspis-storage?/test-start\"]",
            "[dependencies.aspis-storage]\nworkspace = true\nfeatures = [\"test-start\"]",
        ] {
            for path in [server, other] {
                assert!(test_start_refused(path, refused), "{path}: {refused}");
            }
        }
        // The storage server has it in a test build alone, and nobody else
        // has it even there.
        let real_server = fs::read_to_string(root().join(server)).unwrap();
        assert_eq!(real_server.matches(TEST_START_ONLY_IN).count(), 1);
        assert!(!test_start_refused(server, &real_server));
        assert!(test_start_refused(other, &real_server));
        for table in [
            "[dependencies.x]",
            "[target.'cfg(not(aspis_test_build))'.dependencies]",
            "[target.'cfg(target_os = \"none\")'.dependencies]",
        ] {
            let changed = real_server.replacen(TEST_START_ONLY_IN, table, 1);
            assert!(test_start_refused(server, &changed), "{table}");
        }
        // Nor may the crate turn it on for whoever takes it, by default or
        // through another feature of its own.
        for more in [
            "default = [\"test-start\"]",
            "default = ['test-start']",
            "models = [\"test-start\"]",
            "models = [\n    \"test-start\",\n]",
        ] {
            let changed = real.replacen("[features]\n", &format!("[features]\n{more}\n"), 1);
            assert_ne!(changed, real);
            assert!(test_start_refused(own, &changed), "{more}");
        }
        for allowed in [
            "[dependencies]\naspis-storage.workspace = true # not \"test-start\"",
            "[dev-dependencies]\naspis-storage = { path = \".\", features = [\"test-start\"] }",
        ] {
            assert!(!test_start_refused(server, allowed), "{allowed}");
        }
    }

    /// The marker's octets are what a certificate has for 1.3.6.1.4.1.32473:
    /// 1.3 in one octet, then each arc in groups of 7 bits.
    #[test]
    fn the_example_numbers_octets() {
        let arcs = [6u32, 1, 4, 1, 32473];
        let mut octets = vec![40 + 3];
        for arc in arcs {
            let groups = (0..5).rev().map(|i| (i, (arc >> (7 * i) & 0x7f) as u8));
            octets.extend(
                groups
                    .skip_while(|&(i, group)| i > 0 && group == 0)
                    .map(|(i, group)| if i > 0 { group | 0x80 } else { group }),
            );
        }
        assert_eq!(octets, EXAMPLE_NUMBER);
    }

    #[test]
    fn a_manifest_that_turns_on_x509s_testing_is_found() {
        let names = |text| names_feature(text, "aspis-x509", "testing");
        assert!(names(
            "aspis-x509 = { workspace = true, features = [\"testing\"] }"
        ));
        assert!(names("tests = [\"aspis-x509/testing\"]"));
        assert!(names("tests = [\"aspis-x509?/testing\"]"));
        assert!(names(
            "[dependencies.aspis-x509]\npath = \"x\"\nfeatures = [\"testing\"]"
        ));
        assert!(!names("aspis-x509.workspace = true # never \"testing\""));
        assert!(!names(
            "aspis-call = { path = \"x\", features = [\"testing\"] }"
        ));

        for allowed in ["crates/x509/Cargo.toml", "fuzz/gate/Cargo.toml"] {
            assert!(may_test_x509(allowed), "{allowed}");
        }
        for refused in [
            "Cargo.toml",
            "crates/x509-more/Cargo.toml",
            "programs/fuzz/Cargo.toml",
        ] {
            assert!(!may_test_x509(refused), "{refused}");
        }
        // The check sees the crate's own manifest, so it isn't blind.
        assert!(manifests_naming("aspis-x509", "testing").contains("crates/x509/Cargo.toml"));

        // Another crate's `testing` beside a plain aspis-x509.
        let others = "aspis-call = { path = \"x\", features = [\"testing\"] }\n";
        let plain = "aspis-x509 = { path = \"x\" } # no \"testing\"\n";
        let beside = |more: &str| without_features(&format!("{others}{more}"), "aspis-x509");
        assert!(beside(plain));
        // And beside the number for examples, which has a list of its own.
        let example = "aspis-x509 = { path = \"x\", features = [\"example-number\"] }\n";
        assert!(beside(example) && beside(&format!("{plain}{example}")));
        for turns_on in [
            "aspis-x509 = { path = \"x\", features = [\"testing\"] }\n",
            "aspis-x509 = { path = \"x\", features = [\"example-number\", \"testing\"] }\n",
            "aspis-x509 = { path = \"x\", features = [\n\"testing\"] }\n",
            "aspis-x509 = {\npath = \"x\", features = [\"testing\"] }\n",
            "aspis-x509.features = [\"testing\"]\n",
            "aspis-x509 = { features = [\"example-number\"], features = [\"testing\"] }\n",
            "[dependencies.aspis-x509]\nfeatures = [\"testing\"]\n",
            "other = { package = \"aspis-x509\", features = [\"testing\"] }\n",
            "[features]\nmore = [\"aspis-x509/testing\"]\n",
        ] {
            assert!(!beside(turns_on), "{turns_on}");
            assert!(!beside(&format!("{plain}{turns_on}")), "{turns_on}");
        }
        // An optional one may be in a feature's list, and nothing of its own.
        let optional = "aspis-x509 = { path = \"x\", optional = true }\n";
        for (line, is_let) in [
            ("    \"dep:aspis-x509\",\n", true),
            ("    \"aspis-x509\",\n", false),
            ("    \"aspis-x509/testing\",\n", false),
            (
                "run = [\"dep:aspis-x509\", \"aspis-x509/testing\"]\n",
                false,
            ),
        ] {
            let text = format!("{line}{optional}");
            assert_eq!(without_features(&text, "aspis-x509"), is_let, "{line}");
        }
        for path in X509_BESIDE_TESTING {
            assert!(!may_test_x509(path), "{path}");
        }

        // The number for documentation is let through, and nothing beside it.
        let number = "aspis-x509 = { path = \"x\", features = [\"example-number\"] }\n";
        assert!(without_features(number, "aspis-x509"));
        for turns_on in [
            "aspis-x509 = { path = \"x\", features = [\"example-number\", \"testing\"] }\n",
            "aspis-x509 = { path = \"x\", features = [\"testing\"] }\n",
            "aspis-x509.features = [\"testing\"]\n",
            "[features]\nmore = [\"aspis-x509/testing\"]\n",
        ] {
            assert!(!without_features(turns_on, "aspis-x509"), "{turns_on}");
            assert!(!without_features(
                &format!("{number}{turns_on}"),
                "aspis-x509"
            ));
        }
    }

    /// `outside` is weaker than ADR 0003 asks for, so no program names it,
    /// and no library but the three that deal with public servers.
    #[test]
    fn the_outside_feature_has_its_own_list() {
        let names = |text| names_feature(text, "aspis-crypto", "outside");
        assert!(names(
            "aspis-crypto = { workspace = true, features = [\"outside\"] }"
        ));
        assert!(names("tls = [\"aspis-crypto/outside\"]"));
        assert!(names("tls = [\"aspis-crypto?/outside\"]"));
        assert!(!names("aspis-crypto.workspace = true # never \"outside\""));

        for allowed in CRYPTO_OUTSIDE_USERS {
            assert!(may_use_outside(allowed), "{allowed}");
            assert!(!allowed.starts_with("programs/"), "{allowed}");
        }
        for refused in [
            "Cargo.toml",
            "xtask/Cargo.toml",
            "crates/x509/Cargo.toml",
            "crates/quic/Cargo.toml",
            "crates/tls/Cargo.toml",
            "crates/public-cert-more/Cargo.toml",
            "crates/time/Cargo.toml",
            "programs/network-server/Cargo.toml",
            "tools/time-servers/Cargo.toml",
        ] {
            assert!(!may_use_outside(refused), "{refused}");
        }
        // Whoever depends on one of the three needs no name for it.
        let list = OUTSIDE_DEPENDENTS.map(String::from);
        let found: BTreeSet<_> = outside_dependents().into_iter().collect();
        assert_eq!(found, list.into(), "the check sees each of them");
        for refused in [
            "aspis-keys",
            "aspis-x509",
            "aspis-quic",
            "aspis-tls",
            "network-server",
            "xtask",
        ] {
            assert!(!may_depend_on_outside(refused), "{refused}");
        }
        // The check sees each manifest on the list, so it isn't blind.
        let found = manifests_naming("aspis-crypto", "outside");
        assert!(found.contains("crates/crypto/Cargo.toml"));
        for user in CRYPTO_OUTSIDE_USERS {
            assert!(found.contains(*user), "{user}");
        }
    }

    /// The verifier that takes any signature check stays with its crate's
    /// tests and the fuzz gate, and the check sees both.
    #[test]
    fn the_test_chains_reach_no_product() {
        let found = manifests_naming("aspis-public-cert", "test-chains");
        let expected = ["crates/public-cert/Cargo.toml", "fuzz/gate/Cargo.toml"];
        assert_eq!(found, expected.map(String::from).into());
        for path in found {
            assert!(may_test_public_cert(&path), "{path}");
        }
        for refused in ["tools/time-servers/Cargo.toml", "crates/nts/Cargo.toml"] {
            assert!(!may_test_public_cert(refused), "{refused}");
        }
    }

    /// The checker that takes a stand-in for signatures stays with its
    /// crate's tests and the fuzz gate, and the check sees both.
    #[test]
    fn the_stand_in_for_token_signatures_reaches_no_product() {
        let found = manifests_naming("aspis-token", "testing");
        let expected = [
            "crates/ceremony/Cargo.toml",
            "crates/enforce/Cargo.toml",
            "crates/login/Cargo.toml",
            "crates/provider-sessions/Cargo.toml",
            "crates/provider/Cargo.toml",
            "crates/rt/Cargo.toml",
            "crates/token/Cargo.toml",
            "fuzz/gate/Cargo.toml",
            "std-programs/pdp-check/Cargo.toml",
        ];
        assert_eq!(found, expected.map(String::from).into());
        for path in found {
            let beside = TOKEN_BESIDE_TESTING.contains(&path.as_str());
            assert_eq!(may_test_token(&path), !beside, "{path}");
        }
        // These crates' tests sign for real, or not at all.
        for path in TOKEN_BESIDE_TESTING {
            let real = fs::read_to_string(root().join(path)).unwrap();
            assert!(names_token_harmlessly(path, &real));
            assert!(!names_token_harmlessly("crates/keys/Cargo.toml", &real));
            for more in [
                "aspis-token = { path = \"../token\", features = [\"testing\"] }",
                "tests = [\"aspis-token/testing\"]",
                "[dependencies.aspis-token]\nfeatures = [\"testing\"]",
            ] {
                let text = format!("{real}\n{more}\n");
                assert!(!names_token_harmlessly(path, &text), "{path}: {more}");
            }
        }
        for refused in ["programs/oidc/Cargo.toml", "crates/rt/Cargo.toml"] {
            assert!(!may_test_token(refused), "{refused}");
        }
    }

    /// The documentation number may reach the tests and the test builds that
    /// need a realm, and nothing else. A library takes it for its tests
    /// alone, or every program that links the library would have it.
    #[test]
    fn the_documentation_number_has_its_own_list() {
        let dependency = "aspis-x509 = { path = \"x\", features = [\"example-number\"] }\n";
        let table = "[dependencies.aspis-x509]\npath = \"x\"\nfeatures = [\"example-number\"]\n";
        let product = format!("[dependencies]\n{dependency}[dev-dependencies]\n");
        let tests = format!(
            "[features]\n[dependencies]\naspis-x509 = {{ path = \"x\" }}\n\
             [dev-dependencies]\n{dependency}[lints]\nworkspace = true\n"
        );
        let tests_table = format!("[dependencies]\n[dev-{}", &table[1..]);
        for text in [&product, &tests, &tests_table, table] {
            assert!(names_feature(text, "aspis-x509", "example-number"));
        }

        for anywhere in [
            "crates/x509/Cargo.toml",
            "fuzz/Cargo.toml",
            "fuzz/gate/Cargo.toml",
            "programs/ceremony/Cargo.toml",
            "programs/authz-server/Cargo.toml",
            "programs/provider/Cargo.toml",
            "xtask/Cargo.toml",
        ] {
            assert!(may_use_example_number(anywhere, &product), "{anywhere}");
            assert!(may_use_example_number(anywhere, &tests), "{anywhere}");
        }
        for library in X509_EXAMPLE_TESTS {
            assert!(X509_EXAMPLE_USERS.contains(library), "{library}");
            assert!(may_use_example_number(library, &tests), "{library}");
            assert!(may_use_example_number(library, &tests_table), "{library}");
            let forwarded = format!("[features]\nx = [\"aspis-x509/example-number\"]\n{tests}");
            for text in [&product, table, &forwarded] {
                assert!(!may_use_example_number(library, text), "{library}: {text}");
            }
        }
        for refused in [
            "Cargo.toml",
            "crates/keys/Cargo.toml",
            "crates/ceremony-more/Cargo.toml",
            "programs/key-service/Cargo.toml",
            "programs/fuzz/Cargo.toml",
        ] {
            for text in [&product, &tests] {
                assert!(!may_use_example_number(refused, text), "{refused}");
            }
        }
        // Whoever may have the number doesn't get the validators with it.
        for path in X509_EXAMPLE_USERS {
            assert_eq!(may_test_x509(path), *path == "crates/x509/Cargo.toml");
        }
        // The check sees the crate's own manifest, so it isn't blind.
        assert!(
            manifests_naming("aspis-x509", "example-number").contains("crates/x509/Cargo.toml")
        );
    }

    /// A PE image of the sections `(name, raw data)`, with no optional
    /// header: what `loaded` reads of the stub.
    fn pe(sections: &[(&[u8; 8], &[u8])]) -> Vec<u8> {
        let pe = 0x40usize;
        let table = pe + 24;
        let mut data = table + 40 * sections.len();
        let mut b = vec![0u8; data];
        b[..2].copy_from_slice(b"MZ");
        b[0x3c..0x40].copy_from_slice(&(pe as u32).to_le_bytes());
        b[pe..pe + 4].copy_from_slice(b"PE\0\0");
        b[pe + 6..pe + 8].copy_from_slice(&(sections.len() as u16).to_le_bytes());
        for (i, (name, raw)) in sections.iter().enumerate() {
            let h = table + 40 * i;
            b[h..h + 8].copy_from_slice(&name[..]);
            b[h + 16..h + 20].copy_from_slice(&(raw.len() as u32).to_le_bytes());
            b[h + 20..h + 24].copy_from_slice(&(data as u32).to_le_bytes());
            data += raw.len();
        }
        for (_, raw) in sections {
            b.extend_from_slice(raw);
        }
        b
    }

    /// The production check reads every section of the stub but `.ksyms`,
    /// the panic symbol table, whose build ID could hold the test trap's
    /// encoding by chance (ADR 0061, rule 2).
    #[test]
    fn the_production_check_skips_the_symbol_table() {
        let trap = svc_trap();
        let image = pe(&[(b".text\0\0\0", &[1u8; 8]), (b".ksyms\0\0", &trap)]);
        let parts = loaded(&image);
        assert_eq!(parts, [&[1u8; 8][..]]);
        assert!(!holds(&parts, trap));
        assert_eq!(production_image("aspis.efi", &image), Ok(()));
        // The enterprise number for documentation is found in any section.
        let image = pe(&[(b".rdata\0\0", &[&[7; 3], &EXAMPLE_NUMBER[..]].concat())]);
        let e = production_image("aspis.efi", &image).unwrap_err();
        assert!(e.contains("32473"), "{e}");
        // The same octets in any other section are found.
        let image = pe(&[(b".text\0\0\0", &[1u8; 8]), (b".data\0\0\0", &trap)]);
        assert!(holds(&loaded(&image), trap));
        assert!(production_image("aspis.efi", &image).is_err());
    }
}
