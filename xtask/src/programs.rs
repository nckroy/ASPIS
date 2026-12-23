// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The user programs' build (ADR 0035, rules 3 and 5; kernel
//! specification K79): the programs the initial image carries.
//!
//! [`build`] builds each program of a flavor for `aarch64-unknown-none`
//! with the `user` profile, which is the release profile with fat LTO, in
//! its own target directory: `target/programs` for production and
//! `build/target-test-programs` for test builds (ADR 0036, rule 6). Each is
//! compiled with the PIE relocation model, which `.cargo/config.toml` sets
//! for the target and which the flavor's flags in
//! `CARGO_TARGET_AARCH64_UNKNOWN_NONE_RUSTFLAGS` add to, not replace. The
//! link flags come from each program's `build.rs`, so `cargo xtask build`
//! and clippy see one build, and they reach only the program's binary.
//! Every `build.rs` holds the same block of them, which this module's
//! tests check against `LINK_ARGS`. Each linked file is copied to
//! `build/<flavor>/programs/<name>.elf`, and [`check`]ed there.
//!
//! **The check.** Every build runs [`check`] on every program: `aspis-elf`
//! must accept it, under the policy every spawner and the boot stub apply
//! (K79), so a program the build makes is one the system can load. Beyond
//! that policy, ASPIS's own link promises that every `PT_LOAD` starts on a
//! page in the file (`-z separate-loadable-segments`), which the check
//! requires too. Relocations outside RELRO are printed, as information:
//! they are legal in a writable segment, and only cost a page of a
//! writable clone.
//!
//! **The initial image's entries.** Each program is an executable entry
//! of the flavor's `initfs.img`, under its [`Program::entry`] name. The
//! root server's entry, `root-server`, is the root server (C19) in a
//! production image and in the boot test's ([`BOOT_TEST`]), and the test
//! root program in the kernel tests' image (C17b).
//! The test image also carries `test-child-dirty-tail`
//! ([`dirty_tail`]).
//!
//! **Why fat LTO.** The prebuilt `core` isn't position-independent: its
//! read-only data holds absolute addresses, such as `core::fmt`'s vtables,
//! which `-z text` refuses as soon as a program formats a value. Fat LTO
//! compiles `core` again from its embedded bitcode with the program's
//! relocation model, so every dynamic relocation is `R_AARCH64_RELATIVE`
//! and lands in RELRO, the region made read-only after relocation
//! (decision 20; K79). `compiler_builtins` never takes part in LTO; its
//! few absolute addresses, in rare `f16` and `f128` routines, would fail
//! the link with a clear error.

use std::{env, fs, path::PathBuf, process::Command};

use aspis_elf::{PAGE, Plan, page_up};

use super::{Code, Flavor, build_dir, fail, root, run_cmd, rustflags, source_date_epoch};

/// The link flags every program's `build.rs` gives, one argument each,
/// none with a space (ADR 0035, rule 5; K79): a static PIE with no dynamic
/// linker, no relocation in a read-only segment, 4 KiB pages, every
/// `PT_LOAD` on its own file page, and no build ID.
#[cfg(test)]
const LINK_ARGS: [&str; 6] = [
    "-pie",
    "--no-dynamic-linker",
    "-ztext",
    "-zmax-page-size=4096",
    "-zseparate-loadable-segments",
    "--build-id=none",
];

/// One user program.
#[derive(Clone, Copy, Debug)]
pub struct Program {
    /// The Cargo package, whose one binary has the same name.
    pub package: &'static str,
    /// Its name: its directory is `programs/<name>`, and its file
    /// `build/<flavor>/programs/<name>.elf`.
    pub name: &'static str,
    /// Its entry's name in the initial image (module docs).
    pub entry: &'static str,
    /// The entry name of a copy with a dirty tail ([`dirty_tail`]), if the
    /// image carries one.
    pub dirty_tail: Option<&'static str>,
}

/// The root server (C19).
const ROOT_SERVER: Program = Program {
    package: "aspis-root-server",
    name: "root-server",
    entry: initfs::ROOT_SERVER_NAME,
    dirty_tail: None,
};

/// A program whose entry has its own name.
const fn program(package: &'static str, name: &'static str) -> Program {
    Program {
        package,
        name,
        entry: name,
        dirty_tail: None,
    }
}

/// The memory server (C83).
const MEMORY_SERVER: Program = program("aspis-memory-server", "memory-server");

/// The device manager and the drivers (C20b).
const DEVICE_MANAGER: Program = program("aspis-device-manager", "device-manager");
const PCIE: Program = program("aspis-pcie", "pcie");
const VIRTIO_BLK: Program = program("aspis-virtio-blk", "virtio-blk");
const VIRTIO_NET: Program = program("aspis-virtio-net", "virtio-net");
const VIRTIO_RNG: Program = program("aspis-virtio-rng", "virtio-rng");
const WATCHDOG: Program = program("aspis-watchdog", "watchdog");
const POWER_KEY: Program = program("aspis-power-key", "power-key");

/// The entropy service (C21).
const ENTROPY_SERVICE: Program = program("aspis-entropy-service", "entropy-service");
/// Its seed hook, which a test build alone has ([`features`]).
const SEED_HOOK: &str = "aspis-entropy-service/hook";

/// The storage server (C22).
pub const STORAGE_SERVER: Program = program("aspis-storage-server", "storage-server");

/// The display driver of the firmware's framebuffer (C24).
const BOOTFB: Program = program("aspis-bootfb", "bootfb");

/// The name service (C23).
const NAME_SERVICE: Program = program("aspis-name-service", "name-service");

/// The production image's programs: the root server, and the executables of
/// the boot manifest's entries.
const PRODUCTION: &[Program] = &[
    ROOT_SERVER,
    MEMORY_SERVER,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_BLK,
    VIRTIO_NET,
    WATCHDOG,
    POWER_KEY,
    VIRTIO_RNG,
    ENTROPY_SERVICE,
    BOOTFB,
    NAME_SERVICE,
];

/// The test image's programs: the test root program, as the root server;
/// the child it spawns, with its dirty-tail copy (C17b); and the server and
/// clients of its calls (C18).
const TEST: &[Program] = &[
    Program {
        package: "aspis-test-root",
        name: "test-root",
        entry: initfs::ROOT_SERVER_NAME,
        dirty_tail: None,
    },
    Program {
        package: "aspis-test-child",
        name: "test-child",
        entry: "test-child",
        dirty_tail: Some("test-child-dirty-tail"),
    },
    Program {
        package: "aspis-test-call",
        name: "test-call",
        entry: "test-call",
        dirty_tail: None,
    },
];

/// The kernel-call fuzzer's programs (C71): its supervisor, as the root
/// server, and the program whose threads make the calls. They are of the
/// test flavor, in an initial image of their own (`fuzz_kernel`).
pub const KERNEL_FUZZ: &[Program] = &[
    Program {
        package: "aspis-fuzz-root",
        name: "fuzz-root",
        entry: initfs::ROOT_SERVER_NAME,
        dirty_tail: None,
    },
    Program {
        package: "aspis-fuzz-worker",
        name: "fuzz-worker",
        entry: "fuzz-worker",
        dirty_tail: None,
    },
];

/// The program that the entries of the boot test are.
const TEST_ENTRY: Program = program("aspis-test-entry", "test-entry");
/// The one that its drivers' clients are (C20b).
const TEST_DEVICE: Program = program("aspis-test-device", "test-device");

/// The boot test's programs (C19): the root server itself, with the test
/// builds' flags, and the program that its entries are. They are of the
/// test flavor, in initial images of their own (`boot_test`).
pub const BOOT_TEST: &[Program] = &[ROOT_SERVER, TEST_ENTRY];

/// Those of the boots with the memory server (C83), so that the other
/// images don't grow.
pub const BOOT_TEST_MEMORY: &[Program] = &[ROOT_SERVER, TEST_ENTRY, MEMORY_SERVER];

/// Those of the boots with a watchdog (C73).
pub const BOOT_TEST_WATCHDOG: &[Program] = &[ROOT_SERVER, DEVICE_MANAGER, WATCHDOG, TEST_ENTRY];

/// The programs of the boot test's runs with the entropy service (C21).
pub const ENTROPY_TEST: &[Program] = &[ROOT_SERVER, ENTROPY_SERVICE, TEST_ENTRY];

/// The programs of its runs with the service and with the driver that is its
/// source (C21).
pub const ENTROPY_BUS_TEST: &[Program] = &[
    ROOT_SERVER,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_RNG,
    ENTROPY_SERVICE,
    TEST_ENTRY,
];

/// The programs of the boot test's device runs (C20b): production's, with the
/// test builds' flags, and the drivers' clients.
pub const DEVICE_TEST: &[Program] = &[
    ROOT_SERVER,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_BLK,
    VIRTIO_NET,
    WATCHDOG,
    POWER_KEY,
    VIRTIO_RNG,
    TEST_DEVICE,
];

/// The programs of its runs over production's own table (C73): production's,
/// with the two programs that its clients are.
pub const SERVERS_TEST: &[Program] = &[
    ROOT_SERVER,
    MEMORY_SERVER,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_BLK,
    VIRTIO_NET,
    WATCHDOG,
    POWER_KEY,
    VIRTIO_RNG,
    ENTROPY_SERVICE,
    BOOTFB,
    NAME_SERVICE,
    TEST_DEVICE,
    TEST_ENTRY,
];

/// Those of the boot test's runs of the storage server (C22), which only
/// builds for a test so far.
pub const STORE_TEST: &[Program] = &[
    ROOT_SERVER,
    TEST_ENTRY,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_BLK,
    STORAGE_SERVER,
];

/// The same with the memory server (C22).
pub const STORE_TEST_MEMORY: &[Program] = &[
    ROOT_SERVER,
    TEST_ENTRY,
    MEMORY_SERVER,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_BLK,
    STORAGE_SERVER,
];

/// The programs of its display runs (C24): the display driver, with the test
/// builds' flags, and its clients.
pub const DISPLAY_TEST: &[Program] = &[
    ROOT_SERVER,
    BOOTFB,
    program("aspis-test-display", "test-display"),
];

/// The programs of the boot test's runs with the name service (C23).
pub const NAMES_TEST: &[Program] = &[ROOT_SERVER, TEST_ENTRY, NAME_SERVICE];

/// A flavor's programs.
pub fn programs(flavor: Flavor) -> &'static [Program] {
    match flavor {
        Flavor::Production => PRODUCTION,
        Flavor::Test => TEST,
    }
}

/// Every program there is.
#[cfg(test)]
fn all() -> impl Iterator<Item = &'static Program> {
    PRODUCTION
        .iter()
        .chain(TEST)
        .chain(KERNEL_FUZZ)
        .chain(BOOT_TEST_MEMORY)
        .chain(BOOT_TEST_WATCHDOG)
        .chain(DEVICE_TEST)
        .chain(ENTROPY_TEST)
        .chain(ENTROPY_BUS_TEST)
        .chain(STORE_TEST)
        .chain(DISPLAY_TEST)
        .chain(NAMES_TEST)
        .chain(SERVERS_TEST)
}

/// The Cargo features that a build of `list` for `flavor` turns on. There is
/// one, and no production image may have it: the entropy service's seed hook,
/// with which all "randomness" comes from the kernel's command line (ADR
/// 0036, rule 7).
pub fn features(flavor: Flavor, list: &[Program]) -> Option<&'static str> {
    let has = list.iter().any(|p| p.package == ENTROPY_SERVICE.package);
    (flavor == Flavor::Test && has).then_some(SEED_HOOK)
}

/// The target directory of a flavor's programs: apart from the kernel's,
/// whose flags differ, and from the other flavor's (ADR 0036, rule 6).
pub fn target_dir(flavor: Flavor) -> PathBuf {
    match flavor {
        Flavor::Production => root().join("target/programs"),
        Flavor::Test => build_dir().join("target-test-programs"),
    }
}

/// A built program file and its entry name in the initial image.
#[derive(Clone, Debug)]
pub struct Built {
    pub entry: &'static str,
    pub file: PathBuf,
}

/// Builds `list`, programs of `flavor`'s (module docs), and returns the
/// files they were copied to, `build/<flavor>/programs/<name>.elf`, in
/// the list's order, each followed by its dirty-tail copy if it has
/// one, `build/<flavor>/programs/<copy's entry>.elf`.
pub fn build(flavor: Flavor, list: &[Program]) -> Vec<Built> {
    let out = flavor.out().join("programs");
    fs::create_dir_all(&out).unwrap();
    if list.is_empty() {
        return Vec::new();
    }
    let target = target_dir(flavor);
    let mut cmd = Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    cmd.current_dir(root())
        .env("SOURCE_DATE_EPOCH", source_date_epoch())
        .env("CARGO_TARGET_DIR", &target)
        // `Code::Other`: no second `-Crelocation-model=pie`, which the
        // config's target flags already give (module docs).
        .env(
            "CARGO_TARGET_AARCH64_UNKNOWN_NONE_RUSTFLAGS",
            rustflags(flavor, Code::Other),
        )
        .args(["build", "--locked", "--profile", "user"])
        .args(["--target", "aarch64-unknown-none"]);
    for p in list {
        cmd.args(["-p", p.package]);
    }
    if let Some(f) = features(flavor, list) {
        cmd.args(["--features", f]);
    }
    run_cmd(&mut cmd);

    let mut files = Vec::new();
    for p in list {
        let elf = target.join("aarch64-unknown-none/user").join(p.package);
        let dst = out.join(format!("{}.elf", p.name));
        fs::copy(&elf, &dst).unwrap_or_else(|e| fail(format!("{}: {e}", elf.display())));
        let file = fs::read(&dst).unwrap();
        match check(&file) {
            Ok(c) => eprintln!("xtask: {}: {c}", p.name),
            Err(e) => fail(format!("{}: {e}", dst.display())),
        }
        if p.entry == initfs::ROOT_SERVER_NAME
            && let Err(e) = check_root_server(&file)
        {
            fail(format!("{}: {e}", dst.display()));
        }
        files.push(Built {
            entry: p.entry,
            file: dst,
        });
        if let Some(entry) = p.dirty_tail {
            let (dirty, n) = dirty_tail(&file).unwrap_or_else(|e| fail(format!("{}: {e}", p.name)));
            let copy = out.join(format!("{entry}.elf"));
            fs::write(&copy, dirty).unwrap();
            eprintln!("xtask: {entry}: {n} octets past the writable segments' file data");
            files.push(Built { entry, file: copy });
        }
    }
    eprintln!(
        "xtask: built {} program{} in {}",
        list.len(),
        if list.len() == 1 { "" } else { "s" },
        out.display()
    );
    files
}

/// What [`check`] found in a program it passed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checked {
    /// Its plan.
    pub plan: Plan,
    /// Its relative relocations.
    pub relocations: u64,
    /// How many of them lie outside RELRO: in writable data, legal and
    /// reported as information (module docs).
    pub outside_relro: u64,
}

impl std::fmt::Display for Checked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} segments, {} KiB span, {} relocations ({} outside RELRO)",
            self.plan.segments().len(),
            self.plan.span().len() / 1024,
            self.relocations,
            self.outside_relro
        )
    }
}

/// Checks a built program (module docs): `aspis-elf` accepts it, and
/// every `PT_LOAD` starts on a page in the file.
pub fn check(file: &[u8]) -> Result<Checked, String> {
    let plan = aspis_elf::plan(file).map_err(|e| format!("aspis-elf refuses it: {e}"))?;
    for s in plan.segments() {
        if s.offset % PAGE != 0 {
            return Err(format!(
                "the PT_LOAD at {:#x} starts at file offset {:#x}, not on a page \
                 (-z separate-loadable-segments)",
                s.vaddr, s.offset
            ));
        }
    }
    let relro = plan.relro();
    let (mut relocations, mut outside_relro) = (0, 0);
    for r in aspis_elf::relocations(&plan, file) {
        let r = r.map_err(|e| format!("aspis-elf refuses a relocation: {e}"))?;
        relocations += 1;
        if !relro.is_some_and(|p| p.start <= r.offset && r.offset + 8 <= p.end) {
            outside_relro += 1;
        }
    }
    Ok(Checked {
        plan,
        relocations,
        outside_relro,
    })
}

/// Checks a program built as the initial image's `root-server` against
/// the stub's refusals beyond the policy (`bootinfo::root`): no `PT_TLS`,
/// no stack request above the root server's, and program headers in a
/// read-only segment. So a root server the stub would refuse fails the
/// build, not the boot.
pub fn check_root_server(file: &[u8]) -> Result<(), String> {
    let plan = aspis_elf::plan(file).map_err(|e| format!("aspis-elf refuses it: {e}"))?;
    bootinfo::root::record_for(&plan, PAGE, bootinfo::ROOT_SERVER_BASE)
        .map(|_| ())
        .map_err(|e| format!("the stub would refuse it as root-server: {e}"))
}

/// The octet a dirty tail holds.
pub const DIRTY: u8 = 0xaa;

/// A copy of a program whose file holds [`DIRTY`] octets where a spawner
/// must not let them through (K66): in each writable segment's last file
/// page, past its file data, up to the page's end or the file's. The
/// loaded segment's memory there is a zero-filled tail, so a spawner that
/// clones the segment's file pages must zero those octets. Octets inside
/// any `PT_LOAD`'s file data are left alone, so the copy loads the same
/// program; what is overwritten is padding, or data no loader reads, such
/// as debugging information. Returns the copy and the number of octets
/// written, and refuses a program with no such octet, so the test that
/// spawns the copy always tests something.
pub fn dirty_tail(file: &[u8]) -> Result<(Vec<u8>, usize), String> {
    let plan = aspis_elf::plan(file).map_err(|e| format!("aspis-elf refuses it: {e}"))?;
    let segs = plan.segments();
    let in_file_data = |at: u64| {
        segs.iter()
            .any(|s| at >= s.offset && at - s.offset < s.filesz)
    };
    let mut out = file.to_vec();
    // Two segments' tails can share a file page (`-z separate-code`), so
    // the octets written are counted once each.
    let mut dirty = vec![false; file.len()];
    for s in segs.iter().filter(|s| s.writable() && s.filesz > 0) {
        let from = s.offset + s.filesz;
        let to = page_up(from)
            .ok_or("a segment ends past the address space")?
            .min(file.len() as u64);
        for at in (from..to).filter(|&at| !in_file_data(at)) {
            out[at as usize] = DIRTY;
            dirty[at as usize] = true;
        }
    }
    let written = dirty.iter().filter(|&&d| d).count();
    if written == 0 {
        return Err("no writable segment has a tail in its last file page".into());
    }
    match aspis_elf::plan(&out) {
        Ok(p) if p == plan => Ok((out, written)),
        _ => Err("the dirty-tail copy doesn't load as the program does".into()),
    }
}

/// The shared block of a program's `build.rs`: the text from its
/// `// BEGIN the user-program link.` line to its `// END the user-program
/// link.` line, both included, or `None` if either is missing.
#[cfg(test)]
fn link_block(build_rs: &str) -> Option<&str> {
    let start = build_rs.find("// BEGIN the user-program link.")?;
    const END: &str = "// END the user-program link.";
    let end = start + build_rs[start..].find(END)? + END.len();
    Some(&build_rs[start..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The seed hook is in the entropy service of a test build, and in no
    /// production program.
    #[test]
    fn only_a_test_build_has_the_seed_hook() {
        for list in [PRODUCTION, ENTROPY_TEST] {
            assert_eq!(features(Flavor::Production, list), None);
            assert_eq!(features(Flavor::Test, list), Some(SEED_HOOK));
        }
        for list in [TEST, KERNEL_FUZZ, BOOT_TEST, DEVICE_TEST] {
            assert_eq!(features(Flavor::Test, list), None);
        }
    }

    /// Every program's `build.rs` holds the same link block, and it gives
    /// exactly [`LINK_ARGS`], in order (module docs).
    #[test]
    fn every_program_links_the_same_way() {
        let mut first: Option<(String, String)> = None;
        for p in all() {
            let dir = format!("programs/{}", p.name);
            let path = root().join(&dir).join("build.rs");
            let text =
                fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            let block = link_block(&text)
                .unwrap_or_else(|| panic!("{}: no user-program link block", path.display()))
                .to_string();
            // The quoted arguments of the block's flag list, in order.
            let args: Vec<&str> = block
                .lines()
                .map(str::trim)
                .filter_map(|l| l.strip_prefix('"')?.strip_suffix("\","))
                .collect();
            assert_eq!(args, LINK_ARGS, "{}", path.display());
            assert!(
                args.iter().all(|a| !a.contains(char::is_whitespace)),
                "{}: a link flag holds a space",
                path.display()
            );
            match &first {
                None => first = Some((block, dir)),
                Some((b, dir)) => assert_eq!(
                    &block,
                    b,
                    "{}'s link block differs from {dir}'s",
                    path.display()
                ),
            }
        }
        assert!(first.is_some(), "no programs");
    }

    /// The check passes ASPIS's own layout, counting a relocation outside
    /// RELRO, and refuses what `aspis-elf` refuses and a `PT_LOAD` that
    /// starts mid-page in the file.
    #[test]
    fn the_check() {
        use aspis_elf::writer::Writer;
        use aspis_elf::{DT_TEXTREL, Error, PT_LOAD, PT_TLS};

        let c = check(&Writer::program().build()).unwrap();
        assert_eq!((c.relocations, c.outside_relro), (3, 1));
        assert_eq!(c.plan.segments().len(), 4);
        assert_eq!(
            c.to_string(),
            "4 segments, 16 KiB span, 3 relocations (1 outside RELRO)"
        );

        // lld's -z separate-code layout: legal for aspis-elf, but not
        // what ASPIS's link gives.
        let e = check(&Writer::separate_code().build()).unwrap_err();
        assert!(e.contains("not on a page"), "{e}");

        let mut w = Writer::program();
        w.dynamic.push((DT_TEXTREL, 0));
        let e = check(&w.build()).unwrap_err();
        assert!(e.contains(Error::TextRel.name()), "{e}");

        // A load with no file data starts on a page too: its offset is.
        let mut w = Writer::program();
        let d = w
            .phdrs
            .iter_mut()
            .filter(|p| p.kind == PT_LOAD)
            .nth(3)
            .unwrap();
        d.offset = 0x3010;
        d.vaddr = 0x3010;
        d.filesz = 0;
        w.relas.pop();
        w.set_tag(aspis_elf::DT_RELASZ, 3 * 24);
        assert!(check(&w.build()).unwrap_err().contains("not on a page"));

        // Without RELRO, every relocation is outside it.
        let mut w = Writer::program();
        w.remove(aspis_elf::PT_GNU_RELRO);
        let c = check(&w.build()).unwrap();
        assert_eq!(c.outside_relro, 3);
        // A TLS segment is aspis-elf's to judge, and legal.
        let mut w = Writer::program();
        w.phdrs.push(aspis_elf::writer::Phdr {
            kind: PT_TLS,
            flags: aspis_elf::PF_R,
            offset: 0x2100,
            vaddr: 0x2100,
            filesz: 8,
            memsz: 16,
            align: 8,
        });
        assert!(check(&w.build()).is_ok());
        // But not as the root server, which the stub refuses with TLS.
        let e = check_root_server(&w.build()).unwrap_err();
        assert!(e.contains("thread-local storage"), "{e}");
        assert_eq!(check_root_server(&Writer::program().build()), Ok(()));
    }

    /// The dirty-tail copy: each writable segment's last file page past
    /// its file data, skipping other segments' file data, and nothing
    /// else.
    #[test]
    fn the_dirty_tail() {
        use aspis_elf::writer::{Writer, layout};

        let file = Writer::program().build();
        let (dirty, n) = dirty_tail(&file).unwrap();
        // RELRO's segment from 0x2800 and the data segment from 0x3010,
        // each to its page's end.
        assert_eq!(n, 0x800 + 0xff0);
        for (at, (&a, &b)) in file.iter().zip(&dirty).enumerate() {
            let at = at as u64;
            let tail = (0x2800..0x3000).contains(&at) || (0x3010..0x4000).contains(&at);
            assert_eq!(b, if tail { DIRTY } else { a }, "{at:#x}");
        }

        // lld's -z separate-code layout: the data segment's file data
        // lies in RELRO's segment's last file page, and is kept.
        let w = Writer::separate_code();
        let file = w.build();
        let (dirty, n) = dirty_tail(&file).unwrap();
        assert_eq!(&dirty[0x2800..0x2810], &file[0x2800..0x2810]);
        assert_eq!(dirty[0x2810], DIRTY);
        // The data segment's tail is the same file octets as RELRO's.
        assert_eq!(n, 0x3000 - 0x2810);
        assert!(
            dirty[0x3000..]
                .iter()
                .zip(&file[0x3000..])
                .all(|(a, b)| a == b)
        );

        // A file that ends inside the tail's page: only what is there.
        let mut w = Writer::program();
        w.len = layout::DATA + 0x20;
        let (dirty, n) = dirty_tail(&w.build()).unwrap();
        assert_eq!(dirty.len() as u64, layout::DATA + 0x20);
        assert_eq!(n, 0x800 + 0x10);

        // No tail to dirty: every writable segment's file data ends on a
        // page, or it has none.
        let mut w = Writer::program();
        w.load(2).filesz = 0x1000;
        w.load(3).filesz = 0;
        assert!(
            dirty_tail(&w.build())
                .unwrap_err()
                .contains("no writable segment")
        );
        assert!(dirty_tail(b"not an ELF file").is_err());
    }

    /// Each flavor has exactly one root server, and no two entries share a
    /// name.
    #[test]
    fn one_root_server_per_image() {
        for flavor in [Flavor::Production, Flavor::Test] {
            let list = programs(flavor);
            let roots = list
                .iter()
                .filter(|p| p.entry == initfs::ROOT_SERVER_NAME)
                .count();
            assert_eq!(roots, 1, "{}", flavor.name());
            let mut names: Vec<&str> = list
                .iter()
                .flat_map(|p| std::iter::once(p.entry).chain(p.dirty_tail))
                .collect();
            names.sort();
            let n = names.len();
            names.dedup();
            assert_eq!(names.len(), n, "{}", flavor.name());
            assert!(names.iter().all(|n| initfs::is_valid_name(n)));
        }
    }

    /// Every program is a workspace member, built for the target only.
    #[test]
    fn programs_are_workspace_members() {
        let manifest = fs::read_to_string(root().join("Cargo.toml")).unwrap();
        for p in all() {
            let dir = format!("programs/{}", p.name);
            assert!(
                manifest.contains(&format!("\"{dir}\",")),
                "{dir} isn't a workspace member"
            );
            let own = fs::read_to_string(root().join(&dir).join("Cargo.toml")).unwrap();
            assert!(
                own.contains(&format!("name = \"{}\"", p.package)),
                "{dir}: package name"
            );
        }
    }
}
