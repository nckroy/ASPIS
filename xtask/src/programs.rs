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
//!
//! **The programs with `std`** ([`STD_PROGRAMS`]; C26a) are in a workspace of
//! their own, `std-programs/`, with its own lock file. They are built the
//! same way, with the same profile and link, in a target directory of their
//! own, and with a private sysroot that holds ASPIS's `std` ([`std_lib`]). No
//! other program gets it.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::{env, fs};

use aspis_elf::{PAGE, Plan, page_up};

use super::{
    Code, FIXED_KEY_MARKER, Flavor, STD_MARKER, TEST_REALM_MARKER, build_dir, fail, has_marker,
    program_loaded, root, rpc_peer, run_cmd, rustflags, side_by_side, source_date_epoch, std_lib,
};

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
    /// Its name: its directory is [`Program::dir`], and its file
    /// `build/<flavor>/programs/<name>.elf`.
    pub name: &'static str,
    /// Its entry's name in the initial image (module docs).
    pub entry: &'static str,
    /// The entry name of a copy with a dirty tail ([`dirty_tail`]), if the
    /// image carries one.
    pub dirty_tail: Option<&'static str>,
}

impl Program {
    /// Whether it is one of the [`STD_PROGRAMS`].
    fn has_std(&self) -> bool {
        STD_PROGRAMS.iter().any(|p| p.package == self.package)
    }

    /// Whether it is one of the [`HEAP_PROGRAMS`].
    pub fn has_heap(&self) -> bool {
        HEAP_PROGRAMS.iter().any(|p| p.name == self.name)
    }

    /// Its directory in the repository.
    #[cfg(test)]
    fn dir(&self) -> String {
        let above = if self.has_std() {
            STD_WORKSPACE
        } else {
            "programs"
        };
        let twice = [
            (TEST_ENTRY_KEYS, TEST_ENTRY),
            (TEST_ENTRY_ENFORCE, TEST_ENTRY),
            (TEST_ENTRY_AUTHZ, TEST_ENTRY),
            (TEST_ENTRY_CHAIN, TEST_ENTRY),
            (TEST_ENTRY_LOGIN, TEST_ENTRY),
            (NETWORK_SERVER_NODE, NETWORK_SERVER),
            (NAME_SERVICE_PEOPLE, NAME_SERVICE),
            (TEST_DM_KEYS, TEST_DM),
            (DM_TRIAL, DM),
        ];
        let first = twice.iter().find(|(again, _)| again.name == self.name);
        let name = first.map_or(self.name, |(_, first)| first.name);
        format!("{above}/{name}")
    }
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
/// The driver of a virtio keyboard or tablet (C86), which only the boot test's
/// tables start so far.
const VIRTIO_INPUT: Program = program("aspis-virtio-input", "virtio-input");
/// The display driver of a virtio GPU (C48), which only the boot test's tables
/// start so far. The crate with its logic has the shorter name.
const VIRTIO_GPU: Program = program("aspis-virtio-gpu-program", "virtio-gpu");
const WATCHDOG: Program = program("aspis-watchdog", "watchdog");
const POWER_KEY: Program = program("aspis-power-key", "power-key");
/// The driver of the Raspberry Pi 4's random number generator. No machine of
/// QEMU's starts it.
const RNG200: Program = program("aspis-rng200", "rng200");
/// The driver of the Raspberry Pi 4's SD card, which only that board's image has
/// ([`raspberry_pi_4`]).
const EMMC2: Program = program("aspis-emmc2", "emmc2");

/// The entropy service (C21).
pub const ENTROPY_SERVICE: Program = program("aspis-entropy-service", "entropy-service");
/// Its seed hook, which a test build alone has ([`features`]).
const SEED_HOOK: &str = "aspis-entropy-service/hook";

/// The time service, and the driver of the hardware clock (C34a).
const TIME_SERVICE: Program = program("aspis-time-service", "time-service");
const PL031: Program = program("aspis-pl031", "pl031");
/// Its time hook, which a test build alone has ([`features`]).
const TIME_HOOK: &str = "aspis-time-service/hook";

/// The storage server (C22).
pub const STORAGE_SERVER: Program = program("aspis-storage-server", "storage-server");

/// The display driver of the firmware's framebuffer (C24).
const BOOTFB: Program = program("aspis-bootfb", "bootfb");

/// Display SVG, the display server (C45a), which only the boot test's tables
/// start so far. The crate with its logic has the shorter name. It has the
/// console's letters in it, as [`TEST_PICTURE`] has.
pub const DISPLAY_SVG: Program = program("aspis-display-svg-program", "display-svg");

/// The font service (C44a), which only the boot test's tables start so far.
pub const FONT_SERVICE: Program = program("aspis-font-service", "font-service");

/// The shell that runs in a pad of dm's (C87), which only the boot test's table
/// starts so far. The crate with its logic has the shorter name.
pub const SHELL: Program = program("aspis-shell-program", "shell");

/// The process manager, which starts the shells of whoever is logged in and ends
/// them with the logout (ADR 0113, proposed). Only the boot test's tables with dm
/// start it so far. The crate with its logic has the shorter name.
pub const PROCESS_MANAGER: Program = program("aspis-process-manager-program", "process-manager");

/// dm, the display manager (C46a), on whose pads people log in (C38). Only the
/// boot test's table `login-window` starts it so far. The crate with its logic has
/// the shorter name.
///
/// **It is built by a cargo of its own** ([`apart`]), beside [`DM_TRIAL`].
pub const DM: Program = program("aspis-dm-program", "dm");
/// The same for dm's two tables, in which nobody logs in. A test build alone is
/// one: it has the keys of [`TEST_TREE`], with the number for examples, which no
/// program built beside it is to have.
pub const DM_TRIAL: Program = Program {
    name: "dm-trial",
    ..DM
};
/// Whoever sits at the screen.
const TEST_PERSON: &str = "aspis-dm-program/test-person";

/// The name service (C23).
pub const NAME_SERVICE: Program = program("aspis-name-service", "name-service");

/// The node manager (C39a), which only the boot test's table `node` starts so
/// far.
pub const NODE_MANAGER: Program = program("aspis-node-manager-program", "node-manager");

/// The key service (C25), which only the boot test's tables start so far.
pub const KEY_SERVICE: Program = program("aspis-key-service", "key-service");

/// The authorization service (C30a), which only the boot test's table starts so
/// far.
///
/// **It is built by a cargo of its own** ([`apart`]). A test build has the
/// enterprise number for examples, which no program built beside it is to have.
pub const AUTHZ_SERVER: Program = program("aspis-authz-server", "authz-server");
/// That number, which a test build alone has.
const AUTHZ_NUMBER: &str = "aspis-authz-server/example-number";

/// The program that founds a realm (C35). It is in the image of `cargo xtask
/// found` alone, never in an everyday one, and no production image has it.
///
/// **It is built by a cargo of its own** ([`apart`]), for the same number.
pub const CEREMONY: Program = program("aspis-ceremony-program", "ceremony");
/// That number, which a test build alone has. Without it the program founds no
/// realm.
const CEREMONY_NUMBER: &str = "aspis-ceremony-program/example-number";

/// The realm's provider (C38), which only the boot test's table starts so far.
///
/// **It is built by a cargo of its own** ([`apart`]), as [`AUTHZ_SERVER`] is.
pub const PROVIDER: Program = program("aspis-provider-program", "provider");
/// That number, which a test build alone has.
const PROVIDER_NUMBER: &str = "aspis-provider-program/example-number";

/// **The programs with a heap** ([`aspis_rt::heap`]; C25). They are built by a
/// cargo of their own: one build has one set of features for each library, and
/// a library that uses `alloc` can't be linked into a program without an
/// allocator, as all others are.
const HEAP_PROGRAMS: &[Program] = &[
    KEY_SERVICE,
    TEST_ENTRY_KEYS,
    TEST_ENTRY_ENFORCE,
    NODE_MANAGER,
    NAME_SERVICE_PEOPLE,
    NETWORK_TIME,
    TEST_TREE,
    NETWORK_SERVER,
    NETWORK_SERVER_NODE,
    DISPLAY_SVG,
    FONT_SERVICE,
    TEST_PICTURE,
    AUTHZ_SERVER,
    CEREMONY,
    TEST_ENTRY_AUTHZ,
    TEST_SCREEN,
    TEST_ENTRY_CHAIN,
    SHELL,
    DM,
    DM_TRIAL,
    TEST_DM,
    TEST_DM_KEYS,
    PROVIDER,
    TEST_ENTRY_LOGIN,
];

/// The policy decision point (C26a).
const PDP: Program = program("aspis-pdp", "pdp");
/// Its hash maps with a key that everybody knows, which a test build alone
/// has ([`features`]).
const FIXED_KEY: &str = "aspis-pdp/fixed-key";
/// What it knows of the realm of [`TEST_TREE`], the same way.
const TEST_REALM: &str = "aspis-pdp/test-realm";

/// **The only programs with Rust's `std`,** which is built with the
/// compiler's unstable features: the policy decision point, and from C33 on
/// the policy service (ADR 0035, rule 1). No production image has one yet.
pub const STD_PROGRAMS: &[Program] = &[PDP];

/// The Cargo workspace that they are in.
pub const STD_WORKSPACE: &str = "std-programs";

/// The most octets of such a program's file in an image. The root server
/// reads it whole.
const STD_FILE_MOST: usize = 6 << 20;

/// The most relocations of such a program, which each start of it applies.
const STD_RELOCATIONS_MOST: u64 = 65_536;

/// The IP server (C75). The crate with its logic has the shorter name.
const IP_SERVER: Program = program("aspis-ip-server-program", "ip-server");
/// The flows of its tests' clients, which a test build alone has.
const TEST_FLOWS: &str = "aspis-ip-server-program/test-flows";
/// The two flows of [`NETWORK_TIME`], which every build has.
const TIME_FLOWS: &str = "aspis-ip-server-program/time-flows";

/// The program that asks public time servers for the time (C34c).
///
/// **It is built by a cargo of its own** ([`apart`]), since it turns on
/// aspis-crypto's `outside`, which is weaker than ADR 0003 asks for. Built
/// beside it, every program would have that.
pub const NETWORK_TIME: Program = program("aspis-network-time-program", "network-time");
/// The tests' servers in place of those, which a test build alone has.
const TEST_SERVERS: &str = "aspis-network-time-program/test-servers";

/// The network server (C29). The crate with its parts has the shorter name.
///
/// **It is built by a cargo of its own** ([`apart`]), since QUIC turns on
/// `aspis-crypto/quic`. Built beside it, every program would have AES-128 (ADR
/// 0069, rule 2).
pub const NETWORK_SERVER: Program = program("aspis-network-server-program", "network-server");
/// The same as a node of the test realm, for the boot test's calls between two
/// nodes. It asks for managers that no other table gives it.
pub const NETWORK_SERVER_NODE: Program = Program {
    name: "network-server-node",
    ..NETWORK_SERVER
};
/// An identity in the test realm, which a test build alone has
/// ([`features`]). Its certificates are issued for each such build
/// ([`crate::rpc_peer::issue`]).
const TEST_IDENTITY: &str = "aspis-network-server-program/test-identity";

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
    RNG200,
    ENTROPY_SERVICE,
    BOOTFB,
    STORAGE_SERVER,
    NAME_SERVICE,
    TIME_SERVICE,
    PL031,
    IP_SERVER,
    NETWORK_TIME,
    NETWORK_SERVER,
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

/// The same with the key service's clients, which verify signatures and have
/// a heap for it (C25).
const TEST_ENTRY_KEYS: Program = Program {
    name: "test-entry-keys",
    ..TEST_ENTRY
};
/// The feature that makes it so.
const KEYS_CLIENTS: &str = "aspis-test-entry/keys";

/// The same with a manager that checks tokens and its client, which have a heap
/// and sign with keys that everybody has (C39a).
///
/// **It is built by a cargo of its own** ([`apart`]), like [`TEST_TREE`], whose
/// library it has.
pub const TEST_ENTRY_ENFORCE: Program = Program {
    name: "test-entry-enforce",
    ..TEST_ENTRY
};
/// The feature that makes it so.
const ENFORCES: &str = "aspis-test-entry/enforce";

/// The same with the authorization service's client, which signs with the
/// committed test root and founds a realm (C30a). It has the enterprise number
/// for examples too, so it is built by a cargo of its own ([`apart`]).
pub const TEST_ENTRY_AUTHZ: Program = Program {
    name: "test-entry-authz",
    ..TEST_ENTRY
};
/// The feature that makes it so.
const AUTHZ_CLIENT: &str = "aspis-test-entry/authz";

/// The same with both: whoever founds a realm and changes it, the manager that
/// checks tokens, and its client, for the runs in which the policy decision
/// point has the real authorization service.
pub const TEST_ENTRY_CHAIN: Program = Program {
    name: "test-entry-chain",
    ..TEST_ENTRY
};
/// The feature that makes it so.
const WHOLE_CHAIN: &str = "aspis-test-entry/chain";

/// The name service that checks people's tokens, and has a heap for that
/// (C39a). It asks for servers that no node has yet.
///
/// **It is built by a cargo of its own** ([`apart`]), like [`NODE_MANAGER`].
pub const NAME_SERVICE_PEOPLE: Program = Program {
    name: "name-service-people",
    ..NAME_SERVICE
};
/// The feature that makes it so, which a test build alone has.
const CHECKS_PEOPLE: &str = "aspis-name-service/people";

/// The same with a program that logs people in at the realm's provider (C38).
pub const TEST_ENTRY_LOGIN: Program = Program {
    name: "test-entry-login",
    ..TEST_ENTRY
};
/// The feature that makes it so.
const LOGS_IN: &str = "aspis-test-entry/login";

/// The program that the clients of the drivers and of the IP server are.
const TEST_DEVICE: Program = program("aspis-test-device", "test-device");

/// The server of the input devices' drivers in the boot test (C86). It has the
/// console's letters in it, as [`TEST_PICTURE`] has.
const TEST_INPUT: Program = program("aspis-test-input", "test-input");

/// The programs of the runs with a keyboard and a tablet (C86).
pub const INPUT_TEST: &[Program] = &[ROOT_SERVER, DEVICE_MANAGER, PCIE, VIRTIO_INPUT, TEST_INPUT];

/// The same with the display driver, for the image that shows which keys
/// arrive (`cargo xtask run --window --show-keys`).
pub const SHOW_KEYS: &[Program] = &[
    ROOT_SERVER,
    BOOTFB,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_INPUT,
    TEST_INPUT,
];

/// The stand-in for the authorization service (C32). It serves a realm whose
/// secret keys everybody has.
///
/// **It is built by a cargo of its own** ([`apart`]). It has composite
/// signatures made, for which `aspis-crypto` needs a heap, and it turns on the
/// number for examples in `aspis-x509`, which no program built beside it is to
/// have.
pub const TEST_TREE: Program = program("aspis-test-tree", "test-tree");
/// The program itself: its library alone has tests on the host.
const TEST_TREE_PROGRAM: &str = "aspis-test-tree/program";
/// The boot test's programs (C19): the root server itself, with the test
/// builds' flags, and the program that its entries are. They are of the
/// test flavor, in initial images of their own (`boot_test`).
pub const BOOT_TEST: &[Program] = &[ROOT_SERVER, TEST_ENTRY];

/// Those of the boots with the memory server (C83), so that the other
/// images don't grow.
pub const BOOT_TEST_MEMORY: &[Program] = &[ROOT_SERVER, TEST_ENTRY, MEMORY_SERVER];

/// Those of the boots with a watchdog (C73).
pub const BOOT_TEST_WATCHDOG: &[Program] = &[ROOT_SERVER, DEVICE_MANAGER, WATCHDOG, TEST_ENTRY];

/// Those of the boots with the power key's driver and little else (C72).
pub const BOOT_TEST_KEY: &[Program] =
    &[ROOT_SERVER, DEVICE_MANAGER, WATCHDOG, POWER_KEY, TEST_ENTRY];

/// The programs of the boot test's runs with the entropy service (C21).
pub const ENTROPY_TEST: &[Program] = &[ROOT_SERVER, ENTROPY_SERVICE, TEST_ENTRY];

/// The programs of the boot test's runs with the time service (C34a).
pub const TIME_TEST: &[Program] = &[ROOT_SERVER, TIME_SERVICE, TEST_ENTRY];

/// The same with the hardware clock's driver, and the device manager that asks
/// for it.
pub const CLOCK_TEST: &[Program] = &[ROOT_SERVER, DEVICE_MANAGER, TIME_SERVICE, PL031, TEST_ENTRY];

/// The same with the storage server and what it needs, for the runs in which
/// the time service keeps its record.
pub const TIME_KEPT_TEST: &[Program] = &[
    ROOT_SERVER,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_BLK,
    STORAGE_SERVER,
    TIME_SERVICE,
    PL031,
    TEST_ENTRY,
];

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

/// The programs of the runs in which the policy decision point has a key that
/// everybody knows, and serves nobody (C26a).
pub const PDP_TEST: &[Program] = &[ROOT_SERVER, PDP];
/// Those of the runs in which it serves (C32): what it needs, the stand-in for
/// the authorization service, and its clients.
pub const PDP_SERVES_TEST: &[Program] = &[
    ROOT_SERVER,
    ENTROPY_SERVICE,
    TIME_SERVICE,
    TEST_TREE,
    TEST_ENTRY,
    PDP,
];
/// The same without itself, for the run in which it is the production
/// flavor's.
pub const PDP_PRODUCTION_TEST: &[Program] = &[
    ROOT_SERVER,
    ENTROPY_SERVICE,
    TIME_SERVICE,
    TEST_TREE,
    TEST_ENTRY,
];

/// Those of the run in which a manager checks tokens (C39a).
pub const ENFORCE_TEST: &[Program] = &[
    ROOT_SERVER,
    ENTROPY_SERVICE,
    TIME_SERVICE,
    TEST_TREE,
    TEST_ENTRY_ENFORCE,
    PDP,
];

/// Those of the run in which people use a node through the node manager
/// (C39a).
pub const NODE_TEST: &[Program] = &[
    ROOT_SERVER,
    ENTROPY_SERVICE,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_NET,
    VIRTIO_RNG,
    TIME_SERVICE,
    IP_SERVER,
    TEST_TREE,
    PDP,
    NODE_MANAGER,
    TEST_ENTRY_ENFORCE,
];

/// Those of the runs in which the name service checks people (C39a).
pub const NAMES_PEOPLE_TEST: &[Program] = &[
    ROOT_SERVER,
    ENTROPY_SERVICE,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_BLK,
    VIRTIO_RNG,
    STORAGE_SERVER,
    TIME_SERVICE,
    TEST_TREE,
    PDP,
    NAME_SERVICE_PEOPLE,
    TEST_ENTRY_ENFORCE,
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

/// The programs of its runs over production's own table (C73): production's
/// but for `network-time`, with the two programs that its clients are.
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
    RNG200,
    ENTROPY_SERVICE,
    BOOTFB,
    STORAGE_SERVER,
    NAME_SERVICE,
    TIME_SERVICE,
    PL031,
    IP_SERVER,
    NETWORK_SERVER,
    TEST_DEVICE,
    TEST_ENTRY,
];

/// Those of the boot test's runs of the storage server (C22).
pub const STORE_TEST: &[Program] = &[
    ROOT_SERVER,
    TEST_ENTRY,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_BLK,
    STORAGE_SERVER,
];

/// The same with the entropy service, from which the storage server then draws,
/// and the driver that is its source.
pub const STORE_TEST_ENTROPY: &[Program] = &[
    ROOT_SERVER,
    TEST_ENTRY,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_BLK,
    VIRTIO_RNG,
    ENTROPY_SERVICE,
    STORAGE_SERVER,
];

/// Those of its runs of the key service (C25): the storage server with the
/// boot disk's drivers, the entropy service with its source, and the clients.
pub const KEYS_TEST: &[Program] = &[
    ROOT_SERVER,
    ENTROPY_SERVICE,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_RNG,
    VIRTIO_BLK,
    STORAGE_SERVER,
    KEY_SERVICE,
    TEST_ENTRY_KEYS,
];

/// Those of its runs of the authorization service (C30a): the key service's,
/// the time service, the service, and its client.
pub const AUTHZ_TEST: &[Program] = &[
    ROOT_SERVER,
    ENTROPY_SERVICE,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_RNG,
    VIRTIO_BLK,
    STORAGE_SERVER,
    KEY_SERVICE,
    TIME_SERVICE,
    AUTHZ_SERVER,
    TEST_ENTRY_AUTHZ,
];

/// Those of the runs in which the policy decision point has the real
/// authorization service: that one's, the decision point, and the clients of
/// both in one program.
pub const CHAIN_TEST: &[Program] = &[
    ROOT_SERVER,
    ENTROPY_SERVICE,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_RNG,
    VIRTIO_BLK,
    STORAGE_SERVER,
    KEY_SERVICE,
    TIME_SERVICE,
    AUTHZ_SERVER,
    TEST_ENTRY_CHAIN,
    PDP,
];

/// Those of the runs in which a person logs in (C38): the same with the realm's
/// provider, and its clients in that one program.
pub const LOGIN_TEST: &[Program] = &[
    ROOT_SERVER,
    ENTROPY_SERVICE,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_RNG,
    VIRTIO_BLK,
    STORAGE_SERVER,
    KEY_SERVICE,
    TIME_SERVICE,
    AUTHZ_SERVER,
    PROVIDER,
    TEST_ENTRY_LOGIN,
    PDP,
];

/// [`AUTHZ_TEST`] with the memory server, for a full tree.
pub const AUTHZ_TEST_MEMORY: &[Program] = &[
    ROOT_SERVER,
    MEMORY_SERVER,
    ENTROPY_SERVICE,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_RNG,
    VIRTIO_BLK,
    STORAGE_SERVER,
    KEY_SERVICE,
    TIME_SERVICE,
    AUTHZ_SERVER,
    TEST_ENTRY_AUTHZ,
];

/// Those of a node that founds its realm (C35): the authorization service's,
/// with a clock that keeps its record, and the ceremony.
pub const FOUNDING: &[Program] = &[
    ROOT_SERVER,
    ENTROPY_SERVICE,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_RNG,
    VIRTIO_BLK,
    STORAGE_SERVER,
    KEY_SERVICE,
    TIME_SERVICE,
    PL031,
    AUTHZ_SERVER,
    CEREMONY,
];

/// Those of its everyday image, which has no ceremony.
pub const FOUNDED: &[Program] = &[
    ROOT_SERVER,
    ENTROPY_SERVICE,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_RNG,
    VIRTIO_BLK,
    STORAGE_SERVER,
    KEY_SERVICE,
    TIME_SERVICE,
    PL031,
    AUTHZ_SERVER,
];

/// The same with the client that looks at the realm.
pub const FOUNDED_ASKED: &[Program] = &[
    ROOT_SERVER,
    ENTROPY_SERVICE,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_RNG,
    VIRTIO_BLK,
    STORAGE_SERVER,
    KEY_SERVICE,
    TIME_SERVICE,
    PL031,
    AUTHZ_SERVER,
    TEST_ENTRY_AUTHZ,
];

/// Those of the run with every server that a node of M4 has so far (C25):
/// production's, and the key service.
pub const FULL_TEST: &[Program] = &[
    ROOT_SERVER,
    MEMORY_SERVER,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_BLK,
    VIRTIO_NET,
    WATCHDOG,
    POWER_KEY,
    VIRTIO_RNG,
    RNG200,
    ENTROPY_SERVICE,
    BOOTFB,
    STORAGE_SERVER,
    KEY_SERVICE,
    NAME_SERVICE,
    TIME_SERVICE,
    PL031,
    IP_SERVER,
    NETWORK_TIME,
    NETWORK_SERVER,
];

/// Those of its runs over production's table with the power key (C72):
/// [`SERVERS_TEST`], and `network-time`.
pub const POWER_KEY_TEST: &[Program] = &[
    ROOT_SERVER,
    MEMORY_SERVER,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_BLK,
    VIRTIO_NET,
    WATCHDOG,
    POWER_KEY,
    VIRTIO_RNG,
    RNG200,
    ENTROPY_SERVICE,
    BOOTFB,
    STORAGE_SERVER,
    NAME_SERVICE,
    TIME_SERVICE,
    PL031,
    IP_SERVER,
    NETWORK_TIME,
    NETWORK_SERVER,
    TEST_DEVICE,
    TEST_ENTRY,
];

/// Those of the storage server's runs with the memory server (C22), and no
/// entropy service.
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
pub const DISPLAY_TEST: &[Program] = &[ROOT_SERVER, BOOTFB, TEST_DISPLAY];
/// The clients of both display drivers.
const TEST_DISPLAY: Program = program("aspis-test-display", "test-display");

/// The programs of the runs with a virtio GPU (C48): its driver, what that
/// needs, the other display driver, for a machine without one, and the client.
pub const GPU_TEST: &[Program] = &[
    ROOT_SERVER,
    BOOTFB,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_GPU,
    TEST_DISPLAY,
];

/// The program that draws an SVG document (C44a). It has the console's letters
/// in it, for which [`build`] makes the glyph atlases first.
const TEST_PICTURE: Program = program("aspis-test-picture", "test-picture");

/// The programs of the display run that draws one: the driver, and this.
pub const PICTURE_TEST: &[Program] = &[ROOT_SERVER, BOOTFB, TEST_PICTURE];

/// The window manager and its clients in one, for the runs of Display SVG
/// (C45a).
const TEST_SCREEN: Program = program("aspis-test-screen", "test-screen");

/// The programs of those runs.
pub const SCREEN_TEST: &[Program] = &[ROOT_SERVER, BOOTFB, DISPLAY_SVG, TEST_SCREEN];
/// The same with the memory server and the font service.
pub const SCREEN_TEST_MEMORY: &[Program] = &[
    ROOT_SERVER,
    MEMORY_SERVER,
    FONT_SERVICE,
    BOOTFB,
    DISPLAY_SVG,
    TEST_SCREEN,
];

/// The stand-ins for dm and for the node manager, for the runs of the shell
/// (C87).
const TEST_DM: Program = program("aspis-test-dm", "test-dm");

/// The programs of those runs.
pub const SHELL_TEST: &[Program] = &[ROOT_SERVER, NAME_SERVICE, SHELL, TEST_DM];

/// dm's stand-in with keys that everybody can read, with which it signs people's
/// tokens for the real node manager.
pub const TEST_DM_KEYS: Program = program("aspis-test-dm", "test-dm-keys");
/// Its feature.
const SHOWS_TOKENS: &str = "aspis-test-dm/tokens";

/// The programs of the run with that one.
pub const SHELL_NODE_TEST: &[Program] = &[
    ROOT_SERVER,
    ENTROPY_SERVICE,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_NET,
    VIRTIO_RNG,
    TIME_SERVICE,
    IP_SERVER,
    TEST_TREE,
    PDP,
    NODE_MANAGER,
    NAME_SERVICE,
    SHELL,
    TEST_DM_KEYS,
];

/// dm on the real screen (C46a), with its shells and all that a person's
/// commands ask.
pub const DM_TEST: &[Program] = &[
    ROOT_SERVER,
    MEMORY_SERVER,
    ENTROPY_SERVICE,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_BLK,
    VIRTIO_NET,
    VIRTIO_RNG,
    VIRTIO_GPU,
    FONT_SERVICE,
    BOOTFB,
    DISPLAY_SVG,
    VIRTIO_INPUT,
    STORAGE_SERVER,
    TIME_SERVICE,
    IP_SERVER,
    TEST_TREE,
    PDP,
    NAME_SERVICE_PEOPLE,
    NODE_MANAGER,
    DM_TRIAL,
    PROCESS_MANAGER,
    SHELL,
];

/// A node of a founded realm on whose screen people log in (C38 and C46a, step
/// L9): the everyday image, with no stand-in for any server.
pub const LOGIN_WINDOW_TEST: &[Program] = &[
    ROOT_SERVER,
    MEMORY_SERVER,
    ENTROPY_SERVICE,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_BLK,
    VIRTIO_NET,
    VIRTIO_RNG,
    VIRTIO_GPU,
    FONT_SERVICE,
    BOOTFB,
    DISPLAY_SVG,
    VIRTIO_INPUT,
    STORAGE_SERVER,
    TIME_SERVICE,
    PL031,
    KEY_SERVICE,
    AUTHZ_SERVER,
    PDP,
    PROVIDER,
    NAME_SERVICE_PEOPLE,
    IP_SERVER,
    NODE_MANAGER,
    DM,
    PROCESS_MANAGER,
    SHELL,
];

/// The same with a program that plays the login in its window.
pub const LOGIN_HOSTILE_TEST: &[Program] = &[
    ROOT_SERVER,
    MEMORY_SERVER,
    ENTROPY_SERVICE,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_BLK,
    VIRTIO_NET,
    VIRTIO_RNG,
    VIRTIO_GPU,
    FONT_SERVICE,
    BOOTFB,
    DISPLAY_SVG,
    VIRTIO_INPUT,
    STORAGE_SERVER,
    TIME_SERVICE,
    PL031,
    KEY_SERVICE,
    AUTHZ_SERVER,
    PDP,
    PROVIDER,
    NAME_SERVICE_PEOPLE,
    IP_SERVER,
    NODE_MANAGER,
    DM,
    PROCESS_MANAGER,
    SHELL,
    TEST_DM,
];

/// The same with programs that no pad should have.
pub const DM_CLIENTS_TEST: &[Program] = &[
    ROOT_SERVER,
    MEMORY_SERVER,
    ENTROPY_SERVICE,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_BLK,
    VIRTIO_NET,
    VIRTIO_RNG,
    VIRTIO_GPU,
    FONT_SERVICE,
    BOOTFB,
    DISPLAY_SVG,
    VIRTIO_INPUT,
    STORAGE_SERVER,
    TIME_SERVICE,
    IP_SERVER,
    TEST_TREE,
    PDP,
    NAME_SERVICE_PEOPLE,
    NODE_MANAGER,
    DM_TRIAL,
    PROCESS_MANAGER,
    SHELL,
    TEST_DM,
];

/// That with the drivers of a keyboard and of a tablet, for the runs that type
/// and point, and for a person (`cargo xtask run --window --show-screen`).
pub const SCREEN_INPUT_TEST: &[Program] = &[
    ROOT_SERVER,
    MEMORY_SERVER,
    FONT_SERVICE,
    BOOTFB,
    DISPLAY_SVG,
    TEST_SCREEN,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_INPUT,
    VIRTIO_GPU,
];

/// Display SVG on a virtio GPU, without an input device (C48).
pub const GPU_SCREEN_TEST: &[Program] = &[
    ROOT_SERVER,
    MEMORY_SERVER,
    FONT_SERVICE,
    BOOTFB,
    DISPLAY_SVG,
    TEST_SCREEN,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_GPU,
];

/// Every server that a node has so far, with the display server, both display
/// drivers, the drivers of a keyboard and of a tablet, and the stand-in.
pub const FULL_SCREEN_TEST: &[Program] = &[
    ROOT_SERVER,
    VIRTIO_GPU,
    MEMORY_SERVER,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_BLK,
    VIRTIO_NET,
    WATCHDOG,
    POWER_KEY,
    VIRTIO_RNG,
    RNG200,
    ENTROPY_SERVICE,
    FONT_SERVICE,
    BOOTFB,
    DISPLAY_SVG,
    TEST_SCREEN,
    VIRTIO_INPUT,
    STORAGE_SERVER,
    KEY_SERVICE,
    NAME_SERVICE,
    TIME_SERVICE,
    PL031,
    IP_SERVER,
    NETWORK_TIME,
    NETWORK_SERVER,
];

/// The programs of the boot test's runs with the name service (C23).
pub const NAMES_TEST: &[Program] = &[ROOT_SERVER, TEST_ENTRY, NAME_SERVICE];

/// The same with stored directories, and the servers that the name service
/// calls for them (C23b).
pub const NAMES_KEPT_TEST: &[Program] = &[
    ROOT_SERVER,
    TEST_ENTRY,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_BLK,
    VIRTIO_RNG,
    ENTROPY_SERVICE,
    STORAGE_SERVER,
    NAME_SERVICE,
];

/// The programs of the boot test's runs with the IP server (C75), and its
/// clients.
pub const NET_TEST: &[Program] = &[
    ROOT_SERVER,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_NET,
    VIRTIO_RNG,
    ENTROPY_SERVICE,
    IP_SERVER,
    TEST_DEVICE,
];

/// The programs of its runs in which a node gets its date from time servers
/// (C34c), and the time service's clients.
pub const NTS_TEST: &[Program] = &[
    ROOT_SERVER,
    ENTROPY_SERVICE,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_NET,
    VIRTIO_RNG,
    TIME_SERVICE,
    IP_SERVER,
    NETWORK_TIME,
    TEST_ENTRY,
];

/// The same with the hardware clock's driver and the storage server.
pub const NTS_KEPT_TEST: &[Program] = &[
    ROOT_SERVER,
    ENTROPY_SERVICE,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_BLK,
    STORAGE_SERVER,
    VIRTIO_NET,
    VIRTIO_RNG,
    TIME_SERVICE,
    PL031,
    IP_SERVER,
    NETWORK_TIME,
    TEST_ENTRY,
];

/// The programs of the boot test's call between two nodes (C29): the network
/// server with what it needs, the clock's part among it, and its manager and
/// client.
pub const RPC_TEST: &[Program] = &[
    ROOT_SERVER,
    DEVICE_MANAGER,
    PCIE,
    VIRTIO_NET,
    VIRTIO_RNG,
    ENTROPY_SERVICE,
    TIME_SERVICE,
    PL031,
    IP_SERVER,
    NETWORK_SERVER_NODE,
    program("aspis-test-rpc", "test-rpc"),
];

/// A flavor's programs.
pub fn programs(flavor: Flavor) -> &'static [Program] {
    match flavor {
        Flavor::Production => PRODUCTION,
        Flavor::Test => TEST,
    }
}

/// Those that the Raspberry Pi 4's image alone has: its disk's driver.
pub const RASPBERRY_PI_4: &[Program] = &[EMMC2];

/// The programs of the Raspberry Pi 4's image: production's, and its own.
pub fn raspberry_pi_4() -> Vec<Program> {
    [PRODUCTION, RASPBERRY_PI_4].concat()
}

/// Every program there is.
#[cfg(test)]
fn all() -> impl Iterator<Item = &'static Program> {
    PRODUCTION
        .iter()
        .chain(RASPBERRY_PI_4)
        .chain(TEST)
        .chain(KERNEL_FUZZ)
        .chain(BOOT_TEST_MEMORY)
        .chain(BOOT_TEST_WATCHDOG)
        .chain(BOOT_TEST_KEY)
        .chain(DEVICE_TEST)
        .chain(ENTROPY_TEST)
        .chain(ENTROPY_BUS_TEST)
        .chain(STORE_TEST)
        .chain(STORE_TEST_ENTROPY)
        .chain(STORE_TEST_MEMORY)
        .chain(DISPLAY_TEST)
        .chain(GPU_TEST)
        .chain(PICTURE_TEST)
        .chain(SCREEN_TEST)
        .chain(SCREEN_TEST_MEMORY)
        .chain(SHELL_TEST)
        .chain(SHELL_NODE_TEST)
        .chain(DM_TEST)
        .chain(DM_CLIENTS_TEST)
        .chain(LOGIN_WINDOW_TEST)
        .chain(LOGIN_HOSTILE_TEST)
        .chain(SCREEN_INPUT_TEST)
        .chain(GPU_SCREEN_TEST)
        .chain(NAMES_TEST)
        .chain(NAMES_KEPT_TEST)
        .chain(SERVERS_TEST)
        .chain(PDP_TEST)
        .chain(PDP_SERVES_TEST)
        .chain(ENFORCE_TEST)
        .chain(NODE_TEST)
        .chain(NAMES_PEOPLE_TEST)
        .chain(NET_TEST)
        .chain(TIME_TEST)
        .chain(CLOCK_TEST)
        .chain(TIME_KEPT_TEST)
        .chain(KEYS_TEST)
        .chain(AUTHZ_TEST)
        .chain(CHAIN_TEST)
        .chain(LOGIN_TEST)
        .chain(AUTHZ_TEST_MEMORY)
        .chain(FOUNDING)
        .chain(FOUNDED_ASKED)
        .chain(POWER_KEY_TEST)
        .chain(FULL_TEST)
        .chain(FULL_SCREEN_TEST)
        .chain(RPC_TEST)
        .chain(NTS_TEST)
        .chain(NTS_KEPT_TEST)
        .chain(INPUT_TEST)
        .chain(SHOW_KEYS)
}

/// The Cargo features that a build of `list` for `flavor` turns on. No
/// production image may have one of them:
///
/// - the entropy service's seed hook, with which all "randomness" comes from
///   the kernel's command line (ADR 0036, rule 7);
/// - the time service's hook, with which that command line stands for the
///   administrator, or makes the clock wrong (ADR 0088, rule 10);
/// - the flows of the IP server's test clients (ADR 0089, rule 13);
/// - the time servers of the tests, which `network-time` asks in place of the
///   real ones (ADR 0088, rule 11);
/// - the policy decision point's fixed hash key, and the test realm that it
///   knows;
/// - the stand-in for the authorization service, whose library has tests;
/// - the network server's test identity, whose key everybody knows, in the
///   calls between two nodes alone (C29);
/// - the key service's clients in the program of the tests' entries, the
///   manager that checks tokens with the client that signs them, the
///   authorization service's client, and all of these together, with a program
///   that logs people in too;
/// - the tokens of people in the stand-in for dm;
/// - the enterprise number for examples in the authorization service, in the
///   ceremony and in the realm's provider (ADR 0083, rule 9);
/// - the name service's check of people (C39a), which knows its node by a
///   kernel argument alone.
///
/// Both flavors have the IP server's flows for `network-time`.
///
/// The list's programs are all with `std` or all without it, and of one group
/// ([`apart`]).
pub fn features(flavor: Flavor, list: &[Program]) -> Vec<&'static str> {
    let always = [(IP_SERVER, TIME_FLOWS)];
    let tests = [
        (ENTROPY_SERVICE, SEED_HOOK),
        (TIME_SERVICE, TIME_HOOK),
        (IP_SERVER, TEST_FLOWS),
        (NETWORK_TIME, TEST_SERVERS),
        (PDP, FIXED_KEY),
        (PDP, TEST_REALM),
        (TEST_TREE, TEST_TREE_PROGRAM),
        (TEST_ENTRY_KEYS, KEYS_CLIENTS),
        (TEST_ENTRY_ENFORCE, ENFORCES),
        (NETWORK_SERVER_NODE, TEST_IDENTITY),
        (NAME_SERVICE_PEOPLE, CHECKS_PEOPLE),
        (AUTHZ_SERVER, AUTHZ_NUMBER),
        (CEREMONY, CEREMONY_NUMBER),
        (TEST_ENTRY_AUTHZ, AUTHZ_CLIENT),
        (TEST_ENTRY_CHAIN, WHOLE_CHAIN),
        (TEST_DM_KEYS, SHOWS_TOKENS),
        (PROVIDER, PROVIDER_NUMBER),
        (TEST_ENTRY_LOGIN, LOGS_IN),
        (DM_TRIAL, TEST_PERSON),
    ];
    let tests = tests.into_iter().filter(|_| flavor == Flavor::Test);
    let has = |p: Program| list.iter().any(|q| q.name == p.name);
    let all = always.into_iter().chain(tests);
    all.filter(|&(p, _)| has(p)).map(|(_, f)| f).collect()
}

/// The target directory of a flavor's programs: apart from the kernel's,
/// whose flags differ, and from the other flavor's (ADR 0036, rule 6).
pub fn target_dir(flavor: Flavor) -> PathBuf {
    match flavor {
        Flavor::Production => root().join("target/programs"),
        Flavor::Test => build_dir().join("target-test-programs"),
    }
}

/// The same for the programs with `std`.
pub fn std_target_dir(flavor: Flavor) -> PathBuf {
    build_dir().join(format!("target-std-programs-{}", flavor.name()))
}

/// A built program file and its entry name in the initial image.
#[derive(Clone, Debug)]
pub struct Built {
    pub entry: &'static str,
    pub file: PathBuf,
}

/// The programs that are built one by one: what each turns on in a library,
/// no other is to have. One package under two names is two of them, and no
/// image has both.
const ALONE: &[Program] = &[
    NETWORK_TIME,
    TEST_TREE,
    TEST_ENTRY_ENFORCE,
    NODE_MANAGER,
    NAME_SERVICE_PEOPLE,
    NETWORK_SERVER,
    NETWORK_SERVER_NODE,
    AUTHZ_SERVER,
    CEREMONY,
    TEST_ENTRY_AUTHZ,
    TEST_ENTRY_CHAIN,
    TEST_DM_KEYS,
    PROVIDER,
    TEST_ENTRY_LOGIN,
    DM,
    DM_TRIAL,
];

/// The programs without `std`, in the groups that a cargo builds at once:
/// those without a heap, the [`HEAP_PROGRAMS`], and each of [`ALONE`]. No group
/// is empty.
pub fn apart(list: &[Program]) -> Vec<Vec<Program>> {
    let is = |p: &Program, q: &Program| p.name == q.name;
    let others = list.iter().filter(|p| !ALONE.iter().any(|q| is(p, q)));
    let (heap, plain) = others.partition(|p| p.has_heap());
    let alone = ALONE
        .iter()
        .map(|q| list.iter().copied().filter(|p| is(p, q)).collect());
    let groups = [plain, heap].into_iter().chain(alone);
    groups.filter(|g: &Vec<Program>| !g.is_empty()).collect()
}

/// Builds `list`, programs of `flavor`'s (module docs), and returns the
/// files they were copied to, `build/<flavor>/programs/<name>.elf`, in
/// the list's order, each followed by its dirty-tail copy if it has
/// one, `build/<flavor>/programs/<copy's entry>.elf`.
pub fn build(flavor: Flavor, list: &[Program]) -> Vec<Built> {
    side_by_side::only_the_parent("build a program");
    let out = flavor.out().join("programs");
    fs::create_dir_all(&out).unwrap();
    if list.is_empty() {
        return Vec::new();
    }
    let (with_std, without): (Vec<Program>, Vec<Program>) =
        list.iter().copied().partition(Program::has_std);
    // All write into one directory, so what one build of a package leaves
    // under its name, the others replace.
    for list in &apart(&without) {
        let mut cmd = cargo(
            &root(),
            &target_dir(flavor),
            &rustflags(flavor, Code::Other),
        );
        let has_letters = [
            TEST_PICTURE.package,
            TEST_INPUT.package,
            DISPLAY_SVG.package,
        ];
        if list.iter().any(|p| has_letters.contains(&p.package)) {
            cmd.env("ASPIS_ATLAS_DIR", crate::atlases());
        }
        run_cmd(packages(cmd.arg("build"), flavor, list));
    }
    if !with_std.is_empty() {
        let mut cmd = std_cargo(flavor);
        run_cmd(packages(cmd.arg("build"), flavor, &with_std));
    }

    let mut files = Vec::new();
    for p in list {
        let target = if p.has_std() {
            std_target_dir(flavor)
        } else {
            target_dir(flavor)
        };
        let elf = target.join("aarch64-unknown-none/user").join(p.package);
        let dst = out.join(format!("{}.elf", p.name));
        if p.has_std() {
            let whole = fs::read(&elf).unwrap_or_else(|e| fail(format!("{}: {e}", elf.display())));
            let file = std_program(flavor, &whole)
                .unwrap_or_else(|e| fail(format!("{}: {e}", elf.display())));
            // For a debugger.
            fs::write(out.join(format!("{}.debug.elf", p.name)), &whole).unwrap();
            fs::write(&dst, file).unwrap();
        } else {
            fs::copy(&elf, &dst).unwrap_or_else(|e| fail(format!("{}: {e}", elf.display())));
        }
        let file = fs::read(&dst).unwrap();
        match check(&file) {
            Ok(c) => eprintln!("xtask: {}: {c}, {} KiB file", p.name, file.len() / 1024),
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

/// A cargo for programs in the workspace `dir`.
fn cargo(dir: &Path, target: &Path, flags: &str) -> Command {
    let mut cmd = Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    cmd.current_dir(dir)
        .env("SOURCE_DATE_EPOCH", source_date_epoch())
        .env("CARGO_TARGET_DIR", target)
        // `Code::Other`: no second `-Crelocation-model=pie`, which the
        // config's target flags already give (module docs).
        .env("CARGO_TARGET_AARCH64_UNKNOWN_NONE_RUSTFLAGS", flags);
    cmd
}

/// The arguments after the subcommand, the same for every program of a group.
pub fn packages<'c>(cmd: &'c mut Command, flavor: Flavor, list: &[Program]) -> &'c mut Command {
    cmd.args(["--locked", "--profile", "user"])
        .args(["--target", "aarch64-unknown-none"]);
    for p in list {
        cmd.args(["-p", p.package]);
    }
    turn_on(cmd, flavor, list);
    cmd
}

/// Turns on the [`features`] of a build of `list`, with what they need.
pub fn turn_on(cmd: &mut Command, flavor: Flavor, list: &[Program]) {
    for f in features(flavor, list) {
        cmd.args(["--features", f]);
        if f == TEST_IDENTITY {
            cmd.env(rpc_peer::DIR, rpc_peer::issue());
        }
    }
}

/// A cargo in the workspace of the programs with `std`, which it finds in the
/// private sysroot. What the lock file names is fetched first, with its
/// hashes checked, and everything after that is offline.
pub fn std_cargo(flavor: Flavor) -> Command {
    let dir = root().join(STD_WORKSPACE);
    let mut fetch = Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    run_cmd(fetch.current_dir(&dir).args(["fetch", "--locked"]));
    let flags = format!(
        "{} {}",
        rustflags(flavor, Code::Other),
        std_lib::flag(&std_lib::sysroot(false))
    );
    let mut cmd = cargo(&dir, &std_target_dir(flavor), &flags);
    cmd.env("CARGO_NET_OFFLINE", "true");
    cmd
}

/// Formats, lints and checks the workspace of the programs with `std`: on the
/// host, and as the programs are built, in both flavors.
pub fn std_lint() {
    std_dependencies();
    let mut fmt = std_host_cargo();
    run_cmd(fmt.args(["fmt", "--all", "--check"]));
    let deny = ["--", "-D", "warnings"];
    let mut clippy = std_host_cargo();
    run_cmd(
        clippy
            // Not the programs themselves, which don't build for a host.
            .args(["clippy", "--locked", "--workspace", "--lib", "--tests"])
            .args(deny),
    );
    for flavor in [Flavor::Production, Flavor::Test] {
        let mut clippy = std_cargo(flavor);
        clippy.env(
            "CARGO_TARGET_DIR",
            build_dir().join(format!("target-clippy-std-programs-{}", flavor.name())),
        );
        clippy.args(["clippy", "-p", "stacker", "-p", "aspis-std-glue"]);
        clippy.args(["-p", "aspis-policy-load", "-p", "aspis-policy-service"]);
        run_cmd(packages(&mut clippy, flavor, STD_PROGRAMS).args(deny));
    }
}

/// Runs that workspace's tests, on the host's own `std`.
pub fn std_test() {
    std_dependencies();
    run_cmd(std_host_cargo().args(["test", "--locked", "--quiet", "--workspace"]));
}

/// A cargo for the host in that workspace.
fn std_host_cargo() -> Command {
    let mut cmd = Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    cmd.current_dir(root().join(STD_WORKSPACE)).env(
        "CARGO_TARGET_DIR",
        build_dir().join("target-std-programs-host"),
    );
    cmd
}

/// Checks what the programs with `std` are linked with ([`dependencies`]).
fn std_dependencies() {
    let out = std_host_cargo()
        .args(["tree", "--locked", "--target", "aarch64-unknown-none"])
        .args(["--workspace", "--edges", "normal", "--prefix", "depth"])
        .args(["--no-dedupe", "--format", " {p} [{f}]"])
        .output()
        .unwrap_or_else(|e| fail(format!("cargo tree: {e}")));
    if !out.status.success() {
        fail(String::from_utf8_lossy(&out.stderr));
    }
    if let Err(e) = dependencies(&String::from_utf8_lossy(&out.stdout)) {
        fail(format!("{STD_WORKSPACE}: {e}"));
    }
}

/// From `cargo tree`'s lines, `<depth> <package> v<version> [<features>]`:
///
/// - `serde_json` has its feature `std`. Without it its maps take a hash that
///   whoever writes a request can make collide.
/// - Nothing but the listed programs depends on the glue, which has the
///   entry point and the names that `std` looks for.
/// - Cedar has none of the features that change what a policy means.
fn dependencies(tree: &str) -> Result<(), String> {
    let mut root = "";
    let (mut json, mut cedar) = (false, false);
    for line in tree.lines().filter(|l| !l.is_empty()) {
        let bad = || format!("cargo tree: `{line}`");
        let (depth, rest) = line.split_once(' ').ok_or_else(bad)?;
        let name = rest.split(' ').next().ok_or_else(bad)?;
        let features = rest
            .rsplit_once('[')
            .ok_or_else(bad)?
            .1
            .trim_end_matches(']');
        let has = |f: &str| features.split(',').any(|g| g == f);
        if depth == "0" {
            root = name;
        }
        match name {
            "aspis-std-glue" if depth != "0" => {
                if !STD_PROGRAMS.iter().any(|p| p.package == root) {
                    return Err(format!("{root} depends on the glue, and isn't listed"));
                }
            }
            "serde_json" => {
                json = true;
                if !has("std") {
                    return Err("serde_json lacks its feature `std`".into());
                }
            }
            "cedar-policy" => {
                cedar = true;
                for f in [
                    "partial-eval",
                    "permissive-validate",
                    "partial-validate",
                    "entity-manifest",
                ] {
                    if has(f) {
                        return Err(format!("cedar-policy has the feature `{f}`"));
                    }
                }
            }
            _ => {}
        }
    }
    if json && cedar {
        Ok(())
    } else {
        Err("no Cedar in the tree, or no serde_json".into())
    }
}

/// The file for an image of a program with `std`, from the linked one: what
/// is loaded, and nothing after it. Its debugging information is several
/// times as long, since `std` and Cedar are large.
///
/// Refuses one over its limits, one that names a folder of this machine, one
/// that doesn't load the marker of ASPIS's `std`, so that no check of an image
/// can miss it, and one whose hash key or realm isn't as `flavor` has it.
fn std_program(flavor: Flavor, whole: &[u8]) -> Result<Vec<u8>, String> {
    for folder in folders() {
        if has_marker(whole, folder.as_bytes()) {
            return Err(format!("it names {folder}, a folder of the build machine"));
        }
    }
    let file = loaded_alone(whole)?;
    if file.len() > STD_FILE_MOST {
        return Err(format!("{} octets, more than {STD_FILE_MOST}", file.len()));
    }
    let relocations = check(&file)?.relocations;
    if relocations > STD_RELOCATIONS_MOST {
        return Err(format!(
            "{relocations} relocations, more than {STD_RELOCATIONS_MOST}"
        ));
    }
    let loads = |marker| program_loaded(&file).iter().any(|l| has_marker(l, marker));
    if !loads(STD_MARKER) {
        return Err("it lacks the marker of ASPIS's std".into());
    }
    for (marker, what) in [
        (FIXED_KEY_MARKER, "the hash key that everybody knows"),
        (TEST_REALM_MARKER, "the realm of the tests"),
    ] {
        let has = loads(marker);
        if has != (flavor == Flavor::Test) {
            return Err(format!(
                "a {} build {} {what}",
                flavor.name(),
                if has { "has" } else { "lacks" }
            ));
        }
    }
    Ok(file)
}

/// What no program may name: where this machine keeps the repository, the
/// build, and people's and temporary files. `/private/` alone, where macOS has
/// the last, would find `serde`'s own folder `src/private/` too.
fn folders() -> Vec<String> {
    let mut all = vec![
        "/Users/".to_string(),
        "/private/tmp/".to_string(),
        "/private/var/".to_string(),
    ];
    let build = fs::canonicalize(build_dir()).ok();
    let home = env::var_os("HOME").map(PathBuf::from);
    // A short one, such as `/`, would be in every program.
    let known = [Some(root()), build, home].into_iter().flatten();
    all.extend(
        known
            .map(|p| p.display().to_string())
            .filter(|p| p.len() > 5),
    );
    all
}

/// An ELF file up to the end of its last segment, without section headers,
/// which nothing that loads it reads.
pub fn loaded_alone(whole: &[u8]) -> Result<Vec<u8>, String> {
    let plan = aspis_elf::plan(whole).map_err(|e| format!("aspis-elf refuses it: {e}"))?;
    let end = plan.segments().iter().map(|s| s.offset + s.filesz).max();
    let end = end.ok_or("it has no segment")? as usize;
    let mut file = whole.get(..end).ok_or("it is cut off")?.to_vec();
    // e_shoff, then e_shnum and e_shstrndx.
    for range in [0x28..0x30, 0x3c..0x40] {
        file.get_mut(range).ok_or("it has no header")?.fill(0);
    }
    match aspis_elf::plan(&file) {
        Ok(p) if p == plan => Ok(file),
        _ => Err("it doesn't load the same without its section headers".into()),
    }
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

/// The most zeros in a row that a program's writable data has in its file.
/// The largest that one needs is a few KiB.
const MOST_ZEROS: usize = 32 << 10;

/// Checks a built program (module docs): `aspis-elf` accepts it, every
/// `PT_LOAD` starts on a page in the file, and its file holds no large
/// `static` that is almost all zeros. One octet that isn't 0, such as the tag
/// of an `Option`, takes such a `static` out of `.bss` and into the image.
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
        // `plan` checked that the file has it.
        let data = &file[s.offset as usize..][..s.filesz as usize];
        let zeros = data.split(|o| *o != 0).map(<[u8]>::len).max();
        if let Some(n) = zeros.filter(|n| s.writable() && *n > MOST_ZEROS) {
            return Err(format!(
                "the PT_LOAD at {:#x} holds {n} zeros in a row in the file: a large \
                 static has an octet that isn't 0",
                s.vaddr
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

    /// The seed hook is in the entropy service of a test build, the time hook
    /// in its time service, the test flows in its IP server, and the tests'
    /// servers in the program that asks for the time. No production program has
    /// any of them. The flows for the time are in both builds.
    #[test]
    fn only_a_test_build_has_what_is_for_tests() {
        for (list, has) in [
            (
                PRODUCTION,
                &[SEED_HOOK, TIME_HOOK, TEST_FLOWS, TEST_SERVERS][..],
            ),
            (SERVERS_TEST, &[SEED_HOOK, TIME_HOOK, TEST_FLOWS]),
            (
                POWER_KEY_TEST,
                &[SEED_HOOK, TIME_HOOK, TEST_FLOWS, TEST_SERVERS],
            ),
            (FULL_TEST, &[SEED_HOOK, TIME_HOOK, TEST_FLOWS, TEST_SERVERS]),
            (
                FULL_SCREEN_TEST,
                &[SEED_HOOK, TIME_HOOK, TEST_FLOWS, TEST_SERVERS],
            ),
            (RPC_TEST, &[SEED_HOOK, TIME_HOOK, TEST_FLOWS, TEST_IDENTITY]),
            (NET_TEST, &[SEED_HOOK, TEST_FLOWS]),
            (ENTROPY_TEST, &[SEED_HOOK]),
            (TIME_TEST, &[TIME_HOOK]),
            (CLOCK_TEST, &[TIME_HOOK]),
            (TIME_KEPT_TEST, &[TIME_HOOK]),
            (NTS_TEST, &[SEED_HOOK, TIME_HOOK, TEST_FLOWS, TEST_SERVERS]),
            (
                NTS_KEPT_TEST,
                &[SEED_HOOK, TIME_HOOK, TEST_FLOWS, TEST_SERVERS],
            ),
            (
                NAMES_PEOPLE_TEST,
                &[
                    SEED_HOOK,
                    TIME_HOOK,
                    FIXED_KEY,
                    TEST_REALM,
                    TEST_TREE_PROGRAM,
                    ENFORCES,
                    CHECKS_PEOPLE,
                ],
            ),
            (
                DM_TEST,
                &[
                    SEED_HOOK,
                    TIME_HOOK,
                    TEST_FLOWS,
                    FIXED_KEY,
                    TEST_REALM,
                    TEST_TREE_PROGRAM,
                    CHECKS_PEOPLE,
                    TEST_PERSON,
                ],
            ),
            (
                DM_CLIENTS_TEST,
                &[
                    SEED_HOOK,
                    TIME_HOOK,
                    TEST_FLOWS,
                    FIXED_KEY,
                    TEST_REALM,
                    TEST_TREE_PROGRAM,
                    CHECKS_PEOPLE,
                    TEST_PERSON,
                ],
            ),
            (TEST, &[]),
            (KERNEL_FUZZ, &[]),
            (BOOT_TEST, &[]),
            (DEVICE_TEST, &[]),
            (KEYS_TEST, &[SEED_HOOK, KEYS_CLIENTS]),
            (
                AUTHZ_TEST,
                &[SEED_HOOK, TIME_HOOK, AUTHZ_NUMBER, AUTHZ_CLIENT],
            ),
            (
                CHAIN_TEST,
                &[
                    SEED_HOOK,
                    TIME_HOOK,
                    FIXED_KEY,
                    TEST_REALM,
                    AUTHZ_NUMBER,
                    WHOLE_CHAIN,
                ],
            ),
            (
                FOUNDING,
                &[SEED_HOOK, TIME_HOOK, AUTHZ_NUMBER, CEREMONY_NUMBER],
            ),
            (FOUNDED, &[SEED_HOOK, TIME_HOOK, AUTHZ_NUMBER]),
            (
                LOGIN_TEST,
                &[
                    SEED_HOOK,
                    TIME_HOOK,
                    FIXED_KEY,
                    TEST_REALM,
                    AUTHZ_NUMBER,
                    PROVIDER_NUMBER,
                    LOGS_IN,
                ],
            ),
        ] {
            let network = list.iter().any(|p| p.package == IP_SERVER.package);
            let always = if network { &[TIME_FLOWS][..] } else { &[] };
            assert_eq!(features(Flavor::Production, list), always);
            assert_eq!(features(Flavor::Test, list), [always, has].concat());
        }
    }

    /// `network-time` is alone in its command, whatever is built beside it, and
    /// so are the network server, the authorization service with its client, the
    /// stand-in for it, the ceremony, the realm's provider with its client, dm, and
    /// dm of a trial. So aspis-crypto's `outside` and `quic`, and aspis-x509's
    /// `example-number`, reach no other program, and aspis-rt's `heap` none
    /// without a heap.
    #[test]
    fn what_outside_servers_need_is_in_one_program() {
        let names = |g: &Vec<Program>| {
            let mut all: Vec<_> = g.iter().map(|p| p.name).collect();
            all.sort_unstable();
            all.dedup();
            all
        };
        let every: Vec<Program> = all().filter(|p| !p.has_std()).copied().collect();
        for (list, of) in [(PRODUCTION, 3), (&every, 18)] {
            let groups = apart(list);
            assert_eq!(groups.len(), of);
            for alone in ALONE.iter().map(|p| p.name) {
                let has = |g: &&Vec<Program>| g.iter().any(|p| p.name == alone);
                for g in groups.iter().filter(has) {
                    assert!(g.iter().all(|p| p.name == alone), "{alone}");
                }
            }
            let built: Vec<Program> = groups.into_iter().flatten().collect();
            assert_eq!(names(&built), names(&list.to_vec()));
        }
        assert_eq!(names(&apart(&[NETWORK_TIME])[0]), ["network-time"]);
        assert!(apart(&[]).is_empty());
        // Whoever turns on the heap is in no group without one.
        for p in every {
            let manifest = root().join(p.dir()).join("Cargo.toml");
            let text = fs::read_to_string(&manifest).unwrap();
            let heap = text
                .lines()
                .any(|l| l.starts_with("aspis-rt") && l.contains("\"heap\""));
            assert!(!heap || p.has_heap(), "{}", p.name);
        }
    }

    /// The rows over production's own table have every program that a
    /// production image has, or they don't build.
    #[test]
    fn the_servers_runs_have_productions_programs() {
        for p in PRODUCTION {
            let is = |list: &[Program]| list.iter().any(|q| q.package == p.package);
            assert!(is(POWER_KEY_TEST) && is(FULL_TEST), "{}", p.package);
            assert!(is(FULL_SCREEN_TEST), "{}", p.package);
            // These have the user network, and so no `network-time`.
            let asks = p.package == NETWORK_TIME.package;
            assert_eq!(is(SERVERS_TEST), !asks, "{}", p.package);
        }
    }

    /// The two programs that may have `std`, and so the unstable features that
    /// it is built with (ADR 0035, rule 1). A third needs the project owner's
    /// word, not a change of this test.
    #[test]
    fn only_cedars_programs_have_std() {
        const MAY: [&str; 2] = ["aspis-pdp", "aspis-policy-service"];
        assert!(!STD_PROGRAMS.is_empty());
        for p in STD_PROGRAMS {
            assert!(MAY.contains(&p.package), "{}", p.package);
            assert_eq!(p.dir(), format!("std-programs/{}", p.name));
        }
        for p in all() {
            assert_eq!(p.has_std(), MAY.contains(&p.package), "{}", p.package);
        }
        assert_eq!(ROOT_SERVER.dir(), "programs/root-server");
        // Not one of the workspace's programs is missing from the list.
        let members = fs::read_dir(root().join(STD_WORKSPACE)).unwrap();
        for m in members.map(|m| m.unwrap().path()) {
            if m.join("src/main.rs").exists() {
                let name = m.file_name().unwrap().to_str().unwrap();
                assert!(STD_PROGRAMS.iter().any(|p| p.name == name), "{name}");
            }
        }
    }

    /// Only a test build has the hash key that everybody knows, the realm of the
    /// tests, and the program that serves it.
    #[test]
    fn only_a_test_build_has_the_fixed_key() {
        // Every program with `std` is in this list, so in `all()`.
        for p in STD_PROGRAMS {
            assert!(PDP_TEST.iter().any(|q| q.package == p.package));
        }
        for list in [STD_PROGRAMS, PDP_TEST] {
            assert_eq!(features(Flavor::Production, list), Vec::<&str>::new());
            assert_eq!(features(Flavor::Test, list), [FIXED_KEY, TEST_REALM]);
        }
        let serves = [SEED_HOOK, TIME_HOOK];
        for (list, more) in [
            (PDP_SERVES_TEST, &[FIXED_KEY, TEST_REALM][..]),
            (PDP_PRODUCTION_TEST, &[]),
        ] {
            assert_eq!(features(Flavor::Production, list), Vec::<&str>::new());
            let want = [&serves, more, &[TEST_TREE_PROGRAM]].concat();
            assert_eq!(features(Flavor::Test, list), want);
        }
    }

    #[test]
    fn what_programs_with_std_may_depend_on() {
        let good = "0 aspis-pdp v0.1.0 (/x) []\n1 aspis-std-glue v0.1.0 (/x) []\n\
                    1 cedar-policy v4.16.0 []\n2 serde_json v1.0.157 [preserve_order,std]\n\n\
                    0 aspis-std-glue v0.1.0 (/x) []\n";
        assert_eq!(dependencies(good), Ok(()));
        for (from, to, says) in [
            (",std]", "]", "lacks its feature"),
            ("0 aspis-pdp", "0 aspis-policy-load", "isn't listed"),
            ("4.16.0 []", "4.16.0 [partial-eval]", "partial-eval"),
            ("cedar-policy", "cedar", "no Cedar"),
            ("[]", "", "cargo tree"),
        ] {
            let e = dependencies(&good.replace(from, to)).unwrap_err();
            assert!(e.contains(says), "{e}");
        }
    }

    /// The path dependencies in a manifest that lead out of its workspace.
    /// Cargo hashes their whole path into the names of symbols.
    fn outside(manifest: &str) -> Vec<&str> {
        manifest
            .lines()
            .filter(|l| !l.trim_start().starts_with('#') && l.contains("path = \"../"))
            .collect()
    }

    #[test]
    fn no_path_leads_out_of_the_workspace_with_std() {
        let dir = root().join(STD_WORKSPACE);
        assert_eq!(
            fs::read_link(dir.join("product")).unwrap(),
            std::path::Path::new("..")
        );
        // Every folder with a manifest, a member or not. The link isn't
        // followed, and what `cargo` alone writes there, in `target`, has none.
        let mut manifests = vec![dir.join("Cargo.toml")];
        for entry in fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let manifest = entry.path().join("Cargo.toml");
            if entry.file_type().unwrap().is_dir() && manifest.exists() {
                manifests.push(manifest);
            }
        }
        assert!(manifests.len() > 5);
        for m in manifests {
            let text = fs::read_to_string(&m).unwrap_or_else(|e| panic!("{}: {e}", m.display()));
            assert_eq!(outside(&text), Vec::<&str>::new(), "{}", m.display());
        }
        assert_eq!(outside("a = { path = \"../crates/a\" }").len(), 1);
    }

    /// The lines of a profile in a workspace's manifest, without comments.
    fn profile<'m>(manifest: &'m str, name: &str) -> Vec<&'m str> {
        let mut lines: Vec<&str> = manifest
            .lines()
            .map(str::trim)
            .skip_while(|l| *l != format!("[profile.{name}]"))
            .skip(1)
            .take_while(|l| !l.starts_with('['))
            .map(|l| l.split('#').next().unwrap().trim())
            .filter(|l| !l.is_empty())
            .collect();
        lines.sort_unstable();
        lines
    }

    /// Cargo takes profiles from a workspace's own manifest alone, so the
    /// programs with `std` have copies.
    #[test]
    fn both_workspaces_have_the_same_profiles() {
        let read = |file: &str| fs::read_to_string(root().join(file)).unwrap();
        let ours = read("Cargo.toml");
        let copy = read("std-programs/Cargo.toml");
        let lock = read("std-programs/Cargo.lock");
        for name in ["release", "user"] {
            let want = profile(&ours, name);
            assert!(want.len() > 1, "{name}: {want:?}");
            assert_eq!(profile(&copy, name), want, "{name}");
            // A package's own settings would need a copy too, if a program
            // with `std` had the package. Only the boot stub has Argon2id.
            let own = format!("[profile.{name}.");
            assert!(!copy.contains(&own), "{name}");
            for l in ours.lines().filter_map(|l| l.strip_prefix(&*own)) {
                let package = l.strip_prefix("package.").and_then(|p| p.strip_suffix(']'));
                let package = package.unwrap_or_else(|| panic!("{own}{l}"));
                let there = lock.contains(&format!("name = \"{package}\"\n"));
                assert!(!there, "{name}: {package}");
            }
        }
        assert!(lock.contains("name = \"aspis-std-glue\"\n"));
        // The comparison sees a difference.
        let other = copy.replace("lto = \"fat\"", "lto = \"thin\"");
        assert_ne!(profile(&other, "user"), profile(&ours, "user"));
        let other = copy.replace("debug = 1", "# debug = 1");
        assert_ne!(profile(&other, "release"), profile(&ours, "release"));
    }

    /// A program with `std` is refused with a folder of this machine in it,
    /// without the marker of its `std`, or with the other flavor's hash key.
    #[test]
    fn what_a_program_with_std_may_hold() {
        use aspis_elf::writer::Writer;

        let bare = Writer::program().build();
        let e = std_program(Flavor::Production, &bare).unwrap_err();
        assert_eq!(e, "it lacks the marker of ASPIS's std");
        let mut w = Writer::program();
        w.patch(aspis_elf::writer::layout::RELRO + 0x40, STD_MARKER);
        let plain = w.build();
        let cut = std_program(Flavor::Production, &plain).unwrap();
        assert!(cut.len() <= plain.len());
        assert_eq!(check(&cut), check(&plain));
        let e = std_program(Flavor::Test, &plain).unwrap_err();
        assert!(e.contains("lacks the hash key"), "{e}");

        // In the text segment, whose octets nobody reads here.
        let with = |text: &[u8]| {
            let at = plain.len() - 0x10 - text.len();
            let text_segment = aspis_elf::plan(&plain).unwrap().segments()[1];
            let at = at.min(text_segment.offset as usize);
            let mut file = plain.clone();
            file[at..at + text.len()].copy_from_slice(text);
            file
        };
        let keyed = with(FIXED_KEY_MARKER);
        let e = std_program(Flavor::Test, &keyed).unwrap_err();
        assert!(e.contains("lacks the realm"), "{e}");
        let e = std_program(Flavor::Production, &keyed).unwrap_err();
        assert!(e.contains("has the hash key"), "{e}");
        let e = std_program(Flavor::Production, &with(TEST_REALM_MARKER)).unwrap_err();
        assert!(e.contains("has the realm"), "{e}");
        let both = with(&[FIXED_KEY_MARKER, TEST_REALM_MARKER].concat());
        assert!(std_program(Flavor::Test, &both).is_ok());
        let mut named = plain.clone();
        // After what is loaded, where debugging information is.
        named.extend_from_slice(b"\0/Users/x\0");
        let e = std_program(Flavor::Production, &named).unwrap_err();
        assert!(e.contains("/Users/"), "{e}");
        named = plain.clone();
        named.extend_from_slice(root().display().to_string().as_bytes());
        assert!(std_program(Flavor::Production, &named).is_err());
        assert!(std_program(Flavor::Production, b"not an ELF file").is_err());
    }

    /// Every program's `build.rs` holds the same link block, and it gives
    /// exactly [`LINK_ARGS`], in order (module docs).
    #[test]
    fn every_program_links_the_same_way() {
        let mut first: Option<(String, String)> = None;
        for p in all() {
            let dir = p.dir();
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

        // A large static with one octet that isn't 0, and one without.
        for (len, sound) in [(MOST_ZEROS, true), (MOST_ZEROS + 1, false)] {
            let mut w = Writer::program();
            let at = w.phdrs.iter().filter(|p| p.kind == PT_LOAD).nth(3).unwrap();
            let from = (at.offset + at.filesz) as usize;
            let mut file = w.build();
            file.truncate(from);
            file.push(1);
            file.resize(from + 1 + len, 0);
            file.push(1);
            let d = w.phdrs.iter_mut().filter(|p| p.kind == PT_LOAD).nth(3);
            let d = d.unwrap();
            d.filesz += len as u64 + 2;
            d.memsz = d.memsz.max(d.filesz);
            // The headers alone are the new ones.
            let headers = w.build();
            let end = 64 + 56 * w.phdrs.len();
            file[..end].copy_from_slice(&headers[..end]);
            let r = check(&file);
            assert_eq!(r.is_ok(), sound, "{r:?}");
            assert!(sound || r.unwrap_err().contains("zeros in a row"));
        }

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
        let read = |file: &str| fs::read_to_string(root().join(file)).unwrap();
        let manifest = read("Cargo.toml");
        let with_std = read("std-programs/Cargo.toml");
        for p in all() {
            let dir = p.dir();
            let member = if p.has_std() {
                with_std.contains(&format!("\"{}\"", p.name))
            } else {
                manifest.contains(&format!("\"{dir}\","))
            };
            assert!(member, "{dir} isn't a workspace member");
            let own = fs::read_to_string(root().join(&dir).join("Cargo.toml")).unwrap();
            assert!(
                own.contains(&format!("name = \"{}\"", p.package)),
                "{dir}: package name"
            );
        }
    }
}
