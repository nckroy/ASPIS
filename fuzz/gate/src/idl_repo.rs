// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The repository's IDL interfaces, embedded, with each minor's wire
//! grammar and vectors, for the `idl-` targets (docs/design/call-language.md,
//! "The harness"; ADR 0068, rules 3 and 4).
//!
//! Both interface roots are here: `interfaces/`, and the compiler's
//! fixtures in `crates/idl/tests/data/interfaces/`, whose generated
//! modules are `idl-fixtures`'. They are embedded with `include_bytes!`,
//! as [`crate::repo`] embeds the grammars, so the seeds made from the
//! vectors can't drift from them and nothing reads files while fuzzing.
//! `tests/targets.rs` checks that this list is every tracked IDL file,
//! wire grammar and wire vector file. Text grammars, text vectors and
//! locks aren't embedded: they are C18's and C52's inputs, not the
//! decoders'.

use std::sync::LazyLock;

use abnf::{Grammar, Kind, LoadOptions};
use idl::{Checked, Limits};
use idl_rt::{names::InterfaceRef, rules::Module};

use crate::{WIRE_LIMITS, repo};

/// One minor's generated wire grammar and its vectors.
pub struct WireMinor {
    pub abnf_path: &'static str,
    pub abnf: &'static [u8],
    pub vectors_path: &'static str,
    pub vectors: &'static [u8],
}

/// One interface major's IDL file, and the wire files of each of its
/// minors, from 0. A `[kernel]` interface has no wire files (ADR 0013,
/// rule 3).
pub struct RepoInterface {
    /// Its name, such as `aspis.catalog`.
    pub name: &'static str,
    pub major: u16,
    /// The IDL file's path in the repository.
    pub path: &'static str,
    pub idl: &'static [u8],
    pub wire: &'static [WireMinor],
}

macro_rules! wire_minor {
    ($dir:literal, $major:literal, $minor:literal) => {
        WireMinor {
            abnf_path: concat!($dir, "/v", $major, ".", $minor, ".abnf"),
            abnf: include_bytes!(concat!(
                "../../../",
                $dir,
                "/v",
                $major,
                ".",
                $minor,
                ".abnf"
            )),
            vectors_path: concat!($dir, "/v", $major, ".", $minor, ".vectors"),
            vectors: include_bytes!(concat!(
                "../../../",
                $dir,
                "/v",
                $major,
                ".",
                $minor,
                ".vectors"
            )),
        }
    };
}

macro_rules! repo_interface {
    ($name:literal, $dir:literal, $major:literal, [$($minor:literal),*]) => {
        RepoInterface {
            name: $name,
            major: $major,
            path: concat!($dir, "/v", $major, ".idl"),
            idl: include_bytes!(concat!("../../../", $dir, "/v", $major, ".idl")),
            wire: &[$(wire_minor!($dir, $major, $minor)),*],
        }
    };
}

/// The compiler's fixtures that a real interface of the same name and
/// major shadows. The compiler recognizes an interface the kernel calls by
/// its name (`idl::layout::KERNEL_CALLED`), and a `[kernel]` interface by
/// its ADR 0070 number, so its fixture for one must use a real name: the
/// pager's, and the log ring's for the `[kernel]` shapes no real interface
/// uses (C17a; `aspis-rt`'s `fixture` module). Once the real interface
/// exists the two can't share one namespace: an input frame names a
/// module by name, major and minor alone. The real interface is embedded
/// and fuzzed; the fixture is left to the compiler's own tests.
/// `tests/targets.rs` checks that each one here has its real interface in
/// [`INTERFACES`].
pub const SHADOWED: &[&str] = &[
    "crates/idl/tests/data/interfaces/aspis/kernel/log_ring",
    "crates/idl/tests/data/interfaces/aspis/kernel/pager",
];

/// Every interface major in the two roots, each with its wire minors,
/// less the [`SHADOWED`] fixtures.
pub const INTERFACES: &[RepoInterface] = &[
    // What an object is, and what it serves (C23).
    repo_interface!("aspis.base", "interfaces/aspis/base", 1, [0]),
    // The audit log's readers, and those who change the authorization tree
    // (C30a).
    repo_interface!("aspis.audit", "interfaces/aspis/audit", 1, [0]),
    repo_interface!("aspis.authz", "interfaces/aspis/authz", 1, [0]),
    // The bind interface, which any client calls, and the grant minter's
    // `[local]` interface (C18).
    repo_interface!("aspis.bind", "interfaces/aspis/bind", 1, [0, 1]),
    repo_interface!("aspis.bind.grants", "interfaces/aspis/bind/grants", 1, [0]),
    // A disk driver's `[local]` interface (C20b).
    repo_interface!("aspis.block", "interfaces/aspis/block", 1, [0]),
    // The boot manifest, types alone (C19).
    repo_interface!(
        "aspis.boot.manifest",
        "interfaces/aspis/boot/manifest",
        1,
        [0]
    ),
    // The font service, `[local]` (C44a).
    repo_interface!("aspis.font", "interfaces/aspis/font", 1, [0]),
    // Through which a node gets its certificate, and its own side of that
    // (C36).
    repo_interface!("aspis.ca", "interfaces/aspis/ca", 1, [0]),
    repo_interface!("aspis.identity", "interfaces/aspis/identity", 1, [0]),
    repo_interface!("aspis.catalog", "interfaces/aspis/catalog", 1, [0, 1]),
    // Collections (C23).
    repo_interface!("aspis.collection", "interfaces/aspis/collection", 1, [0]),
    // The `[local]` interfaces of the root server for the device manager,
    // of the device manager for the PCIe driver, and of display drivers
    // and entropy sources (C20b; C24 completes the third, and C21 the last).
    // Between them, directories and the types of a stored one (C23).
    repo_interface!(
        "aspis.device_authority",
        "interfaces/aspis/device_authority",
        1,
        [0]
    ),
    repo_interface!("aspis.devices", "interfaces/aspis/devices", 1, [0]),
    repo_interface!("aspis.directory", "interfaces/aspis/directory", 1, [0]),
    repo_interface!(
        "aspis.directory.record",
        "interfaces/aspis/directory/record",
        1,
        [0]
    ),
    repo_interface!("aspis.display", "interfaces/aspis/display", 1, [0]),
    // The entropy service's `[local]` interface for its clients (C21).
    repo_interface!("aspis.entropy", "interfaces/aspis/entropy", 1, [0]),
    repo_interface!(
        "aspis.entropy.source",
        "interfaces/aspis/entropy/source",
        1,
        [0]
    ),
    // What the realm ceremony reads and writes on its disk, types alone
    // (C35).
    repo_interface!(
        "aspis.ceremony.record",
        "interfaces/aspis/ceremony/record",
        1,
        [0]
    ),
    // The head of an encrypted copy of a crashed server's memory, types alone.
    repo_interface!(
        "aspis.crash.record",
        "interfaces/aspis/crash/record",
        1,
        [0]
    ),
    // What a server writes into its log, and what is kept of it, types alone
    // (C74a).
    repo_interface!("aspis.log", "interfaces/aspis/log", 1, [0]),
    // The `[kernel]` interfaces (C17a): no wire grammar.
    repo_interface!(
        "aspis.kernel.address_space",
        "interfaces/aspis/kernel/address_space",
        1,
        []
    ),
    repo_interface!(
        "aspis.kernel.boot_framebuffer",
        "interfaces/aspis/kernel/boot_framebuffer",
        1,
        []
    ),
    repo_interface!("aspis.kernel.clock", "interfaces/aspis/kernel/clock", 1, []),
    repo_interface!("aspis.kernel.cnode", "interfaces/aspis/kernel/cnode", 1, []),
    repo_interface!(
        "aspis.kernel.device",
        "interfaces/aspis/kernel/device",
        1,
        []
    ),
    repo_interface!(
        "aspis.kernel.device_memory",
        "interfaces/aspis/kernel/device_memory",
        1,
        []
    ),
    repo_interface!(
        "aspis.kernel.endpoint",
        "interfaces/aspis/kernel/endpoint",
        1,
        []
    ),
    repo_interface!(
        "aspis.kernel.eventcount",
        "interfaces/aspis/kernel/eventcount",
        1,
        []
    ),
    repo_interface!(
        "aspis.kernel.interrupt_control",
        "interfaces/aspis/kernel/interrupt_control",
        1,
        []
    ),
    repo_interface!(
        "aspis.kernel.interrupt_handler",
        "interfaces/aspis/kernel/interrupt_handler",
        1,
        []
    ),
    repo_interface!(
        "aspis.kernel.its_device",
        "interfaces/aspis/kernel/its_device",
        1,
        []
    ),
    repo_interface!("aspis.kernel.job", "interfaces/aspis/kernel/job", 1, []),
    repo_interface!(
        "aspis.kernel.job_memory",
        "interfaces/aspis/kernel/job_memory",
        1,
        []
    ),
    repo_interface!(
        "aspis.kernel.log_ring",
        "interfaces/aspis/kernel/log_ring",
        1,
        []
    ),
    repo_interface!(
        "aspis.kernel.memory",
        "interfaces/aspis/kernel/memory",
        1,
        []
    ),
    repo_interface!(
        "aspis.kernel.pager_object",
        "interfaces/aspis/kernel/pager_object",
        1,
        []
    ),
    repo_interface!("aspis.kernel.power", "interfaces/aspis/kernel/power", 1, []),
    repo_interface!("aspis.kernel.reply", "interfaces/aspis/kernel/reply", 1, []),
    repo_interface!(
        "aspis.kernel.sched_context",
        "interfaces/aspis/kernel/sched_context",
        1,
        []
    ),
    repo_interface!(
        "aspis.kernel.sched_control",
        "interfaces/aspis/kernel/sched_control",
        1,
        []
    ),
    repo_interface!(
        "aspis.kernel.thread",
        "interfaces/aspis/kernel/thread",
        1,
        []
    ),
    repo_interface!(
        "aspis.kernel.untyped",
        "interfaces/aspis/kernel/untyped",
        1,
        []
    ),
    repo_interface!(
        "aspis.kernel.wait_set",
        "interfaces/aspis/kernel/wait_set",
        1,
        []
    ),
    // Through which the drivers of keyboards and pointers push (C86).
    repo_interface!(
        "aspis.input.source",
        "interfaces/aspis/input/source",
        1,
        [0]
    ),
    // `[local]` interfaces of messages the kernel sends (C15).
    repo_interface!(
        "aspis.kernel.fault",
        "interfaces/aspis/kernel/fault",
        1,
        [0]
    ),
    // The `[local]` interface of the requests the kernel sends to a job's
    // memory endpoint (C16).
    repo_interface!(
        "aspis.kernel.memory_request",
        "interfaces/aspis/kernel/memory_request",
        1,
        [0]
    ),
    repo_interface!(
        "aspis.kernel.pager",
        "interfaces/aspis/kernel/pager",
        1,
        [0]
    ),
    // What the root server asks of the servers it started (C72, C73).
    repo_interface!("aspis.lifecycle", "interfaces/aspis/lifecycle", 1, [0]),
    // The key service's `[local]` interfaces, and the types of its records
    // (C25). C35's is the root key's session.
    repo_interface!("aspis.keys", "interfaces/aspis/keys", 1, [0]),
    repo_interface!("aspis.keys.manage", "interfaces/aspis/keys/manage", 1, [0]),
    repo_interface!("aspis.keys.record", "interfaces/aspis/keys/record", 1, [0]),
    repo_interface!("aspis.keys.root", "interfaces/aspis/keys/root", 1, [0]),
    // Logging in, `[local]` (C38).
    repo_interface!("aspis.login", "interfaces/aspis/login", 1, [0]),
    // The `[local]` session every process holds to its manager (C18).
    repo_interface!("aspis.manager", "interfaces/aspis/manager", 1, [0, 1]),
    // The memory server's `[local]` interfaces (C83).
    repo_interface!("aspis.memory", "interfaces/aspis/memory", 1, [0]),
    repo_interface!(
        "aspis.memory.manage",
        "interfaces/aspis/memory/manage",
        1,
        [0]
    ),
    repo_interface!(
        "aspis.memory.pager",
        "interfaces/aspis/memory/pager",
        1,
        [0]
    ),
    repo_interface!(
        "aspis.memory.reclaim",
        "interfaces/aspis/memory/reclaim",
        1,
        [0]
    ),
    // The `[local]` interfaces of network drivers and of the PCIe driver
    // (C20b).
    repo_interface!("aspis.net.link", "interfaces/aspis/net/link", 1, [0]),
    // A node's UDP, `[local]` (C75).
    repo_interface!("aspis.net.udp", "interfaces/aspis/net/udp", 1, [0]),
    // What a person asks of a node, `[local]` (C39a).
    repo_interface!("aspis.node", "interfaces/aspis/node", 1, [0]),
    // A pad of dm's, for its program, `[local]` (C46a).
    repo_interface!("aspis.pad", "interfaces/aspis/pad", 1, [0]),
    // The programs that run in them, `[local]` (ADR 0113, proposed).
    repo_interface!(
        "aspis.pad.programs",
        "interfaces/aspis/pad/programs",
        1,
        [0]
    ),
    // Why a pager can't supply a page, which every pager-backed object's
    // session serves (C22).
    repo_interface!("aspis.page_error", "interfaces/aspis/page_error", 1, [0]),
    repo_interface!("aspis.pci", "interfaces/aspis/pci", 1, [0]),
    // The policy decision point, whose requests and answers are AuthZEN's
    // JSON as text (C31).
    repo_interface!("aspis.pdp", "interfaces/aspis/pdp", 1, [0]),
    // The realm's people (C38).
    repo_interface!("aspis.people", "interfaces/aspis/people", 1, [0]),
    // The policy service, `[local]` (C33).
    repo_interface!("aspis.policy", "interfaces/aspis/policy", 1, [0]),
    // The realm's registry of nodes (C36).
    repo_interface!("aspis.registry", "interfaces/aspis/registry", 1, [0]),
    // The root server's interface for shutdown (C72).
    repo_interface!("aspis.root", "interfaces/aspis/root", 1, [0]),
    // The bootstrap protocol; its binding is committed in idl-rt.
    repo_interface!("aspis.rpc", "interfaces/aspis/rpc", 1, [0]),
    // What one node's network server asks of another's, and a program of
    // its own network server (C29).
    repo_interface!("aspis.rpc.node", "interfaces/aspis/rpc/node", 1, [0]),
    repo_interface!("aspis.rpc.peers", "interfaces/aspis/rpc/peers", 1, [0]),
    // The storage server's `[local]` interfaces: sequence blocks, and the
    // object store (C22).
    repo_interface!("aspis.sequence", "interfaces/aspis/sequence", 1, [0]),
    // What administrators set for a realm and its nodes.
    repo_interface!("aspis.settings", "interfaces/aspis/settings", 1, [0]),
    repo_interface!("aspis.store", "interfaces/aspis/store", 1, [0]),
    // How the servers are doing, `[local]`, from the root server (C39a).
    repo_interface!("aspis.status", "interfaces/aspis/status", 1, [0]),
    // The watchdog driver's `[local]` interface (C20b).
    repo_interface!("aspis.watchdog", "interfaces/aspis/watchdog", 1, [0]),
    // The genesis slot, which the storage server serves to the key service
    // (C25).
    repo_interface!(
        "aspis.store.genesis",
        "interfaces/aspis/store/genesis",
        1,
        [0]
    ),
    // The screen, `[local]`, and a surface of Display SVG (C45a).
    repo_interface!("aspis.screen", "interfaces/aspis/screen", 1, [0]),
    repo_interface!("aspis.surface", "interfaces/aspis/surface", 1, [0]),
    // The time service: dates for everyone, the `[local]` interface that sets
    // the clock, and the type of a date, alone (C34a).
    repo_interface!("aspis.time", "interfaces/aspis/time", 1, [0]),
    repo_interface!(
        "aspis.time.control",
        "interfaces/aspis/time/control",
        1,
        [0]
    ),
    repo_interface!("aspis.time.date", "interfaces/aspis/time/date", 1, [0]),
    // The authorization tree, for its readers (C30a).
    repo_interface!("aspis.tree", "interfaces/aspis/tree", 1, [0]),
    // The authorization tree's records, which nobody sends as a call's body
    // (C27).
    repo_interface!("aspis.tree.record", "interfaces/aspis/tree/record", 1, [0]),
    repo_interface!(
        "org.example.base",
        "crates/idl/tests/data/interfaces/org/example/base",
        1,
        [0, 1]
    ),
    repo_interface!(
        "org.example.binder",
        "crates/idl/tests/data/interfaces/org/example/binder",
        1,
        [0]
    ),
    repo_interface!(
        "org.example.kinds",
        "crates/idl/tests/data/interfaces/org/example/kinds",
        1,
        [0, 1, 2]
    ),
    // Object types with an attribute of every kind Cedar holds (C31).
    repo_interface!(
        "org.example.shelf",
        "crates/idl/tests/data/interfaces/org/example/shelf",
        1,
        [0]
    ),
];

/// Serves the embedded IDL files to `idl::check` by name and major, from
/// both roots, as `crates/interfaces/tests/common`'s `check` does from
/// the files, so a `use` line that names a real interface checks fully.
pub fn resolve(r: &InterfaceRef<'_>) -> Option<Vec<u8>> {
    INTERFACES
        .iter()
        .find(|i| i.name == r.name && i.major == r.major)
        .map(|i| i.idl.to_vec())
}

/// An embedded interface, checked, with its wire grammars loaded.
pub struct Interface {
    pub repo: &'static RepoInterface,
    pub checked: Checked,
    /// Each minor's wire grammar, loaded as the catalog loads a
    /// publisher's (strict, `; uses:` names from `grammars/`), with
    /// [`WIRE_LIMITS`]: 8 M steps a match.
    pub wire: Vec<Grammar>,
}

impl Interface {
    /// The wire grammar of a minor: None for a `[kernel]` interface.
    pub fn wire_grammar(&self, minor: u16) -> Option<&Grammar> {
        self.wire.get(usize::from(minor))
    }

    /// The newest minor the file declares.
    pub fn version(&self) -> u16 {
        self.checked.unit().version.minor
    }
}

/// Loads one minor's wire grammar.
fn load_wire(w: &WireMinor) -> Grammar {
    let opts = LoadOptions {
        limits: WIRE_LIMITS,
        kind: Kind::Strict,
    };
    Grammar::load(w.abnf_path, w.abnf, &mut repo::resolve, &opts)
        .unwrap_or_else(|e| panic!("{}: {e}", w.abnf_path))
}

/// Every embedded interface, checked with the default limits, in the
/// order of [`INTERFACES`]. They are the repository's own files, which
/// `cargo xtask idl` checks, so a failure here is a broken checkout.
pub static LOADED: LazyLock<Vec<Interface>> = LazyLock::new(|| {
    INTERFACES
        .iter()
        .map(|i| {
            let checked = idl::check(i.idl, &mut resolve, &Limits::default())
                .unwrap_or_else(|d| panic!("{}: {d:?}", i.path));
            Interface {
                repo: i,
                checked,
                wire: i.wire.iter().map(load_wire).collect(),
            }
        })
        .collect()
});

/// An embedded interface, by name and major.
pub fn interface(name: &str, major: u16) -> Option<&'static Interface> {
    LOADED
        .iter()
        .find(|i| i.repo.name == name && i.repo.major == major)
}

/// Every generated module: `aspis-interfaces`' (aspis.rpc's is idl-rt's
/// committed binding) and `idl-fixtures'`, which include the fixtures'
/// bindings of earlier minors. A fixture's module whose name and major a
/// real interface has is left out, as its file is ([`SHADOWED`]). So is
/// a module with no rules, such as `aspis.kernel.its_device`'s, whose
/// interface declares no types and no methods: it has nothing to decode.
pub static MODULES: LazyLock<Vec<&'static Module>> = LazyLock::new(|| {
    let real = aspis_interfaces::MODULES;
    real.iter()
        .chain(
            idl_fixtures::MODULES
                .iter()
                .filter(|f| !real.iter().any(|m| m.name == f.name && m.major == f.major)),
        )
        .filter(|m| !m.rules.is_empty())
        .copied()
        .collect()
});

/// The module an interface reference names: its name, its major and the
/// module's own minor, a missing minor meaning `.0`.
pub fn module(r: &InterfaceRef<'_>) -> Option<&'static Module> {
    MODULES
        .iter()
        .copied()
        .find(|m| m.name == r.name && m.major == r.major && m.minor == r.minor_or_zero())
}

/// The newest module of an interface major.
pub fn newest(name: &str, major: u16) -> Option<&'static Module> {
    MODULES
        .iter()
        .copied()
        .filter(|m| m.name == name && m.major == major)
        .max_by_key(|m| m.minor)
}

/// The interface a module is a binding of. `tests/targets.rs` checks that
/// every module has one.
pub fn interface_of(m: &Module) -> Option<&'static Interface> {
    interface(m.name, m.major)
}

/// The frame that names a module in the `idl-decode` and `idl-generated`
/// inputs: its interface reference, with its own minor, and LF.
pub fn frame(m: &Module) -> String {
    format!("{}/{}.{}\n", m.name, m.major, m.minor)
}

/// One file of the `[kernel]` conformance corpus,
/// `crates/idl/tests/data/kernel/` (ADR 0059, rule 5; ADR 0067, rule
/// 10): a shape the checker takes, in `ok/`, or one it refuses, in
/// `bad/`.
pub struct KernelCase {
    /// Its path in the repository.
    pub path: &'static str,
    pub idl: &'static [u8],
}

/// The `[kernel]` conformance corpus, every `.idl` file of its `ok/` and
/// `bad/`, sorted, which `build.rs` lists and embeds, so a file added to
/// the corpus is a seed of `idl-front-end` without a list to keep. The
/// corpus sits under no interface root ([`INTERFACES`]), and its files
/// import nothing. `tests/targets.rs` checks that this is every tracked
/// file of the corpus.
pub static KERNEL_CORPUS: &[KernelCase] = include!(concat!(env!("OUT_DIR"), "/kernel_corpus.rs"));
