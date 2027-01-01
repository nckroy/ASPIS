// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test (C19; ADR 0073): boots the real root server, built with
//! the test builds' flags, on a test kernel in boot mode (`test.boot`,
//! `kernel/src/testing/boot.rs`), and reads what it logs.
//!
//! **The runs are a table,** [`RUNS`]: a chunk that adds an entry to the
//! boot adds rows here, and no code. Each row names the images it boots, a
//! machine, and the lines it must or must not see. The kernel is a test
//! build in every run, so a panic ends QEMU with status 101.
//!
//! **The images** go in `build/boot-test/<images>/`: the test build's
//! `aspis.efi`, and an initial image of [`programs::BOOT_TEST`], for the
//! devices' of [`programs::DEVICE_TEST`], for the memory server's of
//! [`programs::BOOT_TEST_MEMORY`], for the watchdog's of
//! [`programs::BOOT_TEST_WATCHDOG`], for the entropy service's of
//! [`programs::ENTROPY_TEST`], for the display driver's of
//! [`programs::DISPLAY_TEST`] or [`programs::PICTURE_TEST`], for the policy
//! decision point's of [`programs::PDP_TEST`],
//! [`programs::PDP_SERVES_TEST`] and [`programs::PDP_PRODUCTION_TEST`], for a
//! manager that checks tokens of [`programs::ENFORCE_TEST`], for that with the
//! real authorization service of [`programs::CHAIN_TEST`], for the node
//! manager's of [`programs::NODE_TEST`], for the IP server's of
//! [`programs::NET_TEST`], or for the key service's of
//! [`programs::KEYS_TEST`], with a manifest of its own. A test
//! build's stub waives the whole image's digest, so an image can be changed
//! after the build. Each run has its own directory,
//! `build/boot-test/run-<name>/`.
//!
//! **A run may keep a disk** ([`Store`]): the storage server's runs boot a
//! disk image with a store partition, and what the server writes stays there
//! for a second boot. The disk is looked at after each (`store_disk`). One of
//! them loses its power, and what that leaves is made from a log of its writes
//! (`power`).
//!
//! `cargo xtask test` runs the rows of every change, and `cargo xtask
//! matrix`, nightly, the others. `cargo xtask boot-test [NAME...]` builds
//! and runs the rows named, or all of them but those that only measure.

mod ceremony;
mod handed;
mod login_rows;
mod programs_rows;

use std::collections::HashMap;
use std::io::Write as _;
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use std::{env, fs};

use aspis_gpt::{Guid, SECTOR_SIZE};
use aspis_object_id::Uuid;
use aspis_store::{
    BLOCK_SIZE,
    format::{DATA_START, root::SLOTS},
};

/// Those of the picture that a run's screen must show (C44a).
#[path = "../../crates/svg/src/testing/checksums.rs"]
mod checksums;

use checksums::{CHECKSUMS, checksum};

use crate::accel::{self, Need};
use crate::dm_screens;
use crate::echo::Echo;
use crate::erase_node::{self, Holds};
use crate::keys;
use crate::lines::{self, Script};
use crate::link_peer::outside::Servers;
use crate::link_peer::{self, FAR, NEIGHBOR, Tally};
use crate::login_memory;
use crate::phrase::{self, FIXED, Secrets};
use crate::pictures::{self, Pictures};
use crate::ppm::Ppm;
use crate::root_key;
use crate::side_by_side::{self, Boot};
use crate::slot::{self, Inside, Other};
use crate::store_disk::{Change, Numbers, Unlocked, Volume};
use crate::{
    Flavor, KEY_ENDS, KEY_ENDS_DISKLESS, KEY_ENDS_STORELESS, build, build_dir, esp, fail, fonts,
    gpu, image, initfs, names_kept, notice, power, programs, qemu, read_boot_manifest, root,
    rpc_peer, run_cmd, screens, store_disk, symbolize, typed, untouched_screen,
    whole_screen_report,
};

/// The images of a run, by what their boot manifest is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Images {
    /// No entries: the test build's own manifest.
    Empty,
    /// The same, with one octet of the manifest's recorded digest flipped.
    WrongDigest,
    /// A manifest with an entry whose executable isn't in the image, which
    /// `tools/boot-manifest` writes unchecked.
    Broken,
    /// The tables of `tools/boot-manifest/src/test_entries.rs`, whose
    /// entries are all `programs/test-entry`.
    Main,
    /// Its image also has a second copy of the program, [`FORGED`], with one
    /// octet of its recorded digest flipped.
    Failures,
    Hold,
    /// The table of `tools/boot-manifest/src/test_devices.rs`: the device
    /// manager, its drivers and their clients (C20b).
    Devices,
    /// The same with clients that never stop, for the fault runs.
    Faults,
    /// What an orderly shutdown finds (C72).
    Power,
    Hang,
    Press,
    Due,
    /// Its image has the memory server too.
    Memory,
    /// The same, with less to lend, and entries that attack it.
    Attack,
    /// The entropy service and its clients (C21).
    Entropy,
    /// The same with a driver as its source (C21).
    EntropyBus,
    /// The table of `tools/boot-manifest/src/test_store.rs`: the storage
    /// server on the boot disk, and one client that finds its object again in
    /// the next boot (C22).
    StoreStart,
    /// The same with every client.
    Store,
    /// The same with one client, which commits without end.
    StorePower,
    /// The same with the memory server, and an object that is larger than
    /// what the storage server's cache job may have.
    StoreMemory,
    /// The same with a client that needs memory in the middle of a commit,
    /// and one that takes all there is.
    StorePressure,
    /// The display driver on a machine without a framebuffer, and a client
    /// (C24).
    DisplayNone,
    /// The display driver, and three clients that draw, one after the other.
    Display,
    /// The same with one that draws for as long as it runs.
    DisplayHold,
    /// The same, and one that starts while the first draws.
    DisplayBusy,
    /// The display driver, and a client that draws an SVG document (C44a).
    DisplayTree,
    /// The same with one that measures the driver's copy.
    DisplaySpeed,
    /// The driver of a virtio GPU, what it needs, and its client (C48).
    Gpu,
    Supervise,
    /// The name service and its clients (C23).
    Names,
    /// The same with the share that a production image would give it.
    NamesSlow,
    /// The table of `tools/boot-manifest/src/test_names.rs`: the name service
    /// with stored directories, the servers that it calls, and its clients
    /// (C23b).
    NamesKept,
    /// The same with the share that a production image would give it.
    NamesKeptSlow,
    /// The same with a client that takes the store's room and time.
    NamesFull,
    /// The same with one that calls before the node has an authority.
    NamesLate,
    /// A node with a watchdog and a critical entry that fails in each boot
    /// (C73).
    Loop,
    /// The same with nothing that fails by itself.
    Watched,
    /// A critical entry, and no watchdog.
    Unwatched,
    /// A shutdown that takes longer than the watchdog waits, which refuses a
    /// longer time than its usual one (C72, C73).
    StopsLong,
    /// The same with production's usual time.
    StopsLonger,
    /// Production's own table but for `network-time`, and clients of its
    /// servers (C73).
    Servers,
    /// The policy decision point, the servers that it needs, and a client that
    /// asks every kind of question (C32).
    PdpServes,
    /// Its program alone, which ends in each way that there is (C26a).
    PdpEnds,
    /// The same, which measures the worst inputs known.
    PdpLimits,
    /// The same, which asks the slowest questions known (C32).
    PdpTimes,
    /// As `PdpServes`, with the largest tree that there can be, and the largest
    /// question.
    PdpSizes,
    /// As `PdpServes`, with a client that says that the machine was restored.
    PdpRestore,
    /// As `PdpServes`, with the policy decision point as it will ship.
    PdpProduction,
    /// A manager that checks its clients' tokens, with the policy decision
    /// point, and a client (C39a).
    Enforce,
    /// People who use a node through the node manager (C39a).
    Node,
    /// The name service that checks people, with all that it asks, and its
    /// clients (C39a).
    NamesPeople,
    /// The same with the share that a production image would give it.
    NamesPeopleSlow,
    /// The IP server, what it needs, and its clients (C75).
    Net,
    /// A node without a clock, and `network-time`, which asks the tests' time
    /// servers for the date (C34c).
    Nts,
    /// The same with a hardware clock and a disk.
    NtsKept,
    /// The network server as a node of the test realm, with a manager for
    /// another node, and a client of the other one's (C29).
    Rpc,
    /// The time service and its clients (C34a).
    Time,
    /// The time service with the hardware clock's driver, and a client.
    Clock,
    /// The same with a storage server, on which the service keeps its record.
    TimeKept,
    /// The same, but the storage server has the boot disk to itself, and has a
    /// client (C72, C22).
    Key,
    /// The power key's driver, and a server that holds a shutdown up until the
    /// key is pressed again (C72).
    KeyTwice,
    /// The driver behind a critical entry that fails in each boot (C72).
    KeyWaits,
    /// The same as [`Images::EntropyBus`] with eight clients at once (C21).
    EntropyLoad,
    /// The key service with the servers that it calls, and a client (C25).
    Keys,
    /// The same with a client that has a grant for each purpose of a key.
    KeysPurposes,
    /// The same with a key service that the script starts, and its clients.
    KeysWait,
    /// The key service with a second disk, and two clients that have a realm's
    /// root key one after the other (C35).
    KeysRoot,
    /// Production's own table with the key service too (C25).
    Full,
    /// The drivers of a keyboard and of a tablet, with a test's server (C86).
    Input,
    /// The same with the display driver, and a server that shows each key.
    InputShow,
    /// The authorization service with the servers that it calls, and a client
    /// that founds a realm (C30a).
    Authz,
    /// The same with the memory server, for a full tree.
    AuthzMemory,
    /// Display SVG with a stand-in for the window manager and its clients (C45a).
    Screen,
    /// The same with the memory server.
    ScreenMemory,
    /// That with the drivers of a keyboard and of a tablet.
    ScreenInput,
    /// The authorization service and the policy decision point, which reads the
    /// tree from it, with a manager that checks tokens.
    Chain,
    /// The shell with stand-ins for dm and for the node manager (C87).
    Shell,
    /// The shell with a stand-in for dm and the real node manager.
    ShellNode,
    /// Display SVG on a virtio GPU, without an input device (C48).
    GpuScreen,
    /// dm on the real screen, with its shells and all that a person's commands ask
    /// (C46a).
    Dm,
    /// The same with fewer shells, and with programs that flood their pad, hang and
    /// try to get out of it.
    DmClients,
    /// Every server that a node has so far, with all of that.
    FullScreen,
    /// The ceremony that founds a realm, with a second disk (C35). `cargo xtask
    /// found` boots the same.
    Founding,
    /// The everyday image of a node whose realm was founded so.
    Founded,
    /// The same with a client that looks at the realm.
    FoundedAsked,
    /// The same with the realm's provider, and a program that logs people in
    /// (C38).
    Login,
    /// The everyday image of a node of a founded realm, on whose screen people
    /// log in (C38 and C46a, step L9).
    LoginWindow,
    /// That with a program in a window that plays the login (C46a, step L9).
    LoginHostile,
    /// One entry with a job for programs (ADR 0113, proposed).
    JobHanded,
}

/// The jobs that CI gives the rows of a change, to run at the same time:
/// `--shard i/4` of `cargo xtask test --qemu` runs the rows of shard i alone.
pub const SHARDS: usize = 4;

/// The jobs that it gives those of the night, `--shard i/7` of `cargo xtask
/// matrix`.
pub const NIGHT_SHARDS: usize = 7;

/// The name of the copy in the tool's table.
const FORGED: &str = "test-entry-forged";

impl Images {
    /// The shard whose job boots them, for every row that does. Shard 1 has all
    /// else that its command runs, so it has fewer of the rows, in seconds. On
    /// CI's runners a row takes 1.0 to 3.3 times as long as on the development
    /// Mac, by how busy it keeps the guest's cores, and that is what the shards
    /// go by.
    ///
    /// **A change's** second has the drivers' and the storage server's rows,
    /// with those of keyboards, and the clock's for the balance. Its third has
    /// what needs the network or time servers, the memory server's and, for the
    /// balance, those of the entropy service. Its fourth has the policy decision
    /// point's, which no other builds, the key service's and the display
    /// server's.
    ///
    /// **The night's** third has the IP server's rows, the calls between two
    /// nodes, the authorization service's and the rows with every server, with
    /// the display server or without. Its fourth has those of the time from
    /// public servers, the policy decision point's, the root key's and the full
    /// tree. Its fifth has the founding of a realm by a person, the
    /// authorization service and the policy decision point together and, where
    /// there was room, the longest shutdown and dm's rows. Its sixth has people:
    /// the logins over the serial line, and those at the node manager, with a
    /// shell too, and at the name service. Its seventh has those who log in on the
    /// screen, all in one realm that the first of them founds. The name service's
    /// rows with images of their own for one core, a full store and a late
    /// authority and the key service's client with every purpose are in shard 1,
    /// for the balance.
    ///
    /// Rows of people, of their rights and of a realm's keys are the night's
    /// alone: the project owner decided so on 2026-12-26 (ADR 0036, rule 5).
    /// `ci.yml` and `nightly.yml` say what each job takes.
    fn shard(self, when: When) -> usize {
        match self {
            Images::Memory
            | Images::Net
            | Images::Rpc
            | Images::Nts
            | Images::NtsKept
            | Images::Entropy
                if when == When::Change =>
            {
                3
            }
            Images::PdpServes
            | Images::PdpEnds
            | Images::PdpRestore
            | Images::Keys
            | Images::KeysPurposes
            | Images::KeysWait
            | Images::Screen
            | Images::ScreenMemory
            | Images::ScreenInput
                if when == When::Change =>
            {
                4
            }
            Images::Input | Images::InputShow | Images::Clock if when == When::Change => 2,
            Images::Servers
            | Images::Key
            | Images::Net
            | Images::Rpc
            | Images::Full
            | Images::FullScreen
            | Images::Authz
                if when == When::Nightly =>
            {
                3
            }
            Images::KeysPurposes if when == When::Nightly => 1,
            Images::Nts
            | Images::NtsKept
            | Images::PdpServes
            | Images::PdpLimits
            | Images::PdpTimes
            | Images::PdpSizes
            | Images::PdpRestore
            | Images::PdpProduction
            | Images::Enforce
            | Images::AuthzMemory
            | Images::KeysRoot
            | Images::Gpu
            | Images::GpuScreen
                if when == When::Nightly =>
            {
                4
            }
            Images::Founding
            | Images::Founded
            | Images::FoundedAsked
            | Images::StopsLonger
            | Images::Dm
                if when == When::Nightly =>
            {
                5
            }
            Images::LoginWindow | Images::LoginHostile | Images::DmClients | Images::Chain
                if when == When::Nightly =>
            {
                7
            }
            Images::Login
            | Images::Node
            | Images::NamesPeople
            | Images::NamesPeopleSlow
            | Images::ShellNode
                if when == When::Nightly =>
            {
                6
            }
            Images::Devices
            | Images::Faults
            | Images::Attack
            | Images::Entropy
            | Images::EntropyBus
            | Images::StoreStart
            | Images::Store
            | Images::StorePower
            | Images::StoreMemory
            | Images::StorePressure
            | Images::NamesKept
            | Images::TimeKept
            | Images::Servers
            | Images::Net
            | Images::Nts
            | Images::NtsKept
            | Images::EntropyLoad
            | Images::Keys
            | Images::KeysPurposes
            | Images::KeysWait
            | Images::KeysRoot => 2,
            _ => 1,
        }
    }

    /// Its directory's name under `build/boot-test/`.
    fn name(self) -> &'static str {
        match self {
            Images::Empty => "empty",
            Images::WrongDigest => "wrong-digest",
            Images::Broken => "broken",
            Images::Main => "main",
            Images::Failures => "failures",
            Images::Hold => "hold",
            Images::Devices => "devices",
            Images::Faults => "faults",
            Images::Power => "power",
            Images::Hang => "hang",
            Images::Press => "press",
            Images::Due => "due",
            Images::Memory => "memory",
            Images::Attack => "attack",
            Images::Entropy => "entropy",
            Images::EntropyBus => "entropy-bus",
            Images::StoreStart => "store-start",
            Images::Store => "store",
            Images::StorePower => "store-power",
            Images::StoreMemory => "store-memory",
            Images::StorePressure => "store-pressure",
            Images::DisplayNone => "display-none",
            Images::Display => "display",
            Images::DisplayHold => "display-hold",
            Images::DisplayBusy => "display-busy",
            Images::DisplayTree => "display-tree",
            Images::DisplaySpeed => "display-speed",
            Images::Gpu => "gpu",
            Images::Supervise => "supervise",
            Images::Names => "names",
            Images::NamesSlow => "names-slow",
            Images::NamesKept => "names-kept",
            Images::NamesKeptSlow => "names-kept-slow",
            Images::NamesFull => "names-full",
            Images::NamesLate => "names-late",
            Images::Loop => "loop",
            Images::Watched => "watched",
            Images::Unwatched => "unwatched",
            Images::StopsLong => "stops-long",
            Images::StopsLonger => "stops-longer",
            Images::Servers => "servers",
            Images::PdpServes => "pdp-serves",
            Images::PdpEnds => "pdp-ends",
            Images::PdpLimits => "pdp-limits",
            Images::PdpTimes => "pdp-times",
            Images::PdpSizes => "pdp-sizes",
            Images::PdpRestore => "pdp-restore",
            Images::PdpProduction => "pdp-production",
            Images::Enforce => "enforce",
            Images::Node => "node",
            Images::NamesPeople => "names-people",
            Images::NamesPeopleSlow => "names-people-slow",
            Images::Net => "net",
            Images::Nts => "nts",
            Images::NtsKept => "nts-kept",
            Images::Rpc => "rpc",
            Images::Time => "time",
            Images::Clock => "clock",
            Images::TimeKept => "time-kept",
            Images::Key => "key",
            Images::KeyTwice => "key-twice",
            Images::KeyWaits => "key-waits",
            Images::EntropyLoad => "entropy-load",
            Images::Keys => "keys",
            Images::KeysPurposes => "keys-purposes",
            Images::KeysWait => "keys-wait",
            Images::KeysRoot => "keys-root",
            Images::Full => "full",
            Images::Input => "input",
            Images::InputShow => "input-show",
            Images::Authz => "authz",
            Images::AuthzMemory => "authz-memory",
            Images::Screen => "screen",
            Images::ScreenMemory => "screen-memory",
            Images::Chain => "chain",
            Images::Shell => "shell",
            Images::ShellNode => "shell-node",
            Images::Dm => "dm",
            Images::DmClients => "dm-clients",
            Images::ScreenInput => "screen-input",
            Images::GpuScreen => "gpu-screen",
            Images::FullScreen => "full-screen",
            Images::Founding => "founding",
            Images::Founded => "founded",
            Images::FoundedAsked => "founded-asked",
            Images::Login => "login",
            Images::LoginWindow => "login-window",
            Images::LoginHostile => "login-hostile",
            Images::JobHanded => "job-handed",
        }
    }

    /// The programs of the test flavor that its initial image holds.
    fn programs(self) -> &'static [programs::Program] {
        match self {
            Images::Devices | Images::Faults => programs::DEVICE_TEST,
            Images::Memory | Images::Attack => programs::BOOT_TEST_MEMORY,
            Images::Entropy => programs::ENTROPY_TEST,
            Images::EntropyBus | Images::EntropyLoad => programs::ENTROPY_BUS_TEST,
            Images::StoreStart => programs::STORE_TEST_ENTROPY,
            Images::Store | Images::StorePower => programs::STORE_TEST,
            Images::StoreMemory | Images::StorePressure => programs::STORE_TEST_MEMORY,
            Images::DisplayNone
            | Images::Display
            | Images::DisplayHold
            | Images::DisplayBusy
            | Images::DisplaySpeed => programs::DISPLAY_TEST,
            Images::DisplayTree => programs::PICTURE_TEST,
            Images::Gpu => programs::GPU_TEST,
            Images::Names | Images::NamesSlow => programs::NAMES_TEST,
            Images::NamesKept | Images::NamesKeptSlow | Images::NamesFull | Images::NamesLate => {
                programs::NAMES_KEPT_TEST
            }
            Images::Loop | Images::Watched | Images::StopsLong | Images::StopsLonger => {
                programs::BOOT_TEST_WATCHDOG
            }
            Images::Servers => programs::SERVERS_TEST,
            Images::Key => programs::POWER_KEY_TEST,
            Images::PdpEnds | Images::PdpLimits | Images::PdpTimes => programs::PDP_TEST,
            Images::PdpServes | Images::PdpRestore | Images::PdpSizes => programs::PDP_SERVES_TEST,
            // The policy decision point is the other flavor's ([`Images::build`]).
            Images::PdpProduction => programs::PDP_PRODUCTION_TEST,
            Images::Enforce => programs::ENFORCE_TEST,
            Images::Node => programs::NODE_TEST,
            Images::NamesPeople | Images::NamesPeopleSlow => programs::NAMES_PEOPLE_TEST,
            Images::Net => programs::NET_TEST,
            Images::Nts => programs::NTS_TEST,
            Images::NtsKept => programs::NTS_KEPT_TEST,
            Images::Rpc => programs::RPC_TEST,
            Images::Time => programs::TIME_TEST,
            Images::Clock => programs::CLOCK_TEST,
            Images::TimeKept => programs::TIME_KEPT_TEST,
            Images::KeyTwice | Images::KeyWaits => programs::BOOT_TEST_KEY,
            Images::Keys | Images::KeysPurposes | Images::KeysWait | Images::KeysRoot => {
                programs::KEYS_TEST
            }
            Images::Full => programs::FULL_TEST,
            Images::Input => programs::INPUT_TEST,
            Images::InputShow => programs::SHOW_KEYS,
            Images::Authz => programs::AUTHZ_TEST,
            Images::AuthzMemory => programs::AUTHZ_TEST_MEMORY,
            Images::Screen => programs::SCREEN_TEST,
            Images::ScreenMemory => programs::SCREEN_TEST_MEMORY,
            Images::Chain => programs::CHAIN_TEST,
            Images::Shell => programs::SHELL_TEST,
            Images::ShellNode => programs::SHELL_NODE_TEST,
            Images::Dm => programs::DM_TEST,
            Images::DmClients => programs::DM_CLIENTS_TEST,
            Images::ScreenInput => programs::SCREEN_INPUT_TEST,
            Images::GpuScreen => programs::GPU_SCREEN_TEST,
            Images::FullScreen => programs::FULL_SCREEN_TEST,
            Images::Founding => programs::FOUNDING,
            Images::Founded => programs::FOUNDED,
            Images::FoundedAsked => programs::FOUNDED_ASKED,
            Images::Login => programs::LOGIN_TEST,
            Images::LoginWindow => programs::LOGIN_WINDOW_TEST,
            Images::LoginHostile => programs::LOGIN_HOSTILE_TEST,
            _ => programs::BOOT_TEST,
        }
    }

    /// Builds its programs.
    fn build(self) -> Vec<programs::Built> {
        let mut built = programs::build(Flavor::Test, self.programs());
        if self == Images::PdpProduction {
            built.extend(programs::build(Flavor::Production, programs::STD_PROGRAMS));
        }
        built
    }

    /// Whether its storage server draws from the entropy service, as a
    /// production image's does. The others have none, and each boot gives
    /// theirs a value for a test's random numbers ([`on_disk`]): they measure
    /// times or replay writes, which that service's load would change, or are
    /// about the clock.
    fn draws(self) -> bool {
        self.has(programs::STORAGE_SERVER) && self.has(programs::ENTROPY_SERVICE)
    }

    /// Whether the boot stub makes the page with the key of the genesis slot:
    /// only if the image has the key service. Production's has none yet.
    fn has_slot_key(self) -> bool {
        self.has(programs::KEY_SERVICE)
    }

    fn has(self, program: programs::Program) -> bool {
        let mut all = self.programs().iter();
        all.any(|p| p.package == program.package)
    }
}

/// How a run ends.
#[derive(Clone, Copy, Debug)]
enum End {
    /// The UART shows this line, and no panic before it.
    Line(&'static str),
    /// The node stops with a panic, status 101. Its reason is one of the
    /// run's `require`.
    Panic,
    /// The kernel turns the machine off, with this reason (C72; [`ended`]).
    Off(u32),
    /// The kernel resets it, which ends QEMU too.
    Reset(u32),
    /// The kernel resets it with this reason, and it boots again: the run
    /// ends with the second boot's [`COMPLETE`].
    Rebooted(u32),
    /// The kernel panics once, resets the machine, and finds its report in
    /// the panic region when it boots again (C73; ADR 0082, rule 8;
    /// [`survived`]). The run ends with the second boot's [`COMPLETE`].
    PanicRebooted,
    /// The same of a kernel that halts, as a production image's does: the
    /// watchdog is what resets the machine.
    PanicReset,
    /// The machine boots so many times in all, in one QEMU, and never panics.
    /// The run ends with the line `expect`, once `after` has come: both are the
    /// last boot's.
    Boots {
        boots: usize,
        after: &'static str,
        expect: &'static str,
    },
    /// The kernel panics once and halts, as a production image does, and
    /// QEMU goes on (C73).
    PanicHalted,
    /// The firmware's call returned, and the kernel halted: a test build's
    /// status 103.
    Halted,
}

/// Looks at all that a run showed, and says what is wrong with it.
type Look = fn(&str) -> Result<(), String>;

/// When a run is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum When {
    Change,
    Nightly,
    /// Only by its name. It measures, and shows nothing that could fail, or it goes
    /// another way to what a nightly run shows.
    ByHand,
}

/// Entries that a run's script starts again, each once, in an order that a
/// seed gives, so that each run has another order and a failure has one that
/// can be had again. The seed also says whether the next one waits until this
/// one is ready, or only until its last run has ended.
#[derive(Clone, Copy, Debug)]
struct Restarts {
    seed: u64,
    entries: &'static [&'static str],
    /// Of those, the drivers whose runs end when `pcie`'s does, and start
    /// again once it has reported their functions. At any other time only
    /// the monitor ends them, or they have a bug ([`BUS_GOES`]).
    under_pcie: &'static [&'static str],
    /// The text that the first waits for, and the script after the last,
    /// which is ready by then.
    after: &'static str,
    then: &'static [(&'static str, &'static str)],
}

/// What overrides a run's own seed, to try another order by hand.
const SEED: &str = "ASPIS_BOOT_TEST_SEED";

/// From the first of these texts to the second the PCIe driver is being
/// started again. A function's driver may then fault, or panic, since its
/// device goes away. A start of one that is under way is given up, and the
/// new PCIe driver has it start again.
const BUS_GOES: (&str, &str) = ("asking for restart pcie", "ready pcie run ");

/// The start of the PCIe driver that a new run of the device manager may cut
/// short: one that is under way needs it, and is given up (`Plan::lost_need`
/// in `crates/boot`). The root server starts it again by itself, and nobody
/// has to ask ([`lines::lost_for_good`]).
const LOSES: (&str, &str) = ("pcie", "device-manager");
/// What the boot monitor says when a script asks for a start.
const ASKED: &[&str] = &["asking for start ", "asking for restart "];

impl Restarts {
    /// Which entries to start again, in order, and whether the next one waits
    /// until it is ready.
    fn order(&self) -> Vec<(&'static str, bool)> {
        // SplitMix64, which takes any seed.
        let mut state = self.seed;
        let mut next = || {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        let mut order = self.entries.to_vec();
        for n in (1..order.len()).rev() {
            order.swap(n, (next() % (n as u64 + 1)) as usize);
        }
        let last = order.len().saturating_sub(1);
        let each = order.into_iter().enumerate();
        each.map(|(n, e)| (e, next() % 2 == 0 || n == last))
            .collect()
    }

    /// The order, for the log.
    fn said(&self) -> String {
        let one = |(e, ready): (&str, bool)| match ready {
            true => format!("{e} until it is ready"),
            false => format!("{e} until it has ended"),
        };
        let order: Vec<String> = self.order().into_iter().map(one).collect();
        format!("seed {}: starts again {}", self.seed, order.join(", "))
    }

    fn script(&self) -> Vec<(String, String)> {
        let mut when = self.after.to_string();
        let mut steps = Vec::new();
        let mut pcie = false;
        for (e, ready) in self.order() {
            // Until then its first run has ended with `pcie`'s, and a restart
            // would only be the start that it waits for.
            if pcie && self.under_pcie.contains(&e) {
                steps.push((when, String::new()));
                when = format!("{}ready {e} run 2", lines::EVER);
            }
            pcie |= e == "pcie";
            steps.push((when, format!("restart {e}")));
            when = format!("{} {e} run ", if ready { "ready" } else { "ended" });
        }
        steps.push((when, String::new()));
        steps.extend(pairs(self.then));
        steps
    }
}

/// The disk of a run whose image has the storage server (C22). It is `cargo
/// xtask image`'s, and the boot stub asks for its passphrase, which is
/// [`FIXED`]. The storage server draws its key, so no two disks have one key.
#[derive(Clone, Copy, Debug)]
enum Store {
    /// The store's partition is empty at first. This boot must leave a volume
    /// there, and then the next one boots the same disk, with other random
    /// numbers. It must find the same volume, and leave something newer. The
    /// next one may have an `Again` of its own, for a third boot.
    Again(&'static Run),
    /// As `Again`, and what the client `kept` of the name service finds is
    /// compared with what it had made, in both boots ([`names_kept`]).
    Names(&'static Run),
    /// The power goes when the run has seen its last line, while `kept` goes on
    /// with its changes. `next` boots the disk as the last flush left it, and
    /// must find every change that was answered. With `torn` it boots another
    /// one too, on which the last writes are whole, torn or gone
    /// ([`power::at_the_end`]).
    NamesPower { next: &'static Run, torn: bool },
    /// The store's partition is empty at first, and this one boot must leave a
    /// volume there.
    Once,
    /// As `Again`, and the machine's memory and the disk are searched, and the
    /// numbers of all blocks compared ([`Searched`]).
    Searched(&'static Run),
    /// As `Once`, and the numbers of all blocks are compared, also with those
    /// of the disk as it was before ([`MIDWAY`]).
    Numbered,
    /// Octets are there that are no volume, and they must stay as they are.
    SomethingElse,
    /// A boot of [`MADE`] leaves a volume, which is then changed. This boot must
    /// leave the partition as it is.
    Changed(Change),
    /// The node has its identity after this boot. Then its genesis slot is
    /// replaced by each of these, in both root records, whose tags are right.
    /// The boot after that must refuse the slot, and leave it as it is.
    Slots(&'static [(Other, &'static Run)]),
    /// A second disk has a store's partition too, and both must stay empty.
    Two,
    /// Beside a second disk of which nothing can be read.
    BesideDead,
    /// A boot of [`MADE`] leaves a volume, and `cargo xtask erase-node` erases
    /// it. This boot must make another one.
    Erased,
    /// QEMU is killed while the first start formats, once at each
    /// place of [`CUTS`]. This boot comes after each, and types what the disk
    /// asks for by then. One cut at least must have left a volume.
    Cut,
    /// The power goes when the run has seen its last line. Many disks that
    /// this could leave are judged ([`power::replay`]). Two of them boot again
    /// with this run, if there is one.
    LosesPower(Option<&'static Run>),
    /// The power goes at every write of the whole run, and `tools/authz-replay`
    /// judges what each of these leaves ([`authz_power`]).
    AuthzPower,
    /// A person founds a realm, and more is done with the node's disk then
    /// ([`ceremony`]).
    Founds(ceremony::Then),
    /// The realm that this boot founds gets a tree near its limit
    /// (`tools/authz-replay`), and the next boot starts with that.
    FillsTree(&'static Run),
}

impl Store {
    /// The size of the store's partition, in MiB.
    fn mib(self) -> u64 {
        match self {
            Store::LosesPower(_) | Store::NamesPower { .. } | Store::AuthzPower => POWER_MIB,
            _ => STORE_MIB,
        }
    }
}

/// The size of the store's partition of such a disk, in MiB.
const STORE_MIB: u64 = image::DEFAULT_STORE_MIB;
/// And of the one that loses its power: the least that a volume can have,
/// since all of it is copied and mounted for each loss.
const POWER_MIB: u64 = 8;

/// Says what is wrong with a picture of the screen (`qemu::Picture`).
type Check = fn(&Ppm) -> Result<(), String>;

/// One boot.
#[derive(Clone, Copy, Debug)]
struct Run {
    name: &'static str,
    images: Images,
    config: &'static str,
    smp: u32,
    /// The machine's RAM.
    memory: &'static str,
    when: When,
    /// More kernel arguments, after `test.boot`.
    args: &'static str,
    /// What is typed at the stub's prompts, before `script`: a passphrase by
    /// its number ([`phrase::phrases`]).
    types: &'static [(&'static str, &'static str)],
    /// Lines the UART must show before the end.
    require: &'static [&'static str],
    /// Pairs of lines that it must show before the end, the first before the
    /// second.
    order: &'static [(&'static str, &'static str)],
    /// Lines that end the run at once, and fail it, besides [`NEVER`].
    reject: &'static [&'static str],
    /// Texts of [`NEVER`] that this run must show, each once.
    once: &'static [&'static str],
    /// A text, and one that may not come after it. It fails the run at its end.
    never_after: Option<(&'static str, &'static str)>,
    /// When the first text of a pair appears, the second is sent, a pair
    /// after the other (`lines::Script`). After `qemu:` it is a command for
    /// QEMU.
    script: &'static [(&'static str, &'static str)],
    /// What comes after `script`, in the fault runs.
    restarts: Option<Restarts>,
    /// What to send whenever a text appears, whatever step the script is at,
    /// and how often at most.
    whenever: &'static [(&'static str, &'static str, usize)],
    /// Texts that the script waits for, and in how many seconds at most each
    /// must come after the step before it.
    soon: &'static [(&'static str, u64)],
    /// Texts, and how often each must have come by the end.
    times: &'static [(&'static str, usize)],
    /// The most seconds between two texts that the script waits for. The
    /// first waits for a whole boot.
    script_step: u64,
    /// Texts of the monitor's answers to `jobs`. What such a line says must
    /// be the same each time it comes, but for what a run's own job uses.
    steady: &'static [&'static str],
    /// The beginnings of the monitor's answers to `entries`, whose last must
    /// say that the entry is running and ready.
    healthy: &'static [&'static str],
    /// Looks at all that the run showed, after the rest.
    look: Option<Look>,
    end: End,
    /// What the machine's hardware clock says at the start, in seconds from
    /// the build's date (`qemu::Options`).
    rtc: Option<i64>,
    /// The text before a date that the node logs, in seconds since 1970. Each
    /// must be the hardware clock's at some moment of the run ([`dated`]).
    dates: Option<&'static str>,
    /// The text before a number that a later boot of the same disk must not
    /// show lower than the first one did ([`no_lower`]).
    floor: Option<&'static str>,
    /// More arguments for QEMU.
    qemu: &'static [&'static str],
    /// Whether there is a second disk to write to (`qemu::Options`).
    scratch: bool,
    /// A disk that the storage server writes to. Without one, a run boots the
    /// ESP alone.
    store: Option<Store>,
    /// The kernel only draws, and each of so many pictures must show it
    /// ([`crate::pictures`]).
    pictures: Option<Pictures>,
    /// The disk's serial number, in place of the one made from its file's path.
    /// To the key service a disk with another one is in another machine.
    disk_serial: Option<&'static str>,
    /// Whether the machine has a screen (`qemu::Options`).
    framebuffer: bool,
    /// Whether it has a virtio GPU too, whose screen is the one that `picture` is
    /// of (`qemu::Options`).
    gpu: bool,
    /// The same with this size of its screen, as a person's window has it
    /// ([`persons_machine`]).
    card: Option<&'static str>,
    /// Whether it has an SMMUv3 (`qemu::Options`).
    iommu: bool,
    /// The screen's size, if it isn't the firmware's own (`qemu::Options`).
    resolution: Option<&'static str>,
    /// What the screen must show at the end.
    picture: Option<Check>,
    /// Whether it has keyboards and a tablet (`qemu::Options`).
    keyboards: bool,
    /// The machine's network card.
    network: qemu::Network,
    /// Whether the host sends UDP datagrams back ([`Echo`]). Its port is the
    /// variable `port` of `t-udp`.
    echo: bool,
    /// Whether another node runs beside this one ([`rpc_peer`]), and how many
    /// `[readonly]` calls each makes to the other.
    rpc: Option<u32>,
    /// What the link peer must have seen, with [`qemu::Network::Peer`].
    peer: Option<link_peer::Check>,
    /// The time servers behind the link peer's router (C34c).
    servers: Option<Servers>,
    /// Lines that may come before the last one or after it. A run that ends
    /// with [`End::Line`] goes on until it has seen them all.
    also: &'static [&'static str],
    /// The most seconds that the whole run may take.
    limit_s: u64,
    /// The same on a developer's machine, where `CI` isn't set, if that is
    /// less.
    here_s: u64,
    /// The most seconds from [`REQUEST`] to the end of QEMU, for a run that
    /// shuts the node down in order (C72); or 0. It holds for a machine 3
    /// times slower than a laptop.
    off_within_s: u64,
    /// How long the run goes on after its last line, in milliseconds, to
    /// show that nothing of `reject` follows.
    linger_ms: u64,
    /// The text that comes before a word which must be another each time, such
    /// as a digest of random octets: in one boot, and among the runs that are
    /// made together.
    unlike: Option<&'static str>,
    /// Texts that come before a word which must be the same each time, in one
    /// boot and in every boot of the row's disk.
    same: &'static [&'static str],
}

impl Run {
    /// The size of the screen that its steps are about, if the row says one.
    fn screen(&self) -> Option<keys::Size> {
        let (wide, high) = self.card.or(self.resolution)?.split_once('x')?;
        Some((wide.parse().ok()?, high.parse().ok()?))
    }

    /// Whether it is one of a change's rows, or of the night's, and in this
    /// shard, if one is named.
    fn runs(&self, when: When, shard: Option<usize>) -> bool {
        self.when == when && shard.is_none_or(|i| i == self.images.shard(when))
    }
}

/// What no run may show, whatever it is for: each is the root server's own
/// word that something is wrong with it, or a test entry's.
const NEVER: &[&str] = &[
    // A spawn that takes more pages than were counted may fault the root
    // server, which stops the node.
    "pages, more than the",
    "the count of pages was short",
    // A slot that something sent to the root server took and kept.
    "the manager thread has now ",
    // The pages of an entry that has ended.
    "'s end gave back",
    "'s ended job still borrows",
    " pages are to lend, of ",
    "'s end a job still has ",
    "the memory server has only ",
    "still has a process",
    "the teardown of the entry",
    "boot-test: FAILED",
    // What it can't do with its own slots.
    "a slot can't be emptied",
    "a slot can't be revoked",
    "can't keep ",
    // One of its threads that goes to a server's priority for a call, and back.
    "can't go to priority",
    "the boot thread was left at the priority",
    // One of its threads that B still waits for after 5 s.
    " hasn't done ",
    // What an orderly shutdown does itself, and no entry can hold up (C72).
    "shutdown: over its time by",
    "can't be stopped: ",
    "job can't be ended: ",
    "'s piece isn't cleared: ",
    "'s memory was slow to clear",
    "the shutdown's thread gets no share",
    "the boot thread can't be suspended",
    // A line that the ring refused may have been one of these.
    " lines dropped) ",
];

/// What most rows change little of.
const EMPTY: Run = Run {
    name: "empty",
    images: Images::Empty,
    config: "a72-v2",
    smp: 4,
    memory: "1G",
    when: When::Change,
    args: "",
    types: &[],
    require: &[],
    order: &[],
    reject: &[],
    once: &[],
    never_after: None,
    script: &[],
    restarts: None,
    whenever: &[],
    soon: &[],
    times: &[],
    script_step: 60,
    steady: &[],
    healthy: &[],
    look: None,
    end: End::Line(BOOTED),
    rtc: None,
    dates: None,
    floor: None,
    qemu: &[],
    scratch: false,
    store: None,
    pictures: None,
    disk_serial: None,
    framebuffer: true,
    gpu: false,
    card: None,
    iommu: true,
    resolution: None,
    picture: None,
    keyboards: false,
    network: qemu::Network::Nobody,
    echo: false,
    rpc: None,
    peer: None,
    servers: None,
    also: &[],
    limit_s: LIMIT,
    here_s: u64::MAX,
    off_within_s: 0,
    linger_ms: 500,
    unlike: None,
    same: &[],
};

/// What the entries of `main` do, on any machine. `crash` ends by a fault,
/// a read of nothing (2), and `hungry` by a memory fault (5), which comes at
/// its limit. Neither stops the boot, nor does `late`.
const MAIN: Run = Run {
    images: Images::Main,
    require: &[
        "hungry: has 400 pages",
        "ended hungry run 1: fault 5 at",
        "late late run 1: not ready in time, going on",
        "ended crash run 1: fault 2 at",
        // Before it handed over its minter, and again after.
        "store run 1 says it is ready: refused, Early",
        "store run 1 hands over its grant minter: refused, Again",
        "offer run 1 says it is ready: refused, Early",
        "offer run 1 hands over the offer 2: refused, no route names it",
        "offer run 1 hands over the offer 1: refused, Again",
        // The first of this run's own calls.
        "client-a: the offered session counts 1",
        "ready client-a run 1",
        "ready client-b run 1",
        "threads run 1 asks for 20000 us in 40000 us on core 0: refused, over_share",
        "threads: a second thread ran",
        // QEMU has them all (ADR 0036, rule 2).
        "objects: tree true, information true, screen true, seed true, table 1024",
        // As the files are, to read alone.
        "objects: 4 font files in the image, 1579092 octets",
        "boot-test: passed",
    ],
    order: &[
        ("the condition gate-open holds", "started after-gate run 1"),
        ("started gate run 1", "started after-gate run 1"),
        ("ready after-gate run 1", "started hungry run 1"),
        (
            "started objects run 1",
            "the seed is given, and nobody else has it",
        ),
        ("started late run 1", "started crash run 1"),
        ("started crash run 1", "started done run 1"),
    ],
    reject: &[
        "hungry: past its limit",
        // An answered fault lets nobody of a stopped job go on. Each entry
        // here has one thread, which would only fault again.
        "more messages of ",
        "ready late",
        "ready crash",
        "started driver run",
    ],
    end: End::Line("boot complete: "),
    ..EMPTY
};

/// The root server lives through what the entries of `failures` do to it.
const FAILURES: Run = Run {
    images: Images::Failures,
    require: &[
        "ended greedy run 1: fault 5 at",
        "big: has all of its 2800 pages",
        "not started short: ",
        "short ended 4 times in 60 s, and stays stopped",
        "forged's executable, test-entry-forged: its digest doesn't match",
        "not started forged: ",
        "panics panicked: ",
        "on purpose, as panics",
        "ended panics run 1: exit status 101",
        "ended deaf run 1: it didn't answer in time",
        "not started deaf-client: minting its grant deaf at deaf wasn't answered in time",
        // Both come again, as often as the default bound says, and nobody
        // asks for it.
        "deaf-client starts once deaf is ready",
        "ended deaf run 4: it didn't answer in time",
        "deaf ended 4 times in 60 s, and stays stopped",
        "deaf-client failed to start 4 times in a row, and stays stopped",
        "flood: sent ",
        "flood run 1 hands over its grant minter: refused, Again",
        "flood run 1 hands over the offer 1: refused, no route names it",
        "the manager thread has its 123 slots after flood run 1",
        "ended flood run 1: exit status 0",
        "crowd: has 20 threads",
        "lender: got all of its 1000 pages",
        "last: boot-test: passed",
    ],
    order: &[
        // `big` started while `greedy` held what it had borrowed.
        ("greedy: has ", "started big run 1"),
        ("started big run 1", "ended greedy run 1"),
        // `lender` ran before and after the crowd's faults.
        ("started lender run 1", "ended crowd run 1: fault 2 at"),
        ("ended crowd run 1: fault 2 at", "lender: got all"),
        ("no answer from deaf run 1 in time", "started last run 1"),
        ("started flood run 1", "started crowd run 1"),
        ("started crowd run 1", "flood: sent "),
    ],
    reject: &[
        "greedy: was refused nothing",
        "started short run",
        "started forged run",
        "ended big",
        "ended lender",
        "crowd: goes on",
        "started deaf-client run",
        "started deaf run 5",
        // As in `main`, but for `crowd`.
        "more messages of greedy",
        "more messages of panics",
    ],
    look: Some(|seen| handed::same_slots(seen, "short", 4)),
    end: End::Line("boot complete: "),
    ..EMPTY
};

/// Longer than any line that the monitor takes.
const LONG_LINE: &str = "stop an entry whose name is so long that no line of the monitor's could \
                         ever hold the whole of it";

/// The boot monitor's commands, after the boot that [`MAIN`] checks. Each
/// answer is awaited before the next command goes, and a text that is
/// awaited is the last line that comes of a command. The `root.` argument
/// wins over what the manifest says in `driver`'s environment.
const MONITOR: Run = Run {
    name: "monitor",
    config: "max-v3",
    args: "root.driver.note=typed root.nobody.note=lost",
    require: &[
        "ASPIS-BOOT-MONITOR: ",
        "unknown argument root.nobody.note; ignored",
        "help: lists the commands",
        "entry store: run 1, running and ready; has said nothing",
        "entry gate: run 1, running and ready; says degraded, detail 0",
        "entry hungry: run 1, ended: fault 5; has said nothing",
        "entry crash: run 1, ended: fault 2; has said nothing",
        "entry driver: run 0, starts on request; has said nothing",
        "entry late: run 1, running, not ready in time; has said nothing",
        "started driver run 1",
        "started client-b run 2",
        "jobs of the root server: ",
        "jobs of driver: ",
    ],
    order: &[
        // The first run ends before the second starts.
        ("ended client-b run 1: stopped", "started client-b run 2"),
    ],
    reject: &["hungry: past its limit", "from the manifest", "PANIC"],
    script: &[
        ("boot complete: ", "help"),
        ("reboot: ", "entries"),
        ("entry done: run 1, running and ready", "start driver"),
        (
            "driver: was started, with the note typed",
            "restart client-b",
        ),
        ("ready client-b run 2", "fault client-b"),
        // Nobody asks for its next run. One that somebody stops stays so.
        ("ended client-b run 2: fault 2 at 0x0, ", ""),
        ("ready client-b run 3", "stop client-b"),
        ("ended client-b run 3: stopped", "fault client-b"),
        ("can't fault client-b: it has no process", "stop gate"),
        ("ended gate run 1: stopped", "jobs"),
        ("jobs of done: ", "log 5"),
        // The newest of the five, which shows the end of `jobs`.
        (", user:2 info: jobs of done: ", "stop nobody"),
        ("no entry is named nobody", "stop"),
        ("needs a word after it", "halt"),
        ("no such command: ", LONG_LINE),
        ("a line was too long", "reboot"),
    ],
    end: End::Reset(OPERATOR),
    off_within_s: 60,
    ..MAIN
};

/// Entries that are started again, after the boot that [`MAIN`] checks (ADR
/// 0082, rules 3 and 4). `store` comes back in its old service job: its
/// grants are minted again, a client that ran on is refused its old session,
/// and binds again with the grant that it held all along. A session that
/// `offer` offered outlives the runs of its client. No grant lets `client-a`
/// bind to `offer` again, so its run ends with `offer`'s, and it starts again
/// by itself. What the root server moved into `offer`'s keep node, and what
/// `offer` wrote in its keep memory, outlive `offer`'s. No page is lost on the
/// way.
const RESTARTS: Run = Run {
    name: "restarts",
    config: "max-v3",
    require: &[
        "client-a: the offered session counts 2",
        "client-a: the offered session counts 3",
        "offer: run 1: its memory saw 1, and its original is there",
        "offer: run 2: its memory saw 2, and its original is there",
    ],
    order: &[
        ("ended store run 1: stopped", "started store run 2"),
        (
            "started store run 2",
            "client-a: the session with store is refused, session_ended",
        ),
        ("ready store run 2", "client-a: its grant binds again"),
        ("ended client-a run 1: stopped", "started client-a run 2"),
        ("ended client-a run 2: stopped", "started client-a run 3"),
        ("ended offer run 1: stopped", "started offer run 2"),
        (
            "ended offer run 1: stopped",
            "ended client-a run 3: stopped",
        ),
        ("ended client-a run 3: stopped", "started client-a run 4"),
        ("ready offer run 2", "started client-a run 4"),
    ],
    reject: &["hungry: past its limit", "more messages of ", "PANIC"],
    script: &[
        ("boot complete: ", "jobs"),
        ("jobs of done: ", "restart store"),
        ("client-a: its grant binds again", "jobs"),
        ("jobs of done: ", "restart client-a"),
        ("ready client-a run 2", "restart client-a"),
        ("ready client-a run 3", "jobs"),
        ("jobs of done: ", "restart offer"),
        // Nobody asks for this one.
        ("ready client-a run 4", "jobs"),
        ("jobs of done: ", "reboot"),
    ],
    steady: &[
        "jobs of the root server: ",
        "jobs of store: ",
        "jobs of offer: ",
        "jobs of client-a: ",
        "jobs of client-b: ",
        "jobs of done: ",
    ],
    end: End::Reset(OPERATOR),
    off_within_s: 60,
    ..MAIN
};

/// The line of the power key's driver for one press.
const PRESSED: &str = "power-key: the power key was pressed";
/// What `t-entropy` says when a new run of its driver met a new demand.
const GAVE: &str = "t-entropy: a new session gave 512 octets";
/// What the driver says when `t-entropy` then answers `stopped`.
const NO_MORE: &str = "virtio-rng: the entropy service takes no more from this device";

/// Has QEMU pass 32 KiB in a second to and from the scratch disk, and has it
/// pass all again. The first long request after a pause passes at once, and
/// the next one waits until that is paid for.
const SLOW: &str = "qemu:block_set_io_throttle {\"id\": \"scratch/virtio-backend\", \"bps\": 32768, \
                    \"bps_rd\": 0, \"bps_wr\": 0, \"iops\": 0, \"iops_rd\": 0, \"iops_wr\": 0}";
const FAST: &str = "qemu:block_set_io_throttle {\"id\": \"scratch/virtio-backend\", \"bps\": 0, \
                    \"bps_rd\": 0, \"bps_wr\": 0, \"iops\": 0, \"iops_rd\": 0, \"iops_wr\": 0}";

/// Has QEMU unplug the network device's cable, and plug it in again.
const DOWN: &str = "qemu:set_link {\"name\": \"net0\", \"up\": false}";
const UP: &str = "qemu:set_link {\"name\": \"net0\", \"up\": true}";

/// The device manager and the drivers that it starts, on every device they
/// drive (C20b; ADR 0075).
///
/// - `t-watchdog` has the watchdog run out once and pets it, and later finds
///   it armed after a new run of its driver, which so has the same registers.
///   QEMU doesn't reset the machine when a slow host misses the pet.
/// - The power key's driver is started again. QEMU presses the key once all is
///   done, and that turns the node off, in order: the PCIe driver, whose
///   clients used every function, switches them off. [`KEY`] has the first
///   run's press.
/// - `t-report` begins a report to the device manager, which is then started
///   again. The report must start anew and go through, and the drivers keep
///   their runs.
/// - The PCIe driver finds QEMU's functions, and `virtio-rng` gives
///   `t-entropy` 4,096 octets.
/// - `virtio-blk` has the boot disk, whose first sector `t-block-read` reads
///   through a grant to read. `virtio-blk-1` has the scratch disk, and
///   `t-block` writes, flushes and reads back 256 runs of sectors there
///   (`programs/test-device/src/t_block.rs`). Its driver is started again
///   between a flush and a read, and then ends in the middle of a read, which
///   QEMU holds for some 8 s. `t-pages` takes the memory that comes free, and
///   the read must not end up there. See [`SLOW`].
/// - `virtio-net` serves `t-link`, which asks for 10.0.2.2 by ARP (Address
///   Resolution Protocol). QEMU takes the link down and up, and the client
///   hears of both.
/// - What the root server's jobs hold is the same after all of that: a run's
///   devices went back.
///
/// [`DEVICES_PCI`] has the rest.
const DEVICES: Run = Run {
    name: "devices",
    images: Images::Devices,
    network: qemu::Network::User,
    require: &[
        "the SMMUv3 has its tables",
        "device-manager: ready: ",
        "asks for watchdog: 2 regions, 1 interrupts",
        "asks for power-key: 1 regions, 1 interrupts",
        "power-key: ready: ",
        "watchdog: ready: the watchdog is not armed",
        "watchdog: ready: the watchdog is armed already",
        "t-watchdog: it warned ",
        "entry device-manager: run 2, running and ready",
        "entry watchdog: run 2, running and ready",
        "entry power-key: run 2, running and ready",
        "entry t-watchdog: run 1, running and ready",
        "entry t-report: run 1, running and ready",
        // The disk, both random number generators and the network.
        "pcie: function 1.0, 1af4:1042, has role 2",
        "pcie: function 2.0, 1af4:1044, has role 1",
        "pcie: function 3.0, 1af4:1041, has role 4",
        "pcie: function 4.0, 1af4:1044, has role 5",
        "pcie: function 5.0, 1af4:1042, has role 3",
        "pcie: ready: 6 functions, scanned in ",
        "t-no-role: the role 99 has no function",
        "t-entropy: 4096 octets came, and no word twice",
        "virtio-rng: ready: the device 0x0010 is behind an IOMMU",
        "virtio-rng: gave samples 8 times, with ",
        "has the table, and stays with pcie",
        "virtio-net: ready: the link is up, behind an IOMMU",
        "t-link: 10.0.2.2 is at [52, 55, 0a, 00, 02, 02], by the try ",
        "t-link: the link is up again",
        "t-link: 10.0.2.2 answers again, by the try ",
        "entry t-link: run 1, running and ready",
        "t-block-read: the boot disk has ",
        "t-block: the disk goes to who opens it, and the reader can't write",
        "t-block: 256 runs were written, flushed and read back in ",
        "t-block: the next run reads what was flushed",
        "t-block: the driver ended in the middle of a read",
        "t-block: the data is right after the driver ended in a read",
        "entry t-block: run 1, running and ready",
        "entry t-block-read: run 1, running and ready",
        "entry t-pages: run ",
        "entry t-no-role: run 1, running and ready",
        "entry t-entropy: run 1, running and ready",
        KEY_OFF,
        "pcie: every function is off for good",
        "shutdown: pcie: finished, after ",
    ],
    order: &[
        ("ready device-manager run 1", "started power-key run 1"),
        ("ready device-manager run 1", "started watchdog run 1"),
        ("ended watchdog run 1: stopped", "started watchdog run 2"),
        ("ended power-key run 1: stopped", "started power-key run 2"),
        ("ended virtio-blk-1 run 2: stopped", "t-pages: has "),
        (
            "ended device-manager run 1: stopped",
            "started device-manager run 2",
        ),
    ],
    reject: &[
        "more messages of ",
        "PANIC",
        "panicked: ",
        " isn't started: ",
        "a device is left out",
        // A new device manager asks for them, and leaves them running.
        "started watchdog run 3",
        "started power-key run 3",
        // Not ready within the 20 s, or 30 s, that they have.
        "late virtio-",
        "late pcie",
    ],
    script: &[
        // A job that has no run yet says something else (`steady`).
        ("ever:started device-manager run 1 ", ""),
        ("ever:started watchdog run 1 ", ""),
        ("ever:started power-key run 1 ", ""),
        ("ever:started t-watchdog run 1 ", ""),
        ("ever:started pcie run 1 ", ""),
        ("ever:started t-no-role run 1 ", ""),
        ("ever:started t-entropy run 1 ", ""),
        ("the watchdog is armed, and its driver may end", "jobs"),
        ("jobs of t-watchdog: ", "restart watchdog"),
        ("the new run found it armed, and disarmed it", "entries"),
        ("entry power-key: run 1, running and ready", {
            "restart power-key"
        }),
        // The disk's tests went on alongside. Now they have the machine for
        // themselves, until `t-pages` has its memory.
        ("ready power-key run 2", "help"),
        ("ever:t-block: flushed, and the driver may end", {
            "restart virtio-blk-1"
        }),
        ("t-pages: has 1024 new pages", "start t-report"),
        ("t-report: stops after the first function", {
            "restart device-manager"
        }),
        ("t-report: the repeated report went through whole", "jobs"),
        ("jobs of t-watchdog: ", "entries"),
        // The rest is for the disk and the network to end, which went on
        // all the while.
        ("entry t-report: run 1, running and ready", "help"),
        ("ever:t-block: the data is right after", "help"),
        ("ever:t-link: 10.0.2.2 answers again", "jobs"),
        ("jobs of t-entropy: ", "entries"),
        // The press waits for no answer of the monitor's, so all of this one
        // must be out.
        ("entry virtio-rng: run 1, running and ready", "help"),
        (HELPED, "qemu:system_powerdown"),
        (PRESSED, ""),
    ],
    whenever: &[
        ("t-link: the link may go down", DOWN, 1),
        ("t-link: the link went down", UP, 1),
        ("t-block: needs a slow disk", SLOW, 3),
        // The driver gives up on the read after 5 s, and that is a try lost.
        ("t-block: sends a read that waits", "stop virtio-blk-1", 3),
        ("t-block: sends a read that waits", "restart t-pages", 3),
        ("t-pages: looked ", FAST, 3),
        ("t-pages: the new pages stayed", "start virtio-blk-1", 3),
    ],
    soon: &[(PRESSED, 10)],
    times: &[(PRESSED, 1)],
    steady: &[
        "jobs of the root server: ",
        "jobs of device-manager: ",
        "jobs of watchdog: ",
        "jobs of power-key: ",
        "jobs of t-watchdog: ",
        "jobs of pcie: ",
        "jobs of t-no-role: ",
        "jobs of t-entropy: ",
    ],
    end: End::Off(POWER_KEY),
    off_within_s: 60,
    qemu: &[
        "-action",
        "watchdog=none",
        // The second random number generator.
        "-device",
        "virtio-rng-pci,disable-legacy=on,iommu_platform=on",
    ],
    scratch: true,
    ..EMPTY
};

/// The rest of the drivers' work, in a boot of its own, so that each of the
/// two takes less than a quarter of the limit on a quiet machine: new runs of
/// the drivers on the PCIe bus, and then of the bus's own.
///
/// - `virtio-rng-1` misbehaves in one run after the other, and its next run
///   always works (`programs/test-device/src/virtio_rng_1.rs`). Its third run
///   ends by itself, and the root server starts the fourth.
/// - Five more runs of `virtio-rng` give `t-entropy` octets again. A sixth,
///   after the PCIe driver's new run, is then told `stopped`, and submits no
///   more.
/// - A new run of the PCIe driver, which nobody calls at that time, brings
///   new runs of its functions' drivers, and `t-link` has its answers again.
///   Each of them gets one new run, though the device manager asks for one
///   and their entries would have one after a fault too: a driver needs the
///   PCIe driver, which is ready only once the device manager has asked.
/// - What the root server's jobs hold is the same after all of that.
///
/// The clients that want something else of the script are stopped first.
const DEVICES_PCI: Run = Run {
    name: "devices-pci",
    require: &[
        "the SMMUv3 has its tables",
        "pcie: ready: 6 functions, scanned in ",
        "pcie: ready: 6 functions, scanned again in ",
        "t-entropy: 4096 octets came, and no word twice",
        "has the table, and stays with pcie",
        "virtio-rng-1: run 2: the device lost its memory: ",
        "virtio-rng-1: run 3: the device has room for ",
        "ended virtio-rng-1 run 3: exit status 0",
        "t-link: 10.0.2.2 answers the next run, by the try ",
        "entry device-manager: run 1, running and ready",
        "entry t-link: run 1, running and ready",
        "entry t-block-read: run 1, running and ready",
        "entry t-entropy: run 1, running and ready",
        "entry virtio-net: run 2, running and ready",
        "entry virtio-blk: run 2, running and ready",
        "entry virtio-blk-1: run 2, running and ready",
        "entry pcie: run 2, running and ready",
        "entry virtio-rng-1: run 5, running and ready",
    ],
    order: &[],
    script: &[
        ("ever:ready t-watchdog run 1", "stop t-watchdog"),
        ("ever:ready t-block run 1", "stop t-block"),
        // A job that has no run yet says something else (`steady`).
        ("ever:started device-manager run 1 ", ""),
        ("ever:started pcie run 1 ", ""),
        ("ever:started t-no-role run 1 ", ""),
        ("ever:started t-entropy run 1 ", ""),
        ("ever:ready virtio-blk run 1", ""),
        ("ever:ready virtio-blk-1 run 1", ""),
        ("ever:t-entropy: 4096 octets came", ""),
        ("ever:virtio-rng-1: run 1 is done", "jobs"),
        ("jobs of t-entropy: ", "restart virtio-rng-1"),
        ("virtio-rng-1: run 2 is done", "restart virtio-rng-1"),
        // It ends by itself there, and nobody asks for its next run.
        ("ended virtio-rng-1 run 3: ", ""),
        ("virtio-rng-1: run 4 is done", "restart virtio-rng"),
        (GAVE, "restart virtio-rng"),
        (GAVE, "restart virtio-rng"),
        (GAVE, "restart virtio-rng"),
        (GAVE, "restart virtio-rng"),
        (GAVE, "help"),
        ("ever:t-link: 10.0.2.2 answers again", "restart pcie"),
        // The five drivers' new runs share the PCIe driver, so what `soon`
        // allows for the octets counts from this one's readiness.
        ("virtio-rng: ready: ", "help"),
        (GAVE, "help"),
        ("ever:ready virtio-blk run 2", "help"),
        ("ever:ready virtio-blk-1 run 2", "help"),
        ("ever:virtio-rng: the entropy service takes no more", "help"),
        ("ever:t-link: 10.0.2.2 answers the next run", "jobs"),
        ("jobs of t-entropy: ", "entries"),
        ("entry virtio-rng: run 7, running and ready", "reboot"),
    ],
    whenever: &[
        ("t-link: the link may go down", DOWN, 1),
        ("t-link: the link went down", UP, 1),
    ],
    soon: &[(GAVE, 10)],
    times: &[(GAVE, 6), (NO_MORE, 1)],
    steady: &[
        "jobs of the root server: ",
        "jobs of device-manager: ",
        "jobs of pcie: ",
        "jobs of t-no-role: ",
        "jobs of t-entropy: ",
    ],
    end: End::Reset(OPERATOR),
    ..DEVICES
};

/// Every driver, the PCIe driver and the device manager are started again
/// while their clients work, in an order that the row's seed gives (C20b's
/// plan, section 7, step 6). Afterwards each client goes on: the scratch disk
/// has every sector that was flushed, the boot disk is the same, the random
/// octets are still good, and the network answers.
///
/// - The clients are `t-load-*`, in `programs/test-device`. Each says once a
///   second that a pass of its work was right.
/// - A new run of the PCIe driver ends the runs of its four functions'
///   drivers too, some of which then fault or panic, as ADR 0075 has it. They
///   may do that at no other time ([`BUS_GOES`]), and no other program may
///   panic at all.
/// - A new run of the device manager may come while the PCIe driver is being
///   started. That start is given up, and there must be another one, which
///   nobody asks for ([`LOSES`]).
/// - A client that shares memory with a driver faults when the driver's run
///   ends while it uses that memory. The root server starts it again, within
///   the bound that every entry has (C73).
const FAULTS: Run = Run {
    name: "faults",
    images: Images::Faults,
    require: &[
        "the SMMUv3 has its tables",
        "pcie: ready: 6 functions, scanned again in ",
        "watchdog: ready: the watchdog is armed already",
        // Each has ended once, at least.
        "ended device-manager run 1: ",
        "ended pcie run 1: ",
        "ended watchdog run 1: ",
        "ended power-key run 1: ",
        "ended virtio-rng run 1: ",
        "ended virtio-blk run 1: ",
        "ended virtio-blk-1 run 1: ",
        "ended virtio-net run 1: ",
        // The key's driver has had another run, and so have the PCIe driver
        // and its functions' drivers.
        KEY_OFF,
        "pcie: every function is off for good",
        "shutdown: pcie: finished, after ",
    ],
    order: &[],
    reject: &[
        "more messages of ",
        "PANIC",
        "t-load-disk panicked",
        "t-load-boot-disk panicked",
        "t-load-link panicked",
        "t-load-watchdog panicked",
        "t-load-entropy panicked",
        "device-manager panicked",
        "pcie panicked",
        "watchdog panicked",
        "power-key panicked",
        " isn't started: ",
        "a device is left out",
        // Of `pcie` and the functions' drivers, `lines::fell` says when.
        "not started device-manager",
        "not started watchdog",
        "not started power-key",
        "not started t-load",
        "late ",
    ],
    script: &[
        ("ever:started device-manager run 1 ", ""),
        ("ever:started watchdog run 1 ", ""),
        ("ever:started power-key run 1 ", ""),
        ("ever:started pcie run 1 ", ""),
        ("ever:started virtio-rng run 1 ", ""),
        ("ever:started virtio-blk run 1 ", ""),
        ("ever:started virtio-blk-1 run 1 ", ""),
        ("ever:started virtio-net run 1 ", ""),
        ("ever:t-load-disk: pass ", ""),
        ("ever:t-load-boot-disk: pass ", ""),
        ("ever:t-load-link: pass ", ""),
        ("ever:t-load-watchdog: pass ", ""),
        ("ever:t-load-entropy: pass ", ""),
        ("t-load-disk: pass ", "jobs"),
    ],
    restarts: Some(Restarts {
        seed: 0,
        entries: &[
            "device-manager",
            "pcie",
            "watchdog",
            "power-key",
            "virtio-rng",
            "virtio-blk",
            "virtio-blk-1",
            "virtio-net",
        ],
        under_pcie: &["virtio-rng", "virtio-blk", "virtio-blk-1", "virtio-net"],
        after: "jobs of virtio-rng: ",
        then: &[
            ("ever:ready device-manager run 2", ""),
            // Which run says it depends on whether a start was lost.
            ("ever:pcie: ready: 6 functions, scanned again in ", ""),
            // The first of each may have begun before the last restart.
            ("t-load-disk: pass ", ""),
            ("t-load-boot-disk: pass ", ""),
            ("t-load-link: pass ", ""),
            ("t-load-watchdog: pass ", ""),
            ("t-load-entropy: pass ", ""),
            ("t-load-disk: pass ", ""),
            ("t-load-boot-disk: pass ", ""),
            ("t-load-link: pass ", ""),
            ("t-load-watchdog: pass ", ""),
            ("t-load-entropy: pass ", "jobs"),
            ("jobs of virtio-rng: ", "entries"),
            // As in [`DEVICES`].
            ("entry virtio-rng: run ", "help"),
            (HELPED, "qemu:system_powerdown"),
            (PRESSED, ""),
        ],
    }),
    whenever: &[],
    soon: &[(PRESSED, 10)],
    times: &[(PRESSED, 1)],
    steady: &[
        "jobs of the root server: ",
        "jobs of device-manager: ",
        "jobs of watchdog: ",
        "jobs of power-key: ",
        "jobs of pcie: ",
        "jobs of virtio-rng: ",
        "jobs of virtio-blk: ",
        "jobs of virtio-blk-1: ",
        "jobs of virtio-net: ",
    ],
    healthy: &[
        "entry device-manager: ",
        "entry pcie: ",
        "entry watchdog: ",
        "entry power-key: ",
        "entry virtio-rng: ",
        "entry virtio-blk: ",
        "entry virtio-blk-1: ",
        "entry virtio-net: ",
        "entry t-load-disk: ",
        "entry t-load-boot-disk: ",
        "entry t-load-link: ",
        "entry t-load-watchdog: ",
        "entry t-load-entropy: ",
    ],
    end: End::Off(POWER_KEY),
    off_within_s: 60,
    ..DEVICES
};

/// What the root server does by itself when an entry ends, over entries that
/// end (C73; ADR 0082, rules 1 to 4). The script asks for one more end, once
/// all is well: another run of `one`, which has had two of its three
/// restarts. No page is lost on the way.
const SUPERVISE: Run = Run {
    name: "supervise",
    images: Images::Supervise,
    require: &[
        // A crash loop: four runs, and then no more.
        "ended loops run 1: fault 2 at",
        "ended loops run 2: fault 2 at",
        "ended loops run 3: fault 2 at",
        "ended loops run 4: fault 2 at",
        "loops ended 4 times in 60 s, and stays stopped",
        // Two servers hang: one takes no call, and the other loops on the
        // time that the root server lent it. The third has a queue.
        "ended mute run 1: it didn't answer in time",
        "ended hollow run 1: it didn't answer in time",
        "mute run 2 answered after ",
        "hollow run 2 answered after ",
        "busy run 1 answered after ",
        "entry mute: run 2, running and ready",
        "entry hollow: run 2, running and ready",
        "entry busy: run 1, running and ready",
        "entry callers: run 1, running and ready",
        "ended fails run 1: it reported that it failed, detail 7",
        "fails: run 2 is well",
        "ended one run 1: fault 2 at",
        "not started between: it needs one, which isn't ready",
        "between starts once one is ready",
        "stays: run 1 has a session with run 1",
        "entry one: run 3, running and ready",
        "entry two: run 1, running and ready",
        "entry stays: run 1, running and ready",
        "entry fails: run 2, running and ready",
        "entry loops: run 4, ended: fault 2",
        "entry follows: run 3, running and ready",
        "entry between: run 2, running and ready",
    ],
    order: &[
        ("ready two run 1", "two: ends the other manager"),
        ("two: ends the other manager", "ended one run 1: fault 2 at"),
        ("ended one run 1: fault 2 at", "started one run 2"),
        (
            "ended one run 1: fault 2 at",
            "ended follows run 1: stopped",
        ),
        ("ended follows run 1: stopped", "started follows run 2"),
        ("ready one run 2", "started follows run 2"),
        ("ready one run 2", {
            "stays: run 1 binds again with its grant, to run 2"
        }),
        ("not started between: ", "ready one run 2"),
        ("ready one run 2", "started between run 2"),
        ("fault one", "ended one run 2: fault 2 at"),
        ("ready one run 3", "started follows run 3"),
        (
            "mute: takes no more calls",
            "no answer from mute run 1 in time, ending it",
        ),
        (
            "ended mute run 1: it didn't answer in time",
            "started mute run 2",
        ),
        (
            "ended hollow run 1: it didn't answer in time",
            "started hollow run 2",
        ),
    ],
    reject: &[
        "PANIC",
        "panicked: ",
        "more messages of ",
        "started loops run 5",
        "started fails run 3",
        "started stays run 2",
        "started two run 2",
        "started between run 3",
        "started mute run 3",
        "started hollow run 3",
        "no answer from busy",
        "nobody ended it",
        "late ",
    ],
    script: &[
        // `loops` is ready in each run, so the boot doesn't wait for its end.
        (COMPLETE, ""),
        ("ever:loops ended 4 times in 60 s, and stays stopped", ""),
        ("ever:ready between run 2", ""),
        ("ever:mute run 2 answered after ", ""),
        ("ever:hollow run 2 answered after ", "jobs"),
        ("jobs of last: ", "fault one"),
        ("stays: run 1 binds again with its grant, to run 3", ""),
        ("ever:ready follows run 3", "jobs"),
        ("jobs of last: ", "entries"),
        ("entry last: ", "reboot"),
    ],
    steady: &[
        "jobs of the root server: ",
        "jobs of one: ",
        "jobs of follows: ",
        "jobs of stays: ",
        "jobs of two: ",
        "jobs of between: ",
        "jobs of fails: ",
        "jobs of loops: ",
        "jobs of mute: ",
        "jobs of hollow: ",
        "jobs of busy: ",
        "jobs of callers: ",
    ],
    end: End::Reset(OPERATOR),
    off_within_s: 60,
    ..EMPTY
};

/// A row of the fault runs, with its own order.
const fn faults(name: &'static str, config: &'static str, smp: u32, when: When, seed: u64) -> Run {
    let restarts = match FAULTS.restarts {
        Some(r) => Some(Restarts { seed, ..r }),
        None => None,
    };
    Run {
        name,
        config,
        smp,
        when,
        restarts,
        ..FAULTS
    }
}

/// An entry asks for a shutdown, and again: the second request changes
/// nothing. Every entry finishes, or says that it couldn't. Within a phase
/// they stop in the reverse of the manifest's order.
const POWER_OFF: Run = Run {
    name: "power-off",
    images: Images::Power,
    require: &[
        "shutdown: off, reason 6 (a test), asked for by off; it takes 33500 ms at the most",
        "shutdown: half: unfinished 7, after ",
        "names: is asked to finish, and finishes",
        "off: asked again, and is told: under way, off, reason 6",
        "shutdown: vault's memory is cleared, after ",
        "5 finished, 1 unfinished, 0 no answer, 0 bad answer, 0 not running; 10 stopped",
    ],
    order: &[
        ("shutdown: phase 2 workloads", "shutdown: phase 3 servers"),
        ("shutdown: phase 3 servers", "shutdown: half: unfinished"),
        ("shutdown: half: unfinished", "shutdown: names: finished"),
        ("shutdown: names: finished", "shutdown: files: finished"),
        ("shutdown: files: finished", "shutdown: disk: finished"),
        ("shutdown: disk: finished", "shutdown: card: finished"),
        ("shutdown: card: finished", "shutdown: vault: finished"),
        ("shutdown: vault: finished", "shutdown: vault's memory"),
    ],
    script: &[(COMPLETE, "start off")],
    end: End::Off(TEST),
    off_within_s: 20,
    ..EMPTY
};

/// The boot monitor's `reboot`, over the same entries.
const POWER_RESET: Run = Run {
    name: "power-reset",
    images: Images::Power,
    config: "max-v3",
    require: &[
        "shutdown: reset, reason 1 (an operator), asked for by the root server; ",
        "shutdown: half: unfinished 7, after ",
        "5 finished, 1 unfinished, 0 no answer, 0 bad answer, 0 not running; 10 stopped",
    ],
    // The image has no storage server: no page for a key, and nobody waits
    // for a passphrase.
    reject: &[KEY_FROM_STUB, KEY_CLEARED, PASSPHRASE_NEXT],
    script: &[(COMPLETE, "reboot")],
    end: End::Reset(OPERATOR),
    off_within_s: 20,
    ..EMPTY
};

/// Every way to hold a shutdown up, on one core. Its times are the
/// manifest's: 2 s for the servers but `faulty`, 3 s for storage and 1 s for
/// secrets. `faulty` has 60 s, which nobody waits for once it has faulted.
/// `busy` would need some 6 s to come to a question behind its clients' calls.
/// The boot thread waits for an answer of `mute`'s that never comes. The
/// monitor's answer to `entries` gives it time to get there.
const POWER_HANG: Run = Run {
    name: "power-hang",
    images: Images::Hang,
    smp: 1,
    require: &[
        "callers: has 10 threads that call",
        "shutdown: tardy: no answer, after ",
        "faulty: is asked to finish, and faults",
        "spinner: is asked to finish, and spins",
        "shutdown: faulty: not running, after ",
        "shutdown: spinner: no answer, after ",
        "shutdown: mute: no answer, after ",
        "busy: is asked to finish, and finishes",
        "shutdown: busy: finished, after ",
        "vault: is asked to finish, and never",
        "shutdown: vault: no answer, after ",
        "shutdown: vault's memory is cleared, after ",
        "; 8 stopped",
    ],
    order: &[
        ("ready callers run 1", "asking for a poweroff"),
        ("shutdown: tardy: no answer", "shutdown: faulty: "),
        ("shutdown: faulty: ", "shutdown: spinner: "),
        ("shutdown: spinner: ", "shutdown: mute: "),
        ("shutdown: mute: ", "shutdown: busy: "),
        ("shutdown: busy: ", "shutdown: vault: "),
    ],
    // `held` never starts, and nobody says why.
    reject: &[
        COMPLETE,
        "started held",
        "not started held",
        "nobody ended it",
    ],
    script: &[
        ("ready callers run 1", "entries"),
        ("entry held: ", "poweroff"),
    ],
    end: End::Off(OPERATOR),
    off_within_s: 30,
    ..EMPTY
};

/// A request that gives no time at all: only the devices and the secrets
/// are asked, and have all of theirs.
const POWER_NOW: Run = Run {
    name: "power-now",
    images: Images::Power,
    require: &[
        "asked for by now; it takes 24000 ms at the most",
        "shutdown: card: finished, after ",
        "shutdown: vault: finished, after ",
        "2 finished, 0 unfinished, 0 no answer, 0 bad answer, 0 not running; 10 stopped",
    ],
    reject: &[
        "shutdown: half: ",
        "shutdown: names: ",
        "shutdown: files: ",
        "shutdown: disk: ",
    ],
    script: &[(COMPLETE, "start now")],
    end: End::Off(TEST),
    off_within_s: 20,
    ..EMPTY
};

/// A request before the root server has read its manifest.
const POWER_FIRST: Run = Run {
    name: "power-first",
    smp: 1,
    args: "root.early-off",
    require: &[
        "ASPIS-EARLY-OFF: asking for a poweroff before any entry",
        "shutdown: before any entry, straight to the power",
    ],
    reject: &[COMPLETE, "shutdown: phase "],
    end: End::Off(OPERATOR),
    limit_s: KERNEL_LIMIT,
    off_within_s: 20,
    ..EMPTY
};

/// The power key, twice, without its driver: [`KEY_TWICE`] has that. The first
/// press begins a shutdown, which a server
/// holds up for 30 s. The same press again changes nothing. The second turns
/// the power off, and nothing is waited for.
const POWER_PRESS: Run = Run {
    name: "power-press",
    images: Images::Press,
    smp: 1,
    require: &["shutdown: off, reason 2 (the power key), asked for by key; "],
    order: &[
        ("shutdown: phase 3 servers", "key: is pressed a second time"),
        (
            "key: the same press changed nothing",
            "key: is pressed a second time",
        ),
    ],
    reject: &["no answer", "shutdown: phase 4"],
    script: &[(COMPLETE, "start key")],
    end: End::Off(POWER_KEY_AGAIN),
    off_within_s: 20,
    ..EMPTY
};

/// The power key, while an entry that may only ask for a shutdown has 10
/// threads that call the root server all the time. Every press still arrives.
const POWER_FLOOD: Run = Run {
    name: "power-flood",
    smp: 4,
    script: &[
        (COMPLETE, "start noisy"),
        ("ready noisy run 1", "start key"),
    ],
    ..POWER_PRESS
};

/// The power key during a reboot. The first press is noted, and the second
/// turns the machine off: it doesn't start again.
const POWER_PRESS_RESET: Run = Run {
    name: "power-press-reset",
    images: Images::Press,
    config: "max-v3",
    require: &["shutdown: reset, reason 1 (an operator), "],
    reject: &["no answer", "shutdown: phase 4"],
    script: &[
        (COMPLETE, "reboot"),
        ("shutdown: phase 3 servers", "press 1500"),
        ("the next press turns the power off at once", "press 0"),
    ],
    end: End::Off(POWER_KEY_AGAIN),
    off_within_s: 20,
    ..EMPTY
};

/// A restart that comes due while the node shuts down: `flaky` is to start
/// again 4 s after its end, as its entry says, and `slow` takes 10 s to
/// finish. The boot thread is suspended by then, so nothing starts.
const POWER_RESTART: Run = Run {
    name: "power-restart",
    images: Images::Due,
    require: &[
        "ended flaky run 1: fault 2 at",
        "shutdown: slow: finished, after 1",
    ],
    reject: &["flaky run 2"],
    script: &[("ended flaky run 1: ", "poweroff")],
    end: End::Off(OPERATOR),
    off_within_s: 30,
    ..EMPTY
};

/// The memory server lends to entries that ran before it and after it (C83).
/// `pieces` and `throng` end while they hold what they borrowed, `borrow` is
/// started again and registers anew, and after each end the root server
/// counts the pages.
const MEMORY: Run = Run {
    images: Images::Memory,
    require: &[
        "the memory server serves, and lends to 1 entries that run already",
        "borrow: run 1 has 400 pages, ",
        "borrow: run 2 has 400 pages, ",
        "borrow: run 2 borrowed ",
        ": gave the store Original(",
        "pieces: has a piece of each size from 12 to 26",
        "pieces: gave a piece back once nothing was in it",
        "pieces: got another piece of the same number",
        "pieces: two threads asked for one number, and one has a piece",
        "ended pieces run 1: exit status 0",
        "throng: each of 32 threads has its 1000 pages",
        "ended throng run 1: exit status 0",
        "cache: each of 700 pages holds what was written: ",
        "cache: is at the limit 0 above its own",
        "narrow: each of 600 pages holds what was written: ",
        "narrow: is at the limit 1 above its own",
        "silent: was refused a page after ",
        "liar: was refused a page after ",
        "last: boot-test: passed",
    ],
    order: &[
        ("early: goes on", "ready memory run 1"),
        ("ended borrow run 1: stopped", "started borrow run 2"),
    ],
    reject: &[
        "ended early",
        "ended memory",
        ": a bug",
        "cut off",
        "dead",
        "stays registered",
        // The memory server answers these jobs' requests.
        "no more pages",
        "PANIC",
    ],
    script: &[
        ("boot complete: ", "jobs"),
        // The memory server answers its faults now.
        ("early: goes on", "restart borrow"),
        ("ready borrow run 2", "jobs"),
        ("jobs of last: ", "reboot"),
    ],
    // Most of it is `throng`'s wait for its share of the server's time, 1 ms
    // a second, of which each of its 32 calls takes about one, and four on
    // the slowest machine that was seen.
    script_step: LONG - 10,
    limit_s: LONG,
    end: End::Reset(OPERATOR),
    off_within_s: 60,
    ..EMPTY
};

/// The limit of the tables `memory`, `attack` and `names-kept`, in seconds:
/// over three times the 88 s that the longest took on a developer's machine.
/// CI's runners take two to three times as long as that.
const LONG: u64 = 300;

/// A script's step that waits for a whole boot with the passphrase and the
/// disk's first format, or for one with the network: about 40 s of production's
/// table on one core of a laptop, and more on CI's runners. The same rows have
/// taken up to three times as long on that laptop at another time.
const WHOLE_BOOT: u64 = 150;

/// Entries that take what they can of the memory server's time and of the
/// node's memory. Each honest one gets its reservation and 64 pages more, and
/// no page takes it 10 s, which each of them checks by itself.
const ATTACK: Run = Run {
    images: Images::Attack,
    args: "root.leave-cut-off",
    require: &[
        "the pool has 32768 pages in 2 pieces",
        "steady: grew 40 times by 64 pages: ",
        "reuse: used 2^26 octets and gave them back",
        "reuse's ended job borrows nothing, and the store has 0 pages more",
        "flood: has 8192 copies of its session",
        "flood's ended job borrows nothing",
        "copier's ended job borrows nothing",
        "late: had an answer after ",
        "copier: closed 8 sessions with ",
        "late: has a pager's session after ",
        "cache: was asked ",
        "cache: each of 500 pages holds what was written: ",
        "last: boot-test: passed",
        // Both originals, one of them used before, are in the store.
        "greedy's ended job borrows nothing, and the store has 32768 pages more",
    ],
    order: &[
        ("started copier run 1", "started late run 1"),
        ("copier: closed 8 sessions with ", "started late run 1"),
        ("reuse: used 2^26 octets", ": gave the store Original("),
        // The one that `reuse` had, before it can go to the store.
        ("a piece was cleared in ", "greedy: was refused a page"),
        ("gave the store Original(0)", "greedy: was refused a page"),
        ("gave the store Original(1)", "greedy: was refused a page"),
        ("steady: grew ", ": gave the store Original("),
        ("ready quiet run 1", ": gave the store Original("),
        ("greedy: was refused a page", "started victim run 1"),
        (
            "greedy: was refused a page",
            "victim: has its 320 pages and ",
        ),
        // `cache` gives way first, so `greedy` may go on for a while.
        ("gave the store Original(0)", "quiet: was told "),
        ("gave the store Original(1)", "quiet: was told "),
        ("quiet: was told ", "quiet: has its 320 pages and "),
        ("cache: holds 500 pages", "cache: was asked "),
        ("flood: has 8192 copies of its session", "steady: grew "),
    ],
    reject: &[
        "a thread panics: ",
        "ended steady",
        "ended late run 1: fault",
        "ended quiet",
        "ended cache",
        "ended victim",
        "ended memory",
        ": a bug",
        "dead",
        "stays registered",
        "no more pages",
        "PANIC",
    ],
    script: &[
        ("boot complete: ", "stop greedy"),
        ("greedy's ended job borrows nothing", "jobs"),
        ("jobs of last: ", "reboot"),
    ],
    script_step: LONG - 10,
    limit_s: LONG,
    // `flood` and `copier` are cut off, and the root server hears of both. It
    // leaves them alone here ([`ATTACK_ENDED`]), so they lose their sessions
    // with every copy, and their page faults are served as before.
    times: &[
        ("memory run 1 reports degraded, detail ", 2),
        ("flood: lost its session after ", 1),
        ("flood: lost every copy ", 1),
        ("flood: still borrows: ", 1),
        ("copier: lost its session after ", 1),
        ("copier: lost every copy ", 1),
        ("copier: still borrows: ", 1),
    ],
    end: End::Reset(OPERATOR),
    off_within_s: 60,
    ..EMPTY
};

/// The same without the test argument, as a production root server is: it ends
/// the runs that the memory server cut off (C73; ADR 0082, rule 3). The
/// others have all that they have in [`ATTACK`].
const ATTACK_ENDED: Run = Run {
    args: "",
    times: &[
        ("memory run 1 reports degraded, detail ", 2),
        ("ended flood run 1: the memory server cut it off", 1),
        ("ended copier run 1: the memory server cut it off", 1),
        (" run 2 ", 0),
    ],
    ..ATTACK
};

/// The panic region survives a reset (C73; ADR 0082, rule 8): the first boot
/// panics and resets by PSCI, and the second, in the same QEMU, finds the
/// whole report. Its root server logs it once and clears it, and then boots to
/// its end. So do the 8 MiB behind it, which only test builds take, for the
/// crash copies to come (C85; ADR 0098, rule 9;
/// `kernel/src/testing/keeps.rs`).
const REGION: Run = Run {
    name: "region",
    args: "test.panic=reset",
    require: &["KERNEL PANIC: forced by test.panic", KEPT],
    end: End::PanicRebooted,
    ..EMPTY
};

/// The storage server makes a volume on an empty partition, and finishes it
/// when the node shuts down. Its random numbers are the entropy service's, on a
/// machine whose gate only the virtio device can open. `kept` commits an object, and finds it in the
/// second boot. What `jobs` says of the server shows how many pages it has
/// left: all that it needs, it has taken by then.
const STORE_START: Run = Run {
    name: STORE,
    images: Images::StoreStart,
    types: FIRST_START,
    require: &[
        KEY_FROM_STUB,
        "storage: formatted a new volume of 16384 blocks, generation ",
        "storage: the start took ",
        "kept: committed its object",
        "storage: the volume is finished, generation ",
        "shutdown: storage: finished, after ",
        "4 finished, 0 unfinished, 0 no answer, 0 bad answer, 0 not running; ",
    ],
    order: &[
        (GATE_OPEN, "started storage run 1"),
        ("storage: formatted ", "ready storage run 1"),
        ("ready storage run 1", COMPLETE),
        ("shutdown: storage's memory is cleared, after ", KEY_CLEARED),
    ],
    reject: &[
        SAME_BOOT,
        PASSPHRASE_NEXT,
        "storage: mounted ",
        "storage: the volume has stopped",
        " panicked: ",
        SEED_KEPT,
        TWICE,
    ],
    script_step: WHOLE_BOOT,
    script: STORE_SCRIPT,
    end: End::Off(OPERATOR),
    off_within_s: 60,
    store: Some(Store::Again(&STORE_MOUNTS)),
    ..EMPTY
};

/// What the log has when an entry ended and started again. A row where nothing
/// should do that refuses it: since the root server starts such an entry by
/// itself, the rest of the row may pass although a server or a client crashed.
const TWICE: &str = " run 2 ";
/// The first start of a disk: a new passphrase, twice.
const FIRST_START: &[(&str, &str)] = &[(phrase::NEW, "type:0"), (phrase::AGAIN, "type:0")];
/// Every later one.
const LATER_START: &[(&str, &str)] = &[(phrase::PRESENT, "type:0")];
/// The same after two tries that are wrong.
const THIRD_TRY: &[(&str, &str)] = &[
    (phrase::PRESENT, "type:1"),
    (phrase::PRESENT, "type:2"),
    (phrase::PRESENT, "type:0"),
];
/// The storage server's line when the entropy service didn't take the last
/// run's seed, or gave no new one, in time.
const SEED_KEPT: &str = "storage: the seed wasn't exchanged";
/// Its line when the service mixed the last run's seed in. That the disk has
/// another one afterwards doesn't show it.
const SEED_MIXED: &str = "storage: the seed of the last run was mixed in";
/// What both kinds of prompt end with.
const ASKS: &str = "assphrase: ";

/// The name of both boots.
const STORE: &str = "store-start";

/// Looks at the storage server's pages, and shuts the node down.
const STORE_SCRIPT: &[(&str, &str)] = &[(COMPLETE, "jobs"), ("jobs of storage: ", "poweroff")];

/// The root server's line once the entropy service has its first seed. The
/// storage server draws from that, and isn't started before.
const GATE_OPEN: &str = "the entropy service's gate is open: ";
/// The kernel's line for the page that the boot stub hands over.
const KEY_FROM_STUB: &str = "disk key: one page from the stub, not read";
/// The storage server's line when the page has the witness of an earlier run
/// in the same boot.
const SAME_BOOT: &str = "storage: the volume is no older than the last run of the server left it";
/// The root server's line once it has cleared the page.
const KEY_CLEARED: &str = "shutdown: the page with the disk's key is cleared";
/// The same two lines about the page with the key of the genesis slot, and what
/// the root server says when the key service starts without it ([`slot_key`]).
const SLOT_KEY_FROM_STUB: &str = "slot key: one page from the stub, not read";
const SLOT_KEY_CLEARED: &str = "shutdown: the page with the slot's key is cleared";
const NO_SLOT_KEY: &str = "keys starts without slot_key";
/// What the key service of a test build says of the page that it got, in each
/// run (`programs/key-service/src/test_page.rs`), and what the root server says
/// of each run.
const OWN_SLOT_KEY: &str = "slot_key: this service's page, to read only";
const KEYS_STARTED: &str = "started keys run ";
/// What no log has of a boot without that page: anything that the kernel or the
/// root server says of it.
const OF_A_SLOT_KEY: [&str; 2] = ["slot key: ", "the page with the slot's key"];
/// Its last line before it resets a node with such a page: `aspis_boot`'s
/// `shutdown::PASSPHRASE_NEXT`, to which this tool has no link.
const PASSPHRASE_NEXT: &str = "This node starts again only when somebody types its passphrase";

/// The second boot of [`STORE_START`]'s disk, which ends with a reset. The
/// boot stub gives a new page, so nothing of the first boot is in it.
const STORE_MOUNTS: Run = Run {
    name: STORE,
    images: Images::StoreStart,
    types: LATER_START,
    require: &[
        "storage: mounted the volume of 16384 blocks, generation ",
        SEED_MIXED,
        "storage: the start took ",
        "kept: found what the last boot committed",
        "storage: the volume is finished, generation ",
        "shutdown: storage: finished, after ",
    ],
    order: &[
        (GATE_OPEN, "started storage run 1"),
        ("storage: mounted ", "ready storage run 1"),
        ("ready storage run 1", COMPLETE),
        ("shutdown: storage's memory is cleared, after ", KEY_CLEARED),
        (KEY_CLEARED, PASSPHRASE_NEXT),
        (PASSPHRASE_NEXT, "power: reset, reason 1"),
    ],
    reject: &[
        SAME_BOOT,
        "storage: formatted ",
        "storage: the volume has stopped",
        " panicked: ",
        SEED_KEPT,
        TWICE,
    ],
    script_step: WHOLE_BOOT,
    script: &[(COMPLETE, "jobs"), ("jobs of storage: ", "reboot")],
    end: End::Reset(OPERATOR),
    off_within_s: 60,
    ..EMPTY
};

/// The storage server's clients (`programs/test-entry/src/stored/`), and what
/// a restart does to them.
///
/// - `virtio-blk` is started again while the volume has nothing to write.
///   The server goes on over the new driver, and `worker`'s new run commits.
/// - Then the server is started again. The clients that have nothing mapped
///   bind again and find what they committed. `mapped` ends by a fault, a read
///   of nothing (2). The root server starts it again by itself, and it finds
///   its object.
/// - The server's second run gets the same page with the disk's key: it finds
///   the witness there that the first run left. The page is cleared at the
///   end, once.
/// - `past-end` ends by a fault too: a page that its pager can't supply (3).
///   It is a task, and stays ended.
/// - Each job of the server and of the drivers holds the same afterwards.
const STORED: Run = Run {
    name: "store",
    images: Images::Store,
    types: FIRST_START,
    require: &[
        "worker: did basic, set and many",
        "worker: did shrink and revert",
        "worker: wrote and read 3 pages by calls",
        " objects by a search",
        " commits were given up, and the volume goes on",
        " pages: written in ",
        "worker: run 2 has committed all of its objects",
        "owner: another manager's objects aren't there for it",
        "ended past-end run 1: fault 3 at ",
        "mapped: its object is gone, and it reads it",
        "mapped: found its object after its own restart",
        "storage: the volume is finished, generation ",
        "shutdown: storage: finished, after ",
    ],
    order: &[
        ("storage: formatted ", "ready storage run 1"),
        ("past-end: reads past the end", "ended past-end run 1: "),
        ("ready virtio-blk run 2", "started worker run 2"),
        ("ended storage run 1: ", "storage: mounted "),
        ("storage: mounted ", SAME_BOOT),
        (SAME_BOOT, "ready storage run 2"),
        ("ready storage run 2", "worker: found its objects"),
        ("ended mapped run 1: fault 2 at ", "ready mapped run 2"),
        ("shutdown: storage's memory is cleared, after ", KEY_CLEARED),
    ],
    reject: &[
        " panicked: ",
        "storage: the volume has stopped",
        "stays registered",
        "started storage run 3",
        "started past-end run 2",
        "started mapped run 3",
        // Nobody asks for that one.
        "asking for restart mapped",
        "asking for start mapped",
    ],
    script: &[
        ("mapped: the volume has nothing more to write", "jobs"),
        ("jobs of mapped: ", "restart virtio-blk"),
        ("ready virtio-blk run 2", "restart worker"),
        ("ready worker run 2", "restart storage"),
        ("worker: found its objects after the restart", ""),
        ("ever:owner: found its object after the restart", ""),
        ("ever:ended mapped run 1: fault 2 at ", ""),
        ("ever:ready mapped run 2", "jobs"),
        ("jobs of mapped: ", "entries"),
        ("entry mapped: ", "poweroff"),
    ],
    times: &[
        ("storage: formatted ", 1),
        ("storage: mounted ", 1),
        (SAME_BOOT, 1),
        (KEY_CLEARED, 1),
    ],
    steady: &[
        "jobs of the root server: ",
        "jobs of device-manager: ",
        "jobs of pcie: ",
        "jobs of virtio-blk: ",
        "jobs of storage: ",
    ],
    healthy: &[
        "entry virtio-blk: ",
        "entry storage: ",
        "entry worker: ",
        "entry owner: ",
        "entry mapped: ",
    ],
    // The first step waits for all of the clients' work.
    script_step: LONG - 10,
    limit_s: LONG,
    end: End::Off(OPERATOR),
    off_within_s: 60,
    store: Some(Store::Once),
    ..EMPTY
};

/// A loss of power at many places of a commit. `power` commits a set of
/// objects again and again, and from commit 41 to 44 there is a large one in
/// it. Its line about the last of these ends QEMU. QEMU has logged every write
/// and flush of the disk, and [`power::replay`] says what is judged of that.
const STORE_POWER: Run = Run {
    name: "store-power",
    images: Images::StorePower,
    types: FIRST_START,
    order: &[
        ("storage: formatted ", "power: found commit 0"),
        ("power: found commit 0", "power: commit 1"),
    ],
    reject: &["storage: the volume has stopped", " panicked: ", TWICE],
    // The number of the last large one (`power::SET`).
    end: End::Line("power: commit 44"),
    linger_ms: 0,
    limit_s: LONG,
    store: Some(Store::LosesPower(None)),
    ..EMPTY
};

/// The same, and then two of the disks boot again: as the last flush left it,
/// and with the second large commit cut in the middle of its pages. The storage
/// server mounts each, and `power` finds the commit that the host found, and
/// makes ten more. Each boot takes nearly as long as the first one, so this is
/// for the nightly.
const STORE_POWER_BOOTS: Run = Run {
    name: "store-power-boots",
    when: When::Nightly,
    store: Some(Store::LosesPower(Some(&STORE_CAME_BACK))),
    ..STORE_POWER
};

/// How many commits a boot of [`STORE_CAME_BACK`] makes.
const MORE: u32 = 10;

const STORE_CAME_BACK: Run = Run {
    name: "store-power-boots",
    images: Images::StorePower,
    types: LATER_START,
    args: "root.power.commits=10",
    require: &["shutdown: storage: finished, after "],
    order: &[
        ("storage: mounted ", "ready storage run 1"),
        ("ready storage run 1", "power: found commit "),
    ],
    reject: &[
        "storage: formatted ",
        "storage: the volume has stopped",
        " panicked: ",
        TWICE,
    ],
    script: &[(COMPLETE, "poweroff")],
    script_step: LONG - 10,
    limit_s: LONG,
    end: End::Off(OPERATOR),
    off_within_s: 60,
    ..EMPTY
};

/// The limit of the storage rows that write a large object, and of the name
/// service's whose boots take longer than 56 s, in seconds. Most
/// of their time is the server's, at 8% of a core, so it grows with a slower
/// machine: the longest took 128 s on a developer's, and 336 s when that one
/// ran slowly. CI's runners take two to three times as long as that.
const LONGER: u64 = 900;

/// A row of that, on another machine, and with a large object that takes most
/// of the cache job. Its line says how long the server takes for each part.
const fn stored(name: &'static str, config: &'static str, smp: u32) -> Run {
    Run {
        name,
        config,
        smp,
        when: When::Nightly,
        args: "root.worker.pages=900",
        script_step: LONGER - 10,
        limit_s: LONGER,
        ..STORED
    }
}

/// With the memory server: the cache job is registered beside the run's. It
/// borrows for an object that is larger than it may be, so the memory server
/// has the storage server write pages back and give them up. What `big` reads
/// afterwards is what it wrote.
///
/// Then the storage server is started again, while its cache job holds the
/// borrowed pages. The old cache job goes off the memory server's list once
/// it has ended, and what it borrowed comes back ([`NEVER`]). The new run's is
/// registered, with the server as its pager, and `big` has pages evicted once
/// more.
const STORE_MEMORY: Run = Run {
    name: "store-memory",
    images: Images::StoreMemory,
    types: FIRST_START,
    when: When::Nightly,
    require: &[
        "storage is registered after ",
        "storage's cache is registered after ",
        "big: 1100 pages: written in ",
        "storage is off the memory server's list",
        "shutdown: storage: finished, after ",
    ],
    order: &[
        ("ready memory run 1", "storage's cache is registered after "),
        (
            "storage's cache is registered after ",
            "ready storage run 1",
        ),
        (" pages went back to the memory server", "big: 1100 pages: "),
        (
            "storage's cache is off the memory server's list",
            "storage: mounted ",
        ),
        ("storage: mounted ", SAME_BOOT),
        (SAME_BOOT, "ready storage run 2"),
        ("ready storage run 2", "started big run 2"),
        ("shutdown: storage's memory is cleared, after ", KEY_CLEARED),
    ],
    reject: &[
        " panicked: ",
        "storage: the volume has stopped",
        "stays registered",
        "memory run 1 reports ",
        "started storage run 3",
        // As it does when the storage server gives no pages back in time.
        "ended big run 1: fault",
        "ended big run 2: fault",
    ],
    script: &[
        (COMPLETE, "jobs"),
        ("jobs of big: ", "restart storage"),
        ("ready storage run 2", "restart big"),
        ("ready big run 2", "jobs"),
        ("jobs of big: ", "poweroff"),
    ],
    times: &[
        ("storage's cache is registered after ", 2),
        ("storage: the memory server has it as pager ", 2),
        ("storage: the first ", 2),
        (" pages went back to the memory server", 2),
        ("big: 1100 pages: written in ", 2),
    ],
    steady: &[
        "jobs of device-manager: ",
        "jobs of pcie: ",
        "jobs of virtio-blk: ",
        "jobs of storage: ",
        "jobs of big: ",
    ],
    end: End::Off(OPERATOR),
    off_within_s: 60,
    limit_s: LONGER,
    script_step: LONGER - 10,
    store: Some(Store::Once),
    ..EMPTY
};

/// A shortage in the middle of a commit (`squeeze`): the memory server asks
/// the storage server for pages while that commits 900, which takes longer
/// than the memory server waits. It hears that, gives some back, and the
/// commit goes on. Without that the client ends by a memory fault.
///
/// - `late` is started in the same commit, and has a grant on the server. The
///   root server doesn't take the server for one that hangs.
/// - `greedy` then takes all that there is to borrow, so the storage server
///   gives pages back for another job's sake. `squeeze`'s next run finds what
///   the first wrote, committed or not.
///
/// Right after the commit `squeeze` writes every page of the object again and
/// touches others, so pages have to go whose object's commit left work.
///
/// It is for the nightly, since CI's job for a change would come too near its
/// limit on a slow runner.
const STORE_PRESSURE: Run = Run {
    name: "store-pressure",
    when: When::Nightly,
    images: Images::StorePressure,
    types: FIRST_START,
    require: &[
        "storage's cache is registered after ",
        " pages went back during a commit, the first after ",
        "squeeze: both objects are as they were written",
        "late: had an answer after ",
        "ended greedy run 1: fault 5 at",
        "squeeze: found both objects after the shortage",
        "shutdown: storage: finished, after ",
    ],
    order: &[
        (
            "squeeze: commits now",
            " pages went back during a commit, the first after ",
        ),
        (
            " pages went back during a commit, the first after ",
            "squeeze: committed in ",
        ),
        ("squeeze: committed in ", "squeeze: wrote it again at once"),
        ("squeeze: commits now", "started late run 1"),
    ],
    reject: &[
        "ended squeeze run 1: fault",
        "ended squeeze run 2: fault",
        "ended late run 1: ",
        " panicked: ",
        "storage: the volume has stopped",
        "started storage run 2",
        "stays registered",
        "memory run 1 reports ",
        "greedy: was refused nothing",
        "started greedy run 2",
    ],
    script: &[
        ("squeeze: commits now", "start late"),
        ("ready late run 1", ""),
        ("ever:ready squeeze run 1", "start greedy"),
        ("ended greedy run 1: ", "jobs"),
        ("jobs of squeeze: ", "restart squeeze"),
        ("ready squeeze run 2", "jobs"),
        ("jobs of squeeze: ", "entries"),
        ("entry squeeze: ", "poweroff"),
    ],
    healthy: &["entry storage: ", "entry late: "],
    end: End::Off(OPERATOR),
    off_within_s: 60,
    limit_s: LONGER,
    script_step: LONGER - 10,
    store: Some(Store::Once),
    ..EMPTY
};

/// A partition of the store's type with something else in it. The server
/// says so and ends. Each of the runs that its bound allows does the same, and
/// then the boot stops. Nothing is written to it.
const STORE_FOREIGN: Run = Run {
    name: "store-foreign",
    images: Images::StoreStart,
    when: When::Nightly,
    require: &[
        "The store's partition holds something else, or is damaged. It stays as it is.",
        "storage: the store's partition holds something else, or a damaged volume",
        "ended storage run 1: exit status 1",
        "ended storage run 4: exit status 1",
    ],
    reject: NOT_STARTED,
    end: End::Line(STORAGE_STOPS),
    store: Some(Store::SomethingElse),
    linger_ms: 5_000,
    ..EMPTY
};

/// A node with a critical entry that can't be kept running (C73; ADR 0082,
/// rules 7 and 8). It restarts itself in order three times, and the next boot
/// says why it doesn't. That one has the watchdog off, and stays up. Four boots
/// take a minute, so it is a row of the night.
const BOOT_LOOP: Run = Run {
    name: "boot-loop",
    images: Images::Loop,
    when: When::Nightly,
    require: &[
        "rebooting: storms ended 2 times in 10 s",
        "this is boot 1 of 3 in a row that didn't settle",
        "this is boot 2 of 3 in a row that didn't settle",
        "this is boot 3 of 3 in a row that didn't settle",
        "user:3: last boot: rebooting: storms ended 2 times in 10 s",
        "3 boots in a row didn't settle, so this node won't restart by itself",
        "the watchdog is off, by watchdog run 1",
        "this node would reboot: storms ended 2 times in 10 s",
    ],
    order: &[(LIMITED, "this node would reboot: ")],
    // Nobody ended without a word: each reboot was in order.
    reject: &[SILENT, "the power's thread hasn't begun", "isn't armed for"],
    times: &[
        ("power: reset, reason 4", 3),
        ("user:1: rebooting: ", 3),
        ("user:3: last boot: rebooting: ", 3),
        (ARMED, 3),
        (" ms, for the shutdown", 3),
        (LIMITED, 1),
    ],
    end: End::Boots {
        boots: 4,
        after: LIMITED,
        expect: "the node stays as it is and waits for a person",
    },
    // Past the watchdog's two timeouts.
    linger_ms: 10_500,
    ..EMPTY
};

/// The boot thread hangs, and the hardware resets the node. The next boot says
/// that the last one ended without a word, and goes well. [`HUNG_KERNEL`] shows
/// the same with every change.
const HUNG: Run = Run {
    name: "hung",
    images: Images::Watched,
    when: When::Nightly,
    require: &["1 boots in a row before this one didn't settle"],
    reject: &["user:1: rebooting: ", REQUEST],
    script: &[
        (ARMED, "hang boot"),
        ("the boot thread hangs", ""),
        (ARMED, ""),
    ],
    times: &[(ARMED, 2), (SILENT, 1)],
    end: End::Boots {
        boots: 2,
        after: SILENT,
        expect: ARMED,
    },
    // The second boot's watchdog is petted: its two timeouts are over.
    linger_ms: 11_000,
    ..EMPTY
};

/// The same of the thread that gets the kernel's messages, while the node has
/// nothing to do: the boot thread asks it before each pet.
const HUNG_KERNEL: Run = Run {
    name: "hung-kernel",
    when: When::Change,
    once: &[" hasn't done "],
    script: &[
        (ARMED, ""),
        // Until then the thread may be asked to do something else.
        (IS_UP, "hang kernel"),
        ("the kernel's messages thread hangs", ""),
        ("the kernel's messages thread hasn't done Drop for 5 s", ""),
        (ARMED, ""),
    ],
    ..HUNG
};

/// The kernel panics and halts, as a production image's does. The hardware
/// resets the node, and the next boot has the whole report.
const PANIC_RESET: Run = Run {
    name: "panic",
    images: Images::Watched,
    args: "test.on-panic=halt",
    script: &[(ARMED, "panic")],
    require: &["1 boots in a row before this one didn't settle"],
    end: End::PanicReset,
    ..EMPTY
};

/// The thread that begins a shutdown hangs, on a node without a watchdog. The
/// boot thread resets the node itself.
const HUNG_SHUTDOWN: Run = Run {
    name: "hung-shutdown",
    images: Images::Unwatched,
    when: When::Nightly,
    script: &[
        (COMPLETE, "hang shutdown"),
        ("the power's thread hangs", "fault dies"),
        ("rebooting: ended dies run 1: fault 2 at", ""),
        (
            "the power's thread hasn't begun the shutdown for 5000 ms",
            "",
        ),
    ],
    reject: &[REQUEST],
    end: End::Reset(FAILURE),
    off_within_s: 60,
    ..EMPTY
};

/// A shutdown that takes longer than the hardware waits, on a watchdog that
/// refuses every time but its usual 5 s (C72, C73; ADR 0081, rule 4). Three
/// servers finish after 5 s each, and the hardware would reset the node after
/// 10. So the root server has the watchdog armed again before the steps, and the
/// shutdown ends in order.
const SHUTDOWN_LONG: Run = Run {
    name: "shutdown-long",
    images: Images::StopsLong,
    require: &[
        ARMED,
        "shutdown: off, reason 6 (a test), asked for by off; it takes 50000 ms at the most",
        "user:1: the watchdog is armed for 5000 ms, for the shutdown",
        "3 finished, 0 unfinished, 0 no answer, 0 bad answer, 0 not running; ",
    ],
    order: &[
        (ARMED, " ms, for the shutdown"),
        ("shutdown: slow-3: finished", "shutdown: slow-2: finished"),
        ("shutdown: slow-2: finished", "shutdown: slow-1: finished"),
    ],
    reject: &[SILENT, "isn't armed for", "isn't asked again"],
    times: &[(STARTS, 1), (" ms, for the shutdown", 1)],
    // The watchdog's driver is ready before the slow servers are, and only
    // those that run are asked to finish.
    script: &[
        (ARMED, ""),
        ("ever:ready slow-1 run 1", ""),
        ("ever:ready slow-2 run 1", ""),
        ("ever:ready slow-3 run 1", "start off"),
    ],
    look: Some(|seen| took_at_least(seen, 15_000)),
    end: End::Off(TEST),
    off_within_s: 40,
    ..EMPTY
};

/// The same shutdown, whose thread hangs in the middle. The hardware resets the
/// node, though it was armed again, and the next boot says that the last one ended
/// without a word.
const SHUTDOWN_LONG_HANGS: Run = Run {
    name: "shutdown-long-hangs",
    require: &[
        "shutdown: off, reason 6 (a test), asked for by off; ",
        "user:1: the watchdog is armed for 5000 ms, for the shutdown",
        "shutdown: slow-3: finished",
    ],
    order: &[
        ("shutdown: slow-3: finished", "the shutdown's thread hangs"),
        ("the shutdown's thread hangs", SILENT),
    ],
    reject: &[
        "shutdown: slow-1: ",
        "power: off",
        "power: reset",
        "isn't armed for",
        "isn't asked again",
    ],
    script: &[
        (ARMED, ""),
        ("ever:ready slow-1 run 1", ""),
        ("ever:ready slow-2 run 1", ""),
        ("ever:ready slow-3 run 1", "start off"),
        ("shutdown: phase 3 servers", "hang runner"),
        ("the shutdown's thread hangs", ""),
        (ARMED, ""),
    ],
    times: &[(ARMED, 2), (SILENT, 1), (" ms, for the shutdown", 1)],
    look: None,
    end: End::Boots {
        boots: 2,
        after: SILENT,
        expect: ARMED,
    },
    off_within_s: 0,
    // The second boot's watchdog is petted: its two timeouts are over.
    linger_ms: 11_000,
    ..SHUTDOWN_LONG
};

/// The same as [`SHUTDOWN_LONG`] in real times: a watchdog of 60 s that takes 68
/// at the most, as one with 32 bits does at 62.5 MHz, and two servers that take 70
/// s each.
const SHUTDOWN_LONGER: Run = Run {
    name: "shutdown-longer",
    images: Images::StopsLonger,
    when: When::Nightly,
    require: &[
        "shutdown: off, reason 6 (a test), asked for by off; it takes 189000 ms at the most",
        "user:1: the watchdog is armed for 60000 ms, for the shutdown",
        "2 finished, 0 unfinished, 0 no answer, 0 bad answer, 0 not running; ",
    ],
    order: &[("shutdown: slow-2: finished", "shutdown: slow-1: finished")],
    script: &[
        ("the watchdog is armed for 60000 ms, by watchdog run 1", ""),
        ("ever:ready slow-1 run 1", ""),
        ("ever:ready slow-2 run 1", "start off"),
    ],
    look: Some(|seen| took_at_least(seen, 140_000)),
    limit_s: 400,
    off_within_s: 200,
    ..SHUTDOWN_LONG
};

/// The boot thread hangs in each boot. After three resets by the hardware the
/// next boot leaves the watchdog off, and is there well past its two timeouts.
/// It can do without the watchdog's driver then: that faults in each run until
/// it stays stopped, and the node still starts what ends.
const WATCHDOG_LOOP: Run = Run {
    name: "watchdog-loop",
    when: When::Nightly,
    require: &["the watchdog is off, by watchdog run 1"],
    script: &[
        (ARMED, "hang boot"),
        (ARMED, "hang boot"),
        (ARMED, "hang boot"),
        (LIMITED, ""),
        (COMPLETE, ""),
        (
            "ever:the watchdog is off, by watchdog run 1",
            "fault watchdog",
        ),
        ("the watchdog is off, by watchdog run 2", "fault watchdog"),
        ("the watchdog is off, by watchdog run 3", "fault watchdog"),
        ("the watchdog is off, by watchdog run 4", "fault watchdog"),
        (
            "watchdog ended 4 times in 60 s, and stays stopped",
            "restart last",
        ),
        ("ready last run 2", ""),
    ],
    reject: &[
        "user:1: rebooting: ",
        REQUEST,
        "nothing more starts",
        "may still reset this node",
    ],
    times: &[(ARMED, 3), (SILENT, 3), (LIMITED, 1)],
    end: End::Boots {
        boots: 4,
        after: LIMITED,
        expect: "ready last run 2",
    },
    linger_ms: 15_000,
    ..HUNG
};

/// Production's own table, with its watch over the node, and clients that keep
/// its servers busy (C73). Each server that may start again is made to fault
/// once, and the boot disk is read again after each. The node goes on, and the
/// next run of the watchdog's driver finds it armed.
///
/// The disk has a store, so the storage server is one of them (C22). It keeps
/// its run and its volume while the disk's driver starts again.
///
/// The end of the memory server's and the entropy service's run is the node's,
/// so nobody asks for that here. It takes 70 to 95 s, so it is the night's.
/// With every change, the `faults` runs start the same drivers again.
const SERVERS: Run = Run {
    name: "servers",
    images: Images::Servers,
    network: qemu::Network::User,
    when: When::Nightly,
    require: &[
        "the watchdog is armed for 60000 ms, by watchdog run 1",
        "watchdog: ready: the watchdog is armed already",
        "the watchdog is armed for 60000 ms, by watchdog run 2",
        // Each server that is asked has answered, and the new runs too.
        "entropy run 1 answered after ",
        "memory run 1 answered after ",
        "pcie run 1 answered after ",
        "pcie run 2 answered after ",
        "virtio-blk run 1 answered after ",
        "virtio-blk run 3 answered after ",
        "names run 2 answered after ",
        "ip-server run 2 answered after ",
        // The one shutdown, and the watchdog guards it.
        " ms, for the shutdown",
        "storage run 1 answered after ",
        "shutdown: storage: finished, after ",
    ],
    types: FIRST_START,
    store: Some(Store::Once),
    limit_s: LONG,
    script_step: WHOLE_BOOT,
    reject: &[
        "PANIC",
        "rebooting: ",
        "more messages of ",
        "no answer from ",
        "more than half of what it has",
        "stays stopped",
        "is given up",
        "late ",
    ],
    script: &[
        (COMPLETE, ""),
        ("ever:uses: pass ", ""),
        ("ever:ip-server: has the address fec0::", ""),
        (DISK_READ, "fault virtio-rng"),
        ("ended virtio-rng run 1: fault 2 at", ""),
        ("ready virtio-rng run 2", ""),
        (DISK_READ, "fault power-key"),
        ("ended power-key run 1: fault 2 at", ""),
        ("ready power-key run 2", ""),
        (DISK_READ, "fault watchdog"),
        ("ended watchdog run 1: fault 2 at", ""),
        ("the watchdog is armed for 60000 ms, by watchdog run 2", ""),
        (DISK_READ, "fault virtio-net"),
        ("ended virtio-net run 1: fault 2 at", ""),
        ("ready virtio-net run 2", ""),
        ("ip-server: has the address fec0::", ""),
        (DISK_READ, "fault virtio-blk"),
        ("ended virtio-blk run 1: fault 2 at", ""),
        ("ready virtio-blk run 2", ""),
        (DISK_READ, "fault pcie"),
        ("ended pcie run 1: fault 2 at", ""),
        ("ready pcie run 2", ""),
        ("ready virtio-blk run 3", ""),
        (DISK_READ, "fault device-manager"),
        ("ended device-manager run 1: fault 2 at", ""),
        ("ready device-manager run 2", ""),
        (DISK_READ, "fault bootfb"),
        ("ended bootfb run 1: fault 2 at", ""),
        ("ready bootfb run 2", ""),
        (DISK_READ, "fault names"),
        ("ended names run 1: fault 2 at", ""),
        ("ready names run 2", ""),
        (DISK_READ, "fault ip-server"),
        ("ended ip-server run 1: fault 2 at", ""),
        ("ready ip-server run 2", ""),
        ("ip-server: has the address fec0::", ""),
        (DISK_READ, ""),
        ("uses: pass ", ""),
        // A new run is asked a quarter of its time after it is ready.
        ("ever:virtio-blk run 3 answered after ", ""),
        ("ever:names run 2 answered after ", ""),
        ("ever:ip-server run 2 answered after ", ""),
        ("ever:storage run 1 answered after ", ""),
        ("ever:pcie run 2 answered after ", "entries"),
        ("entry uses: ", "reboot"),
    ],
    healthy: &[
        "entry entropy: ",
        "entry memory: ",
        "entry device-manager: ",
        "entry pcie: ",
        "entry virtio-blk: ",
        "entry virtio-net: ",
        "entry watchdog: ",
        "entry power-key: ",
        "entry virtio-rng: ",
        "entry bootfb: ",
        "entry storage: ",
        "entry names: ",
        "entry ip-server: ",
        "entry t-load-boot-disk: ",
        "entry uses: ",
    ],
    end: End::Reset(OPERATOR),
    off_within_s: 90,
    ..EMPTY
};

/// The boot disk was read once more, whole.
const DISK_READ: &str = "t-load-boot-disk: pass ";

/// The same with nothing that goes wrong, for a minute under load: no server is
/// started again, and none takes more than half of its time to answer. The log
/// has each server's longest answer.
const QUIET: Run = Run {
    name: "quiet",
    images: Images::Servers,
    network: qemu::Network::User,
    when: When::Nightly,
    require: &[
        "the watchdog is armed for 60000 ms, by watchdog run 1",
        "entropy run 1 answered after ",
        "memory run 1 answered after ",
        "pcie run 1 answered after ",
        "virtio-blk run 1 answered after ",
        "bootfb run 1 answered after ",
        "names run 1 answered after ",
        "ip-server run 1 answered after ",
    ],
    types: FIRST_START,
    store: Some(Store::Once),
    limit_s: LONG,
    script_step: WHOLE_BOOT,
    reject: &[
        "PANIC",
        "user:1: ended ",
        "rebooting: ",
        "no answer from ",
        "more than half of what it has",
        "is slow",
        "late ",
    ],
    script: &[
        (COMPLETE, ""),
        ("ever:uses: pass ", ""),
        ("ever:ip-server: has the address fec0::", ""),
        (DISK_READ, ""),
        // Each is asked four times in its time.
        ("ever:bootfb run 1 answered after ", ""),
        ("ever:names run 1 answered after ", ""),
        ("ever:ip-server run 1 answered after ", ""),
        ("ever:virtio-blk run 1 answered after ", ""),
        ("ever:pcie run 1 answered after ", ""),
        ("ever:memory run 1 answered after ", ""),
        ("ever:storage run 1 answered after ", ""),
        ("ever:entropy run 1 answered after ", "entries"),
    ],
    end: End::Line("entry uses: run 1, running and ready"),
    linger_ms: 60_000,
    ..EMPTY
};

/// Production's table once more: the memory server faults, whose end is the
/// node's. The root server says why, and reboots in order.
const MEMORY_ENDS: Run = Run {
    name: "memory-ends",
    images: Images::Servers,
    when: When::Nightly,
    require: &[
        "ended memory run 1: fault 2 at",
        "user:1: rebooting: ended memory run 1: fault 2 at",
        " ms, for the shutdown",
        "shutdown: storage: finished, after ",
    ],
    types: FIRST_START,
    store: Some(Store::Once),
    limit_s: LONG,
    script_step: WHOLE_BOOT,
    reject: &["PANIC", "started memory run 2", "stays registered"],
    script: &[
        (COMPLETE, ""),
        ("ever:uses: pass ", ""),
        (DISK_READ, "fault memory"),
    ],
    end: End::Reset(FAILURE),
    off_within_s: 90,
    ..EMPTY
};

/// The same with a memory server that the root server ends itself, as it does
/// with one that hangs. Here a person asks for it, so the node goes on, and
/// starts another server without it.
const MEMORY_STOPPED: Run = Run {
    name: "memory-stopped",
    require: &[
        "ended memory run 1: stopped",
        " ms, for the shutdown",
        "shutdown: storage: finished, after ",
    ],
    script: &[
        (COMPLETE, ""),
        ("ever:uses: pass ", ""),
        (DISK_READ, "stop memory"),
        ("ended memory run 1: stopped", "restart virtio-rng"),
        ("ready virtio-rng run 2", ""),
        (DISK_READ, "reboot"),
    ],
    end: End::Reset(OPERATOR),
    ..MEMORY_ENDS
};

/// Production's table once more, and the power key, by its own driver (C72;
/// ADR 0081): the node goes off in order while its clients work. Every server
/// that is asked to stop finishes: the storage server, whose volume then has all
/// that was committed (C22), the drivers of the disk and of the PCIe bus, the
/// display's, the name service, the time service, the IP server, the program
/// that asks time servers, and the entropy service, whose memory is cleared.
///
/// **Nothing that was committed is lost.** `kept` has its object from before the
/// press, and [`KEY_AGAIN`], the disk's next boot, finds it.
///
/// Its two boots take over a minute, so it is the night's, and on one core,
/// where a server that starves shows best. With every change, the production
/// boots of `cargo xtask test` end the same way on four cores, without clients.
const KEY: Run = Run {
    require: &[
        KEY_OFF,
        "shutdown: network-time: finished, after ",
        "shutdown: ip-server: finished, after ",
        TIME_FINISHED,
        "storage: formatted a new volume of 16384 blocks, generation ",
        "kept: committed its object",
        "shutdown: names: finished, after ",
        "storage: the volume is finished, generation ",
        "shutdown: storage: finished, after ",
        "shutdown: storage's memory is cleared, after ",
        "shutdown: bootfb: finished, after ",
        "shutdown: virtio-blk: finished, after ",
        "pcie: every function is off for good",
        "shutdown: pcie: finished, after ",
        "shutdown: entropy: finished, after ",
        "shutdown: entropy's memory is cleared, after ",
        "9 finished, 0 unfinished, 0 no answer, 0 bad answer, 0 not running; ",
    ],
    types: FIRST_START,
    store: Some(Store::Again(&KEY_AGAIN)),
    ..KEY_AGAIN
};

/// The second boot of [`KEY`]'s disk, which ends as the first.
const KEY_AGAIN: Run = Run {
    name: "power-key",
    images: Images::Key,
    smp: 1,
    when: When::Nightly,
    types: LATER_START,
    require: &[
        KEY_OFF,
        "storage: mounted the volume of 16384 blocks, generation ",
        SEED_MIXED,
        "kept: found what the last boot committed",
        "storage: the volume is finished, generation ",
        "shutdown: storage: finished, after ",
        "9 finished, 0 unfinished, 0 no answer, 0 bad answer, 0 not running; ",
    ],
    limit_s: LONG,
    script_step: WHOLE_BOOT,
    reject: &["PANIC", "panicked: ", "rebooting: ", "late "],
    script: &[
        (COMPLETE, ""),
        ("ever:ready watchdog run 1", ""),
        ("ever:ready bootfb run 1", ""),
        ("ever:uses: pass ", ""),
        ("ever:ip-server: has the address fe80::", ""),
        (TIME_CLIENT, ""),
        ("ever:ready power-key run 1", "qemu:system_powerdown"),
        (PRESSED, ""),
    ],
    times: &[(PRESSED, 1)],
    end: End::Off(POWER_KEY),
    off_within_s: 90,
    ..EMPTY
};

/// `network-time` has its two servers, near the end of its first turn, which
/// takes 2 s and more with its hundredth or two of a core. It answers no `stop`
/// before that, and the root server ends it after 2 s, which loses nothing
/// (`TIME_STOPS_MS` in `tools/boot-manifest`). The rows that ask that every
/// server finishes wait for it with the key.
const TIME_CLIENT: &str = "ever:network-time: the network's server is there";

/// Every server that a node of M4 has so far, the key service too, and the power
/// key once the node has its identity (C72, C25; ADR 0081). Each server that has
/// something to finish does, one after the other. On one core the network
/// server isn't there.
const FULL: Run = Run {
    name: "full",
    images: Images::Full,
    when: When::Nightly,
    args: "root.keys.test-key=0",
    types: FIRST_START,
    require: &[
        KEY_OFF,
        "shutdown: keys: finished, after ",
        "shutdown: network-time: finished, after ",
        "shutdown: ip-server: finished, after ",
        TIME_FINISHED,
        "shutdown: names: finished, after ",
        "shutdown: bootfb: finished, after ",
        "shutdown: storage: finished, after ",
        "shutdown: virtio-blk: finished, after ",
        "shutdown: pcie: finished, after ",
        "shutdown: entropy: finished, after ",
        "shutdown: keys's memory is cleared, after ",
        "10 finished, 0 unfinished, 0 no answer, 0 bad answer, 0 not running; ",
    ],
    order: &[
        ("shutdown: keys: finished", "shutdown: storage: finished"),
        (TIME_FINISHED, "shutdown: storage: finished"),
        ("shutdown: names: finished", "shutdown: storage: finished"),
    ],
    limit_s: LONG,
    script_step: WHOLE_BOOT,
    reject: &["PANIC", "panicked: ", "rebooting: ", "late "],
    script: &[
        (COMPLETE, ""),
        ("ever:keys: has identity 1 of this disk, at its start 1", ""),
        ("ever:ip-server: has the address fe80::", ""),
        (TIME_CLIENT, ""),
        ("ever:ready power-key run 1", "qemu:system_powerdown"),
        (PRESSED, ""),
    ],
    times: &[(PRESSED, 1)],
    end: End::Off(POWER_KEY),
    off_within_s: 90,
    store: Some(Store::Once),
    ..EMPTY
};

/// The power key twice, by its own driver (C72). The first press begins a
/// shutdown, which `holds` holds up. It says so on the node's clock, and that
/// brings the second press. The second turns the power off at once.
const KEY_TWICE: Run = Run {
    name: "power-key-twice",
    images: Images::KeyTwice,
    require: &[
        KEY_OFF,
        "holds: is asked to finish, and never",
        "power-key: the node shuts down, and its power goes off",
    ],
    reject: &[
        "PANIC",
        "panicked: ",
        "no answer",
        "shutdown: phase 4",
        "that is the same press",
        "one more press turns it off",
    ],
    script: &[
        (COMPLETE, ""),
        ("ever:ready power-key run 1", "qemu:system_powerdown"),
        ("holds: never finishes, and its time to say so has come", {
            "qemu:system_powerdown"
        }),
        (PRESSED, ""),
    ],
    times: &[(PRESSED, 2)],
    end: End::Off(POWER_KEY_AGAIN),
    off_within_s: 25,
    ..EMPTY
};

/// A node that waits for a person, as in [`BOOT_LOOP`], and never came to the
/// device manager (C72; ADR 0082, rule 1). In the boot that stays, the device
/// manager and the power key's driver start all the same, and nothing else. The
/// node says that the key works, and the key turns it off in order. Four boots,
/// so it is a row of the night.
const KEY_WAITS: Run = Run {
    name: "power-key-waits",
    images: Images::KeyWaits,
    when: When::Nightly,
    require: &[
        "rebooting: falls ended 2 times in 10 s",
        "this node would reboot: falls ended 2 times in 10 s",
        "once the cause is gone, cut its power, and then start it again",
        "starting device-manager without falls, which isn't ready",
        "can't start watchdog: nothing starts any more",
        KEY_OFF,
    ],
    order: &[
        (LIMITED, "started device-manager run 1"),
        ("started device-manager run 1", "started power-key run 1"),
    ],
    reject: &[
        "PANIC",
        "panicked: ",
        "started falls run 3",
        "started watchdog",
        "started last",
    ],
    script: &[
        (LIMITED, ""),
        ("this node would reboot: ", ""),
        ("press its power key, or cut its power", {
            "qemu:system_powerdown"
        }),
        (PRESSED, ""),
    ],
    times: &[
        (STARTS, 4),
        ("power: reset, reason 4", 3),
        ("started device-manager run 1", 1),
        ("started power-key run 1", 1),
        (PRESSED, 1),
    ],
    end: End::Off(POWER_KEY),
    off_within_s: 20,
    ..EMPTY
};

/// The root server's first line of a shutdown that the power key's driver asks
/// for.
const KEY_OFF: &str = "shutdown: off, reason 2 (the power key), asked for by power-key; ";
/// The end of what the monitor answers to `help`, in the root server's own
/// lines (`aspis_boot::command::HELP`).
const HELPED: &str = "reboots the node, in order";

/// What the root server says once the watchdog is armed, in these runs.
const ARMED: &str = "the watchdog is armed for 5000 ms, by watchdog run 1";
/// What a boot says that may not restart the node.
const LIMITED: &str = "so this node won't restart by itself, and its watchdog stays off";

/// What no boot shows whose disk stays as it is: a prompt, a page for the
/// disk's key, and a storage server that goes on.
const NOT_STARTED: &[&str] = &[
    ASKS,
    "disk key: one page",
    "storage: formatted ",
    "storage: mounted ",
    "ready storage",
    COMPLETE,
    // Nor does the next boot ask anybody.
    PASSPHRASE_NEXT,
];
/// The root server's last line if the storage server ends at its start.
const STORAGE_STOPS: &str = "boot stopped: storage is critical, and nothing more starts";
/// The stub's line if it halts before the kernel.
const LOCKED: &str = "aspis stub: the disk isn't unlocked. Not entering the kernel.";
/// What it says after that, and then waits.
const BACK: &str = "Press Enter to go back to the boot menu.";
/// GRUB's word once the stub has gone back to it. Ten seconds later it wipes
/// the screen.
const GRUB_AGAIN: &str = "Failed to boot both default and fallback entries.";

/// A first start, which shuts the node down again as soon as it is up, for
/// a row that needs a volume.
const MADE: Run = Run {
    images: Images::StoreStart,
    types: FIRST_START,
    require: &["storage: formatted a new volume of 16384 blocks, generation "],
    reject: &[" panicked: ", SEED_KEPT],
    script_step: WHOLE_BOOT,
    script: &[(COMPLETE, "poweroff")],
    end: End::Off(OPERATOR),
    off_within_s: 60,
    ..EMPTY
};

/// The whole life of a disk's passphrase (C22): it is chosen, and the next
/// boot is given two wrong ones before it. The clients find what they
/// committed.
///
/// - **In the machine's memory** there is no phrase and no key that was derived
///   from one, once each boot is complete, and none of the volume's key once
///   the page is cleared at the end ([`Searched`]).
/// - **On the disk** nothing of the object can be read, and no number has sealed
///   two blocks.
const DISK_FIRST: Run = Run {
    name: "disk-first",
    script: &[
        (COMPLETE, "qemu:stop"),
        (IS_UP, DUMP_UP),
        (IS_UP, "qemu:cont"),
        (IS_UP, "poweroff"),
    ],
    store: Some(Store::Searched(&DISK_AGAIN)),
    ..STORE_START
};
/// [`COMPLETE`] once more, for more than one command.
const IS_UP: &str = "ever:boot complete: ";
/// Writes the machine's first GiB, all that it has, to [`Searched::UP`].
const DUMP_UP: &str =
    r#"qemu:pmemsave {"val": 1073741824, "size": 1073741824, "filename": "up.mem"}"#;
/// The same to [`Searched::CLEARED`].
const DUMP_CLEARED: &str =
    r#"qemu:pmemsave {"val": 1073741824, "size": 1073741824, "filename": "cleared.mem"}"#;

/// The second boot of [`DISK_FIRST`]'s disk. QEMU stays when the node goes off,
/// so that its memory can be written down then.
const DISK_AGAIN: Run = Run {
    name: "disk-first",
    types: THIRD_TRY,
    require: &[
        "That isn't it (try 1).",
        "That isn't it (try 2).",
        "storage: mounted the volume of 16384 blocks, generation ",
        SEED_MIXED,
        "kept: found what the last boot committed",
        "shutdown: storage: finished, after ",
    ],
    order: &[
        ("storage: mounted ", "ready storage run 1"),
        ("ready storage run 1", COMPLETE),
        ("shutdown: storage's memory is cleared, after ", KEY_CLEARED),
    ],
    script: &[
        (COMPLETE, "qemu:stop"),
        (IS_UP, DUMP_UP),
        (IS_UP, "qemu:cont"),
        (IS_UP, "poweroff"),
        ("power: off, reason 1", DUMP_CLEARED),
        ("ever:power: off, reason 1", "qemu:quit"),
    ],
    end: End::Off(OPERATOR),
    // With the time to write a GiB down.
    off_within_s: 120,
    qemu: &["-no-shutdown"],
    ..STORE_MOUNTS
};

/// What two runs of the storage server left, each of which mounted the volume.
/// **The numbers check needs two such runs:** the first run draws the volume's
/// key before its numbers, so if all runs had the same random numbers, only
/// the later two would give one number to two blocks. And the third writes
/// over some of the second one's.
const MIDWAY: [&str; 2] = ["run-2.img", "run-3.img"];

/// `restart storage`, twice: nobody types again, since each run of the server
/// gets the page that the one before had, and finds that one's witness in it.
/// The client's new run finds what its first one committed. No number of any
/// run has sealed two blocks.
const DISK_RESTART: Run = Run {
    name: "disk-restart",
    images: Images::StoreStart,
    types: FIRST_START,
    order: &[
        ("ended storage run 1: ", "storage: mounted "),
        ("storage: mounted ", SAME_BOOT),
        (SAME_BOOT, "ready storage run 2"),
        (
            "ready storage run 3",
            "kept: found what the last boot committed",
        ),
        ("shutdown: storage's memory is cleared, after ", KEY_CLEARED),
    ],
    reject: &[
        " panicked: ",
        "storage: the volume has stopped",
        SEED_KEPT,
        "started storage run 4",
        // For a disk that has a volume.
        "\nPassphrase: ",
    ],
    script_step: WHOLE_BOOT,
    script: &[
        (COMPLETE, "restart storage"),
        ("ready storage run 2", "qemu:stop"),
        ("ever:ready storage run 2", "disk:run-2.img"),
        ("ever:ready storage run 2", "qemu:cont"),
        ("ever:ready storage run 2", "restart storage"),
        ("ready storage run 3", "qemu:stop"),
        ("ever:ready storage run 3", "disk:run-3.img"),
        ("ever:ready storage run 3", "qemu:cont"),
        ("ever:ready storage run 3", "restart kept"),
        ("kept: found what the last boot committed", "poweroff"),
    ],
    times: &[
        ("New passphrase: ", 1),
        ("storage: formatted ", 1),
        ("storage: mounted ", 2),
        (SAME_BOOT, 2),
        (SEED_MIXED, 2),
        (KEY_CLEARED, 1),
    ],
    end: End::Off(OPERATOR),
    off_within_s: 60,
    store: Some(Store::Numbered),
    ..EMPTY
};

/// The first boot of a node's disk with the key service (C25; ADR 0086), and
/// the second. The keys are a test build's (`programs/key-service/src/test_keys.rs`),
/// and each search takes 2 s.
///
/// - The service is ready before it makes the node's identity, and says so
///   itself: it logs both, so no speed changes their order. The client is ready
///   before it asks for anything. So the boot waits for no key. Whether it is
///   complete before there is one depends on the machine, and isn't looked at.
///   [`KEYS_WAIT`] shows the service ready in a node that has none for 10 s.
/// - The client waits until there is a key, and verifies its signature and the
///   certificate by which the genesis key vouches for it.
/// - In the second boot the node is the same, with the same keys, and has
///   started once more ([`Run::same`]).
const KEYS_FIRST: Run = Run {
    name: "keys-first",
    images: Images::Keys,
    args: "root.keys.test-key=0",
    types: FIRST_START,
    require: &[
        "storage: formatted a new volume of 16384 blocks, generation ",
        "keys: the disk is new, and gets an identity",
        "keys: has identity 1 of this disk, at its start 1",
        "signs: started 1 times, counted: true, signs: ",
        "shutdown: keys: finished, after ",
        "shutdown: storage: finished, after ",
    ],
    order: &[
        ("ready keys run 1", "ready signs run 1"),
        ("ready signs run 1", COMPLETE),
        (IS_READY, "keys: makes the node's identity"),
        (IS_READY, "keys: has identity 1 of this disk"),
        ("shutdown: keys: finished", "shutdown: storage: finished"),
    ],
    reject: KEYS_REJECT,
    // The first step waits for a whole boot, and for the keys.
    limit_s: LONG,
    script_step: WHOLE_BOOT,
    script: &[(SIGNED, "jobs"), ("jobs of signs: ", "poweroff")],
    end: End::Off(OPERATOR),
    off_within_s: 60,
    store: Some(Store::Again(&KEYS_SECOND)),
    same: KEYS_SAME,
    ..EMPTY
};
/// A row of the key service, or of the authorization service, with another
/// number of cores, in the night.
const fn keys(name: &'static str, smp: u32, of: Run) -> Run {
    let when = When::Nightly;
    Run {
        name,
        smp,
        when,
        ..of
    }
}

/// What the key service says once the root server knows that it is ready, and
/// before it begins with the keys.
const IS_READY: &str = "keys: the start took ";
/// What the client says when it has seen that the keys do what they should.
const SIGNED: &str = "signs: the key signed, and the genesis key vouches for it";
/// The node's UUID, and the digests of its public keys.
const KEYS_SAME: &[&str] = &[
    "signs: the node is ",
    "signs: its genesis key is ",
    "signs: its operational key is ",
];
/// What no boot with the key service may show.
const KEYS_REJECT: &[&str] = &[
    " panicked: ",
    "ended signs ",
    "storage: the volume has stopped",
    "late ",
    "it didn't answer in time",
    " no more signatures",
    "keys: the searches find no key",
    "keys: this start couldn't be counted",
];

/// The second boot of [`KEYS_FIRST`]'s disk. Its spare key is another one of
/// the stock.
const KEYS_SECOND: Run = Run {
    name: "keys-first",
    images: Images::Keys,
    args: "root.keys.test-key=4",
    types: LATER_START,
    require: &[
        "storage: mounted the volume of 16384 blocks, generation ",
        "keys: has identity 1 of this disk, at its start 2",
        "signs: started 2 times, counted: true, signs: ",
        "shutdown: keys: finished, after ",
    ],
    reject: KEYS_REJECT,
    // The first step waits for a whole boot, and for the keys.
    limit_s: LONG,
    script_step: WHOLE_BOOT,
    script: &[(SIGNED, "poweroff")],
    end: End::Off(OPERATOR),
    off_within_s: 60,
    same: KEYS_SAME,
    ..EMPTY
};

/// Where the key of the genesis slot is in the machine's memory, in two boots of
/// one disk with the key service (C25), the second after two wrong
/// passphrases: once the client has its signature, and once the pages are
/// cleared ([`Searched`]).
///
/// - **While the node is up,** the key is in the page that the boot stub made,
///   which no page table names any more, and once more in the key service's
///   heap.
/// - **After the pages are cleared** it is nowhere, and neither is the
///   volume's key, or a wrapping key that was in the slot.
/// - The phrases, and what else was derived from them, are nowhere at any time.
const KEYS_MEMORY: Run = Run {
    name: "keys-memory",
    when: When::Nightly,
    script: &[
        (SIGNED, "qemu:stop"),
        (HAS_SIGNED, DUMP_UP),
        (HAS_SIGNED, "qemu:cont"),
        (HAS_SIGNED, "poweroff"),
    ],
    store: Some(Store::Searched(&KEYS_MEMORY_AGAIN)),
    ..KEYS_FIRST
};
/// [`SIGNED`] once more, for more than one command.
const HAS_SIGNED: &str = "ever:signs: the key signed, and the genesis key vouches for it";
/// The second boot of [`KEYS_MEMORY`]'s disk. QEMU stays when the node goes off,
/// as in [`DISK_AGAIN`].
const KEYS_MEMORY_AGAIN: Run = Run {
    name: "keys-memory",
    types: THIRD_TRY,
    script: &[
        (SIGNED, "qemu:stop"),
        (HAS_SIGNED, DUMP_UP),
        (HAS_SIGNED, "qemu:cont"),
        (HAS_SIGNED, "poweroff"),
        ("power: off, reason 1", DUMP_CLEARED),
        ("ever:power: off, reason 1", "qemu:quit"),
    ],
    // With the time to write a GiB down.
    off_within_s: 120,
    qemu: &["-no-shutdown"],
    ..KEYS_SECOND
};

/// A slot that the node can't open is refused, in words for people, and stays as
/// it is (C25; ADR 0086, rules 2 and 6): one in the open, as an earlier test
/// build wrote it, and then the disk's own with one bit changed. Both root
/// records around it are right. The node is up each time, it makes no identity,
/// and no client gets a key. What is wrong otherwise, or lost, is in
/// `crates/keys/tests/start.rs`.
const KEYS_REFUSED: Run = Run {
    name: "keys-refused",
    when: When::Nightly,
    script: &[(SIGNED, "poweroff")],
    store: Some(Store::Slots(&[
        (Other::InTheOpen, &KEYS_IN_THE_OPEN),
        (Other::Changed, &KEYS_CHANGED),
    ])),
    ..KEYS_FIRST
};
const KEYS_IN_THE_OPEN: Run = Run {
    args: "root.keys.test-key=4 root.signs.refused=unknown_format",
    require: &[
        "keys: the stored identity isn't encrypted: an old test build wrote it, and only a new \
         disk helps (erase-node)",
        "keys: the stored identity has a format of another version",
        "shutdown: keys: finished, after ",
    ],
    ..KEYS_CHANGED
};
const KEYS_CHANGED: Run = Run {
    name: "keys-refused",
    args: "root.keys.test-key=4 root.signs.refused=sealed",
    require: &[
        "keys: the passphrase was right, but the stored identity doesn't open: it was changed or \
         damaged, or is from another state of this disk",
        "keys: nothing was written to it: a copy of this disk from before may still be good",
        "keys: only if there is none: erase-node gives the disk a new start, and all that is on \
         it is lost, this identity too",
        "keys: the node has no identity in this run, and gives no key",
        "shutdown: keys: finished, after ",
    ],
    reject: &[
        " panicked: ",
        "ended signs ",
        "ended keys run 1: fault",
        "storage: the volume has stopped",
        "keys: the disk is new",
        "keys: makes the node's identity",
        "keys: has identity ",
        SIGNED,
    ],
    script: &[(GETS_NO_KEY, "poweroff")],
    same: &[],
    ..KEYS_SECOND
};
/// What the client says when it has seen that the service has no identity.
const GETS_NO_KEY: &str = "signs: the service has no identity and gives no key";

/// The key service is started again, and then the storage server, with which
/// it starts again too (C25). The client binds again each time, and the same
/// key signs. Only the first run counts the node's start.
const KEYS_RESTART: Run = Run {
    name: "keys-restart",
    require: &[
        "signs: started 1 times, counted: true, signs: ",
        "signs: started 1 times, counted: false, signs: ",
        "ready keys run 3",
        "shutdown: keys: finished, after ",
    ],
    order: &[
        ("ready keys run 1", "ended storage run 1: "),
        ("ended storage run 1: ", "ready keys run 3"),
    ],
    reject: &[
        " panicked: ",
        "ended signs ",
        "storage: the volume has stopped",
        "started keys run 4",
        " no more signatures",
        "keys: the searches find no key",
    ],
    script: &[
        (SIGNED, "restart keys"),
        ("ready keys run 2", ""),
        (SAME_KEYS, "restart storage"),
        ("ready keys run 3", ""),
        (SAME_KEYS, "poweroff"),
    ],
    times: &[
        ("storage: formatted ", 1),
        ("storage: mounted ", 1),
        ("keys: the disk is new, and gets an identity", 1),
        // Then the disk has one, and it stays.
        ("keys: makes the node's identity", 1),
        (SIGNED, 3),
        (SAME_KEYS, 2),
    ],
    store: Some(Store::Once),
    ..KEYS_FIRST
};
const SAME_KEYS: &str = "signs: the same keys as before the restart";

/// Every purpose that a key can have (C25; ADR 0086, rule 7), those for tokens
/// and for sessions among them. One client has a grant for each, and makes the
/// five keys that the node doesn't make by itself.
///
/// - All six sign, and of the 36 pairs of a key and a signature the six right
///   ones are good. The tree's signature is good under its own context alone.
/// - The genesis key vouches for the node while all six are open. That is the
///   most that a new node can have open.
/// - The same keys do the same after the service has started again, and in the
///   second boot of the disk ([`Run::same`]).
const KEYS_PURPOSES: Run = Run {
    name: "keys-purposes",
    images: Images::KeysPurposes,
    require: &[
        "keys: has identity 1 of this disk, at its start 1",
        "purposes: made the key for token",
        "purposes: made the key for session",
        "shutdown: keys: finished, after ",
        "shutdown: storage: finished, after ",
    ],
    order: &[
        ("ready keys run 1", "ready purposes run 1"),
        ("purposes: made the key for session", "ready keys run 2"),
    ],
    // One run is stopped, so not `KEYS_REJECT` whole, as in `keys-restart`.
    reject: &[
        " panicked: ",
        "ended purposes ",
        "ended storage run 1: ",
        "storage: the volume has stopped",
        "started keys run 3",
        " no more signatures",
        "keys: the searches find no key",
    ],
    // The first step waits for the boot and for seven keys, one after the
    // other. Each waits for physical entropy, and not for the processor alone.
    script_step: LONG - 10,
    script: &[
        (EACH_ITS_OWN, "restart keys"),
        ("ready keys run 2", ""),
        (SAME_SIX, "poweroff"),
    ],
    times: &[
        ("purposes: made the key for ", 5),
        (ALL_PAIRS, 2),
        (EACH_ITS_OWN, 2),
        (SAME_SIX, 1),
    ],
    store: Some(Store::Again(&KEYS_PURPOSES_AGAIN)),
    same: PURPOSES_SAME,
    ..KEYS_FIRST
};
const ALL_PAIRS: &str = "purposes: 6 pairs of a key and a signature are good, and 30 refused";
const EACH_ITS_OWN: &str = "purposes: all six keys signed, and none did another's work";
const SAME_SIX: &str = "purposes: the same six keys as before the restart";
/// The digests of the six public keys.
const PURPOSES_SAME: &[&str] = &[
    "purposes: its key for operational is ",
    "purposes: its key for rpc_ca is ",
    "purposes: its key for https_ca is ",
    "purposes: its key for tree is ",
    "purposes: its key for token is ",
    "purposes: its key for session is ",
];

/// The second boot of [`KEYS_PURPOSES`]' disk, which makes no key. Its spare
/// key is another one than the seven that are stored and the first run's spare.
const KEYS_PURPOSES_AGAIN: Run = Run {
    images: Images::KeysPurposes,
    name: "keys-purposes",
    args: "root.keys.test-key=8",
    require: &[
        "storage: mounted the volume of 16384 blocks, generation ",
        "keys: has identity 1 of this disk, at its start 2",
        ALL_PAIRS,
        "shutdown: keys: finished, after ",
    ],
    reject: &[
        " panicked: ",
        "ended purposes ",
        "purposes: made the key for ",
        "storage: the volume has stopped",
        "late ",
        "it didn't answer in time",
        " no more signatures",
        "keys: the searches find no key",
        "keys: this start couldn't be counted",
    ],
    script: &[(EACH_ITS_OWN, "poweroff")],
    same: PURPOSES_SAME,
    ..KEYS_SECOND
};

/// A node whose one physical source has stopped, on a processor without
/// RNDRRS (C25; ADR 0086, rule 8). The entropy service has given away what it
/// had (`dry`) before the key service starts. That one is ready all the same,
/// says what it waits for, and has no identity and no key. Once the source is
/// back, it makes them. The disk's drivers and the storage server don't mind.
///
/// That it waits for the storage server too is in `crates/keys/tests/start.rs`
/// alone. A client sees it only after a call of 45 s, since the thread that
/// answers is the one that waits. The storage server's own turn may take no
/// longer, and the root server gives it 60 s. A slowed disk would have to hit
/// the time between, whatever a checkpoint writes.
const KEYS_WAIT: Run = Run {
    name: "keys-wait",
    images: Images::KeysWait,
    when: When::Nightly,
    require: &[
        "dry: took ",
        "keys: waits for entropy",
        "waits: waits for entropy, with no identity and no key for 10 s",
        "keys: has identity 1 of this disk, at its start 1",
    ],
    order: &[
        ("ready dry run 1", "started keys run 1"),
        ("ready keys run 1", NO_KEY_YET),
        (NO_KEY_YET, "keys: has identity 1 of this disk"),
    ],
    reject: &[
        " panicked: ",
        "ended storage run 1: fault",
        "started storage run 2",
        "started virtio-blk run 2",
        "started pcie run 2",
        "started keys run 2",
        "ended waits ",
        "ended dry ",
        "storage: the volume has stopped",
        " no more signatures",
        "late ",
    ],
    script: &[
        (COMPLETE, "stop virtio-rng"),
        ("ended virtio-rng run 1: stopped", "start dry"),
        ("ready dry run 1", "start keys"),
        ("ready keys run 1", "start waits"),
        (NO_KEY_YET, "start virtio-rng"),
        (HAS_IDENTITY, ""),
        ("waits: and its operational key", "poweroff"),
    ],
    // The service asks again every 5 s. The rest is for a slow machine.
    soon: &[(HAS_IDENTITY, 60)],
    store: Some(Store::Once),
    same: &[],
    ..KEYS_FIRST
};
const NO_KEY_YET: &str = "waits: waits for entropy, with no identity and no key for 10 s";
const HAS_IDENTITY: &str = "waits: the node has an identity: ";

/// A realm's root key over sessions of the real service (C35; ADR 0086, rules
/// 16 to 18). `leaves` makes one, and `roots` its own after that
/// (`programs/test-entry/src/keys/roots.rs`). The second disk is the
/// ceremony's, and the first boot finds it all zeros.
///
/// - While `leaves` has a root key, `roots` is refused by each method. The
///   script then stops `leaves`, which has no chance to end its session, and
///   the key goes with it.
/// - `roots` makes a root key, saves it, reads the file back through another
///   session with the disk's driver, and closes the key. A wrong recovery key
///   opens nothing, and says no more than a changed file does. The right one
///   gives the same key.
/// - The service is started again while that key is open. Its next run has no
///   root key and nothing staged, and opens the file too.
/// - Then the machine is restored, by the count alone, while the key is open.
///   The key is gone at the next call.
///
/// The service says each time that a root key is open, and that it no longer
/// is, but for the one that its own restart cut off.
const KEYS_ROOT: Run = Run {
    name: "keys-root",
    images: Images::KeysRoot,
    when: When::Nightly,
    require: &[
        NODE_IS_NEW,
        "leaves: its root key is ",
        "roots: its root key is ",
        "ended leaves run 1: stopped",
        "shutdown: keys: finished, after ",
        "shutdown: storage: finished, after ",
    ],
    order: &[
        // The script waits for both, which may come in either order.
        (HELD, "ended leaves run 1: stopped"),
        (IS_REFUSED, "ended leaves run 1: stopped"),
        // The root server ends its sessions first, and says so after that.
        (IS_REFUSED, "roots: the root key went with its client"),
        (SAVED, "roots: a wrong recovery key opens nothing"),
        (HOLDS, "ready keys run 2"),
        ("ready keys run 2", CUT_OFF),
        (CUT_OFF, "roots: the machine was restored"),
    ],
    // One run is stopped, so not `KEYS_REJECT` whole, as in `keys-restart`.
    reject: &[
        " panicked: ",
        "ended roots ",
        "started leaves run 2",
        "ended storage run 1: ",
        "ended virtio-blk-1 ",
        "storage: the volume has stopped",
        "started keys run 3",
        " no more signatures",
        "keys: the searches find no key",
        "the node starts again, for a new identity",
    ],
    // A step on the way: the first waits for the boot, and the second for the
    // two keys after the node's own.
    script_step: WHOLE_BOOT,
    script: &[
        (NODE_IS_NEW, ""),
        (IS_REFUSED, ""),
        (HAS_A_KEY, "stop leaves"),
        (HOLDS, "restart keys"),
        ("ready keys run 2", ""),
        (ROOTS_DONE, "poweroff"),
    ],
    times: &[
        ("keys: a realm's root key is open", 6),
        ("keys: no realm's root key is open any more", 5),
        (HELD, 1),
        (SAVED, 1),
    ],
    scratch: true,
    store: Some(Store::Once),
    same: &[],
    ..KEYS_FIRST
};
/// What the boot of [`KEYS_ROOT`] leaves of a root key and of a recovery key in
/// the machine's memory, on both disks and in the log (C35;
/// [`root_key::nowhere`]). The memory is written down twice: while `roots`
/// holds its key, and after the last session, when the node is still up.
///
/// - **While the key is open,** pieces of it are there. Its recovery key is
///   there once, where `roots` means to keep it. The service got it in its last
///   message, right before that, and has no copy of it left, on its stack or
///   elsewhere. Nothing is there of the key that `leaves` had.
/// - **After that** there is nothing of either key, whether its session ended,
///   its client was stopped or the service was started again, and nothing of
///   the recovery keys, whose copies `roots` clears itself.
/// - **Both times** the genesis slot's key is in the boot stub's page, which
///   nobody has mapped, and once in the key service's heap
///   ([`after_root_keys`]).
///
/// Whose pages the finds are in while the key is open isn't shown: the
/// machine's memory doesn't say it. No method of the service gives a root
/// key's octets.
const KEYS_ROOT_MEMORY: Run = Run {
    name: "keys-root-memory",
    when: When::Nightly,
    script: &[
        (NODE_IS_NEW, ""),
        (IS_REFUSED, ""),
        (HAS_A_KEY, "stop leaves"),
        (HOLDS, "qemu:stop"),
        (HAS_HELD, DUMP_OPEN),
        (HAS_HELD, "qemu:cont"),
        (HAS_HELD, "restart keys"),
        ("ready keys run 2", ""),
        (ROOTS_DONE, "qemu:stop"),
        (HAS_DONE, DUMP_ENDED),
        (HAS_DONE, "qemu:cont"),
        (HAS_DONE, "poweroff"),
    ],
    look: Some(after_root_keys),
    ..KEYS_ROOT
};

/// [`KEYS_ROOT_MEMORY`]'s look, and in both memories [`KEYS_MEMORY`]'s, of a
/// node that is up: a root key's session leaves no copy of the genesis slot's
/// key, neither right after a message nor after the service was started again.
fn after_root_keys(seen: &str) -> Result<(), String> {
    let dir = out().join("run-keys-root-memory");
    let disk = Disk {
        run: &KEYS_ROOT_MEMORY,
        image: dir.join("store.img"),
        dir,
    };
    root_key::nowhere(seen, &disk.dir, |memories| {
        let left = disk.look(1, seen)?;
        let mut each = memories.iter().map(|m| disk.dir.join(m));
        each.try_for_each(|m| memory(&m, &left, true, true))
    })
}

/// [`HELD`], which may come before [`IS_REFUSED`] or after it: each is another
/// program's.
const HAS_A_KEY: &str = "ever:leaves: has a root key, and keeps it";
/// [`HOLDS`] and [`ROOTS_DONE`] once more, for more than one command.
const HAS_HELD: &str = "ever:roots: holds its root key, open";
const HAS_DONE: &str = "ever:roots: all of it is done, after ";
/// Writes the machine's memory down, as [`DUMP_UP`] does.
const DUMP_OPEN: &str =
    r#"qemu:pmemsave {"val": 1073741824, "size": 1073741824, "filename": "open.mem"}"#;
/// What the service says before it makes a key for any client.
const NODE_IS_NEW: &str = "keys: has identity 1 of this disk, at its start 1";
const ROOTS_DONE: &str = "roots: all of it is done, after ";
const HELD: &str = "leaves: has a root key, and keeps it";
const IS_REFUSED: &str = "roots: is refused everything while somebody has a root key";
const SAVED: &str = "octets is on the disk, and the root key is closed";
const HOLDS: &str = "roots: holds its root key, open";
const CUT_OFF: &str = "roots: the service's next run has no root key, and no file";

/// The authorization service, from a new disk to a realm that has had some
/// changes (C30a). The client (`programs/test-entry/src/authz/`) is the realm
/// ceremony, three writers and the readers, and checks what each of them gets.
///
/// - Without a realm the service gives no root and takes no change, and the boot
///   doesn't wait for one.
/// - The realm is founded on a node that doesn't know the date, by the
///   ceremony's own library, under a key that the key service made.
/// - The service isn't started again: a turn that takes too long for the root
///   server's question would do that.
const AUTHZ: Run = Run {
    name: "authz",
    images: Images::Authz,
    when: When::Nightly,
    args: "root.keys.test-key=0",
    types: FIRST_START,
    require: &[
        "keys: has identity 1 of this disk, at its start 1",
        "authz: there is no realm yet",
        "authz: serves the realm's tree at epoch 1, by its key 1",
        NO_REALM,
        FIRST_ROOT,
        "realm: each writer's set made one epoch",
        "realm: no writer may change another's tree",
        "realm: the certificate was listed, and is revoked",
        "realm: the replica sees that the grant is revoked",
        "realm: the replica has the root of epoch 6",
        "realm: the log has the date of the first set after it was confirmed",
        "realm: the log has each set, and what was cleared away",
        "shutdown: authz: finished, after ",
        "shutdown: keys: finished, after ",
        "shutdown: storage: finished, after ",
    ],
    order: &[
        ("ready authz run 1", "ready realm run 1"),
        ("ready realm run 1", COMPLETE),
        ("authz: there is no realm yet", "realm: founded a realm of "),
        ("shutdown: authz: finished", "shutdown: keys: finished"),
        ("shutdown: keys: finished", "shutdown: storage: finished"),
    ],
    reject: &[
        " panicked: ",
        "ended realm ",
        "started authz run 2",
        "started keys run 2",
        "storage: the volume has stopped",
        "late ",
        "it didn't answer in time",
        "authz: what is stored isn't what it must be",
        "authz: the tree is damaged",
        "authz: nobody knows whether a commit was stored",
    ],
    limit_s: LONG,
    script_step: WHOLE_BOOT,
    script: &[
        // Two steps on the way, which the client says one after the other: the
        // boot alone may take most of a step's time on a slow machine.
        (NO_REALM, ""),
        (FIRST_ROOT, ""),
        (REALM_IS_WELL, "jobs"),
        ("jobs of authz: ", "poweroff"),
    ],
    end: End::Off(OPERATOR),
    off_within_s: 60,
    store: Some(Store::Once),
    ..EMPTY
};
/// What the client says before it founds the realm, and once it is founded.
const NO_REALM: &str = "realm: there is no realm, no root, and nobody can change anything";
const FIRST_ROOT: &str = "realm: the replica has the root of epoch 1";
/// What the client says at its end.
const REALM_IS_WELL: &str = "realm: the realm is as it should be";

/// A realm that a hard stop can't change (C30a). The first boot founds it and
/// makes three sets, with a new run of the service before the last. The machine
/// is ended right after the last answer, with no shutdown, as in no other row of
/// the service. The second boot has the same realm at the same epoch, with the
/// same body ([`Run::same`]), and a new replica verifies its signature. It has
/// so still when the storage server has started again, and takes the next set.
///
/// **The signature itself isn't compared.** The service stores the body and not
/// the signature, and has it signed anew at each start (ADR 0091, rule 3,
/// Proposed). ML-DSA and RSA-PSS as ASPIS uses them draw random numbers, so its
/// octets differ each time.
const AUTHZ_AGAIN: Run = Run {
    name: "authz-again",
    args: "root.keys.test-key=0 root.realm.part=again",
    require: &[
        "storage: formatted a new volume of 16384 blocks, generation ",
        "authz: there is no realm yet",
        "ready authz run 2",
        "authz: serves the realm's tree at epoch 3, by its key 1",
        "realm: the service started again, and the realm is the same",
        "realm: its newest epoch is 4",
    ],
    order: &[
        ("ready authz run 1", "ready realm run 1"),
        ("ready realm run 1", COMPLETE),
        ("ended authz run 1: ", "ready authz run 2"),
    ],
    reject: &[
        " panicked: ",
        "ended realm ",
        "started authz run 3",
        "started keys run 2",
        "storage: the volume has stopped",
        "late ",
        "it didn't answer in time",
        "authz: what is stored isn't what it must be",
        "authz: the tree is damaged",
        "authz: nobody knows whether a commit was stored",
        "shutdown: ",
    ],
    script: &[
        // A step on the way. The service says it at its start, and the client's
        // line comes once it has founded a realm there and changed it.
        ("authz: there is no realm yet", ""),
        ("realm: the service may start again", "restart authz"),
    ],
    end: End::Line(NEWEST_BODY),
    off_within_s: 0,
    linger_ms: 0,
    store: Some(Store::Again(&AUTHZ_AGAIN_SECOND)),
    same: AUTHZ_SAME,
    ..AUTHZ
};
/// The last of [`AUTHZ_SAME`], with which the first boot ends.
const NEWEST_BODY: &str = "realm: its newest body has the hash ";
/// What the client says of the realm, and of the newest root's body.
const AUTHZ_SAME: &[&str] = &[
    REALM_ID,
    NEWEST_EPOCH,
    "realm: its key's generation is ",
    NEWEST_BODY,
];
const REALM_ID: &str = "realm: the realm's ID is ";
const NEWEST_EPOCH: &str = "realm: its newest epoch is ";
/// What the client says once a set more is there.
const TOOK_THE_NEXT: &str = "realm: the realm took the next set";

/// The second boot of [`AUTHZ_AGAIN`]'s disk.
const AUTHZ_AGAIN_SECOND: Run = Run {
    name: "authz-again",
    args: "root.keys.test-key=4 root.realm.part=again",
    types: LATER_START,
    require: &[
        "storage: mounted the volume of 16384 blocks, generation ",
        "keys: has identity 1 of this disk, at its start 2",
        "authz: serves the realm's tree at epoch 4, by its key 1",
        "ready authz run 2",
        "shutdown: authz: finished, after ",
        "shutdown: storage: finished, after ",
    ],
    order: &[
        ("ready realm run 1", COMPLETE),
        ("ended storage run 1: ", "ready authz run 2"),
        ("ready authz run 2", TOOK_THE_NEXT),
    ],
    reject: &[
        " panicked: ",
        "ended realm ",
        "started authz run 3",
        "storage: the volume has stopped",
        "it didn't answer in time",
        "authz: there is no realm yet",
        "authz: what is stored isn't what it must be",
        "authz: the tree is damaged",
        "authz: nobody knows whether a commit was stored",
    ],
    times: &[(NEWEST_BODY, 2)],
    script: &[
        (
            "realm: the storage server may start again",
            "restart storage",
        ),
        (TOOK_THE_NEXT, "poweroff"),
    ],
    end: End::Off(OPERATOR),
    store: None,
    same: AUTHZ_SAME,
    ..AUTHZ
};

/// The disk of [`AUTHZ_AGAIN`]'s first boot, in another machine: it has another
/// serial number, by which the key service knows (C30a; ADR 0087). So it may be
/// an old copy, whose tree gives back what was revoked since.
///
/// The service serves no root and takes no set, also once a person has confirmed
/// the old key, and after a start more. Then the realm's root brings a new key,
/// with one revocation, and a replica follows.
const AUTHZ_LOCKED: Run = Run {
    name: "authz-locked",
    when: When::Nightly,
    store: Some(Store::Again(&AUTHZ_LOCKED_SECOND)),
    same: LOCKED_SAME,
    ..AUTHZ_AGAIN
};
/// The body isn't: the tree changes only after the first two lines.
const LOCKED_SAME: &[&str] = &[REALM_ID, NEWEST_EPOCH];
const AUTHZ_LOCKED_SECOND: Run = Run {
    disk_serial: Some("another-machine"),
    require: &[
        "storage: mounted the volume of 16384 blocks, generation ",
        "authz: the state is from before the node got a new identity",
        MOVED,
        "realm: the disk is in another machine, and nothing goes",
        "realm: nothing goes after that either",
        "realm: a new key brought a new root, and the grant is revoked",
        "authz: serves the realm's tree at epoch 5, by its key 2",
    ],
    order: &[
        (MOVED, "realm: nothing goes after that either"),
        (
            "realm: nothing goes after that either",
            "authz: serves the realm's tree at epoch ",
        ),
    ],
    reject: &[
        " panicked: ",
        "ended realm ",
        "started authz run 3",
        "started keys run 2",
        "storage: the volume has stopped",
        "it didn't answer in time",
        "authz: there is no realm yet",
        "authz: what is stored isn't what it must be",
        "authz: the tree is damaged",
        "authz: the disk may have had a realm",
        "authz: nobody knows whether a commit was stored",
    ],
    times: &[(MOVED, 2)],
    script: &[
        (
            "realm: the old key is confirmed, and the service may start again",
            "restart authz",
        ),
        (TOOK_THE_NEXT, "poweroff"),
    ],
    same: LOCKED_SAME,
    ..AUTHZ_AGAIN_SECOND
};
/// What the service says when it has read the state of a restored disk.
const MOVED: &str =
    "authz: the disk was restored or moved: a person has to bring a new key for the tree";

/// A loss of power at every write of a run that founds a realm and changes it
/// 19 times, among it six revocations and a new revocation list (C30a). The
/// client's last line ends QEMU, which has logged every write and flush of the
/// disk. `tools/authz-replay` says what is judged. All of the service's files
/// have to fit on the smallest volume there is.
///
/// A change's part of this is that tool's own test, which has no QEMU.
const AUTHZ_POWER: Run = Run {
    name: "authz-power",
    when: When::Nightly,
    args: "root.keys.test-key=0 root.realm.part=power",
    require: &[
        "storage: formatted a new volume of 2048 blocks, generation ",
        "authz: serves the realm's tree at epoch 1, by its key 1",
    ],
    order: &[("ready realm run 1", COMPLETE)],
    reject: &[
        " panicked: ",
        "ended realm ",
        "started authz run 2",
        "started keys run 2",
        "storage: the volume has stopped",
        "late ",
        "it didn't answer in time",
        "authz: what is stored isn't what it must be",
        "authz: the tree is damaged",
        "authz: nobody knows whether a commit was stored",
    ],
    script: &[],
    end: End::Line("realm: epoch 20 is the last"),
    off_within_s: 0,
    linger_ms: 0,
    store: Some(Store::AuthzPower),
    ..AUTHZ
};

/// The largest sets that the service takes, on a tree with 30,000 of its 32,768
/// nodes, which lie as scattered as they can (C30a). A guest would take hours to
/// make that tree, so `tools/authz-replay` does it between the two boots, with
/// the service's own library.
///
/// **It measures.** The client says how long each set took, and the service, in
/// lines that begin with `measured`, how long each part of a turn did. The
/// numbers behind the service's constants come from here. A machine that is slower
/// than the one they were measured on may have too little time for the two largest
/// sets. That fails nothing: such a set must leave no trace, and its changes must
/// go in by halves.
const AUTHZ_FULL: Run = Run {
    name: "authz-full",
    images: Images::AuthzMemory,
    when: When::Nightly,
    args: "root.keys.test-key=0 root.realm.part=full",
    require: &["storage: formatted a new volume of 16384 blocks, generation "],
    end: End::Line("realm: the runner may fill the tree"),
    store: Some(Store::FillsTree(&AUTHZ_FULL_SECOND)),
    ..AUTHZ_POWER
};

const AUTHZ_FULL_SECOND: Run = Run {
    name: "authz-full",
    images: Images::AuthzMemory,
    args: "root.keys.test-key=4 root.realm.part=full",
    types: LATER_START,
    require: &[
        "storage: mounted the volume of 16384 blocks, generation ",
        "realm: the tree is full, at epoch ",
        "realm: 64 records of 2 KB took ",
        "realm: 50 deep deletions took ",
        "shutdown: authz: finished, after ",
        "shutdown: storage: finished, after ",
    ],
    order: &[
        ("shutdown: authz: finished", "shutdown: keys: finished"),
        ("shutdown: keys: finished", "shutdown: storage: finished"),
    ],
    reject: &[
        " panicked: ",
        "ended realm ",
        "storage: the volume has stopped",
        "it didn't answer in time",
        "ended authz ",
        "authz: there is no realm yet",
        "authz: what is stored isn't what it must be",
        "authz: the tree is damaged",
        "authz: nobody knows whether a commit was stored",
    ],
    script: &[
        // Steps on the way, one for each part of what the client measures.
        ("realm: the tree is full, at epoch ", ""),
        ("realm: 64 records of 2 KB took ", ""),
        ("realm: 50 deep deletions took ", ""),
        (TREE_IS_WELL, "jobs"),
        ("jobs of realm: ", "poweroff"),
    ],
    end: End::Off(OPERATOR),
    off_within_s: 60,
    // It took 95 s here, and a slow machine makes more tries besides, each of
    // them within one step.
    limit_s: LONGER,
    script_step: LONG,
    store: None,
    ..AUTHZ
};
/// What the client says at the end of that.
const TREE_IS_WELL: &str = "realm: the full tree took the largest sets";

/// **The policy decision point with the real authorization service,** from a new
/// disk (C32, C30a, C39a). `founder` founds the realm, whose tree is kept by the
/// storage server and signed with the key service's key. `c-shop` checks its
/// clients' tokens and asks the decision point, and `c-buys` is its client
/// (`programs/test-entry/src/pdp/c_buys.rs`).
///
/// - Nobody gets in before the grants, and both do after them. One grant is
///   taken away while its session is open, which ends as revoked.
/// - The decision point starts again, and then the key service. The
///   authorization service is stopped, and nobody misses it for a while, and
///   started. The storage server starts again, and takes both of those with it.
///   After each the tree is changed, and the decision point answers from the new
///   one.
/// - The manager asks again about a session that was open when the decision point
///   ended. Another goes on through the three restarts after that.
///
/// **What it can't show:** what the decision point does once its tree is too old,
/// which takes 600 s, and a stop of the service in the middle of a set. Both are
/// the host's (`std-programs/pdp-check/tests/stops.rs`).
///
/// How long a change takes until it counts, and a boot until its first answer,
/// are for people to read.
const CHAIN: Run = Run {
    name: "chain",
    images: Images::Chain,
    when: When::Nightly,
    config: "max-v3",
    args: "root.keys.test-key=0",
    types: FIRST_START,
    require: &[
        "keys: has identity 1 of this disk, at its start 1",
        "authz: there is no realm yet",
        "founder: founded a realm in ",
        "pdp: decides, from epoch ",
        "c-buys: the first answer came ",
        "c-buys: before the grants nobody gets in",
        "c-buys: a grant counts after ",
        "c-buys: ann and bob have a session each, by the real tree",
        "c-buys: ann's right is taken away, and her session ends after ",
        "c-buys: bob's session goes on, and ann gets no other",
        "c-buys: a new run of the decision point answers from the tree",
        "c-buys: a new run of the authorization service has the tree",
        "c-buys: a new run of the key service signs the tree",
        "c-buys: a new run of the storage server has the tree",
        "c-buys: bob's session outlived all three",
        "c-shop: asked again ",
        "c-shop: at most ",
        "shutdown: authz: finished, after ",
        "shutdown: storage: finished, after ",
    ],
    order: &[
        ("ready authz run 1", FOUNDED),
        (FOUNDED, "ready founder run 1"),
        (
            "started pdp run 2",
            "c-buys: a new run of the decision point",
        ),
        ("ended authz run 1: ", "started authz run 2"),
        (
            "started authz run 2",
            "c-buys: a new run of the authorization",
        ),
        ("started keys run 2", "c-buys: a new run of the key service"),
        // The storage server takes both with it, and no other restart does.
        ("started keys run 2", "started authz run 3"),
        ("ended storage run 1: ", "started keys run 3"),
        ("ended storage run 1: ", "started authz run 3"),
        (
            "started authz run 3",
            "c-buys: a new run of the storage server",
        ),
    ],
    reject: &[
        " panicked: ",
        " panics: ",
        "ended founder ",
        "ended c-shop ",
        "ended c-buys ",
        "started pdp run 3",
        "started authz run 4",
        "started keys run 4",
        "started storage run 3",
        "pdp: its tree is too old",
        "pdp: denies everything",
        "not started ",
        "storage: the volume has stopped",
        "late ",
        "it didn't answer in time",
        "no answer from ",
        "authz: what is stored isn't what it must be",
        "authz: the tree is damaged",
        "authz: nobody knows whether a commit was stored",
    ],
    script_step: LONG,
    script: &[
        // Steps on the way, so that none has the whole boot in its time.
        (NO_REALM_YET, ""),
        (FOUNDED, ""),
        (WAS_COMPLETE, ""),
        ("c-buys: ann and bob have a session each", ""),
        ("c-buys: the decision point may start again", "restart pdp"),
        ("c-buys: the authorization service may stop", "stop authz"),
        // An answer that was asked for after its end is the second from here.
        ("ended authz run 1: stopped", ""),
        (NOT_MISSED, ""),
        // `start` is only for entries that start on request.
        (NOT_MISSED, "restart authz"),
        ("c-buys: the key service may start again", "restart keys"),
        (
            "c-buys: the storage server may start again",
            "restart storage",
        ),
        (CHAIN_IS_WELL, "poweroff"),
    ],
    // It took 87 to 105 s here, and CI's runners take up to 3.3 times as long.
    limit_s: LONGER,
    end: End::Off(OPERATOR),
    off_within_s: 60,
    store: Some(Store::Once),
    ..EMPTY
};
/// The same line as [`COMPLETE`], also if a client was quicker to say something.
const WAS_COMPLETE: &str = "ever:boot complete: ";
/// What the authorization service says at its start on a new disk.
const NO_REALM_YET: &str = "authz: there is no realm yet";
/// What `founder` says once the realm of a new disk has all that the test needs.
const FOUNDED: &str = "founder: the realm is new, and has epoch 4";
/// The same where people log in: the first tree has the program already.
const LOGIN_FOUNDED: &str = "founder: the realm is new, and has epoch 3";
/// What `c-buys` says each time that somebody got in, and somebody else didn't,
/// while the authorization service is away.
const NOT_MISSED: &str = "c-buys: nobody misses the authorization service yet ";
/// What `c-buys` says at its end.
const CHAIN_IS_WELL: &str = "c-buys: all of it was as it should be";

/// The same disk in a second boot. The first founds the realm, gives both grants
/// and takes one away, and is then ended with no shutdown. The second has the
/// same realm at the same epoch ([`Run::same`]), and founds nothing: whose grant
/// was taken away still gets nothing, and the other gets in.
const CHAIN_AGAIN: Run = Run {
    name: "chain-again",
    args: "root.keys.test-key=0 root.c-buys.part=short",
    require: &[
        "storage: formatted a new volume of 16384 blocks, generation ",
        "authz: there is no realm yet",
        "founder: founded a realm in ",
        "c-buys: before the grants nobody gets in",
        "c-buys: ann and bob have a session each, by the real tree",
        "c-buys: bob's session goes on, and ann gets no other",
    ],
    order: &[
        ("ready authz run 1", FOUNDED),
        (FOUNDED, "ready founder run 1"),
    ],
    reject: CHAIN_RUNS_ONCE,
    script: &[(NO_REALM_YET, ""), (FOUNDED, ""), (WAS_COMPLETE, "")],
    end: End::Line(CHAINS_EPOCH),
    off_within_s: 0,
    linger_ms: 0,
    store: Some(Store::Again(&CHAIN_AGAIN_SECOND)),
    same: CHAIN_SAME,
    ..CHAIN
};
/// The first boot's last line, and one of the second's.
const CHAINS_EPOCH: &str = "c-buys: the first boot's last epoch is ";
const CHAIN_SAME: &[&str] = &["founder: the realm's ID is ", CHAINS_EPOCH];
/// What no run of the chain shows in which nothing starts again.
const CHAIN_RUNS_ONCE: &[&str] = &[
    " panicked: ",
    " panics: ",
    "ended founder ",
    "ended c-shop ",
    "ended c-buys ",
    "started pdp run 2",
    "started authz run 2",
    "started keys run 2",
    "started storage run 2",
    "pdp: its tree is too old",
    "pdp: denies everything",
    "not started ",
    "storage: the volume has stopped",
    "late ",
    "it didn't answer in time",
    "no answer from ",
    "authz: what is stored isn't what it must be",
    "authz: the tree is damaged",
    "authz: nobody knows whether a commit was stored",
];

/// The second boot of [`CHAIN_AGAIN`]'s disk.
const CHAIN_AGAIN_SECOND: Run = Run {
    name: "chain-again",
    args: "root.keys.test-key=4",
    types: LATER_START,
    require: &[
        "storage: mounted the volume of 16384 blocks, generation ",
        "keys: has identity 1 of this disk, at its start 2",
        "founder: the realm was there, and has epoch ",
        "pdp: decides, from epoch ",
        "c-buys: the first answers came by ",
        "c-buys: bob's right is still there, and ann's is still gone",
        "c-buys: the realm took another change, and the answers go on",
        "shutdown: authz: finished, after ",
        "shutdown: storage: finished, after ",
    ],
    order: &[
        ("ready authz run 1", "founder: the realm was there"),
        ("founder: the realm was there", "ready founder run 1"),
    ],
    reject: &[
        " panicked: ",
        " panics: ",
        "authz: there is no realm yet",
        "founder: founded a realm in ",
        "started pdp run 2",
        "started authz run 2",
        "started keys run 2",
        "started storage run 2",
        "pdp: its tree is too old",
        "pdp: denies everything",
        "not started ",
        "storage: the volume has stopped",
        "it didn't answer in time",
        "no answer from ",
        "authz: what is stored isn't what it must be",
        "authz: the tree is damaged",
        "authz: nobody knows whether a commit was stored",
    ],
    script: &[
        ("founder: the realm was there", ""),
        (WAS_COMPLETE, ""),
        (CHAIN_IS_WELL, "poweroff"),
    ],
    end: End::Off(OPERATOR),
    off_within_s: 60,
    linger_ms: 500,
    store: None,
    same: CHAIN_SAME,
    ..CHAIN
};

/// **A node that is too small for the decision point says so and goes on**
/// (ADR 0073, rule 2). It starts neither the decision point nor who asks it, and
/// waits for none of them: the realm is founded, the boot is complete, and the
/// node powers off in order.
const CHAIN_ON_ONE: Run = Run {
    name: "chain-1-core",
    smp: 1,
    require: &[
        "authz: there is no realm yet",
        "founder: founded a realm in ",
        "not started pdp: it needs 3 cores, and this node has fewer",
        "not started c-shop: it needs 3 cores, and this node has fewer",
        "not started c-buys: it needs 3 cores, and this node has fewer",
        "shutdown: authz: finished, after ",
        "shutdown: storage: finished, after ",
    ],
    order: &[
        ("ready authz run 1", FOUNDED),
        ("ready founder run 1", COMPLETE),
    ],
    reject: &[
        " panicked: ",
        " panics: ",
        "ended founder ",
        "started pdp ",
        "started c-shop ",
        "started c-buys ",
        "started authz run 2",
        "started keys run 2",
        "started storage run 2",
        "storage: the volume has stopped",
        "late ",
        "it didn't answer in time",
        "authz: what is stored isn't what it must be",
        "authz: the tree is damaged",
        "authz: nobody knows whether a commit was stored",
    ],
    script: &[(NO_REALM_YET, ""), (FOUNDED, ""), (COMPLETE, "poweroff")],
    ..CHAIN
};
/// **A person logs in** (C38; ADR 0099, proposed), from a new disk on: the
/// realm's provider with every real server that a login needs, each with
/// production's share, but for the key service: it has 12% here, and 4% in its
/// row for production. `founder` founds the realm and stores the provider's
/// first contents with a fixed code. `user` is a program that logs the first
/// administrator in, and binds things for them with the tokens
/// (`programs/test-entry/src/login/user.rs`).
///
/// - The code opens the first login, with a new passphrase, and works once. The
///   passphrase opens the next ones.
/// - The tokens are good for a session with an object's manager, and at the
///   provider for what `aspis.people` says. The session goes on with newer ones.
///   Without the program's key they are good for nothing.
/// - A wrong passphrase and a name that nobody has get the same answer.
/// - Once the administrator is suspended, their open session at the manager
///   ends, their logins too, and they get no other.
///
/// **All rows of this table are the night's.** What needs hours, or a fault at
/// one exact moment, is the host's: a login's 24 hours, a tree that is 600 s old,
/// a commit whose answer is lost (`crates/provider/tests`,
/// `crates/provider-sessions/tests`).
///
/// Lines with `measured`, and the times that `user` says, are for people to read.
const LOGIN: Run = Run {
    name: "login",
    images: Images::Login,
    config: "max-v3",
    when: When::Nightly,
    args: "root.keys.test-key=0",
    types: FIRST_START,
    require: &[
        "founder: founded a realm in ",
        "provider: serves, and knows 1 people",
        "user: the code and a new passphrase opened a login after ",
        "user: the code works once",
        "user: the passphrase opened a login after ",
        "user: the first bind took ",
        "user: the next bind took ",
        "user: ann has 2 logins, and the realm ",
        "user: a wrong passphrase and a wrong name get the same answer",
        "provider: a wrong name or passphrase",
        "user: a login that is logged out gives no token",
        "user: the session goes on with newer tokens",
        "user: stolen tokens are no good without the key",
        "user: ann is suspended, and her open session ended after ",
        "user: her logins are over, and she gets no other",
        "shutdown: provider: finished, after ",
        "shutdown: authz: finished, after ",
        "shutdown: storage: finished, after ",
    ],
    order: &[
        (LOGIN_FOUNDED, "ready founder run 1"),
        (
            "shutdown: provider: finished",
            "shutdown: storage: finished",
        ),
    ],
    reject: LOGIN_RUNS_ONCE,
    script_step: LONG,
    script: &[
        // Steps on the way, so that none has the whole boot in its time.
        (LOGIN_FOUNDED, ""),
        ("user: the code and a new passphrase", ""),
        ("user: the first bind took ", ""),
        (LOGIN_IS_WELL, "poweroff"),
    ],
    limit_s: LONGER,
    end: End::Off(OPERATOR),
    off_within_s: 60,
    store: Some(Store::Once),
    ..EMPTY
};
/// What `user` says at its end.
const LOGIN_IS_WELL: &str = "user: all of it was as it should be";
/// What no run of the logins shows in which nothing starts again.
const LOGIN_RUNS_ONCE: &[&str] = &[
    " panicked: ",
    " panics: ",
    "ended founder ",
    "ended c-shop ",
    "ended user ",
    "started provider run 2",
    "started pdp run 2",
    "started authz run 2",
    "started keys run 2",
    "started time run 2",
    "started storage run 2",
    "provider: there is nothing to log in with yet",
    "provider: slot ",
    // The log says no more of a wrong try than the pad does.
    "provider: a wrong try",
    "provider: a wrong name or passphrase,",
    "provider: somebody logged in,",
    "pdp: its tree is too old",
    "pdp: denies everything",
    "not started ",
    "storage: the volume has stopped",
    "it didn't answer in time",
    "no answer from ",
    "authz: what is stored isn't what it must be",
    "authz: the tree is damaged",
    "authz: nobody knows whether a commit was stored",
];

/// The same disk in two boots. In the first there are wrong tries until the pad
/// makes everybody wait, and then the machine ends with no shutdown. **In the
/// second the tries still count,** the passphrase that the code opened the way
/// for still holds, and the code is still used up.
const LOGIN_AGAIN: Run = Run {
    name: "login-again",
    args: "root.keys.test-key=0 root.user.part=waits",
    require: &["user: the code and a new passphrase opened a login after "],
    order: &[],
    script: &[
        (LOGIN_FOUNDED, ""),
        ("user: the code and a new passphrase", ""),
    ],
    end: End::Line("user: after 8 wrong tries the pad waits for 20 s"),
    off_within_s: 0,
    linger_ms: 0,
    store: Some(Store::Again(&LOGIN_AGAIN_SECOND)),
    ..LOGIN
};
const LOGIN_AGAIN_SECOND: Run = Run {
    name: "login-again",
    args: "root.keys.test-key=4 root.user.part=again",
    types: LATER_START,
    require: &[
        "storage: mounted the volume of 16384 blocks, generation ",
        "founder: the realm was there, and has epoch ",
        "user: the count outlived the hard stop, and the wait was ",
        "user: the new passphrase outlived it too, and ann hears of all 9 tries",
        "user: and the code is still used up",
        "shutdown: provider: finished, after ",
    ],
    order: &[],
    script: &[
        ("founder: the realm was there", ""),
        ("user: the count outlived the hard stop", ""),
        (LOGIN_IS_WELL, "poweroff"),
    ],
    end: End::Off(OPERATOR),
    off_within_s: 60,
    linger_ms: 500,
    store: None,
    ..LOGIN
};

/// **The provider ends at four points** (`programs/provider/src/dies.rs`), and
/// starts again each time: once the code is used up and before anybody hears
/// it, before a try is counted, after that and before what was typed is
/// checked, and with a login open. No wrong try is lost, the code works once,
/// and no login outlives it. Then the policy decision point ends: whoever is
/// refused meanwhile hears that they may come again, and once it is there again
/// everybody gets a session.
const LOGIN_KILLED: Run = Run {
    name: "login-killed",
    args: "root.keys.test-key=0 root.user.part=killed root.provider.dies=1",
    require: &[
        "provider: a test ends this run at its point 1",
        "provider: a test ends this run at its point 2",
        "provider: a test ends this run at its point 3",
        "user: the code was used up by the first try",
        "user: the wrong try counts whose answer nobody heard",
        "provider: a test ends this run at its point 4",
        "user: no login outlives the provider",
        "user: another decision point answers, and ",
        "user: the login outlived the decision point",
        "ready provider run 5",
        "ready pdp run 2",
        "shutdown: provider: finished, after ",
    ],
    order: &[],
    reject: &[
        "ended founder ",
        "ended c-shop ",
        "ended user ",
        "started provider run 6",
        "started pdp run 3",
        "started authz run 2",
        "started keys run 2",
        "started storage run 2",
        "provider: there is nothing to log in with yet",
        "provider: slot ",
        "pdp: denies everything",
        "not started ",
        "storage: the volume has stopped",
        "authz: the tree is damaged",
    ],
    script: &[
        (LOGIN_FOUNDED, ""),
        ("provider: a test ends this run at its point 2", ""),
        ("provider: a test ends this run at its point 4", ""),
        ("user: the decision point may be killed", "restart pdp"),
        (LOGIN_IS_WELL, "poweroff"),
    ],
    ..LOGIN
};

/// A node that nobody has told the date. People log in, and there are no
/// tokens. **The administrator who logged in confirms a date through the
/// provider,** and there are. A quarter of an hour later a token is over. Then
/// they put the date back: the realm gets another key for its tokens, and one
/// of the wrong date is good for nothing.
const LOGIN_TIME: Run = Run {
    name: "login-time",
    args: "root.keys.test-key=0 root.user.part=undated root.founder.undated=1",
    require: &[
        "user: without a date there is a login, and no token",
        "provider: an administrator confirmed the time",
        "user: the administrator confirmed a date, and there is a token",
        "user: a token is over after its ten minutes",
        "provider: an administrator set the time, and let it go back",
        "provider: the realm has another key for tokens",
        "user: after the step back a token by the new key is good",
        "user: not even at its own date",
        "shutdown: provider: finished, after ",
    ],
    order: &[(
        "provider: an administrator set the time, and let it go back",
        "provider: the realm has another key for tokens",
    )],
    script: &[
        (LOGIN_FOUNDED, ""),
        ("user: without a date there is a login", ""),
        ("user: a token is over after its ten minutes", ""),
        (LOGIN_IS_WELL, "poweroff"),
    ],
    ..LOGIN
};

/// The disk of a first boot with a login, in another machine: it has another
/// serial number, as in [`AUTHZ_LOCKED`]. **Nobody logs in, and the pad says
/// why.**
const LOGIN_OTHER_DISK: Run = Run {
    name: "login-other-disk",
    args: "root.keys.test-key=0 root.user.part=short",
    require: &["user: the code and a new passphrase opened a login after "],
    order: &[],
    script: &[
        (LOGIN_FOUNDED, ""),
        ("user: the code and a new passphrase", ""),
    ],
    end: End::Line(LOGIN_IS_WELL),
    off_within_s: 0,
    linger_ms: 0,
    store: Some(Store::Again(&LOGIN_OTHER_DISK_SECOND)),
    ..LOGIN
};
const LOGIN_OTHER_DISK_SECOND: Run = Run {
    name: "login-other-disk",
    args: "root.keys.test-key=4 root.user.part=restored",
    disk_serial: Some("another-machine"),
    types: LATER_START,
    require: &[
        "storage: mounted the volume of 16384 blocks, generation ",
        MOVED,
        "user: nobody logs in, since the disk is in another machine",
    ],
    order: &[],
    script: &[
        ("founder: the realm was there", ""),
        (LOGIN_IS_WELL, "poweroff"),
    ],
    end: End::Off(OPERATOR),
    off_within_s: 60,
    linger_ms: 500,
    store: None,
    ..LOGIN
};

/// **What a login leaves behind** (`login_memory`): while one is open, after a
/// wrong try, the machine's memory is written down, and once more after the
/// shutdown. No passphrase and no code is in either, and in the second no stored
/// hash and no key for tokens, which are both in the first. None of them can be
/// read on the disk. Both memories are searched as [`KEYS_MEMORY`]'s are, too.
const LOGIN_MEMORY: Run = Run {
    name: "login-memory",
    args: "root.keys.test-key=0 root.user.part=held",
    require: &["shutdown: provider's memory is cleared, after "],
    order: &[],
    script: &[
        (LOGIN_FOUNDED, ""),
        ("user: the code and a new passphrase", ""),
        (LOGIN_IS_OPEN, "qemu:stop"),
        (IS_OPEN, DUMP_OPEN),
        (IS_OPEN, "qemu:cont"),
        (IS_OPEN, "poweroff"),
        ("power: off, reason 1", DUMP_CLEARED),
        ("ever:power: off, reason 1", "qemu:quit"),
    ],
    // With the time to write a GiB down.
    off_within_s: 120,
    qemu: &["-no-shutdown"],
    look: Some(after_a_login),
    ..LOGIN
};
/// What `user` says then, and the same once more, for more than one command.
const LOGIN_IS_OPEN: &str = "user: a login is open, and the memory may be searched";
const IS_OPEN: &str = "ever:user: a login is open, and the memory may be searched";

/// [`LOGIN_MEMORY`]'s look.
fn after_a_login(seen: &str) -> Result<(), String> {
    let dir = out().join("run-login-memory");
    let disk = Disk {
        run: &LOGIN_MEMORY,
        image: dir.join("store.img"),
        dir,
    };
    let left = disk.look(1, seen)?;
    let node = left.inside.as_ref().ok_or("no slot")?;
    login_memory::nowhere(seen, &disk.dir, &left.keys, node, |[up, off]| {
        memory(&disk.dir.join(up), &left, true, true)?;
        memory(&disk.dir.join(off), &left, false, true)
    })
}

/// **A node with three cores has no login, and goes on** (ADR 0073, rule 2):
/// it says that it left out the provider and the decision point, though both are
/// critical, and founds its realm.
const LOGIN_ON_THREE: Run = Run {
    name: "login-3-cores",
    smp: 3,
    require: &[
        "founder: founded a realm in ",
        "not started pdp: it needs 4 cores, and this node has fewer",
        "not started provider: it needs 4 cores, and this node has fewer",
        "not started c-shop: it needs 4 cores, and this node has fewer",
        "not started user: it needs 4 cores, and this node has fewer",
        "shutdown: authz: finished, after ",
        "shutdown: storage: finished, after ",
    ],
    order: &[
        (LOGIN_FOUNDED, "ready founder run 1"),
        ("ready founder run 1", COMPLETE),
    ],
    reject: &[
        " panicked: ",
        " panics: ",
        "ended founder ",
        "started pdp ",
        "started provider ",
        "started c-shop ",
        "started user ",
        "started authz run 2",
        "started keys run 2",
        "started storage run 2",
        "storage: the volume has stopped",
        "authz: the tree is damaged",
    ],
    script: &[(LOGIN_FOUNDED, ""), (COMPLETE, "poweroff")],
    ..LOGIN
};

/// QEMU is killed during the first format. What the disk holds then decides
/// what is typed in this boot: a new passphrase if nothing was made, and the
/// present one if there is a volume. So the place of the cut can't fail it.
const DISK_CUT: Run = Run {
    name: "disk-cut",
    when: When::Nightly,
    require: &["kept: committed its object"],
    store: Some(Store::Cut),
    ..MADE
};

/// A disk of an earlier version: one line, no prompt, and nothing written.
const DISK_OLD: Run = Run {
    name: "disk-old",
    images: Images::StoreStart,
    when: When::Nightly,
    require: &[
        "This disk was written by another version. Start it with that version of ASPIS.",
        "storage: the disk was written by another version",
        "ended storage run 1: exit status 1",
    ],
    reject: NOT_STARTED,
    end: End::Line(STORAGE_STOPS),
    store: Some(Store::Changed(Change::Old)),
    linger_ms: 5_000,
    ..EMPTY
};

/// A volume whose root records are both damaged. It isn't taken for an empty
/// disk.
const DISK_FOREIGN: Run = Run {
    name: "disk-foreign",
    store: Some(Store::Changed(Change::Damaged)),
    ..STORE_FOREIGN
};

/// A disk whose lock is of a later version: the stub says so and halts. It
/// goes back to GRUB at the press of a key.
const DISK_NEWER: Run = Run {
    name: "disk-newer",
    require: &["This version doesn't know the way this disk is locked."],
    order: &[(LOCKED, BACK), (BACK, GRUB_AGAIN)],
    reject: &[ASKS, "root server: "],
    // Another key first, which does nothing.
    script: &[(BACK, "x")],
    end: End::Line(GRUB_AGAIN),
    linger_ms: 500,
    store: Some(Store::Changed(Change::NewerLock)),
    ..DISK_OLD
};

/// Two disks with a store's partition: the stub names both, and halts. Nobody
/// presses a key, so GRUB doesn't get to wipe the text off the screen.
const DISK_TWO: Run = Run {
    name: "disk-two",
    require: &[
        "disk 1 of 194 MiB: empty.",
        "disk 2 of 194 MiB: empty.",
        "More than one partition is for what a node stores.",
        LOCKED,
    ],
    order: &[],
    reject: &[ASKS, "root server: ", GRUB_AGAIN, "GNU GRUB"],
    script: &[],
    end: End::Line(BACK),
    linger_ms: 30_000,
    store: Some(Store::Two),
    ..DISK_NEWER
};

/// A second disk of which nothing can be read: it is named, and the node starts
/// from the other one.
const DISK_DEAD: Run = Run {
    name: "disk-dead",
    when: When::Nightly,
    require: &[
        "Sector 0 of disk 2 of 16 MiB can't be read, after 3 tries. It isn't used.",
        "kept: committed its object",
    ],
    store: Some(Store::BesideDead),
    ..MADE
};

/// A disk that `cargo xtask erase-node` erased is a new one.
const DISK_ERASE: Run = Run {
    name: "disk-erase",
    when: When::Nightly,
    require: &["kept: committed its object"],
    store: Some(Store::Erased),
    ..MADE
};

/// The disk's passphrase is chosen on the machine's own keyboard, as in
/// `cargo xtask run --window`: the virtio keyboard and the tablet are there
/// too, and the firmware still gets each key of the USB one (C86). The disk is
/// then unlocked with the phrase, so every key came, in order.
const STUB_KEYS: Run = Run {
    name: "stub-keys",
    types: &[(phrase::NEW, "type-keys:0"), (phrase::AGAIN, "type-keys:0")],
    keyboards: true,
    store: Some(Store::Once),
    ..MADE
};

/// Both drivers have a session with the server.
const BOTH_THERE: &str = "held, devices: 2";
/// What the root server says of an entry that panicked, whichever it is: a
/// driver, or `test-input`, whose checks are part of what the runs show.
const PANICKED: &[&str] = &[" panicked: "];

/// The keyboard has a new session, and its server knows of no key that is down.
const NONE_HELD: &str = "a session of a keyboard; 0 held";

/// Asks QEMU for the queue of the virtio keyboard that its lights are set by,
/// until the device has used so many buffers, four for each time: one for each
/// light, and one that ends the group.
macro_rules! lights {
    ($used:literal) => {
        concat!(
            "asks:\"used-idx\": ",
            $used,
            ",|x-query-virtio-queue-status {\"path\": \"/machine/peripheral/keyboard/\
             virtio-backend\", \"queue\": 1}"
        )
    };
}

/// What is typed arrives, all of it and in order: letters, a sign with Shift,
/// F1 to F12, the light of Caps Lock, and the tablet's places, buttons and
/// wheel (C86). Then the driver is started again while a key is held, and then
/// the server is: no key is down after that, the key that was held doesn't come
/// back, and the next one arrives.
///
/// xtask says how long the last line took after the last key.
const INPUT_ORDER: Run = Run {
    name: "input-order",
    images: Images::Input,
    keyboards: true,
    reject: PANICKED,
    script: &[
        (BOTH_THERE, ""),
        // Num Lock is on from the start.
        ("ever:boot complete: ", lights!(4)),
        ("qemu says: ", "keys:20 r e a l m"),
        ("up M ", "keys:20 +shift d -shift 4 ret"),
        ("up Enter ", "keys:20 f1 f2 f3 f4 f5"),
        ("up F5 ", "keys:20 f6 f7 f8 f9 f10"),
        ("up F10 ", "keys:20 f11 f12 esc"),
        ("up Escape ", "keys:20 caps_lock"),
        ("up Caps Lock ", lights!(8)),
        ("qemu says: ", "keys:20 caps_lock"),
        ("up Caps Lock ", lights!(12)),
        (
            "qemu says: ",
            "keys:50 place:16384,8192 +button:left place:32767,32767 -button:left button:wheel-up",
        ),
        ("test-input: wheel ", "keys:0 +b"),
        ("down B ", "restart virtio-input-0"),
        ("a session ended; 0 held", ""),
        (NONE_HELD, "keys:20 -b c"),
        ("up C ", "keys:0 +g"),
        ("down G ", "restart test-input"),
        ("ready test-input run 2", ""),
        (BOTH_THERE, "keys:20 -g h"),
        ("up H ", "keys:0 place:0,0"),
        ("at 0, 0", "poweroff"),
    ],
    look: Some(|seen| typed::in_order(seen, INPUT_EVENTS)),
    order: &[
        (
            "shutdown: virtio-input-0's memory is cleared, after ",
            "power: off",
        ),
        (
            "shutdown: virtio-input-1's memory is cleared, after ",
            "power: off",
        ),
    ],
    times: &[(NONE_HELD, 3)],
    end: End::Off(OPERATOR),
    off_within_s: 60,
    ..EMPTY
};

/// What [`INPUT_ORDER`] types and clicks, as the server says it. F12 has no up:
/// it is the attention key, which nobody holds.
const INPUT_EVENTS: &[&str] = &[
    "down R (0x15)",
    "up R (0x15)",
    "down E (0x08)",
    "up E (0x08)",
    "down A (0x04)",
    "up A (0x04)",
    "down L (0x0f)",
    "up L (0x0f)",
    "down M (0x10)",
    "up M (0x10)",
    "down Left Shift (0xe1)",
    "down D (0x07)",
    "up D (0x07)",
    "up Left Shift (0xe1)",
    "down 4 (0x21)",
    "up 4 (0x21)",
    "down Enter (0x28)",
    "up Enter (0x28)",
    "down F1 (0x3a)",
    "up F1 (0x3a)",
    "down F2 (0x3b)",
    "up F2 (0x3b)",
    "down F3 (0x3c)",
    "up F3 (0x3c)",
    "down F4 (0x3d)",
    "up F4 (0x3d)",
    "down F5 (0x3e)",
    "up F5 (0x3e)",
    "down F6 (0x3f)",
    "up F6 (0x3f)",
    "down F7 (0x40)",
    "up F7 (0x40)",
    "down F8 (0x41)",
    "up F8 (0x41)",
    "down F9 (0x42)",
    "up F9 (0x42)",
    "down F10 (0x43)",
    "up F10 (0x43)",
    "down F11 (0x44)",
    "up F11 (0x44)",
    "down F12 (0x45)",
    "down Escape (0x29)",
    "up Escape (0x29)",
    "down Caps Lock (0x39)",
    "up Caps Lock (0x39)",
    "down Caps Lock (0x39)",
    "up Caps Lock (0x39)",
    "at 500, 250",
    "down button 1",
    "at 999, 999",
    "up button 1",
    "wheel 1",
    "down B (0x05)",
    // The driver is gone.
    "up B (0x05)",
    "a session ended; 0 held",
    // Its next run begins a session: something may have been typed meanwhile.
    "keys may be missing",
    "down C (0x06)",
    "up C (0x06)",
    // The server is.
    "down G (0x0a)",
    "down H (0x0b)",
    "up H (0x0b)",
    "at 0, 0",
];

/// The letters A to Z, eight times: 416 events, and the device has room for 32
/// while its driver takes none.
const FLOOD: &str = "keys:0 \
    a b c d e f g h i j k l m n o p q r s t u v w x y z a b c d e f g h i j k l m n o p q r s t u v w x y z \
    a b c d e f g h i j k l m n o p q r s t u v w x y z a b c d e f g h i j k l m n o p q r s t u v w x y z \
    a b c d e f g h i j k l m n o p q r s t u v w x y z a b c d e f g h i j k l m n o p q r s t u v w x y z \
    a b c d e f g h i j k l m n o p q r s t u v w x y z a b c d e f g h i j k l m n o p q r s t u v w x y z";

/// More is typed than the driver can hold, while the server doesn't answer, and
/// then while it refuses each call as too fast (C86). Keys are lost, and the
/// driver says so wherever that is, and afterwards no key is down.
const INPUT_FLOOD: Run = Run {
    name: "input-flood",
    images: Images::Input,
    keyboards: true,
    reject: PANICKED,
    args: "root.test-input.does=slow,too-fast",
    script: &[
        (BOTH_THERE, ""),
        ("ever:boot complete: ", FLOOD),
        ("slow: quiet again", "keys:20 ret"),
        (" 0 not told; 0 held", "restart test-input"),
        ("ready test-input run 2", ""),
        (BOTH_THERE, FLOOD),
        ("too-fast: quiet again", "keys:20 ret"),
        (" 0 not told; 0 held", "poweroff"),
    ],
    look: Some(flooded),
    end: End::Off(OPERATOR),
    off_within_s: 60,
    ..EMPTY
};

/// Whether both floods lost some letters, and not all.
fn flooded(seen: &str) -> Result<(), String> {
    typed::driver_says_little(seen)?;
    for flood in ["slow: ", "too-fast: "] {
        let sum = seen
            .lines()
            .find(|l| l.contains(flood) && l.contains(" letters came; "));
        let sum = sum.ok_or(format!("no sum of {flood}"))?;
        let number = |before: &str, after: &str| {
            let (_, rest) = sum.split_once(before)?;
            rest.split_once(after)?.0.parse::<u32>().ok()
        };
        let letters = number(flood, " letters came");
        let losses = number("came; ", " losses told");
        match (letters, losses) {
            (Some(1..208), Some(1..)) => {}
            _ => return Err(format!("a flood of 208 letters came to \"{sum}\"")),
        }
    }
    Ok(())
}

/// The image of `cargo xtask run --window --show-keys`, without a window: QEMU's
/// monitor types at it, and never the host's keyboard (C86). It shows F1 to F12
/// alone and with modifiers, how a key was repeated, a repeat that is almost too
/// slow, one that is, and a click, in the log and on the screen.
///
/// Which keys a host hands to QEMU's window is another question, and only a
/// person at one can answer it.
const SHOW_KEYS: Run = Run {
    name: "show-keys",
    images: Images::InputShow,
    keyboards: true,
    require: &["test-input: all that is pressed is shown and logged: type no passphrase"],
    reject: &[
        "test-input: the screen is gone",
        " panicked: ",
        "bootfb: no",
    ],
    script: &[
        (BOTH_THERE, ""),
        ("ever:boot complete: ", "keys:20 f1 f2 f3 f4 f5"),
        ("F5 up", "keys:20 f6 f7 f8 f9 f10"),
        ("F10 up", "keys:20 f11 f12 +shift f1 -shift"),
        ("Left Shift up", "keys:20 +ctrl f2 f12 -ctrl"),
        ("Left Control up", "keys:20 +alt f11 +shift f12 -shift -alt"),
        ("Left Option up", "keys:100 +a*20 -a"),
        ("A up, ", "keys:1500 +b*2 -b"),
        ("slow: a repeat of B ", "keys:2800 +c*2 -c"),
        (
            "C never went up",
            "keys:50 place:1,1 +button:left -button:left",
        ),
    ],
    look: Some(|seen| typed::shown(seen, SHOWN)),
    picture: Some(|p| typed::on_the_screen(p, &SHOWN[SHOWN.len() - 12..])),
    end: End::Line("up button 1"),
    ..EMPTY
};

/// What [`SHOW_KEYS`] types and clicks, as it is shown. `#` is a number.
const SHOWN: &[&str] = &[
    "F1 (0x3a)",
    "F1 up",
    "F2 (0x3b)",
    "F2 up",
    "F3 (0x3c)",
    "F3 up",
    "F4 (0x3d)",
    "F4 up",
    "F5 (0x3e)",
    "F5 up",
    "F6 (0x3f)",
    "F6 up",
    "F7 (0x40)",
    "F7 up",
    "F8 (0x41)",
    "F8 up",
    "F9 (0x42)",
    "F9 up",
    "F10 (0x43)",
    "F10 up",
    "F11 (0x44)",
    "F11 up",
    "F12 (0x45)",
    "F12 up",
    "Left Shift (0xe1)",
    "F1 with Shift (0x3a)",
    "F1 up",
    "Left Shift up",
    "Left Control (0xe0)",
    "F2 with Control (0x3b)",
    "F2 up",
    "F12 with Control (0x45)",
    "F12 up",
    "Left Control up",
    "Left Option (0xe2)",
    "F11 with Option (0x44)",
    "F11 up",
    "Left Shift with Option (0xe1)",
    "F12 with Shift and Option (0x45)",
    "F12 up",
    "Left Shift up",
    "Left Option up",
    "A (0x04)",
    "A up, 19 repeats: after # ms, then # to # ms, # on average",
    "B (0x05)",
    "B up, 1 repeat: after # ms",
    "slow: a repeat of B took # ms, and from 2000 ms on it is a new press",
    "C (0x06)",
    "C never went up",
    "C (0x06)",
    "C up",
    "down button 1",
    "up button 1",
];

/// A machine without a keyboard starts as before, and no driver of one does
/// (C86).
const INPUT_NONE: Run = Run {
    name: "input-none",
    images: Images::Input,
    when: When::Nightly,
    require: &["ready test-input run 1"],
    reject: &["started virtio-input-", "virtio-input: ", " panicked: "],
    end: End::Line(COMPLETE),
    linger_ms: 3_000,
    ..EMPTY
};

/// Nothing of what was typed is in the machine's memory once it has arrived,
/// and nothing once the driver that had it was ended (C86;
/// [`typed::not_in_memory`]). A key is held when the memory is written down, and
/// the driver has made no other call since, so its press is the last event that
/// went through each buffer.
const INPUT_MEMORY: Run = Run {
    name: "input-memory",
    images: Images::Input,
    when: When::Nightly,
    keyboards: true,
    reject: PANICKED,
    args: "root.test-input.does=quiet",
    script: &[
        ("ready test-input run 1", ""),
        ("virtio-input: the input server has the device", ""),
        ("virtio-input: the input server has the device", ""),
        ("ever:boot complete: ", "qemu:stop"),
        (IS_UP, DUMP_BEFORE),
        (IS_UP, "qemu:cont"),
        (IS_UP, "keys:20 a s p e n 4"),
        ("6 keys so far; 0 held", "keys:0 +kp_multiply"),
        ("7 keys so far; 1 held", "qemu:stop"),
        (IS_UP, DUMP_HELD),
        (IS_UP, "qemu:cont"),
        (IS_UP, "restart virtio-input-0"),
        ("virtio-input: the input server has the device", "qemu:stop"),
        (IS_UP, DUMP_ENDED),
        (IS_UP, "qemu:cont"),
        (IS_UP, "poweroff"),
    ],
    look: Some(|seen| {
        typed::driver_says_little(seen)?;
        let of = |name| out().join("run-input-memory").join(name);
        typed::not_in_memory(&of("before.mem"), &[of("held.mem"), of("ended.mem")])
    }),
    end: End::Off(OPERATOR),
    // With the time to write a GiB down.
    off_within_s: 120,
    ..EMPTY
};
/// Writes the machine's memory down, as [`DUMP_UP`] does.
const DUMP_BEFORE: &str =
    r#"qemu:pmemsave {"val": 1073741824, "size": 1073741824, "filename": "before.mem"}"#;
const DUMP_HELD: &str =
    r#"qemu:pmemsave {"val": 1073741824, "size": 1073741824, "filename": "held.mem"}"#;
const DUMP_ENDED: &str =
    r#"qemu:pmemsave {"val": 1073741824, "size": 1073741824, "filename": "ended.mem"}"#;
const DUMP_CLOSED: &str =
    r#"qemu:pmemsave {"val": 1073741824, "size": 1073741824, "filename": "closed.mem"}"#;

/// The root server's line at the end of a boot with no entries.
const BOOTED: &str = "boot complete: 0 entries";

/// The same of a production boot: the entropy service (C21), the memory server
/// (C83), the device manager (C20b), the display driver (C24), the name service
/// (C23), the time service (C34a), the IP server (C75), the program that asks
/// time servers (C34c), which is ready before it has asked anybody, and the
/// network server (C29), which a node with one core leaves out. With a store
/// there is the storage server (C22) too. An entry counts only if it is ready in
/// time.
fn production_booted(cores: u32, stores: bool) -> String {
    let entries = 8 + u32::from(cores > 1) + u32::from(stores);
    format!("boot complete: {entries} entries")
}

/// The runs, in order.
const RUNS: &[Run] = &[
    // Arguments of the root server's: a scale, and two that it warns of.
    Run {
        name: "empty-a72-v2",
        args: "root.deadline-scale=3 root.nobody.level=1",
        require: &["unknown argument root.nobody.level"],
        ..EMPTY
    },
    Run {
        name: "empty-max-v3",
        config: "max-v3",
        args: "root.deadline-scale=0",
        require: &["root.deadline-scale isn't a whole number from 1"],
        ..EMPTY
    },
    // One core shows a wakeup that is lost, or a thread that starves, best.
    Run {
        name: "empty-1-core",
        smp: 1,
        ..EMPTY
    },
    Run {
        name: "empty-8-cores",
        config: "max-v3",
        smp: 8,
        when: When::Nightly,
        ..EMPTY
    },
    Run {
        name: "wrong-digest",
        images: Images::WrongDigest,
        require: &["panic: the boot manifest's digest doesn't match"],
        end: End::Panic,
        ..EMPTY
    },
    Run {
        name: "broken-manifest",
        images: Images::Broken,
        require: &[
            "panic: the boot manifest: the entry broken names an executable that the image \
             doesn't have",
        ],
        end: End::Panic,
        ..EMPTY
    },
    Run {
        name: "main-a72-v2",
        ..MAIN
    },
    Run {
        name: "main-max-v3",
        config: "max-v3",
        ..MAIN
    },
    Run {
        name: "main-1-core",
        smp: 1,
        ..MAIN
    },
    Run {
        name: "main-8-cores",
        config: "max-v3",
        smp: 8,
        when: When::Nightly,
        ..MAIN
    },
    // The other two of 1 and 8 cores on both configurations.
    Run {
        name: "main-1-core-max-v3",
        config: "max-v3",
        smp: 1,
        when: When::Nightly,
        ..MAIN
    },
    Run {
        name: "main-8-cores-a72-v2",
        smp: 8,
        when: When::Nightly,
        ..MAIN
    },
    MONITOR,
    RESTARTS,
    handed::JOB_HANDED,
    SUPERVISE,
    Run {
        name: "job-handed-1-core",
        smp: 1,
        when: When::Nightly,
        ..handed::JOB_HANDED
    },
    Run {
        name: "supervise-1-core",
        config: "max-v3",
        smp: 1,
        ..SUPERVISE
    },
    Run {
        name: "supervise-8-cores",
        config: "max-v3",
        smp: 8,
        when: When::Nightly,
        ..SUPERVISE
    },
    Run {
        name: "failures",
        ..FAILURES
    },
    Run {
        name: "devices-a72-v2",
        ..DEVICES
    },
    Run {
        name: "devices-max-v3",
        config: "max-v3",
        ..DEVICES
    },
    Run {
        name: "devices-1-core",
        smp: 1,
        when: When::Nightly,
        ..DEVICES
    },
    Run {
        name: "devices-pci-a72-v2",
        ..DEVICES_PCI
    },
    Run {
        name: "devices-pci-max-v3",
        config: "max-v3",
        ..DEVICES_PCI
    },
    Run {
        name: "devices-pci-1-core",
        smp: 1,
        when: When::Nightly,
        ..DEVICES_PCI
    },
    faults("faults-a72-v2", "a72-v2", 4, When::Change, 1),
    faults("faults-max-v3", "max-v3", 4, When::Change, 2),
    faults("faults-1-core-a72-v2", "a72-v2", 1, When::Nightly, 3),
    faults("faults-1-core-max-v3", "max-v3", 1, When::Nightly, 4),
    faults("faults-8-cores-a72-v2", "a72-v2", 8, When::Nightly, 5),
    faults("faults-8-cores-max-v3", "max-v3", 8, When::Nightly, 6),
    Run {
        name: "memory-a72-v2",
        ..MEMORY
    },
    Run {
        name: "memory-max-v3",
        config: "max-v3",
        // The four others take long enough on every change.
        when: When::Nightly,
        ..MEMORY
    },
    Run {
        name: "memory-1-core",
        smp: 1,
        ..MEMORY
    },
    Run {
        name: "memory-8-cores",
        smp: 8,
        when: When::Nightly,
        ..MEMORY
    },
    Run {
        name: "attack-a72-v2",
        ..ATTACK
    },
    Run {
        name: "attack-1-core",
        smp: 1,
        ..ATTACK_ENDED
    },
    Run {
        name: "attack-8-cores",
        smp: 8,
        when: When::Nightly,
        ..ATTACK
    },
    // A critical entry that is never ready holds the boot, for good. The
    // entry before it was refused memory some hundred times, and the root
    // server's log has room for the rest.
    Run {
        name: "hold",
        images: Images::Hold,
        require: &[
            "asker run 1: no more pages: AtLimit",
            "asker run 1 says much: ",
            "asker: was refused 300 times",
            "ready asker run 1",
            "started never run 1",
        ],
        reject: &["started last run", "boot complete"],
        end: End::Line("late never run 1: not ready in time, holding the boot"),
        linger_ms: 5_000,
        ..EMPTY
    },
    // The kernel's take-down alone, with no root server (C72; ADR 0081,
    // rules 1 and 2; `kernel/src/power.rs`).
    Run {
        name: "kernel-off",
        args: "test.power=off",
        reject: &[COMPLETE],
        limit_s: KERNEL_LIMIT,
        end: End::Off(TEST_POWER),
        ..EMPTY
    },
    Run {
        name: "kernel-reset",
        config: "max-v3",
        args: "test.power=reset",
        reject: &[COMPLETE],
        limit_s: KERNEL_LIMIT,
        end: End::Reset(TEST_POWER),
        ..EMPTY
    },
    Run {
        name: "kernel-returns",
        smp: 1,
        args: "test.power=returns",
        reject: &[COMPLETE],
        limit_s: KERNEL_LIMIT,
        require: &["power: off, reason 3186"],
        end: End::Halted,
        ..EMPTY
    },
    // A machine that really resets, and boots again.
    Run {
        name: "power-rebooted",
        when: When::Nightly,
        order: &[("asking for a reboot", "shutdown: reset, reason 1 ")],
        // A shutdown that somebody asks for is no failed boot.
        reject: &["last boot: "],
        script: &[(COMPLETE, "reboot")],
        end: End::Rebooted(OPERATOR),
        off_within_s: 90,
        ..EMPTY
    },
    // Restarts by the node itself, and their limit.
    BOOT_LOOP,
    HUNG,
    Run {
        name: "hung-1-core",
        smp: 1,
        when: When::Nightly,
        ..HUNG
    },
    Run {
        name: "hung-8-cores",
        config: "max-v3",
        smp: 8,
        when: When::Nightly,
        ..HUNG
    },
    HUNG_KERNEL,
    Run {
        name: "hung-kernel-1-core",
        smp: 1,
        when: When::Nightly,
        ..HUNG_KERNEL
    },
    PANIC_RESET,
    HUNG_SHUTDOWN,
    WATCHDOG_LOOP,
    // Shutdowns that take longer than the watchdog waits.
    SHUTDOWN_LONG,
    SHUTDOWN_LONG_HANGS,
    SHUTDOWN_LONGER,
    // Production's servers under load.
    SERVERS,
    Run {
        name: "servers-1-core",
        smp: 1,
        ..SERVERS
    },
    Run {
        name: "servers-8-cores",
        config: "max-v3",
        smp: 8,
        ..SERVERS
    },
    QUIET,
    // A node with one core leaves the network server out, and says so.
    Run {
        name: "quiet-1-core",
        config: "max-v3",
        smp: 1,
        require: &[
            "not started network-server: it needs 2 cores, and this node has fewer",
            "the watchdog is armed for 60000 ms, by watchdog run 1",
            "names run 1 answered after ",
            "ip-server run 1 answered after ",
        ],
        when: When::Nightly,
        ..QUIET
    },
    MEMORY_ENDS,
    MEMORY_STOPPED,
    REGION,
    Run {
        name: "region-3g",
        config: "max-v3",
        memory: "3G",
        when: When::Nightly,
        ..REGION
    },
    Run {
        name: "region-1-core",
        config: "max-v3",
        smp: 1,
        when: When::Nightly,
        ..REGION
    },
    Run {
        name: "region-8-cores",
        smp: 8,
        when: When::Nightly,
        ..REGION
    },
    // A reset that nobody announced, as a watchdog's is. The count of the
    // boots that didn't settle is all that the next one finds.
    Run {
        name: "region-reset",
        when: When::Nightly,
        order: &[(COMPLETE, SILENT)],
        script: &[(COMPLETE, "qemu:system_reset")],
        end: End::Line(SILENT),
        ..EMPTY
    },
    POWER_OFF,
    POWER_RESET,
    POWER_HANG,
    POWER_NOW,
    POWER_FIRST,
    POWER_PRESS,
    POWER_FLOOD,
    POWER_PRESS_RESET,
    POWER_RESTART,
    // In the middle of the boot. The entries that never started aren't
    // asked, whatever the boot thread was doing.
    Run {
        name: "power-early",
        when: When::Nightly,
        require: &[
            "shutdown: files: finished, after ",
            "shutdown: disk: finished, after ",
            "shutdown: vault: not running, after ",
            "; 10 stopped",
        ],
        reject: &[COMPLETE],
        script: &[("ready files run 1", "poweroff")],
        end: End::Off(OPERATOR),
        off_within_s: 20,
        images: Images::Power,
        ..EMPTY
    },
    Run {
        name: "power-off-8",
        config: "max-v3",
        smp: 8,
        when: When::Nightly,
        off_within_s: 30,
        ..POWER_OFF
    },
    Run {
        name: "power-hang-8",
        config: "max-v3",
        smp: 8,
        when: When::Nightly,
        ..POWER_HANG
    },
    // The report counts the cores that the take-down had stopped.
    Run {
        name: "kernel-panics",
        args: "test.power=panics",
        require: &[
            "test.power: a panic after the others stopped",
            "stopped 3 of 3 other cores",
        ],
        end: End::Panic,
        ..EMPTY
    },
    // The entropy service, with its gate and a restore (C21). One core shows
    // a guardian or a worker that starves.
    Run {
        name: "entropy-a72-v2",
        ..ENTROPY_PLAYED
    },
    Run {
        name: "entropy-max-v3",
        ..ENTROPY_REGISTER
    },
    Run {
        name: "entropy-1-core",
        smp: 1,
        when: When::Nightly,
        ..ENTROPY_PLAYED
    },
    Run {
        name: "entropy-8-cores",
        smp: 8,
        when: When::Nightly,
        ..ENTROPY_PLAYED
    },
    Run {
        name: "entropy-1-core-max-v3",
        smp: 1,
        when: When::Nightly,
        ..ENTROPY_REGISTER
    },
    Run {
        name: "entropy-8-cores-max-v3",
        smp: 8,
        when: When::Nightly,
        ..ENTROPY_REGISTER
    },
    // The same octets on both platforms, on any number of cores.
    Run {
        name: "entropy-seed-a72-v2",
        ..ENTROPY_SEED
    },
    Run {
        name: "entropy-seed-max-v3",
        config: "max-v3",
        ..ENTROPY_SEED
    },
    Run {
        name: "entropy-seed-1-core",
        smp: 1,
        when: When::Nightly,
        ..ENTROPY_SEED
    },
    Run {
        name: "entropy-seed-8-cores",
        config: "max-v3",
        smp: 8,
        when: When::Nightly,
        ..ENTROPY_SEED
    },
    // A seed that is too short ends the service, which doesn't go on with
    // randomness of another kind than the run asked for.
    Run {
        name: "entropy-bad-seed",
        args: "root.entropy.seed=0001",
        when: When::Nightly,
        require: &[
            "root.entropy.seed isn't 32 to 64 octets in hexadecimal",
            // Its message might be a secret, so nobody says it.
            "entropy panicked: programs/entropy-service/src/seed.rs:",
            ", and it holds secrets, so its message isn't said",
        ],
        reject: &["entropy: ready", "started sources", "a bad seed"],
        end: End::Line("boot stopped: entropy is critical"),
        ..ENTROPY
    },
    // The service with the driver that is its source, and a pause that only
    // the driver can end.
    Run {
        name: "entropy-bus-a72-v2",
        ..ENTROPY_BUS
    },
    Run {
        name: "entropy-bus-1-core",
        smp: 1,
        when: When::Nightly,
        ..ENTROPY_BUS
    },
    Run {
        name: "entropy-bus-8-cores",
        smp: 8,
        when: When::Nightly,
        ..ENTROPY_BUS
    },
    DISPLAY_NONE,
    // The display driver, whose clients draw, take their memory back while it
    // copies, and hand the screen to a panic.
    // The report comes later than the driver's last band could, so the picture
    // alone doesn't say that the driver's core was stopped.
    Run {
        name: "display-panic",
        require: &[
            "draw: passed",
            "revoke: passed",
            "end: panics while the driver copies",
            "KERNEL PANIC: forced by the test trap",
            "stopped 3 of 3 other cores",
            "panic: on the screen",
        ],
        ..DISPLAY_PANIC
    },
    Run {
        name: "display-panic-8-cores",
        config: "max-v3",
        smp: 8,
        when: When::Nightly,
        ..DISPLAY_PANIC
    },
    DISPLAY_HOLD,
    Run {
        name: "display-pass-1-core",
        smp: 1,
        ..DISPLAY_PASS
    },
    Run {
        name: "display-pass-8-cores",
        config: "max-v3",
        smp: 8,
        ..DISPLAY_PASS
    },
    DISPLAY_RETIRE,
    DISPLAY_BUSY,
    DISPLAY_TREE,
    DISPLAY_SPEED,
    GPU_DRAW,
    GPU_NONE,
    GPU_REVOKE,
    GPU_RESTART,
    GPU_NO_IOMMU,
    GPU_SCREEN,
    GPU_SCREEN_8_CORES,
    GPU_SCREEN_RESTARTS,
    GPU_SCREEN_RESTARTS_LARGE,
    GPU_SCREEN_LARGE,
    GPU_SCREEN_FULL,
    GPU_POINTER,
    GPU_PANIC,
    GPU_SHUTDOWN,
    GPU_TIMES,
    GPU_TIMES_LARGE,
    GPU_ECHO,
    GPU_ECHO_LARGE,
    SCREEN,
    SCREEN_NOBODY,
    SCREEN_LARGE,
    SCREEN_TYPING,
    SCREEN_TRICK,
    SCREEN_POINTER,
    SCREEN_SECRET,
    SCREEN_GONE,
    SCREEN_INPUT_RESTART,
    SCREEN_ECHO,
    FULL_SCREEN,
    FULL_SCREEN_ECHO,
    SCREEN_ONE_CORE,
    SCREEN_FONTS,
    SCREEN_FONTS_CHECK,
    SCREEN_RESTARTS,
    SCREEN_PANIC,
    SCREEN_FLOOD,
    SCREEN_KEYS,
    SCREEN_DARK,
    SCREEN_STILL,
    SCREEN_FULL,
    SCREEN_TIMES,
    SCREEN_8_CORES,
    SHELL,
    DM,
    DM_LOOK,
    DM_DRAG,
    DM_LARGE,
    DM_SHELL_ENDS,
    DM_HANG,
    DM_RESTART,
    DM_HOSTILE,
    DM_TIMES,
    DM_TIMES_GPU,
    DM_DRAG_TIMES,
    DM_DRAG_TIMES_GPU,
    DM_TIMES_SMALL,
    SHELL_1_CORE,
    SHELL_8_CORES,
    SHELL_NODE,
    SCREEN_RESTARTS_8_CORES,
    // The IP server on QEMU's user network, on a node with no card, and on a
    // link with two routers and a neighbor.
    Run {
        name: "net-user-a72-v2",
        ..NET_USER
    },
    Run {
        name: "net-user-max-v3",
        config: "max-v3",
        ..NET_USER
    },
    // The IP server asks for a core that isn't there, and takes one that is.
    Run {
        name: "net-user-1-core",
        smp: 1,
        when: When::Nightly,
        ..NET_USER
    },
    // A call each way between this node and one on the host.
    Run {
        name: "rpc-call",
        ..RPC_CALL
    },
    Run {
        name: "rpc-call-max-v3",
        config: "max-v3",
        when: When::Nightly,
        ..RPC_CALL
    },
    Run {
        name: "rpc-call-1-core",
        smp: 1,
        when: When::Nightly,
        ..RPC_CALL
    },
    Run {
        name: "rpc-call-8-cores",
        config: "max-v3",
        smp: 8,
        when: When::Nightly,
        ..RPC_CALL
    },
    Run {
        name: "time",
        ..TIME
    },
    TIME_1_CORE,
    CLOCK,
    CLOCK_BACK,
    TIME_KEPT,
    Run {
        name: "net-none",
        ..NET_NONE
    },
    Run {
        name: "net-plain",
        ..NET_PLAIN
    },
    NTS_FIRST,
    Run {
        name: "nts-first-1-core",
        smp: 1,
        when: When::Nightly,
        ..NTS_FIRST
    },
    Run {
        name: "nts-first-8-cores",
        config: "max-v3",
        smp: 8,
        when: When::Nightly,
        ..NTS_FIRST
    },
    NTS_REFUSED,
    Run {
        name: "nts-refused-1-core",
        smp: 1,
        when: When::Nightly,
        ..NTS_REFUSED
    },
    Run {
        name: "nts-refused-8-cores",
        config: "max-v3",
        smp: 8,
        when: When::Nightly,
        ..NTS_REFUSED
    },
    NTS_LATE,
    Run {
        name: "nts-late-1-core",
        smp: 1,
        when: When::Nightly,
        ..NTS_LATE
    },
    Run {
        name: "nts-late-8-cores",
        config: "max-v3",
        smp: 8,
        when: When::Nightly,
        ..NTS_LATE
    },
    NTS_AGAIN,
    Run {
        name: "nts-again-1-core",
        smp: 1,
        when: When::Nightly,
        store: Some(Store::Again(&Run {
            name: "nts-again-1-core",
            ..NTS_AGAIN_LATER
        })),
        ..NTS_AGAIN
    },
    Run {
        name: "nts-again-8-cores",
        config: "max-v3",
        smp: 8,
        when: When::Nightly,
        store: Some(Store::Again(&Run {
            name: "nts-again-8-cores",
            ..NTS_AGAIN_LATER
        })),
        ..NTS_AGAIN
    },
    NTS_RESTARTS,
    Run {
        name: "nts-restarts-1-core",
        smp: 1,
        when: When::Nightly,
        ..NTS_RESTARTS
    },
    Run {
        name: "nts-restarts-8-cores",
        config: "max-v3",
        smp: 8,
        when: When::Nightly,
        ..NTS_RESTARTS
    },
    NTS_NONE,
    Run {
        name: "nts-none-1-core",
        smp: 1,
        when: When::Nightly,
        ..NTS_NONE
    },
    Run {
        name: "nts-none-8-cores",
        config: "max-v3",
        smp: 8,
        when: When::Nightly,
        ..NTS_NONE
    },
    // The same link, where somebody lies, or gives addresses.
    NET_PEER,
    Run {
        name: "net-peer-1-core",
        smp: 1,
        when: When::Nightly,
        ..NET_PEER
    },
    Run {
        name: "net-peer-8-cores",
        config: "max-v3",
        smp: 8,
        when: When::Nightly,
        ..NET_PEER
    },
    NET_PEER_ROUTERS,
    NET_DHCP,
    Run {
        name: "net-dhcp-1-core",
        smp: 1,
        when: When::Nightly,
        ..NET_DHCP
    },
    Run {
        name: "net-dhcp-8-cores",
        config: "max-v3",
        smp: 8,
        when: When::Nightly,
        ..NET_DHCP
    },
    NET_DHCP_LIES,
    NET_FLOOD,
    NET_FLOOD_THIRD,
    NET_RESTART,
    Run {
        name: "net-restart-1-core",
        smp: 1,
        ..NET_RESTART
    },
    Run {
        name: "net-restart-8-cores",
        config: "max-v3",
        smp: 8,
        ..NET_RESTART
    },
    NET_RESTART_LOAD,
    NET_LOAD,
    PICTURES,
    Run {
        name: "pictures-8-cores",
        smp: 8,
        ..PICTURES
    },
    // Six threads of xtask's use the host's caches meanwhile.
    Run {
        name: "pictures-busy",
        pictures: Some(Pictures {
            count: 1_500,
            load: 6,
        }),
        ..PICTURES
    },
    // The same panic as in a production image, which halts.
    Run {
        name: "kernel-panic-halts",
        args: "test.power=panics test.on-panic=halt",
        when: When::Nightly,
        require: &[
            "test.power: a panic after the others stopped",
            "stopped 3 of 3 other cores",
        ],
        reject: &[COMPLETE],
        limit_s: KERNEL_LIMIT,
        linger_ms: 3_000,
        end: End::PanicHalted,
        ..EMPTY
    },
    STORE_START,
    STORED,
    STORE_POWER,
    STORE_POWER_BOOTS,
    // On one core the server and its clients share one, whose time is mostly
    // given out. On eight, more of them really run at once.
    stored("store-1-core", "a72-v2", 1),
    stored("store-max-v3", "max-v3", 4),
    stored("store-8-cores", "a72-v2", 8),
    STORE_MEMORY,
    STORE_PRESSURE,
    Run {
        name: "store-pressure-1-core",
        smp: 1,
        // And it measures how long a large object takes.
        args: "root.squeeze.measure=2500",
        ..STORE_PRESSURE
    },
    STORE_FOREIGN,
    Run {
        name: "names-a72-v2",
        ..NAMES
    },
    // With one core and 1% of it, and with the loop that ships, as the
    // production image of a machine with one core has it.
    Run {
        name: "names-1-core",
        images: Images::NamesSlow,
        smp: 1,
        args: "",
        ..NAMES
    },
    NAMES_KEPT,
    Run {
        name: "names-max-v3",
        config: "max-v3",
        when: When::Nightly,
        ..NAMES
    },
    Run {
        name: "names-8-cores",
        smp: 8,
        args: "",
        when: When::Nightly,
        ..NAMES
    },
    NAMES_KEPT_1,
    Run {
        name: "names-kept-8-cores",
        smp: 8,
        when: When::Nightly,
        script_step: LONGER - 10,
        limit_s: LONGER,
        ..NAMES_KEPT
    },
    NAMES_POWER,
    NAMES_FULL,
    NAMES_LATE,
    Run {
        name: "names-power-1-core",
        images: Images::NamesKeptSlow,
        smp: 1,
        limit_s: LONGER,
        store: Some(Store::NamesPower {
            next: &NAMES_POWERED_1,
            torn: false,
        }),
        ..NAMES_POWER
    },
    Run {
        name: "names-power-8-cores",
        smp: 8,
        store: Some(Store::NamesPower {
            next: &NAMES_POWERED,
            torn: false,
        }),
        ..NAMES_POWER
    },
    DISK_FIRST,
    Run {
        name: "disk-first-1-core",
        smp: 1,
        when: When::Nightly,
        ..DISK_FIRST
    },
    Run {
        name: "disk-first-8-cores",
        smp: 8,
        when: When::Nightly,
        ..DISK_FIRST
    },
    DISK_RESTART,
    DISK_CUT,
    DISK_OLD,
    DISK_FOREIGN,
    DISK_NEWER,
    DISK_TWO,
    DISK_DEAD,
    DISK_ERASE,
    STUB_KEYS,
    INPUT_ORDER,
    INPUT_FLOOD,
    INPUT_NONE,
    INPUT_MEMORY,
    SHOW_KEYS,
    Run {
        name: "input-order-gic-v3",
        config: "max-v3",
        when: When::Nightly,
        ..INPUT_ORDER
    },
    Run {
        name: "input-order-1-core",
        smp: 1,
        when: When::Nightly,
        ..INPUT_ORDER
    },
    Run {
        name: "input-order-8-cores",
        smp: 8,
        when: When::Nightly,
        ..INPUT_ORDER
    },
    KEYS_FIRST,
    keys("keys-first-1-core", 1, KEYS_FIRST),
    keys("keys-first-8-cores", 8, KEYS_FIRST),
    KEYS_RESTART,
    keys("keys-restart-1-core", 1, KEYS_RESTART),
    keys("keys-restart-8-cores", 8, KEYS_RESTART),
    KEYS_PURPOSES,
    keys("keys-purposes-1-core", 1, KEYS_PURPOSES),
    keys("keys-purposes-8-cores", 8, KEYS_PURPOSES),
    KEYS_MEMORY,
    KEYS_REFUSED,
    KEYS_WAIT,
    keys("keys-wait-1-core", 1, KEYS_WAIT),
    keys("keys-wait-8-cores", 8, KEYS_WAIT),
    KEYS_ROOT,
    keys("keys-root-1-core", 1, KEYS_ROOT),
    keys("keys-root-8-cores", 8, KEYS_ROOT),
    KEYS_ROOT_MEMORY,
    AUTHZ,
    keys("authz-1-core", 1, AUTHZ),
    keys("authz-8-cores", 8, AUTHZ),
    AUTHZ_AGAIN,
    ceremony::FOUND,
    keys("ceremony-found-1-core", 1, ceremony::FOUND),
    keys("ceremony-found-8-cores", 8, ceremony::FOUND),
    ceremony::AGAIN,
    ceremony::STOPS,
    ceremony::POWER,
    ceremony::MEMORY,
    login_rows::LOGIN_WINDOW,
    login_rows::LOGIN_WINDOW_GUEST,
    login_rows::LOGIN_WINDOW_WRONG,
    login_rows::LOGIN_WINDOW_UNDATED,
    login_rows::LOGIN_WINDOW_RESTORED,
    login_rows::LOGIN_WINDOW_KILLED,
    login_rows::LOGIN_WINDOW_HOSTILE,
    login_rows::LOGIN_WINDOW_DRAG,
    login_rows::LOGIN_WINDOW_MEMORY,
    login_rows::LOGIN_WINDOW_IDLE,
    login_rows::LOGIN_WINDOW_LARGE,
    login_rows::LOGIN_WINDOW_FONTS,
    login_rows::LOGIN_WINDOW_LOADS,
    programs_rows::LOGOUT_ENDS_ALL,
    programs_rows::PROGRAMS_RESTART,
    login_rows::LOGIN_WINDOW_TIMES,
    login_rows::LOGIN_WINDOW_PAD_TIMES,
    login_rows::LOGIN_WINDOW_COMMAND,
    login_rows::LOGIN_WINDOW_LONG,
    keys("authz-again-1-core", 1, AUTHZ_AGAIN),
    keys("authz-again-8-cores", 8, AUTHZ_AGAIN),
    AUTHZ_LOCKED,
    AUTHZ_POWER,
    AUTHZ_FULL,
    CHAIN,
    CHAIN_AGAIN,
    CHAIN_ON_ONE,
    keys("chain-8-cores", 8, CHAIN),
    LOGIN,
    keys("login-8-cores", 8, LOGIN),
    LOGIN_AGAIN,
    LOGIN_KILLED,
    LOGIN_TIME,
    LOGIN_OTHER_DISK,
    LOGIN_ON_THREE,
    LOGIN_MEMORY,
    PDP_SERVES,
    Run {
        name: "pdp-serves-1-core",
        smp: 1,
        when: When::Nightly,
        ..PDP_SERVES
    },
    Run {
        name: "pdp-serves-8-cores",
        smp: 8,
        when: When::Nightly,
        ..PDP_SERVES
    },
    PDP_RESTORE,
    Run {
        name: "pdp-restore-1-core",
        smp: 1,
        when: When::Nightly,
        ..PDP_RESTORE
    },
    Run {
        name: "pdp-restore-8-cores",
        smp: 8,
        when: When::Nightly,
        ..PDP_RESTORE
    },
    PDP_ENDS,
    PDP_LIMITS,
    PDP_TIMES,
    PDP_SIZES,
    Run {
        name: "pdp-sizes-1-core",
        smp: 1,
        when: When::Nightly,
        ..PDP_SIZES
    },
    Run {
        name: "pdp-sizes-8-cores",
        smp: 8,
        when: When::Nightly,
        ..PDP_SIZES
    },
    PDP_PRODUCTION,
    ENFORCE,
    Run {
        name: "enforce-1-core",
        smp: 1,
        when: When::Nightly,
        ..ENFORCE
    },
    Run {
        name: "enforce-8-cores",
        smp: 8,
        when: When::Nightly,
        ..ENFORCE
    },
    NODE,
    Run {
        name: "node-2-cores",
        smp: 2,
        when: When::Nightly,
        ..NODE
    },
    Run {
        name: "node-8-cores",
        smp: 8,
        when: When::Nightly,
        ..NODE
    },
    NAMES_PEOPLE,
    Run {
        name: "names-people-2-cores",
        smp: 2,
        when: When::Nightly,
        ..NAMES_PEOPLE
    },
    Run {
        name: "names-people-8-cores",
        smp: 8,
        when: When::Nightly,
        ..NAMES_PEOPLE
    },
    NAMES_PEOPLE_SLOW,
    KEY,
    FULL,
    Run {
        name: "full-1-core",
        smp: 1,
        ..FULL
    },
    Run {
        name: "full-8-cores",
        smp: 8,
        ..FULL
    },
    KEY_TWICE,
    KEY_WAITS,
    // The entropy service with eight clients at once. All three are the
    // night's.
    Run {
        name: "entropy-load",
        ..ENTROPY_LOAD
    },
    Run {
        name: "entropy-load-1-core",
        smp: 1,
        ..ENTROPY_LOAD
    },
    Run {
        name: "entropy-load-8-cores",
        config: "max-v3",
        smp: 8,
        ..ENTROPY_LOAD
    },
];

/// The entropy service and its clients: `sources`, which is ready once it has
/// seen all that it is there for, and two that draw.
const ENTROPY: Run = Run {
    images: Images::Entropy,
    reject: &[
        " panicked: ",
        "ended entropy ",
        "ended sources ",
        "ended draws",
        "late ",
    ],
    end: End::Line("boot complete: 4 entries"),
    ..EMPTY
};

/// Without RNDRRS, and so without any source: nobody gets anything until
/// `sources` plays a device.
const ENTROPY_PLAYED: Run = Run {
    require: &[
        "sources: the gate stayed closed for 3000 ms",
        "sources: two alarms, and no credit",
        "sources: 100 short submissions, and one cut and repeated: no alarm",
        "sources: the gate opened at the submission that it should",
        "sources: a restore: no output, and the generation changed at once",
        "sources: the output is back after the restore",
        "sources: stopped at the third alarm",
        "draws-too: its first draw is ",
    ],
    order: &[("sources: the gate stayed closed", "entropy run 1 reports ")],
    unlike: Some("draws: its first draw is "),
    ..ENTROPY
};

/// With it, which alone opens the gate.
const ENTROPY_REGISTER: Run = Run {
    config: "max-v3",
    require: &[
        "entropy run 1 reports ",
        "sources: RNDRRS alone opened the gate",
        "sources: RNDRRS gave physical entropy",
        "sources: the output is back after the restore",
        "draws-too: its first draw is ",
    ],
    unlike: Some("draws: its first draw is "),
    ..ENTROPY
};

/// With the seed hook. The digests are those of what the two clients draw,
/// each its own.
const ENTROPY_SEED: Run = Run {
    args: "root.entropy.seed=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f \
           root.draws.seed=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f \
           root.draws-too.seed=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f \
           root.sources.hook=1",
    require: &[
        "entropy: all output comes from the seed on the command line",
        "draws: 1000 octets of the hook's, d6655b40fc3aa79040a15733ff370a20",
        "draws-too: 1000 octets of the hook's, 6431f7917d792eca89b0274970dbe0f3",
    ],
    ..ENTROPY
};

/// The name service and its clients (C23;
/// `programs/test-entry/src/names/mod.rs`). `names-a` gets its grants while
/// `names-crowd` keeps the service's queue full, and makes the name that ends
/// that. `names-b` watches while `names-a` goes on.
///
/// **What no run may show:** that the service didn't answer the root server in
/// time, that a program panicked, or a second run of the service, whose names
/// would all be gone.
///
/// `meter=1` has the service say what its turns take
/// (`programs/name-service/src/meter.rs`), and the monitor's `jobs` what
/// pages it has. A run without it has the loop that ships.
const NAMES: Run = Run {
    images: Images::Names,
    args: "root.names.meter=1",
    require: &[
        "names: the start took ",
        "ready names run 1",
        "ready names-crowd run 1",
        "names-crowd: found the name after ",
        "names-a: the name service answered as it should",
        "ready names-a run 1",
        "names-b: saw the other client's changes",
        "names-b: the name service gave it no more than its grants say",
        "ready names-b run 1",
    ],
    order: &[
        ("ready names-crowd run 1", "started names-a run 1"),
        (
            "started names-a run 1",
            "names-crowd: found the name after ",
        ),
        ("ready names-a run 1", "started names-b run 1"),
    ],
    reject: &[
        "it didn't answer in time",
        " panicked: ",
        "started names run 2",
        "late ",
    ],
    script: &[("boot complete: 4 entries", "jobs")],
    end: End::Line("jobs of names-b: "),
    ..EMPTY
};

/// The name service with stored directories (C23b; ADR 0078, rule 11): what
/// a client makes in them is there after a restart of the service, a restart of
/// storage, and a reboot (`programs/test-entry/src/names/kept.rs`).
///
/// - `kept` makes a fixed row of changes. Each restart comes in the middle of
///   them, and so does the shutdown. Each of its runs reads all that is there,
///   and says after which change that is. [`names_kept`] holds that number to
///   the last one that had its answer. It has a new run with each run of the
///   name service.
/// - `lives` goes on through both restarts, binds again, and finds its name.
/// - The root is made once, in the first start of all.
///
/// The authority of the node comes from the command line
/// (`programs/name-service/src/authority.rs`).
///
/// On the development Mac the first boot took 49 s and the second 28 s, on
/// 2026-12-24. The limit is four times the longer one, and a third more.
const NAMES_KEPT: Run = Run {
    name: "names-kept",
    images: Images::NamesKept,
    args: TEST_NODE,
    types: FIRST_START,
    require: &["storage: formatted a new volume of 16384 blocks, generation "],
    order: &[
        // The root server writes the first line on another core than the
        // service, before the service's own next lines or after them.
        ("ready names run 1", "started kept run 1"),
        (
            "names: start: the node has an authority",
            "names: start: made the root",
        ),
        ("names: start: made the root", "kept: found 0"),
        ("ended names run 1: stopped", "ready names run 2"),
        ("ended storage run 1: stopped", "ready storage run 2"),
        ("ready storage run 2", "ready names run 3"),
        ("ready names run 3", "ready kept run 3"),
    ],
    reject: NAMES_KEPT_NEVER,
    script: &[
        (COMPLETE, ""),
        ("ever:kept: made 20", "restart names"),
        ("lives: found its name after restart 1", ""),
        ("ever:kept: made 40", "restart storage"),
        ("lives: found its name after restart 2", ""),
        // A fast machine makes the 60th before the storage server stops.
        ("ever:ready kept run 3", ""),
        ("ever:kept: made 60", "jobs"),
        ("jobs of lives: ", "poweroff"),
    ],
    times: &[
        ("names: start: made the root", 1),
        ("names: start: found the root", 2),
        ("names: start: read ", 3),
        ("ended lives ", 0),
    ],
    script_step: LONG - 10,
    limit_s: LONG,
    end: End::Off(OPERATOR),
    off_within_s: 60,
    store: Some(Store::Names(&NAMES_FOUND)),
    ..EMPTY
};

/// The second boot of [`NAMES_KEPT`]'s disk.
const NAMES_FOUND: Run = Run {
    name: "names-kept",
    images: Images::NamesKept,
    args: TEST_NODE,
    types: LATER_START,
    require: &[
        "storage: mounted the volume of 16384 blocks, generation ",
        "lives: found its name from the last boot",
    ],
    order: &[("names: start: found the root", "kept: found ")],
    reject: NAMES_KEPT_NEVER,
    script: &[
        (COMPLETE, ""),
        ("ever:kept: 10 more than it found", "poweroff"),
    ],
    times: &[
        ("names: start: made the root", 0),
        ("names: start: found the root", 1),
        (TWICE, 0),
    ],
    script_step: LONG - 10,
    limit_s: LONG,
    end: End::Off(OPERATOR),
    off_within_s: 60,
    ..EMPTY
};

/// The same on one core, where the service has the share of production: 1 ms
/// in every 100. A change takes twice as long as with 5%, so the script stays
/// as it is. The first boot took 93 s on the development Mac, and the second
/// 42. On 8 cores, with 5%, they took 62 and 32.
const NAMES_KEPT_1: Run = Run {
    name: "names-kept-1-core",
    images: Images::NamesKeptSlow,
    smp: 1,
    when: When::Nightly,
    script_step: LONGER - 10,
    limit_s: LONGER,
    store: Some(Store::Names(&NAMES_FOUND_1)),
    ..NAMES_KEPT
};

const NAMES_FOUND_1: Run = Run {
    images: Images::NamesKeptSlow,
    ..NAMES_FOUND
};

/// A loss of power while `kept` makes one change after the other. What had its
/// answer is there in the next boot, and at most one change more
/// ([`names_kept`]).
///
/// The first boot took 40 s on the development Mac, and each later one 33. On
/// one core, with the share of production, they took 62 and 45, and on 8
/// cores 39 and 35.
const NAMES_POWER: Run = Run {
    name: "names-power",
    images: Images::NamesKept,
    when: When::Nightly,
    args: "root.names.test-node=61737069732d8074806573742d617574 root.kept.changes=0",
    types: FIRST_START,
    require: &["storage: formatted a new volume of 2048 blocks, generation "],
    order: &[
        ("names: start: made the root", "kept: found 0"),
        ("lives: made its name", POWER_GOES),
    ],
    reject: NAMES_KEPT_NEVER,
    // Nobody restarts anything here, so a second run is of one that failed.
    times: &[("names: start: made the root", 1), (TWICE, 0)],
    end: End::Line(POWER_GOES),
    // Some changes more, and one that is cut.
    linger_ms: 700,
    limit_s: LONG,
    store: Some(Store::NamesPower {
        next: &NAMES_POWERED,
        torn: true,
    }),
    ..EMPTY
};

/// In the middle of the script's third round.
const POWER_GOES: &str = "kept: made 40";

/// A boot after that. It finds the names, and makes ten changes more.
const NAMES_POWERED: Run = Run {
    name: "names-power",
    args: "root.names.test-node=61737069732d8074806573742d617574 root.kept.changes=10",
    require: &[
        "storage: mounted the volume of 2048 blocks, generation ",
        "lives: found its name from the last boot",
    ],
    script: &[
        (COMPLETE, ""),
        ("ever:kept: made all of its 10", "poweroff"),
    ],
    ..NAMES_FOUND
};

const NAMES_POWERED_1: Run = Run {
    images: Images::NamesKeptSlow,
    ..NAMES_POWERED
};

/// Another manager of the store takes all of its room, and then its time, in
/// one large commit (`programs/test-entry/src/names/full.rs`). `kept`, which
/// changes names meanwhile, waits for that and goes on. It took 39 s on the
/// development Mac, and the commit 5 of them.
const NAMES_FULL: Run = Run {
    name: "names-full",
    images: Images::NamesFull,
    when: When::Nightly,
    args: TEST_NODE,
    types: FIRST_START,
    require: &["kept: waited "],
    order: &[
        (
            "full: took the rest of the volume",
            "full: no directory grows",
        ),
        ("full: no directory grows", "full: with the room back"),
        ("ready full run 1", "kept: found 0"),
        ("kept: found 0", "full: commits them"),
    ],
    reject: NAMES_KEPT_NEVER,
    script: &[
        (COMPLETE, "start kept"),
        ("full: committed in ", ""),
        ("kept: made ", ""),
        ("kept: made ", "poweroff"),
    ],
    times: &[(TWICE, 0)],
    script_step: LONG - 10,
    limit_s: LONG,
    end: End::Off(OPERATOR),
    off_within_s: 60,
    store: Some(Store::Once),
    ..EMPTY
};

/// A node whose authority comes late, as it will from a key service that
/// searches for its keys (`programs/test-entry/src/names/before.rs`). The first
/// boot of the disk has it at once, and leaves the names and the ID of `/`.
/// That took 33 s on the development Mac, and the second boot 51.
const NAMES_LATE: Run = Run {
    name: "names-late",
    images: Images::NamesLate,
    when: When::Nightly,
    args: TEST_NODE,
    types: FIRST_START,
    order: &[(
        "before: made a name, and keeps the ID of /",
        "ready before run 1",
    )],
    reject: NAMES_KEPT_NEVER,
    script: &[(COMPLETE, "poweroff")],
    times: &[("names: start: made the root", 1), (TWICE, 0)],
    script_step: LONG - 10,
    limit_s: LONG,
    end: End::Off(OPERATOR),
    off_within_s: 60,
    store: Some(Store::Again(&NAMES_WAIT)),
    ..EMPTY
};

/// The second boot: the authority comes 20 s after the service has answered
/// its client for the first time. So the service is ready before it has asked
/// the store for a directory.
const NAMES_WAIT: Run = Run {
    name: "names-late",
    images: Images::NamesLate,
    args: "root.names.test-node=61737069732d8074806573742d617574 \
           root.names.test-node-after=20000",
    types: LATER_START,
    order: &[
        ("ready names run 1", "names: a client has its first answer"),
        (
            "names: start: the node has no authority yet",
            "before: / isn't ready, by its ID neither, and // is",
        ),
        (
            "before: / isn't ready, by its ID neither, and // is",
            "names: start: the node has an authority",
        ),
        (
            "names: start: found the root",
            "before: the same bind works, and the name is there",
        ),
        (
            "before: the same bind works, and the name is there",
            COMPLETE,
        ),
    ],
    reject: NAMES_KEPT_NEVER,
    script: &[(COMPLETE, "poweroff")],
    times: &[("names: start: made the root", 0), (TWICE, 0)],
    script_step: LONG - 10,
    limit_s: LONG,
    end: End::Off(OPERATOR),
    off_within_s: 60,
    ..EMPTY
};

/// What no boot with stored directories may show. Storage's end in the middle
/// of a change may leave a revert that has to wait, or no number, and may have
/// the service end itself: so none of these is here.
const NAMES_KEPT_NEVER: &[&str] = &[
    " panicked: ",
    "it didn't answer in time",
    "trouble: storage has no numbers",
    "trouble: no random bits",
    "trouble: a revert failed",
    "trouble: a change had no time left",
    "names: start: no root",
    "can't be used: ",
    "storage: the volume has stopped",
    "late ",
];

/// The authority of the node, in a boot of the name service with stored
/// directories: [`AUTHORITY`], for which the storage server of a test build
/// has numbers.
const TEST_NODE: &str = "root.names.test-node=61737069732d8074806573742d617574";

/// With `virtio-rng` as the one source that can open the gate or end a pause
/// (C21; ADR 0076).
///
/// - `early` starts before the gate, and its request IDs begin with a number.
///   No other entry's do that starts after it.
/// - `virtio-rng` alone opens the gate, and `kept` sees that.
/// - `kept` keeps a seed, and its next run hands it in.
/// - The script stops the driver, and `pause` says that the machine was
///   restored. That is so a pause for certain. The process's own generator
///   gives nothing within 2 s. The root server still has random prefixes,
///   and `in-the-pause` gets one.
/// - The driver's new run gets one too, and the output is back within 10 s,
///   from a new seed.
const ENTROPY_BUS: Run = Run {
    images: Images::EntropyBus,
    require: &[
        "early: its request prefix is tagged",
        "virtio-rng: ready: ",
        "the entropy service's gate is open: 64 random request-ID prefixes",
        "kept: virtio-rng alone opened the gate",
        "kept: its first seed is kept",
        "kept: the last run's seed is mixed in, and a new one is kept",
        "pause: a fill within 2000 ms got nothing in the pause",
        "in-the-pause: its request prefix is random",
    ],
    order: &[
        (
            "early: its request prefix is tagged",
            "the condition gate holds",
        ),
        // The driver serves after this line of its own. The root server's line
        // about its start may come later than the gate.
        ("virtio-rng: ready: ", "the condition gate holds"),
    ],
    reject: &[
        " panicked: ",
        "ended entropy ",
        "ended early ",
        "ended pause ",
        "ended in-the-pause ",
        "no request-ID prefixes",
        "late ",
    ],
    script: &[
        ("ready kept run 1", "restart kept"),
        ("ready kept run 2", "stop virtio-rng"),
        ("ended virtio-rng run 1: stopped", "start pause"),
        (
            "pause: a fill within 2000 ms got nothing",
            "start in-the-pause",
        ),
        ("in-the-pause: its request prefix", "start virtio-rng"),
        (OUTPUT, ""),
    ],
    soon: &[(OUTPUT, 10)],
    end: End::Line("ready pause run 1"),
    ..EMPTY
};
const OUTPUT: &str = "pause: the output is back, from a new seed";

/// The entropy service under load (C21; `programs/test-entry/src/load.rs`):
/// eight clients ask it at once, 200 times each, and one of them gives its
/// requests so little time that many are cut. Each of the seven others sees
/// that its requests are answered within 2 s. No two of the eight get the same
/// octets, whichever requests they were for. A
/// request for a key may be refused for want of physical entropy, and many
/// are. The service says at its end how often its guardian had to finish a
/// request, and [`load`] judges that.
const ENTROPY_LOAD: Run = Run {
    images: Images::EntropyLoad,
    when: When::Nightly,
    require: &[
        "shutdown: entropy: finished, after ",
        "shutdown: entropy's memory is cleared, after ",
    ],
    reject: &[" panicked: ", "a thread panics: ", ": fault ", "late "],
    script: &[
        (COMPLETE, ""),
        ("ever:load-1: 200 requests", ""),
        ("ever:load-2: 200 requests", ""),
        ("ever:load-3: 200 requests", ""),
        ("ever:load-4: 200 requests", ""),
        ("ever:load-5: 200 requests", ""),
        ("ever:load-6: 200 requests", ""),
        ("ever:load-7: 200 requests", ""),
        ("ever:hasty: 200 requests", "reboot"),
    ],
    look: Some(load),
    end: End::Reset(OPERATOR),
    off_within_s: 60,
    ..EMPTY
};

/// The clients of [`ENTROPY_LOAD`] whose requests have the time that they need,
/// and how many each makes.
const PATIENT: [&str; 7] = [
    "load-1", "load-2", "load-3", "load-4", "load-5", "load-6", "load-7",
];
const REQUESTS: u64 = 200;
/// The budget of each, in microseconds.
const LOAD_BUDGET_US: u64 = 5_000;
/// How many digits a client says of each answer.
const TAG: usize = 12;
/// The rescues that nobody has to explain: those of the start, of the service's
/// source, and of a host that takes the processor away.
const FREE_RESCUES: u64 = 20;

/// Judges the numbers of [`ENTROPY_LOAD`].
///
/// - **Every request that a deadline cut in the service was rescued,** since
///   its server stood still in the middle. So there are at least as many
///   rescues.
/// - **The others are few.** A request that takes *c* and begins anywhere in a
///   budget *B* is cut in *c/B* of the cases. The longest *c* of 32 requests
///   that were made alone is more than most take, and twice as many are
///   allowed. A longer *c* than *B* is a request that was cut itself, or a
///   host that was busy elsewhere, and counts as *B*.
/// - They all asked at the same time.
/// - **No answer went to two requests,** of one client or of two. The service has
///   one buffer for them all, so this is what a wrong rescue would do. Each
///   client says the first six octets of each of its answers.
fn load(seen: &str) -> Result<(), String> {
    let line = |of: &str| {
        let line = seen.lines().find_map(|l| l.split_once(of));
        line.map(|(_, rest)| rest).ok_or(format!("no \"{of}\""))
    };
    // The number right before `after`.
    let number = |line: &str, after: &str| {
        let n = line
            .split_once(after)
            .and_then(|(l, _)| l.split_whitespace().last());
        let n = n.and_then(|n| n.parse::<u64>().ok());
        n.ok_or(format!("no number before \"{after}\" in \"{line}\""))
    };
    let alone = number(
        line("load-1: alone, the longest of 32 requests took ")?,
        " us",
    )?;
    let hasty = line("hasty: 200 requests, ")?;
    let cut = number(hasty, " cut in the service")?;
    // Each client, and how many answers it had.
    let mut answers = vec![("hasty", number(hasty, " answered")?)];
    let rescues = number(line("entropy: ended with ")?, " rescues")?;
    let (mut last_begin, mut first_end, mut longest) = (0, u64::MAX, 0);
    for name in PATIENT {
        let line = line(&format!("{name}: 200 requests, "))?;
        longest = longest.max(number(line, " us, from ")?);
        last_begin = last_begin.max(number(line, " to ")?);
        first_end = first_end.min(number(line, " on the clock")?);
        let without = number(line, " without an answer")?;
        answers.push((name, REQUESTS.saturating_sub(without)));
    }
    let mut had = HashMap::new();
    for (name, answered) in answers {
        let of = format!("{name}: answers ");
        let lines = seen.lines().filter_map(|l| l.split_once(&of));
        let mut said = 0;
        for tag in lines.flat_map(|(_, tags)| tags.trim_end().as_bytes().chunks(TAG)) {
            said += 1;
            if let Some(other) = had.insert(tag, name) {
                return Err(format!("{other} and {name} got the same octets"));
            }
        }
        if said != answered {
            return Err(format!("{name} had {answered} answers, and says {said}"));
        }
    }
    let calls = REQUESTS * PATIENT.len() as u64;
    let most = 2 * calls * alone.min(LOAD_BUDGET_US) / LOAD_BUDGET_US + FREE_RESCUES + cut;
    eprintln!(
        "xtask: {rescues} rescues, of {cut} to {most}; the longest request took {longest} us, \
         and {alone} us alone"
    );
    let bad = [
        (cut == 0, "no request was cut in the service"),
        (rescues < cut, "fewer rescues than requests that were cut"),
        (rescues > most, "too many rescues"),
        (last_begin >= first_end, "one was done before another began"),
    ];
    match bad.iter().find(|(is, _)| *is) {
        Some((_, why)) => Err(why.to_string()),
        None => Ok(()),
    }
}

/// The display driver on a machine without a framebuffer (C24). Its two
/// routes are absent, and it starts, gets ready and has no output, so nothing
/// holds the boot.
const DISPLAY_NONE: Run = Run {
    name: "display-none",
    images: Images::DisplayNone,
    framebuffer: false,
    require: &[
        "no linear framebuffer: the console uses the UART only",
        "bootfb starts without framebuffer: this machine has no Framebuffer",
        "bootfb starts without boot_framebuffer: this machine has no BootFramebuffer",
        "ready bootfb run 1",
        "bootfb: ready: no output: there is no framebuffer",
        "none: the driver has no output, and refuses each",
    ],
    reject: &[" panicked: ", "ended bootfb ", "ended none ", "late "],
    end: End::Line("boot complete: 2 entries"),
    ..EMPTY
};

/// The display driver, with clients that find each pixel they present on the
/// screen, are refused all that they may not do, and take a buffer's memory
/// away while the driver copies from it: revoked, given back, destroyed, or
/// with a pager that never answers (`programs/test-display`). Each says that
/// it passed, and ends before the next one starts.
///
/// The driver's job uses as much after the lost frames as before them, and
/// after buffers whose rows lie as far apart as the driver lets them.
///
/// The last one ends as the row's `root.end.with=` says. Here the boot is
/// complete then.
const DISPLAY_PASS: Run = Run {
    images: Images::Display,
    when: When::Nightly,
    script: &[
        ("revoke: one frame is lost", "jobs"),
        ("jobs of bootfb: ", ""),
        ("revoke: passed", "jobs"),
        ("jobs of bootfb: ", ""),
    ],
    look: Some(the_driver_keeps_its_memory),
    require: &[
        "bootfb: ready: output 0 is 800x600, the kernel draws",
        "draw: has the output, and the kernel's console",
        "draw: its frames are on the screen, every pixel",
        "draw: a newer session of its grant took the output over",
        "draw: passed",
        "revoke: 200 frames of memory that is gone are lost, one after the other",
        "revoke: buffers with rows far apart cost the driver nothing",
        "revoke: passed",
        "end: display: passed",
    ],
    reject: SOUND,
    end: End::Line("boot complete: 4 entries"),
    ..EMPTY
};

/// The boot monitor said the same of the display driver's jobs both times, its
/// run's own among them, which [`Run::steady`] leaves out.
fn the_driver_keeps_its_memory(seen: &str) -> Result<(), String> {
    let of_it = |l: &'_ str| Some(l.split_once("jobs of bootfb: ")?.1.trim_end().to_owned());
    let said: Vec<String> = seen.lines().filter_map(of_it).collect();
    match &said[..] {
        [before, after] if before == after && before.contains("its run's: ") => Ok(()),
        _ => Err(format!("the display driver's jobs changed: {said:?}")),
    }
}

/// No run of the display's may lose the driver, or see a check fail.
const SOUND: &[&str] = &[
    " panicked: ",
    "ended bootfb run 1: fault",
    "ended draw run 1: fault",
    "ended revoke run 1: fault",
    "ended end run 1: fault",
    "ended speed run 1: fault",
    "late ",
];

/// The same, and then a panic while the driver copies. The kernel has the
/// whole screen for its report (ADR 0042, rule 6), and the driver, which was
/// drawing on another core, puts nothing over it.
const DISPLAY_PANIC: Run = Run {
    args: "test.on-panic=halt root.end.with=panic",
    when: When::Change,
    require: &[
        "draw: passed",
        "revoke: passed",
        "end: panics while the driver copies",
        "KERNEL PANIC: forced by the test trap",
        "panic: on the screen",
    ],
    picture: Some(whole_screen_report),
    end: End::PanicHalted,
    ..DISPLAY_PASS
};

/// The last client retires the framebuffer, as a hardware driver does (ADR
/// 0080, rule 6). The driver has no output then, and the panic draws nothing.
const DISPLAY_RETIRE: Run = Run {
    name: "display-retire",
    args: "test.on-panic=halt root.end.with=retire",
    when: When::Nightly,
    require: &[
        "draw: passed",
        "revoke: passed",
        "end: the framebuffer is retired, and the driver has no output",
        "KERNEL PANIC: forced by the test trap",
        "panic: the screen is retired",
    ],
    picture: Some(untouched_screen),
    ..DISPLAY_PANIC
};

/// A client draws while the boot monitor starts the driver again, and then
/// the client (ADR 0082, rule 2). Each time it has the output again, with no
/// console, and its frames are on the screen. No page is lost on the way.
const DISPLAY_HOLD: Run = Run {
    name: "display-hold",
    images: Images::DisplayHold,
    config: "max-v3",
    require: &[
        "hold: run 1 has the output, with a console",
        "hold: run 1 lost the driver",
        "ready bootfb run 2",
        "bootfb: ready: output 0 is 800x600, the kernel has stopped drawing",
        "hold: run 1 has the output, without a console",
        "hold: run 2 has the output, without a console",
    ],
    reject: &[" panicked: ", ": fault ", "late "],
    script: &[
        ("boot complete: 2 entries", "jobs"),
        ("jobs of hold: ", "restart bootfb"),
        ("without a console", ""),
        ("hold: run 1 draws", "restart hold"),
        ("hold: run 2 draws", "jobs"),
        ("jobs of hold: ", "reboot"),
    ],
    steady: &[
        "jobs of the root server: ",
        "jobs of bootfb: ",
        "jobs of hold: ",
    ],
    end: End::Reset(OPERATOR),
    off_within_s: 60,
    ..EMPTY
};

/// A client starts while another presents whole frames without a pause, so
/// the root server's calls to the driver for it wait for a copy. The driver
/// isn't ended for it, and the client that draws keeps the output until the
/// boot monitor stops it. The other gets it then.
const DISPLAY_BUSY: Run = Run {
    name: "display-busy",
    images: Images::DisplayBusy,
    when: When::Nightly,
    require: &[
        "busy: presents whole frames without a pause",
        "visit: is answered while another client presents",
    ],
    reject: &[
        "no answer from bootfb",
        "ended bootfb ",
        " panicked: ",
        ": fault ",
        "late ",
    ],
    script: &[("boot complete: 3 entries", "stop busy")],
    end: End::Line("visit: has the stopped client's output"),
    ..EMPTY
};

/// A client measures how long the driver takes over a letter, a line of text,
/// a pad of 1024x700 and the whole screen (`programs/test-display`). It fails
/// only for a time that no host's slowness explains.
const DISPLAY_SPEED: Run = Run {
    name: "display-speed",
    images: Images::DisplaySpeed,
    resolution: Some("1024x768"),
    when: When::Nightly,
    require: &[
        "bootfb: ready: output 0 is 1024x768, the kernel draws",
        "speed: measured",
        "ended speed run 1: exit status 0",
    ],
    reject: SOUND,
    end: End::Line("boot complete: 2 entries"),
    ..EMPTY
};

/// Writes QEMU's picture of the screen into the run's directory.
macro_rules! dump {
    ($name:literal) => {
        concat!(
            r#"qemu:screendump {"filename": ""#,
            $name,
            r#".ppm", "format": "ppm"}"#
        )
    };
    // That of the virtio GPU's (`qemu::GPU_ID`), or of the firmware's beside it
    // (`qemu::FIRMWARES_ID`).
    ($name:literal, $of:literal) => {
        concat!(
            r#"qemu:screendump {"filename": ""#,
            $name,
            r#".ppm", "device": ""#,
            $of,
            r#"", "format": "ppm"}"#
        )
    };
}

use dump;

/// A client of a virtio GPU's driver (C48; `programs/test-display/src/gpu.rs`),
/// in three runs. The first presents frames and moves the pointer, the second
/// sets another mode, and the third draws in that. The device's own screen has
/// each picture. Its trace has one flip for a frame, no copy of more than the
/// damage of the frame and of the last one, and none for the pointer
/// ([`gpu::the_frames`]).
const GPU_DRAW: Run = Run {
    name: "gpu-draw",
    images: Images::Gpu,
    when: When::Nightly,
    gpu: true,
    resolution: Some("1024x768"),
    require: &[
        "virtio-gpu: ready: output 0 is 1024x768, of ",
        " modes, behind an IOMMU",
        "gpu: its 8 frames are on the screen",
    ],
    reject: GPUS_REJECT_AND_THE_LIST,
    script: &[
        (
            "gpu: the pointer has moved 202 times",
            dump!("frames", "gpu"),
        ),
        ("ever:boot complete: 4 entries", "restart gpu"),
        (
            "gpu: the screen has another size, and is black",
            dump!("black", "gpu"),
        ),
        ("ever:ready gpu run 2", "restart gpu"),
        (
            "gpu: the large frame is on the screen",
            dump!("large", "gpu"),
        ),
        ("ever:ready gpu run 3", "entries"),
    ],
    look: Some(|seen| gpu::the_frames(&out().join("run-gpu-draw"), seen)),
    end: End::Line("entry gpu: run 3, "),
    ..EMPTY
};

/// No run may lose the GPU's driver, see it start its device anew, or see a check
/// fail.
const GPUS_REJECT: &[&str] = &[
    " panicked: ",
    ": fault ",
    "late ",
    "ended virtio-gpu ",
    "ended bootfb ",
    "virtio-gpu: the device failed",
    "virtio-gpu: a buffer can't be unmapped",
];

/// [`GPUS_REJECT`], where the driver can leave what shows a panic's report.
const GPUS_REJECT_AND_THE_LIST: &[&str] = &[
    " panicked: ",
    ": fault ",
    "late ",
    "ended virtio-gpu ",
    "ended bootfb ",
    "virtio-gpu: the device failed",
    "virtio-gpu: a buffer can't be unmapped",
    "virtio-gpu: a panic's report",
];

/// The same table on a machine without the device. The driver is ready and has no
/// output, so nothing holds the boot, and the client draws on the firmware's
/// framebuffer by the other driver.
const GPU_NONE: Run = Run {
    name: "gpu-none",
    gpu: false,
    require: &[
        "virtio-gpu: ready: no output: there is no virtio GPU",
        "gpu: the GPU's driver has no output, and refuses each",
        "gpu: the other driver's frame is on the screen",
    ],
    script: &[],
    look: None,
    picture: Some(gpu::the_other_drivers),
    end: End::Line("boot complete: 4 entries"),
    ..GPU_DRAW
};

/// The client takes its buffer's memory away before a frame and during one, from
/// a second thread, and overwrites it. The screen shows the last frame that was
/// whole. Then it is stopped while it presents without a pause, and the screen has
/// one of its two frames, whole. Its next run draws.
const GPU_REVOKE: Run = Run {
    name: "gpu-revoke",
    args: "root.gpu.does=revoke",
    require: &[
        "gpu: frames of memory that is gone are lost",
        "gpu: 64 rounds: ",
    ],
    script: &[
        (
            "gpu: the screen shows the frame of round ",
            dump!("lost", "gpu"),
        ),
        ("ever:boot complete: 4 entries", "restart gpu"),
        ("gpu: presents whole frames without a pause", "stop gpu"),
        ("ended gpu run 2: stopped", dump!("stopped", "gpu")),
        ("ever:ended gpu run 2: stopped", "restart gpu"),
        (
            "gpu: the next run's frame is on the screen",
            dump!("next", "gpu"),
        ),
        ("ever:ready gpu run 3", "entries"),
    ],
    look: Some(|seen| gpu::the_lost(&out().join("run-gpu-revoke"), seen)),
    ..GPU_DRAW
};

/// The driver is ended and started twice while the client draws, which claims the
/// output again. Its picture is back each time, and the pointer of the first
/// session stays hidden. The driver's job uses as much after it as before.
const GPU_RESTART: Run = Run {
    name: "gpu-restart",
    args: "root.gpu.does=hold",
    require: &[
        "ended virtio-gpu run 1: stopped",
        "ended virtio-gpu run 2: stopped",
        "ready virtio-gpu run 3",
    ],
    reject: &[
        " panicked: ",
        ": fault ",
        "late ",
        "ended bootfb ",
        "ended gpu ",
        "virtio-gpu: the device failed",
        "virtio-gpu: a buffer can't be unmapped",
    ],
    script: &[
        ("gpu: draws", dump!("first", "gpu")),
        ("ever:boot complete: 4 entries", "jobs"),
        ("jobs of virtio-gpu: ", "restart virtio-gpu"),
        ("gpu: lost the driver", ""),
        ("gpu: draws", dump!("second", "gpu")),
        ("ever:ready virtio-gpu run 2", "restart virtio-gpu"),
        ("gpu: lost the driver", ""),
        ("gpu: draws", dump!("third", "gpu")),
        ("ever:ready virtio-gpu run 3", "jobs"),
        ("jobs of virtio-gpu: ", "entries"),
    ],
    steady: &["jobs of virtio-gpu: "],
    look: Some(|_| gpu::the_restarts(&out().join("run-gpu-restart"))),
    end: End::Line("entry gpu: run 1, "),
    ..GPU_DRAW
};

/// The same as [`GPU_DRAW`] without an IOMMU. The device gets the address of each
/// piece of a buffer then, and the client's are in hundreds of them.
const GPU_NO_IOMMU: Run = Run {
    name: "gpu-no-iommu",
    iommu: false,
    require: &[
        "virtio-gpu: ready: output 0 is 1024x768, of ",
        " modes, not behind an IOMMU",
        "virtio-gpu: a panic's report will not be on this device's screen",
        "gpu: its 8 frames are on the screen",
    ],
    reject: GPUS_REJECT,
    look: Some(|seen| gpu::in_pieces(&out().join("run-gpu-no-iommu"), seen)),
    ..GPU_DRAW
};

/// Display SVG on a virtio GPU, with the same stand-in as in [`SCREEN`], and all of
/// that run's pictures of the device's own screen. The kernel's console is there
/// too until the claim: the driver has it mirrored.
const GPU_SCREEN: Run = Run {
    name: "gpu-screen",
    images: Images::GpuScreen,
    when: When::Nightly,
    gpu: true,
    require: &[
        "virtio-gpu: ready: output 0 is 1024x768, of ",
        "display-svg: ready, on a screen of 1024x768",
        ON_A_GPU,
        "ready test-screen run 1",
        "shutdown: display-svg: finished, after ",
        "shutdown: virtio-gpu: finished, after ",
    ],
    reject: GPU_SCREENS_REJECT,
    script: &[
        (
            "test-screen: there is no root document yet",
            dump!("console", "gpu"),
        ),
        HAS_THE_FONTS,
        (
            "ever:test-screen: its picture is on the screen",
            dump!("picture", "gpu"),
        ),
        (
            "test-screen: the kernel has logged a fault",
            dump!("logged", "gpu"),
        ),
        ("ever:boot complete: 7 entries", "poweroff"),
        ("ever:power: off, reason 1", dump!("after", "gpu")),
        ("ever:power: off, reason 1", "qemu:quit"),
    ],
    look: Some(|_| screens::the_picture(&out().join("run-gpu-screen"), true)),
    ..SCREEN
};

/// The display server has the GPU, whose layer takes the arrow.
const ON_A_GPU: &str = "display-svg: it has the display, 1024x768, with the kernel's console: \
    1, a layer for the pointer: 1";

const GPU_SCREENS_REJECT: &[&str] = &[
    "display-svg: the thread that takes keys is held up",
    " panicked: ",
    ": fault ",
    "ended virtio-gpu ",
    "ended bootfb ",
    "late ",
    "display-svg: the display's driver",
    "display-svg: a batch of the console's text was refused",
    "virtio-gpu: the device failed",
    "virtio-gpu: a buffer can't be unmapped",
    "virtio-gpu: a panic's report",
];

/// The same picture on the second configuration, with 8 cores.
const GPU_SCREEN_8_CORES: Run = Run {
    name: "gpu-screen-8-cores",
    config: "max-v3",
    smp: 8,
    look: Some(|_| screens::the_picture(&out().join("run-gpu-screen-8-cores"), true)),
    ..GPU_SCREEN
};

/// [`SCREEN_RESTARTS`] on a virtio GPU: its driver ends in the middle of the
/// changes, then Display SVG, then the stand-in.
const GPU_SCREEN_RESTARTS: Run = Run {
    name: "gpu-screen-restarts",
    images: Images::GpuScreen,
    when: When::Nightly,
    gpu: true,
    require: &[
        "ended virtio-gpu run 1: stopped",
        "ended display-svg run 1: stopped",
        "ended test-screen run 1: stopped",
        "shutdown: display-svg: finished, after ",
    ],
    reject: &[
        " panicked: ",
        ": fault ",
        "late ",
        "ended bootfb ",
        "display-svg: a batch of the console's text was refused",
        "virtio-gpu: the device failed",
        "virtio-gpu: a buffer can't be unmapped",
    ],
    script: &[
        ("test-screen: beat 3 ", dump!("first", "gpu")),
        ("test-screen: beat 5 ", "restart virtio-gpu"),
        ("ended virtio-gpu run 1: ", ""),
        ("display-svg: it has the display", ""),
        ("test-screen: beat ", ""),
        ("test-screen: beat ", ""),
        ("test-screen: beat ", dump!("driver", "gpu")),
        ("test-screen: beat ", ""),
        ("test-screen: beat ", "restart display-svg"),
        ("test-screen: its server is gone", ""),
        ("display-svg: it has the display", ""),
        ("test-screen: beat 3 ", dump!("server", "gpu")),
        ("test-screen: beat 5 ", "restart test-screen"),
        ("display-svg: its window manager is gone", ""),
        (
            "test-screen: there is no root document yet",
            dump!("nobody", "gpu"),
        ),
        ("test-screen: beat 3 ", dump!("client", "gpu")),
        ("test-screen: beat 5 ", "poweroff"),
    ],
    look: Some(|_| screens::the_restarts(&out().join("run-gpu-screen-restarts"))),
    ..SCREEN_RESTARTS
};

/// The same on a screen of the size that a person's window has, 1280x1024, where a
/// kernel's console would have larger letters. Display SVG's has the kernel's, on
/// the firmware's 1024x768, also in its second run, which no claim tells of them.
const GPU_SCREEN_RESTARTS_LARGE: Run = Run {
    name: "gpu-screen-restarts-large",
    args: "root.test-screen.does=hold root.virtio-gpu.mode=1280x1024",
    look: Some(|_| {
        screens::the_large_restarts(&out().join("run-gpu-screen-restarts-large"), (1280, 1024))
    }),
    ..GPU_SCREEN_RESTARTS
};

/// The same picture on a screen of 1920x1080, which the firmware's framebuffer
/// can't have: the kernel's console is there in its own size until the claim.
const GPU_SCREEN_LARGE: Run = Run {
    name: "gpu-screen-large",
    args: "root.test-screen.does=log root.virtio-gpu.mode=1920x1080",
    require: &[
        "virtio-gpu: ready: output 0 is 1920x1080, of ",
        "display-svg: ready, on a screen of 1920x1080",
        "display-svg: it has the display, 1920x1080, with the kernel's console: 1, a layer for \
         the pointer: 1",
        "ready test-screen run 1",
        "shutdown: display-svg: finished, after ",
        "shutdown: virtio-gpu: finished, after ",
    ],
    script: &[
        (
            "test-screen: there is no root document yet",
            dump!("console", "gpu"),
        ),
        HAS_THE_FONTS,
        (
            "ever:test-screen: its picture is on the screen",
            dump!("picture", "gpu"),
        ),
        ("ever:boot complete: 7 entries", "poweroff"),
        ("ever:power: off, reason 1", "qemu:quit"),
    ],
    look: Some(|_| screens::the_large_picture(&out().join("run-gpu-screen-large"), (1920, 1080))),
    ..GPU_SCREEN
};

/// [`SCREEN_FULL`] on the largest screen that the GPU's driver has, 1920x1200: the
/// root's, the pad's and the console's pictures are three times as large there.
const GPU_SCREEN_FULL: Run = Run {
    name: "gpu-screen-full",
    images: Images::GpuScreen,
    gpu: true,
    args: "root.test-screen.does=fill root.virtio-gpu.mode=1920x1200",
    require: &[
        "display-svg: ready, on a screen of 1920x1200",
        "test-screen: one more surface is refused: surfaces",
        "test-screen: more pixels are refused: pixels",
        " octets fill the documents",
        "shutdown: display-svg: finished, after ",
        "shutdown: display-svg's memory is cleared, after ",
    ],
    ..SCREEN_FULL
};

/// The arrow of [`SCREEN_POINTER`] on the device's layer. QEMU's trace has each of
/// its places, and no frame between them. More than a second after it moved, when
/// a key goes down and at a shutdown it is hidden.
///
/// Each place comes only once the device was told of the one before, so none is left
/// out on a machine that stands still for a while. The arrow may be hidden there once
/// more, which the judge allows.
const GPU_POINTER: Run = Run {
    name: "gpu-pointer",
    when: When::Nightly,
    gpu: true,
    require: &["ready test-screen run 1", ON_A_GPU],
    reject: GPU_SCREENS_REJECT,
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:test-screen: it waits for F12", "keys:20 f12"),
        ("test-screen: the pad is ready", "keys:20 ret"),
        // Each comes from somewhere else, so that it moves. The rest is for a frame
        // that would come late.
        (FIRST_HAS_IT, "keys:100 place:25616,12821 rest"),
        (IS_UP, "traced:x 792, y 299, "),
        (IS_UP, "keys:100 place:0,0 rest"),
        (IS_UP, "traced:x -8, y -1, "),
        (IS_UP, "keys:100 place:16400,0 rest"),
        (IS_UP, "traced:x 504, y -1, "),
        (IS_UP, "keys:100 place:32767,0 rest"),
        (IS_UP, "traced:x 1015, y -1, "),
        (IS_UP, "keys:100 place:0,16405 rest"),
        (IS_UP, "traced:x -8, y 383, "),
        (IS_UP, "keys:100 place:32767,16405 rest"),
        (IS_UP, "traced:x 1015, y 383, "),
        (IS_UP, "keys:100 place:0,32767 rest"),
        (IS_UP, "traced:x -8, y 766, "),
        (IS_UP, "keys:100 place:16400,32767 rest"),
        (IS_UP, "traced:x 504, y 766, "),
        (IS_UP, "keys:100 place:32767,32767 rest"),
        (IS_UP, "traced:x 1015, y 766, "),
        // It goes after a second.
        (IS_UP, HIDDEN),
        (IS_UP, "keys:0 place:8000,8000"),
        (IS_UP, "traced:x 242, y 186, "),
        // And at once with a key.
        (IS_UP, "keys:0 +a"),
        (IS_UP, HIDDEN),
        (IS_UP, "keys:50 -a place:16400,0"),
        (IS_UP, "traced:x 504, y -1, "),
        (IS_UP, "poweroff"),
    ],
    look: Some(|_| gpu::the_arrow(&out().join("run-gpu-pointer"))),
    ..SCREEN_POINTER
};

/// The device was told to hide its pointer.
const HIDDEN: &str = "traced:, res 0x0";

/// The kernel says that it made the steps that the driver left it.
macro_rules! told {
    () => {
        "panic: the display's device was told to show it"
    };
}
const TOLD: &str = told!();

/// [`SCREEN_PANIC`] on a virtio GPU: the kernel panics among whole frames, while the
/// pointer moves. The firmware's screen has the report whole, and so has the
/// device's, by the steps that its driver left the kernel.
const GPU_PANIC: Run = Run {
    name: "gpu-panic",
    images: Images::GpuScreen,
    when: When::Nightly,
    gpu: true,
    require: &[
        "test-screen: the root document is on the screen, and it is locked",
        " changes the kernel panics",
        "KERNEL PANIC: forced by the test trap",
        "panic: on the screen",
        TOLD,
    ],
    script: &[
        (TOLD, dump!("firmware", "firmware")),
        (concat!("ever:", told!()), dump!("device", "gpu")),
    ],
    picture: None,
    look: Some(|_| the_panics_screens(&out().join("run-gpu-panic"))),
    ..SCREEN_PANIC
};

/// The pictures of [`GPU_PANIC`], and no arrow on them.
fn the_panics_screens(run: &Path) -> Result<(), String> {
    let of = |name: &str| {
        let file = run.join(name).with_extension("ppm");
        let octets = fs::read(&file).map_err(|e| format!("{}: {e}", file.display()))?;
        let p = crate::ppm::Ppm::parse(&octets)?;
        whole_screen_report(&p)
            .and_then(|()| screens::is_gone(&p))
            .map_err(|e| format!("{name}: {e}"))
    };
    of("firmware")?;
    of("device")?;
    gpu::no_arrow_in_the_end(run)
}

/// The machine is turned off while a client shows whole frames without a pause,
/// with the pointer among them. Every server finishes, the pointer is gone, and no
/// frame is half there.
const GPU_SHUTDOWN: Run = Run {
    name: "gpu-shutdown",
    args: "root.gpu.does=revoke",
    require: &[
        "gpu: presents whole frames without a pause",
        "shutdown: virtio-gpu: finished, after ",
        "shutdown: pcie: finished, after ",
    ],
    reject: GPUS_REJECT,
    script: &[
        ("ever:boot complete: 4 entries", "restart gpu"),
        ("gpu: presents whole frames without a pause", "poweroff"),
        ("ever:power: off, reason 1", dump!("after", "gpu")),
        ("ever:power: off, reason 1", "qemu:quit"),
    ],
    look: Some(|_| gpu::the_shutdown(&out().join("run-gpu-shutdown"))),
    end: End::Off(OPERATOR),
    off_within_s: 60,
    qemu: &["-no-shutdown"],
    ..GPU_DRAW
};

/// [`SCREEN_TIMES`] on a virtio GPU, and on a large screen of its.
const GPU_TIMES: Run = Run {
    name: "gpu-times",
    images: Images::GpuScreen,
    gpu: true,
    require: &[
        "display-svg: measured: ",
        "virtio-gpu: measured: ",
        ON_A_GPU,
    ],
    ..SCREEN_TIMES
};
const GPU_TIMES_LARGE: Run = Run {
    name: "gpu-times-large",
    args: "root.test-screen.does=times root.virtio-gpu.mode=1920x1080",
    require: &[
        "display-svg: measured: ",
        "virtio-gpu: measured: ",
        "display-svg: ready, on a screen of 1920x1080",
    ],
    ..GPU_TIMES
};

/// What [`SCREEN_ECHO`] measures, on the device's screen.
const GPU_ECHO: Run = Run {
    name: "gpu-echo",
    when: When::ByHand,
    gpu: true,
    require: &["ready test-screen run 1", ON_A_GPU],
    ..SCREEN_ECHO
};
const GPU_ECHO_LARGE: Run = Run {
    name: "gpu-echo-large",
    args: "root.test-screen.does=echo root.virtio-gpu.mode=1920x1080",
    require: &[
        "ready test-screen run 1",
        "display-svg: ready, on a screen of 1920x1080",
    ],
    ..GPU_ECHO
};

/// A client draws an SVG document with the console's letters, and then what
/// each of five changes changes (C44a; `programs/test-picture`). It finds each
/// pixel on the screen, and its pictures have the checksums of the host's tests.
/// So has QEMU's picture of the screen at the end.
///
/// It also says what the drawing takes. No number of that is looked at: a
/// slower host has others.
const DISPLAY_TREE: Run = Run {
    name: "display-tree",
    images: Images::DisplayTree,
    resolution: Some("1024x768"),
    require: &[
        "bootfb: ready: output 0 is 1024x768, the kernel draws",
        "picture: has the output, 1024x768",
        "picture: each picture is the host's, and on the screen",
        "picture: measured",
        "ended picture run 1: exit status 0",
    ],
    reject: SOUND,
    picture: Some(the_test_picture),
    end: End::Line("boot complete: 2 entries"),
    ..EMPTY
};

/// The screen shows the last of the pictures that `aspis_svg::testing` makes.
fn the_test_picture(p: &Ppm) -> Result<(), String> {
    let size = (p.width as u32, p.height as u32);
    let Some((_, sums)) = CHECKSUMS.iter().find(|(s, _)| *s == size) else {
        return Err(format!("no checksums for {size:?}"));
    };
    let want = sums[sums.len() - 1];
    let pixels = (0..p.height).flat_map(|y| p.row(y));
    let is = checksum(pixels.flat_map(|&[r, g, b]| [b, g, r, 0]));
    match is == want {
        true => Ok(()),
        false => Err(format!("the checksum is {is:#018x}, and not {want:#018x}")),
    }
}

/// Display SVG with a stand-in for the window manager and its clients (C45a;
/// `programs/test-screen`). Until there is a root document the kernel's console
/// stays. Then the screen has the stand-in's picture, with the console's surface
/// in it, whose text is the kernel's, pixel for pixel. A record that the kernel
/// writes while nothing else happens is there too. The kernel writes on until
/// the machine is off, and draws nothing over it.
///
/// QEMU stays when the node goes off, for a last picture of the screen.
const SCREEN: Run = Run {
    name: "screen",
    images: Images::Screen,
    args: "root.test-screen.does=log",
    resolution: Some("1024x768"),
    require: &[
        "display-svg: ready, on a screen of 1024x768",
        "display-svg: it has the display, 1024x768, with the kernel's console: 1",
        "ready test-screen run 1",
        "shutdown: display-svg: finished, after ",
    ],
    reject: SCREENS_REJECT,
    script: &[
        HAS_THE_SCREEN,
        ("test-screen: there is no root document yet", DUMP_CONSOLE),
        ("test-screen: its picture is on the screen", DUMP_PICTURE),
        ("test-screen: the kernel has logged a fault", DUMP_LOGGED),
        ("ever:boot complete: 3 entries", "poweroff"),
        ("ever:power: off, reason 1", DUMP_AFTER),
        ("ever:power: off, reason 1", "qemu:quit"),
    ],
    look: Some(|_| screens::the_picture(&out().join("run-screen"), false)),
    end: End::Off(OPERATOR),
    off_within_s: 60,
    qemu: &["-no-shutdown"],
    ..EMPTY
};
/// The first step of these rows, which waits for the boot alone: that may take
/// most of a step's time on a slow machine. The stand-in says it before all else.
const HAS_THE_SCREEN: (&str, &str) = ("test-screen: it has the screen, ", "");

/// Display SVG has the letters of all fonts that ship, for all text there is. In the
/// test images `screen-times` measures how long that takes.
const HAS_THE_FONTS: (&str, &str) = ("ever:display-svg: 4 fonts are there now", "");
const HAS_THE_LETTERS: (&str, &str) = (
    "display-svg: every letter that was asked for is on the screen",
    "",
);

const DUMP_CONSOLE: &str = dump!("console");
const DUMP_PICTURE: &str = dump!("picture");
const DUMP_LOGGED: &str = dump!("logged");
const DUMP_AFTER: &str = dump!("after");

/// No run of Display SVG's may lose it, its driver or its client.
const SCREENS_REJECT: &[&str] = &[
    "display-svg: the thread that takes keys is held up",
    " panicked: ",
    ": fault ",
    "ended bootfb ",
    "late ",
    "display-svg: the display's driver",
    "display-svg: a batch of the console's text was refused",
];

/// A window manager that shows no root document. The kernel's console stays on
/// the screen, and goes on writing until the machine is off.
const SCREEN_NOBODY: Run = Run {
    name: "screen-nobody",
    args: "root.test-screen.does=wait",
    require: &["display-svg: ready, on a screen of 1024x768"],
    reject: &[
        " panicked: ",
        ": fault ",
        "ended bootfb ",
        "late ",
        "display-svg: it has the display",
    ],
    script: &[
        ("ready display-svg run 1", ""),
        ("test-screen: it has the screen, and shows nothing", ""),
        ("ever:boot complete: 3 entries", DUMP_CONSOLE),
        ("ever:boot complete: 3 entries", "poweroff"),
        ("ever:power: off, reason 1", DUMP_AFTER),
        ("ever:power: off, reason 1", "qemu:quit"),
    ],
    look: Some(|_| screens::the_kernels(&out().join("run-screen-nobody"))),
    ..SCREEN
};

/// A batch of exactly 64 KiB, which goes through a memory object, is shown. One
/// that is longer is refused by the server and by the generated client.
const SCREEN_LARGE: Run = Run {
    name: "screen-large",
    args: "root.test-screen.does=large",
    require: &[
        "test-screen: a batch of 65536 octets is taken",
        "test-screen: one of 65600 is refused by its server: malformed",
        "test-screen: one of 65600 is refused by its client: malformed",
        "ready test-screen run 1",
    ],
    script: &[
        HAS_THE_SCREEN,
        ("test-screen: its picture is on the screen", ""),
    ],
    look: None,
    picture: Some(screens::large),
    end: End::Line("boot complete: 3 entries"),
    off_within_s: 0,
    qemu: &[],
    ..SCREEN
};

/// Display SVG needs a core of its own, so a node with one core leaves it and
/// its client out, and the log says why. The kernel's console stays.
const SCREEN_ONE_CORE: Run = Run {
    name: "screen-1-core",
    smp: 1,
    require: &[
        "not started display-svg: it needs 4 cores, and this node has fewer",
        "not started test-screen: it needs 4 cores, and this node has fewer",
    ],
    script: &[],
    look: None,
    picture: Some(screens::kernels_console),
    end: End::Line("boot complete: 1 entries"),
    off_within_s: 0,
    qemu: &[],
    ..SCREEN
};

/// The runs of the display's driver, of Display SVG and of the stand-in are ended,
/// one after the other. After each the screen has the right picture again:
///
/// - The stand-in doesn't notice the end of the driver, and goes on changing the
///   picture. No change of it is missing on the screen.
/// - After Display SVG's end the stand-in opens the screen again and draws all
///   of it anew. The console's text begins with the ring's oldest record.
/// - After its own end the screen is locked and black until its next run has a
///   root document. That no key gets to anybody meanwhile is a host test's
///   (`crates/display-svg/tests/focus.rs`).
const SCREEN_RESTARTS: Run = Run {
    name: "screen-restarts",
    args: "root.test-screen.does=hold",
    require: &[
        "ended bootfb run 1: stopped",
        "ended display-svg run 1: stopped",
        "ended test-screen run 1: stopped",
        "shutdown: display-svg: finished, after ",
    ],
    order: &[(
        "asking for restart test-screen",
        "display-svg: its window manager is gone",
    )],
    reject: &[
        " panicked: ",
        ": fault ",
        "late ",
        "display-svg: a batch of the console's text was refused",
    ],
    script: &[
        HAS_THE_SCREEN,
        ("test-screen: beat 3 ", dump!("first")),
        ("test-screen: beat 5 ", "restart bootfb"),
        ("ended bootfb run 1: ", ""),
        ("display-svg: it has the display", ""),
        ("test-screen: beat ", ""),
        ("test-screen: beat ", ""),
        ("test-screen: beat ", dump!("driver")),
        ("test-screen: beat ", ""),
        ("test-screen: beat ", "restart display-svg"),
        ("test-screen: its server is gone", ""),
        ("display-svg: it has the display", ""),
        ("test-screen: beat 3 ", dump!("server")),
        ("test-screen: beat 5 ", "restart test-screen"),
        ("display-svg: its window manager is gone", ""),
        (
            "test-screen: there is no root document yet",
            dump!("nobody"),
        ),
        ("test-screen: beat 3 ", dump!("client")),
        ("test-screen: beat 5 ", "poweroff"),
    ],
    look: Some(|_| screens::the_restarts(&out().join("run-screen-restarts"))),
    qemu: &[],
    ..SCREEN
};

/// The font service is stopped, and another run ends in the middle of its work
/// (C44a; `programs/test-screen/src/fonts.rs`). What is on the screen stays there.
/// Letters that nobody has asked for before are U+FFFD without the service, and
/// themselves once it runs again. Nothing waits for it: Display SVG draws, and the
/// attention key works.
///
/// The stand-in shows its pages one after the other, with time between them for what
/// the script does.
const SCREEN_FONTS: Run = Run {
    name: "screen-fonts",
    images: Images::ScreenMemory,
    args: "root.test-screen.does=fonts",
    require: &[
        "ended fonts run 1: stopped",
        "ended fonts run 2: ",
        "ready fonts run 3",
        "display-svg: the font service doesn't answer",
        "display-svg: the font service answers again",
        "ready test-screen run 1",
        "shutdown: fonts: finished, after ",
        "shutdown: display-svg: finished, after ",
    ],
    reject: &[
        "display-svg: the thread that takes keys is held up",
        "display-svg: panicked: ",
        "test-screen: panicked: ",
        "ended bootfb ",
        "ended display-svg ",
        "late ",
        "display-svg: the display's driver",
    ],
    script: &[
        HAS_THE_FONTS,
        HAS_THE_LETTERS,
        ("ever:test-screen: page 1 is there", dump!("first")),
        ("ever:test-screen: page 1 is there", "stop fonts"),
        ("ended fonts run 1: stopped", ""),
        ("display-svg: the font service doesn't answer", ""),
        ("test-screen: page 2 is there", ""),
        // A bind that nobody answers takes a second to end.
        HAS_THE_LETTERS,
        (
            "ever:test-screen: the attention key works",
            dump!("without"),
        ),
        ("ever:test-screen: the attention key works", "restart fonts"),
        ("display-svg: the font service answers again", ""),
        HAS_THE_LETTERS,
        (
            "test-screen: it has waited for the font service",
            dump!("again"),
        ),
        ("test-screen: page 3 comes", "fault fonts"),
        ("ready fonts run 3", ""),
        ("test-screen: all pages are there", dump!("last")),
        ("ever:boot complete: ", "poweroff"),
    ],
    script_step: WHOLE_BOOT,
    look: Some(|_| screens::the_fonts(&out().join("run-screen-fonts"))),
    off_within_s: 60,
    qemu: &[],
    ..SCREEN
};

/// The font service ends while it checks the first file. The next run says which one
/// it was, refuses it and has the others, so windows get their letters from the bold
/// font.
const SCREEN_FONTS_CHECK: Run = Run {
    name: "screen-fonts-check",
    args: "root.test-screen.does=fonts root.fonts.ends-in=noto-sans-mono-regular.ttf",
    require: &[
        "fonts: noto-sans-mono-regular.ttf is refused: ",
        "ready fonts run 2",
        "ready test-screen run 1",
    ],
    script: &[
        ("ever:display-svg: 3 fonts are there now", ""),
        HAS_THE_LETTERS,
        ("ever:test-screen: page 1 is there", dump!("bold")),
        ("ever:boot complete: ", "poweroff"),
    ],
    look: Some(|_| screens::the_next_font(&out().join("run-screen-fonts-check"))),
    ..SCREEN_FONTS
};

/// The kernel panics while Display SVG draws one whole screen after the other.
/// The report is seen whole, and nothing is drawn over it.
const SCREEN_PANIC: Run = Run {
    name: "screen-panic",
    args: "test.on-panic=halt root.test-screen.does=busy",
    require: &[
        "test-screen: the root document is on the screen, and it is locked",
        " changes the kernel panics",
        "KERNEL PANIC: forced by the test trap",
        "panic: on the screen",
    ],
    script: &[],
    look: None,
    picture: Some(|p| whole_screen_report(p).and_then(|()| screens::is_gone(p))),
    end: End::PanicHalted,
    off_within_s: 0,
    qemu: &[],
    ..SCREEN
};

/// Three clients draw, have batches checked and measure texts, each as much as
/// it can. The attention key is pressed 20 times meanwhile, and each time the
/// pad comes within the bound that `programs/test-screen/src/flood.rs` has, with
/// nothing of a client's beside it.
const SCREEN_FLOOD: Run = Run {
    name: "screen-flood",
    images: Images::ScreenMemory,
    args: "root.test-screen.does=flood",
    require: &[
        "test-screen: the floods have begun",
        "test-screen: the floods drew ",
    ],
    // The three make their documents before the floods begin, in 18 s on a
    // laptop. The stand-in itself waits 120 s for that.
    script: &[
        HAS_THE_SCREEN,
        ("test-screen: the floods have begun", ""),
        (
            "test-screen: the pad is up for a picture of it",
            dump!("pad"),
        ),
    ],
    limit_s: LONG,
    script_step: WHOLE_BOOT,
    look: Some(|_| screens::the_pad_in_a_flood(&out().join("run-screen-flood"))),
    end: End::Line("test-screen: the attention key was heard each time"),
    off_within_s: 0,
    qemu: &[],
    ..SCREEN
};

/// Display SVG ends and isn't started again. Its last picture stays for 30 s, and
/// then its driver paints the screen dark.
const SCREEN_DARK: Run = Run {
    name: "screen-dark",
    when: When::Nightly,
    args: "root.test-screen.does=draw",
    script: &[
        HAS_THE_SCREEN,
        ("test-screen: its picture is on the screen", DUMP_PICTURE),
        ("ever:boot complete: 3 entries", "stop display-svg"),
        ("ended display-svg run 1: stopped", ""),
        (
            "bootfb: nobody has claimed the output again: the screen is dark",
            dump!("dark"),
        ),
        ("ever:ended display-svg run 1", "entries"),
    ],
    require: &["ready test-screen run 1"],
    look: Some(|_| screens::the_dark(&out().join("run-screen-dark"))),
    end: End::Line("entry test-screen: run 1, "),
    off_within_s: 0,
    qemu: &[],
    ..SCREEN
};

/// The display's driver is started again while the picture stays as it is, and no
/// frame tells Display SVG of that. It notices all the same, claims the screen
/// again and shows the whole picture, before the driver paints that dark.
const SCREEN_STILL: Run = Run {
    name: "screen-still",
    when: When::Nightly,
    args: "root.test-screen.does=still",
    script: &[
        HAS_THE_SCREEN,
        ("test-screen: its picture is on the screen", ""),
        ("ever:boot complete: 3 entries", "restart bootfb"),
        ("ended bootfb run 1: stopped", ""),
        ("display-svg: it has the display", ""),
        ("test-screen: it has changed nothing for ", dump!("still")),
        ("ever:ended bootfb run 1: stopped", "entries"),
    ],
    require: &[
        "bootfb: ready: output 0 is 1024x768, the kernel has stopped drawing",
        "ready test-screen run 1",
    ],
    reject: &[
        " panicked: ",
        ": fault ",
        "late ",
        "bootfb: nobody has claimed the output again",
        "display-svg: a batch of the console's text was refused",
    ],
    look: Some(|_| screens::the_still(&out().join("run-screen-still"))),
    end: End::Line("entry test-screen: run 1, "),
    off_within_s: 0,
    qemu: &[],
    ..SCREEN
};

/// Letters come in as a keyboard's driver hands them in. Each reaches the
/// surface that has the keys, and no other. The one right after the attention
/// key reaches nobody.
const SCREEN_KEYS: Run = Run {
    name: "screen-keys",
    when: When::Nightly,
    args: "root.test-screen.does=keys",
    require: &["ready test-screen run 1"],
    script: &[],
    look: None,
    end: End::Line("test-screen: each letter reached its reader, and no other"),
    off_within_s: 0,
    qemu: &[],
    ..SCREEN
};

/// Keys and clicks from the machine's own devices reach whom they are for, and
/// nobody else (C45a, step D4).
///
/// - Letters go to the window with the focus. A click gives the other one the
///   focus, and each surface is told which of its elements was hit.
/// - A letter is held while the focus moves. The old window is told of its up,
///   and the new one of neither a repeat nor the up.
/// - F1 to F11 reach the window manager alone, whatever is held beside them.
/// - F12 leads to the pad with a Control key that stays down. The 20 letters
///   right behind it reach nobody.
/// - A passphrase in the pad is as many dots on the screen, and nowhere in the
///   log.
///
/// QEMU makes one group of all events of a command, and no real keyboard has one
/// as long as 20 letters. So each letter has two commands of its own, without a
/// pause.
const SCREEN_TYPING: Run = Run {
    name: "screen-typing",
    images: Images::ScreenInput,
    keyboards: true,
    args: "root.test-screen.late-ms=2500",
    require: &[
        "display-svg: it has the display, 1024x768, with the kernel's console: 1",
        "ready test-screen run 1",
    ],
    script_step: WHOLE_BOOT,
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:test-screen: it waits for F12", "keys:20 f12"),
        ("test-screen: the pad is ready", "keys:20 ret"),
        ("test-screen: the pad had 0 letters", ""),
        (FIRST_HAS_IT, "keys:0 a s p e n"),
        (
            "test-screen: the first window: 5 down, 5 up, 0 lost, ",
            "keys:20 place:25616,27328 button:left",
        ),
        (
            "test-screen: a click in the second window, on element 1",
            "",
        ),
        (SECOND_HAS_IT, "keys:0 b i r c h"),
        (
            "test-screen: the second window: 5 down, 5 up, 0 lost, ",
            dump!("two"),
        ),
        // The title of the first window. `q` is held for some 5 s, and Shift,
        // which counts nowhere after the click until it is pressed again.
        (IS_UP, "keys:1200 +q +shift place:22416,8341 button:left"),
        (
            "ever:test-screen: a click in the first window, on element 2",
            "",
        ),
        (
            "ever:test-screen: the second window: 7 down, 7 up, 0 lost, ",
            "keys:0 -q x -shift",
        ),
        (
            "test-screen: the first window: 6 down, 6 up, 0 lost, 0 repeated",
            // The bar, a frame and the ground of the root document.
            "keys:20 place:22416,704 button:left",
        ),
        (
            "test-screen: a click in the root document, on element 2",
            "keys:20 place:20432,10688 button:left",
        ),
        (
            "test-screen: a click in the root document, on element 10",
            "keys:20 place:32016,2581 button:left",
        ),
        (
            "test-screen: a click in the root document, on element 1",
            FUNCTION_KEYS,
        ),
        ("test-screen: its own keys: 44 down, 44 up", ""),
        (
            // The three modifiers.
            "ever:test-screen: the first window: 9 down, 9 up, 0 lost, 0 repeated",
            "keys:0 +ctrl f12 a b c d e f g h i j k l m n o p q r s t",
        ),
        ("test-screen: the pad is ready", "keys:0 -ctrl"),
        // Of the Control key alone. The stand-in reads its up before the pad
        // comes or after, since it is on another stream than F12.
        (
            "ever:test-screen: the first window: 10 down, 10 up, ",
            "type-letters:0",
        ),
        (
            "test-screen: the pad: 34 down, 34 up, 0 lost, ",
            dump!("dots"),
        ),
        (IS_UP, "keys:20 ret"),
        ("test-screen: the pad had 34 letters", ""),
        (FIRST_HAS_IT, "keys:0 y"),
        (
            "test-screen: the first window: 11 down, 11 up, 0 lost, ",
            dump!("after"),
        ),
        (IS_UP, "poweroff"),
    ],
    look: Some(|seen| {
        typed::keys_and_letters(seen, FIXED)?;
        screens::the_letters(&out().join("run-screen-typing"), FIXED.len() as u32)
    }),
    qemu: &[],
    ..SCREEN
};
/// This comes at the end of the boot, so a row that begins with it gives that step
/// [`WHOLE_BOOT`].
const BOTH_DRIVERS: (&str, &str) = ("virtio-input: the input server has the device", "");
const FIRST_HAS_IT: &str = "test-screen: the first window has the focus";
const SECOND_HAS_IT: &str = "test-screen: the second window has the focus";
/// F1 to F11, alone and with each modifier.
const FUNCTION_KEYS: &str = "keys:10 f1 f2 f3 f4 f5 f6 f7 f8 f9 f10 f11 \
    +shift f1 f2 f3 f4 f5 f6 f7 f8 f9 f10 f11 -shift \
    +ctrl f1 f2 f3 f4 f5 f6 f7 f8 f9 f10 f11 -ctrl \
    +alt f1 f2 f3 f4 f5 f6 f7 f8 f9 f10 f11 -alt";

/// The arrow points at each corner of the screen and at the middle of each edge.
/// More than a second after it moved it is gone, and at once when a key goes
/// down. The text cursor is in the window with the focus alone, and never beside
/// the arrow.
///
/// Each picture comes 300 ms after the last movement. The exact second is a host
/// test's matter (`crates/display-svg/tests/arrow.rs`).
const SCREEN_POINTER: Run = Run {
    name: "screen-pointer",
    images: Images::ScreenInput,
    keyboards: true,
    args: "",
    require: &["ready test-screen run 1"],
    script_step: WHOLE_BOOT,
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:test-screen: it waits for F12", "keys:20 f12"),
        ("test-screen: the pad is ready", "keys:20 ret"),
        // Each comes from somewhere else, so that it moves.
        (FIRST_HAS_IT, "keys:300 place:25616,12821 rest"),
        (IS_UP, dump!("window")),
        (IS_UP, "keys:300 place:0,0 rest"),
        (IS_UP, dump!("top-left")),
        (IS_UP, "keys:300 place:16400,0 rest"),
        (IS_UP, dump!("top")),
        (IS_UP, "keys:300 place:32767,0 rest"),
        (IS_UP, dump!("top-right")),
        (IS_UP, "keys:300 place:0,16405 rest"),
        (IS_UP, dump!("left")),
        (IS_UP, "keys:300 place:32767,16405 rest"),
        (IS_UP, dump!("right")),
        (IS_UP, "keys:300 place:0,32767 rest"),
        (IS_UP, dump!("bottom-left")),
        (IS_UP, "keys:300 place:16400,32767 rest"),
        (IS_UP, dump!("bottom")),
        (IS_UP, "keys:300 place:32767,32767 rest"),
        (IS_UP, dump!("bottom-right")),
        (IS_UP, "keys:2000 place:16400,16405 rest"),
        (IS_UP, dump!("gone")),
        // The text cursor's block is on for half a second after a key goes down.
        (IS_UP, "keys:250 place:8000,8000 +a rest"),
        (IS_UP, dump!("one")),
        (IS_UP, "keys:250 -a place:9000,8000 +b rest"),
        (IS_UP, dump!("two")),
        (IS_UP, "keys:250 -b place:8000,9000 +c rest"),
        (IS_UP, dump!("three")),
        (IS_UP, "keys:0 -c"),
        (
            "test-screen: the first window: 3 down, 3 up, 0 lost, ",
            "poweroff",
        ),
    ],
    look: Some(|_| screens::the_arrow(&out().join("run-screen-pointer"))),
    qemu: &[],
    ..SCREEN
};

/// Nothing of what was typed at the pad is in the machine's memory: not after
/// the entry, not while a key is held at a window after it, and not after F12
/// in the middle of an entry ([`typed::not_in_memory`]).
///
/// More than a second goes by before each search. A driver has a millisecond in
/// 20 of its core, and makes one more call a second after its last one.
const SCREEN_SECRET: Run = Run {
    name: "screen-secret",
    images: Images::ScreenInput,
    keyboards: true,
    args: "",
    require: &["ready test-screen run 1"],
    script_step: WHOLE_BOOT,
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:test-screen: it waits for F12", "qemu:stop"),
        (IS_UP, DUMP_BEFORE),
        (IS_UP, "qemu:cont"),
        (IS_UP, "keys:20 f12"),
        (
            "test-screen: the pad is ready",
            "keys:20 a s p e n 4 kp_multiply",
        ),
        (
            "test-screen: the pad: 7 down, 7 up, 0 lost, ",
            "keys:1200 rest*2",
        ),
        (IS_UP, "qemu:stop"),
        (IS_UP, DUMP_TYPED),
        (IS_UP, "qemu:cont"),
        (IS_UP, "keys:20 ret"),
        ("test-screen: the pad had 7 letters", ""),
        // `y` isn't one of the letters. It repeats.
        (FIRST_HAS_IT, "keys:1500 +y rest"),
        (IS_UP, "qemu:stop"),
        (IS_UP, DUMP_HELD),
        (IS_UP, "qemu:cont"),
        (IS_UP, "keys:20 -y f12"),
        (
            "test-screen: the pad is ready",
            "keys:20 a s p e n 4 kp_multiply f12",
        ),
        ("test-screen: the pad is ready", "keys:1500 rest*2"),
        (IS_UP, "qemu:stop"),
        (IS_UP, DUMP_ENDED),
        (IS_UP, "qemu:cont"),
        (IS_UP, "poweroff"),
    ],
    look: Some(|seen| {
        typed::driver_says_little(seen)?;
        let of = |name| out().join("run-screen-secret").join(name);
        let after = ["typed.mem", "held.mem", "ended.mem"].map(of);
        typed::not_in_memory(&of("before.mem"), &after)
    }),
    qemu: &[],
    end: End::Off(OPERATOR),
    // With the time to write a GiB down.
    off_within_s: 120,
    ..SCREEN
};
const DUMP_TYPED: &str =
    r#"qemu:pmemsave {"val": 1073741824, "size": 1073741824, "filename": "typed.mem"}"#;

/// A program's window asks for a passphrase, and its window manager does nothing
/// at all after F12. The picture has neither window all the same, and what is
/// typed then reaches nobody.
const SCREEN_TRICK: Run = Run {
    name: "screen-trick",
    images: Images::ScreenInput,
    keyboards: true,
    args: "root.test-screen.does=trick",
    require: &["ready test-screen run 1"],
    reject: &[
        "display-svg: the thread that takes keys is held up",
        " panicked: ",
        ": fault ",
        "ended bootfb ",
        "late ",
        "display-svg: the display's driver",
        "test-screen: the first window: ",
        "test-screen: the second window: ",
        "test-screen: the pad: ",
        "test-screen: the root document: ",
        "test-screen: its own keys: ",
    ],
    script_step: WHOLE_BOOT,
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:test-screen: it waits for F12", "keys:20 f12"),
        (FIRST_HAS_IT, dump!("before")),
        (IS_UP, "keys:0 f12"),
        (
            "test-screen: F12 was pressed 2 times, and it does nothing",
            dump!("pressed"),
        ),
        // A click shows the arrow, and the next key takes it away.
        (IS_UP, "keys:10 button:left a s p e n f1 ret"),
        (IS_UP, dump!("typed")),
        (IS_UP, "keys:0 f12"),
    ],
    look: Some(|_| screens::the_trick(&out().join("run-screen-trick"))),
    end: End::Line("test-screen: F12 was pressed 3 times, and it does nothing"),
    // The counts would come after that.
    linger_ms: 2_000,
    off_within_s: 0,
    qemu: &[],
    ..SCREEN
};

/// The window manager ends until the root server gives up on it. The screen is
/// black, and 30 s later it has one fixed sentence and nothing else, which
/// neither the attention key nor letters nor a click change.
const SCREEN_GONE: Run = Run {
    name: "screen-gone",
    when: When::Nightly,
    images: Images::ScreenInput,
    keyboards: true,
    args: "",
    require: &["ready test-screen run 4"],
    reject: &[
        "display-svg: the thread that takes keys is held up",
        " panicked: ",
        "ended bootfb ",
        "ended display-svg run 1: fault",
        "ready test-screen run 5",
        "late ",
        "display-svg: the display's driver",
    ],
    script_step: WHOLE_BOOT,
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:test-screen: it waits for F12", "keys:20 f12"),
        ("test-screen: the pad is ready", "keys:20 ret"),
        (FIRST_HAS_IT, "fault test-screen"),
        ("ready test-screen run 2", "fault test-screen"),
        ("ready test-screen run 3", "fault test-screen"),
        ("ready test-screen run 4", "fault test-screen"),
        ("test-screen ended 4 times in 60 s, and stays stopped", ""),
        (IS_UP, "keys:1000 rest*2"),
        (IS_UP, dump!("black")),
        (IS_UP, "keys:5000 a rest*7"),
        (IS_UP, dump!("says")),
        (
            IS_UP,
            "keys:300 place:16400,16405 button:left f12 a s p e n ret rest",
        ),
        (IS_UP, dump!("after")),
        (IS_UP, "poweroff"),
    ],
    look: Some(|_| screens::the_end(&out().join("run-screen-gone"))),
    qemu: &[],
    ..SCREEN
};

/// The keyboard's driver ends while a letter is held, twice, and once the
/// tablet's too. The window that has the focus is told that the letter is up
/// and that input was lost, and no letter goes on repeating. What is typed after
/// that comes from the driver's next run, whose session has the place of the
/// last one's.
const SCREEN_INPUT_RESTART: Run = Run {
    name: "screen-input-restart",
    when: When::Nightly,
    images: Images::ScreenInput,
    keyboards: true,
    args: "",
    require: &["ready test-screen run 1"],
    reject: &[
        "display-svg: the thread that takes keys is held up",
        " panicked: ",
        "ended bootfb ",
        "ended display-svg run 1: fault",
        "ended test-screen run 1: fault",
        "late ",
        "display-svg: the display's driver",
        "test-screen: the second window: ",
    ],
    script_step: WHOLE_BOOT,
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:test-screen: it waits for F12", "keys:20 f12"),
        ("test-screen: the pad is ready", "keys:20 ret"),
        (FIRST_HAS_IT, "keys:700 +q rest"),
        (IS_UP, "fault virtio-input-0"),
        (BOTH_DRIVERS.0, ""),
        // It is the next run that says so: it can't know what came between.
        (
            "test-screen: the first window: 1 down, 1 up, 1 lost, ",
            "keys:0 -q a b",
        ),
        (
            "test-screen: the first window: 3 down, 3 up, 1 lost, ",
            "keys:700 +x rest",
        ),
        (IS_UP, "fault virtio-input-0"),
        (BOTH_DRIVERS.0, "keys:0 -x"),
        (
            "ever:test-screen: the first window: 4 down, 4 up, 2 lost, ",
            "",
        ),
        (IS_UP, "fault virtio-input-1"),
        (
            BOTH_DRIVERS.0,
            "keys:20 place:25616,27328 place:22416,8341 button:left",
        ),
        ("test-screen: a click in the first window, on element 2", ""),
        (IS_UP, "keys:0 c"),
        ("test-screen: the first window: 5 down, 5 up, ", "poweroff"),
    ],
    look: None,
    qemu: &[],
    ..SCREEN
};

/// The same picture on the second configuration, with 8 cores.
const SCREEN_8_CORES: Run = Run {
    name: "screen-8-cores",
    config: "max-v3",
    smp: 8,
    when: When::Nightly,
    look: Some(|_| screens::the_picture(&out().join("run-screen-8-cores"), false)),
    ..SCREEN
};

/// And the restarts.
const SCREEN_RESTARTS_8_CORES: Run = Run {
    name: "screen-restarts-8-cores",
    config: "max-v3",
    smp: 8,
    when: When::Nightly,
    look: Some(|_| screens::the_restarts(&out().join("run-screen-restarts-8-cores"))),
    ..SCREEN_RESTARTS
};

/// How long a letter takes from the keyboard to the screen: 20 while nothing else
/// happens, and 20 each while another client's window scrolls in either way
/// (`crate::letters`, which says the numbers and judges none but by a wide bound).
///
/// Each letter comes 0.6 s after the one before.
const SCREEN_ECHO: Run = Run {
    name: "screen-echo",
    when: When::Nightly,
    images: Images::ScreenInput,
    keyboards: true,
    args: "root.test-screen.does=echo",
    require: &["ready test-screen run 1"],
    script_step: WHOLE_BOOT,
    script: &ECHO_STEPS,
    look: Some(crate::letters::took),
    qemu: &[],
    ..SCREEN
};
const TWENTY_LETTERS: &str = "keys:300 a b c d e f g h i j k l m n o p q r s t";
const ECHO_STEPS: [(&str, &str); 12] = [
    BOTH_DRIVERS,
    BOTH_DRIVERS,
    ("ever:test-screen: it waits for F12", "keys:20 f12"),
    (
        "test-screen: next: 20 letters, and nothing else",
        TWENTY_LETTERS,
    ),
    // F24 has Display SVG's test build say what it measured.
    (
        "test-screen: its 20 letters are on the screen, and nothing else",
        "keys:20 f24",
    ),
    ("display-svg: measured: stacks: ", ""),
    (
        "ever:test-screen: next: 20 letters, while another client scrolls",
        TWENTY_LETTERS,
    ),
    (
        "test-screen: its 20 letters are on the screen, while another client scrolls",
        "keys:20 f24",
    ),
    ("display-svg: measured: stacks: ", ""),
    (
        "ever:test-screen: next: 20 letters, while another client scrolls by its group",
        TWENTY_LETTERS,
    ),
    (
        "test-screen: its 20 letters are on the screen, while another client scrolls by its group",
        "keys:20 f24",
    ),
    ("display-svg: measured: stacks: ", "poweroff"),
];

/// The same steps, but the node stays on until its key service has an identity.
/// The letters may be done first, and then the disk's slot would be empty.
const FULL_ECHO_STEPS: [(&str, &str); ECHO_STEPS.len() + 1] = {
    let mut steps = [("ever:keys: has identity 1 of this disk", "poweroff"); ECHO_STEPS.len() + 1];
    let mut n = 0;
    while n < ECHO_STEPS.len() {
        steps[n] = ECHO_STEPS[n];
        n += 1;
    }
    steps[n - 1].1 = "";
    steps
};

/// The same on a node with every server, while the key service searches for the
/// primes of the node's first key on the display server's core. How long that
/// takes is chance, half a minute or some. The log has `keys: has identity` when
/// it is over, and letters after that have the core to themselves for a while.
const FULL_SCREEN_ECHO: Run = Run {
    name: "full-screen-echo",
    when: When::ByHand,
    images: Images::FullScreen,
    types: FIRST_START,
    require: &[
        "ready test-screen run 1",
        "keys: the disk is new, and gets an identity",
    ],
    script: &FULL_ECHO_STEPS,
    limit_s: LONG,
    script_step: WHOLE_BOOT,
    off_within_s: 90,
    store: Some(Store::Once),
    ..SCREEN_ECHO
};

/// Every server that a node has so far, with the display server at each of its
/// limits, both input drivers and the power key (C45a, step D4; ADR 0081). Each
/// server that has something to finish does, and the log has how long the
/// shutdown's own work took, which is what `aspis_boot::shutdown::WORK_MS` is
/// for.
///
/// The stand-in has no keys of its own here, so it asks for each F12.
const FULL_SCREEN: Run = Run {
    name: "full-screen",
    images: Images::FullScreen,
    keyboards: true,
    resolution: Some("1024x768"),
    args: "root.keys.test-key=0",
    require: &[
        KEY_OFF,
        "test-screen: one more surface is refused: surfaces",
        "test-screen: more pixels are refused: pixels",
        " octets fill the documents",
        "shutdown: display-svg: finished, after ",
        "shutdown: display-svg's memory is cleared, after ",
        "shutdown: keys: finished, after ",
        "shutdown: network-time: finished, after ",
        "shutdown: ip-server: finished, after ",
        TIME_FINISHED,
        "shutdown: names: finished, after ",
        "shutdown: bootfb: finished, after ",
        "shutdown: storage: finished, after ",
        "shutdown: virtio-blk: finished, after ",
        "shutdown: pcie: finished, after ",
        "shutdown: entropy: finished, after ",
        "shutdown: keys's memory is cleared, after ",
        "13 finished, 0 unfinished, 0 no answer, 0 bad answer, 0 not running; ",
    ],
    script: &[
        ("ever:test-screen: it waits for F12, time 1", "keys:20 f12"),
        ("ever:test-screen: it waits for F12, time 2", "keys:20 f12"),
        ("ever:boot complete: ", ""),
        ("ever:test-screen: all pixels are drawn", ""),
        ("ever:test-screen: it waits for F12, time 3", "keys:20 f12"),
        ("test-screen: every limit is reached", "jobs"),
        ("ever:keys: has identity 1 of this disk, at its start 1", ""),
        ("ever:ip-server: has the address fe80::", ""),
        (TIME_CLIENT, ""),
        ("ever:ready power-key run 1", "qemu:system_powerdown"),
        (PRESSED, ""),
    ],
    ..FULL
};

/// Every limit of Display SVG's reached, on a node whose memory server lends its
/// pages: the server lives, refuses more, and answers the attention key. The
/// log has its pages (`jobs`) and how long the shutdown took to clear them.
const SCREEN_FULL: Run = Run {
    name: "screen-full",
    images: Images::ScreenMemory,
    when: When::Nightly,
    args: "root.test-screen.does=fill",
    require: &[
        "test-screen: one more surface is refused: surfaces",
        "test-screen: more pixels are refused: pixels",
        " octets fill the documents",
        "shutdown: display-svg: finished, after ",
        "shutdown: display-svg's memory is cleared, after ",
    ],
    script: &[
        ("ready display-svg run 1", "jobs"),
        ("test-screen: all pixels are drawn", ""),
        (" fill the window manager's part", ""),
        ("test-screen: every limit is reached", "jobs"),
        ("jobs of test-screen: ", "poweroff"),
    ],
    // The texts of the window manager's part take 19 s on a laptop, and those
    // of the clients 29.
    limit_s: LONG,
    script_step: WHOLE_BOOT,
    look: None,
    end: End::Off(OPERATOR),
    off_within_s: 60,
    qemu: &[],
    ..SCREEN
};

/// How long Display SVG takes for a letter, a row, a window that scrolls in both
/// ways that there are, one that is moved, a click that raises one, the pointer,
/// the whole screen, and from the attention key to the pad, quiet and flooded
/// (`programs/test-screen/src/times.rs`). `crate::letters` has a line for each,
/// with its parts. Nothing judges the numbers.
const SCREEN_TIMES: Run = Run {
    name: "screen-times",
    images: Images::ScreenMemory,
    when: When::ByHand,
    args: "root.test-screen.does=times",
    require: &["display-svg: measured: ", "bootfb: measured: "],
    script: &[],
    look: Some(crate::letters::times),
    limit_s: LONG,
    end: End::Line("test-screen: all is measured"),
    off_within_s: 0,
    qemu: &[],
    ..SCREEN
};

/// The shell in a pad, without a screen (C87; `programs/shell`): a stand-in for
/// dm types all of `crates/commands/tests/typed.txt` and compares what the pad
/// shows, and one for the node manager answers what the tests on the host have
/// answered (`programs/test-dm`). Then somebody else is refused each command of
/// the node's, a STOP ends a line whose server is silent and one that loops, a
/// shell dies in a change, and `lo` ends the login.
///
/// `jobs` says how many pages the shell has when it is ready and when all of the
/// list has run. The two ends of a shell that are its own, and its death, are
/// what [`NEVER`] has of other programs.
const SHELL: Run = Run {
    name: "shell",
    images: Images::Shell,
    require: &[
        "ready shell run 1",
        "lines show what they must",
        "a y that was typed ahead answered no question",
        "a STOP at a silent server: the next line ran after ",
        "Tab found a name that nobody can type",
        "a STOP at a loop: the shell ended after ",
        "dm says of the dead shell's change that nobody knows",
        "lo ended the login, and the next one has a shell",
        "ready shell run 4",
    ],
    reject: &["FAILED: ", " panicked: ", ": fault "],
    script: &[
        ("ready shell run 1", "jobs"),
        (
            "commands of the node's are refused to somebody else",
            "jobs",
        ),
    ],
    // The first waits for all of the list.
    script_step: 300,
    end: End::Line("all of the play is done"),
    limit_s: 420,
    ..EMPTY
};

/// Two people who type the shell's commands at the real node manager, in the
/// realm that the ceremony founds (C87, C39a): a guest, who may do what everybody
/// may, and the first administrator. The stand-in for dm types, and shows their
/// tokens (`programs/test-dm/src/person.rs`). It panics if anybody may do what
/// isn't theirs, or may not do what is.
///
/// What the pad shows is this node's own, so [`SHELL`] has the exact lines. In
/// the end the administrator types `shut` and says yes, and the node goes off.
/// How long each line took is for people to read.
const SHELL_NODE: Run = Run {
    name: "shell-node",
    images: Images::ShellNode,
    when: When::Nightly,
    config: "max-v3",
    require: &[
        "ready shell run 1",
        "test-dm: the node manager knows the guest",
        "test-dm: Guest, date: 1 lines after ",
        "test-dm: Guest, netstat: ",
        "test-dm: Guest, pst -s: ",
        "test-dm: Guest, logs -last 5: refused",
        "test-dm: Guest, calendar ",
        "test-dm: Administrator, date: 1 lines after ",
        "test-dm: Administrator, netstat: ",
        "test-dm: Administrator, pst -s: ",
        "test-dm: Administrator, logs -last 5: ",
        "test-dm: Administrator, calendar ",
        "test-dm: lusr without a login service: ",
        "test-dm: a guest can't shut the node down",
        "test-dm: all of it was as it should be, and now the node goes off",
        " asks to turn the node off: it begins",
        "shutdown: off, reason 1 (an operator), asked for by node; ",
    ],
    reject: &[
        "FAILED: ",
        " panicked: ",
        " panics: ",
        ": fault ",
        "started pdp run 2",
        "started tree run 2",
        "started node run 2",
        "started shell run 2",
        "started dm run 2",
        "not started ",
    ],
    script: &[
        // Steps on the way, as in `node`.
        ("the condition gate holds", ""),
        ("started pdp run 1 ", ""),
        ("test-dm: the node manager knows the guest", ""),
        ("test-dm: Administrator, logs -last 5: ", "jobs"),
    ],
    also: &["jobs of node: "],
    end: End::Off(OPERATOR),
    off_within_s: 20,
    limit_s: 300,
    ..EMPTY
};

/// dm on the real screen (C46a): what a person at a test image does first, and
/// what the shell's commands show of the node ([`dm_screens::the_first_commands`]).
///
/// Before that somebody types a passphrase where none is asked for. No picture
/// shows it, and it is in no memory soon after ([`typed::not_in_memory`]).
const DM: Run = Run {
    name: "dm",
    images: Images::Dm,
    when: When::Nightly,
    keyboards: true,
    resolution: Some(qemu::FIRMWARES_SIZE),
    card: Some(qemu::PERSONS_SIZE),
    types: FIRST_START,
    require: &["ready dm run 1", "process-manager: program 1: ready"],
    reject: DM_NEVER,
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready processes run 1", ""),
        // A machine that is stopped says no more.
        (IS_UP, ""),
        ("screen:Press F12.", "qemu:stop"),
        (IS_UP, DUMP_BEFORE),
        (IS_UP, "qemu:cont"),
        (IS_UP, "keys:20 f12"),
        (
            "screen:Do not type one. Press Enter.",
            "keys:20 a s p e n 4 kp_multiply",
        ),
        (IS_UP, "keys:1500 rest*2"),
        (IS_UP, "qemu:stop"),
        (IS_UP, DUMP_TYPED),
        (IS_UP, "qemu:cont"),
        ("screen:Do not type one. Press Enter. && !$", "keys:20 ret"),
        (
            "screen:$ && Test image: nobody is logged in",
            "keys:1500 rest*2",
        ),
        (IS_UP, "qemu:stop"),
        (IS_UP, DUMP_ENDED),
        (IS_UP, "qemu:cont"),
        (IS_UP, "line:help"),
        // All of it has room on this screen. The input line is empty again.
        ("screen:help pipes && line:$@4,970", "line:ld /services"),
        ("screen:$ ld /services && 2 entries", "line:pst"),
        // With the one shell that there is.
        ("screen:$ pst && 23 processes", "line:obty /"),
        ("screen:$ obty / && aspis.directory", "line:netstat"),
        ("screen:$ netstat && value && fe80::", "line:frobnicate"),
        ("screen:$ frobnicate && ? (", ""),
        // The minute between two of these has nothing but the clock in it.
        ("dm: measured: in the last minute: ", ""),
        // Whoever comes back finds everything as it was.
        ("dm: measured: in the last minute: ", "line:wd"),
        ("screen:$ wd", "poweroff"),
    ],
    script_step: WHOLE_BOOT,
    look: Some(|seen| {
        let run = out().join("run-dm");
        // First, since it removes its files, of a GiB each.
        let after = ["typed.mem", "ended.mem"].map(|name| run.join(name));
        typed::not_in_memory(&run.join("before.mem"), &after)?;
        typed::driver_says_little(seen)?;
        typed::is_said_nowhere(seen, "aspen")?;
        dm_screens::the_first_commands(&run, seen, 11)?;
        dm_screens::the_rest(seen)
    }),
    end: End::Off(OPERATOR),
    // With the time to write a GiB down.
    off_within_s: 120,
    // Emulated on a developer's machine, as the night does it, dm's rows took 90 to 235 s
    // beside other work. CI's runners take two to three times as long.
    limit_s: LONGER,
    store: Some(Store::Once),
    ..EMPTY
};

/// Everybody starts once in dm's runs, no shell ends, and nobody is late.
const DM_NEVER: &[&str] = &[
    "FAILED: ",
    " panicked: ",
    ": fault ",
    "started dm run 2",
    "started display-svg run 2",
    "started processes run 2",
    "process-manager: program 1: ended",
    "process-manager: program 2: ended",
    ": crashed, or ended with an error",
    "display-svg: the thread that takes keys is held up",
    "not started ",
    "late ",
    "no answer from ",
];

/// The same but for the shells, each of which ends in order with its pad. That none
/// ended in another way is for the row's `look` to see.
const DM_LOOK_NEVER: &[&str] = &[
    "FAILED: ",
    " panicked: ",
    ": fault ",
    "started dm run 2",
    "started display-svg run 2",
    "started processes run 2",
    "display-svg: the thread that takes keys is held up",
    "not started ",
    "late ",
    "no answer from ",
];

/// Shift with F10 closes the pad in front, and with F1 opens another, 16 times.
const DM_16_MORE: &str = "keys:20 +shift f10 f1 f10 f1 f10 f1 f10 f1 f10 f1 f10 f1 f10 f1 f10 f1 \
    f10 f1 f10 f1 f10 f1 f10 f1 f10 f1 f10 f1 f10 f1 f10 f1 -shift";

/// How dm looks, and that each of its keys and a click do what they are for
/// ([`dm_screens::the_windows`]). Each new pad has a shell of its own, until none
/// is free.
///
/// This one has the firmware's screen of 1024x768 and no graphics card, as somebody
/// has it who starts with `--no-gpu`.
const DM_LOOK: Run = Run {
    name: "dm-look",
    card: None,
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready processes run 1", ""),
        ("screen:Press F12.", "keys:20 f12"),
        ("screen:Do not type one. Press Enter.", "keys:20 ret"),
        (
            "screen:$ && Test image: nobody is logged in",
            "line:ld /services",
        ),
        // 3: a second pad, with a shell of its own.
        ("screen:$ && 2 entries", "keys:20 +shift f1 -shift"),
        // A third one, by its name on dm's line.
        ("screen:pad0001 && $ && !2 entries", "keys:20 f1 c p ret"),
        // 5: each key goes to the window that has the focus.
        ("screen:pad0002 && !Command: cp", "keys:20 b i r c h"),
        ("screen:$ birch", "keys:20 f2 e l m"),
        (
            "screen:$ elm && $ birch && !pad0001",
            "keys:20 +shift f2 -shift w",
        ),
        // In the text of the first pad.
        (
            "screen:$ birchw && $ elm",
            "keys:20 place:12800,12800 button:left x",
        ),
        // 9: marks, copies, pastes, takes that back, and cuts.
        ("screen:$ elmx", "keys:20 f5 left*3 f6 f7"),
        ("screen:$ elmxlmx", "keys:20 +shift f7 -shift"),
        (
            "screen:$ elmx && !elmxlmx",
            "keys:20 f5 right*2 +shift f6 -shift",
        ),
        // 12: the last line again, and what stops one.
        ("screen:$ ex && !$ elmx", "keys:20 right backspace*2 f8 z"),
        (
            "screen:$ ld /servicesz",
            "keys:20 backspace ret p s t spc minus r spc 3 6 0 0 ret",
        ),
        (
            "screen:$ pst -r 3600 && processes",
            "keys:20 +shift f8 -shift",
        ),
        ("screen:Stopped.", "keys:20 f9"),
        // 16: held. Then let go, and to the back.
        ("screen:H && $", "keys:20 f9 f3"),
        (
            "screen:pad0000 && pad0001 && !Stopped.",
            "keys:20 +shift f3 -shift",
        ),
        (
            "screen:Hidden: 1 && !pad0000",
            "keys:20 f1 w i spc minus w ret",
        ),
        // 19: a letter behind Enter shows that the size is changed.
        (
            "screen:pad0000 && !Hidden: && !pad0001",
            "keys:20 f4 left*4 up*4 ret q",
        ),
        ("screen:$ q", "keys:20 +shift f4 -shift right*4 down*2"),
        // 21: the words are there with the first arrow, so the picture that is
        // judged comes later.
        ("screen:The arrows move it.", "keys:800 rest"),
        (
            "screen:The arrows move it. && $ q && pad0000",
            "keys:20 ret r",
        ),
        ("screen:$ qr", "keys:20 f11 s"),
        ("screen:$ qrs && !Console", "keys:20 f11 t"),
        ("screen:$ qrst && Console", "keys:20 +shift f9 -shift"),
        // 26: help, which has a window.
        ("screen:pad0003  Help && The pad itself", "keys:20 f10"),
        (
            "screen:$ qrst && !pad0003",
            "keys:20 place:27200,12800 button:left +shift f10 -shift",
        ),
        // 28: its shell is a program that runs.
        ("screen:A program runs in pad0002.", "keys:20 ret"),
        // Two more pads get the last shells, and the next one none.
        ("screen:$ qrst && !pad0002", "keys:20 +shift f1*3 -shift"),
        // 30: more pads than dm has places to listen at, one after the other.
        // Whatever a closed one leaves behind, the last can't be typed into.
        (
            "screen:pad0006 && The new pad waits for a shell that is free.",
            DM_16_MORE,
        ),
        ("screen:pad0022", DM_16_MORE),
        ("screen:pad0038", DM_16_MORE),
        ("screen:pad0054", DM_16_MORE),
        ("screen:pad0070", "keys:20 q u i t e"),
        ("screen:pad0070 && quite", "poweroff"),
    ],
    look: Some(|seen| {
        // A shell's bad ends have several statuses, and its next run hides each.
        if let Some(line) = lines::crashed(seen, &[]) {
            return Err(format!("a program ended badly: {line}"));
        }
        dm_screens::the_windows(&out().join("run-dm-look"))
    }),
    reject: DM_LOOK_NEVER,
    ..DM
};

/// Takes hold of a window at a pixel of the screen, and pulls it to another one.
macro_rules! pulls {
    ($from:literal, $to:literal) => {
        concat!("keys:20 at:", $from, " +button:left at:", $to)
    };
}
use pulls;
const LETS_GO: &str = "keys:20 -button:left";
/// Steps that leave the last thing said in dm's output window the same, whatever was
/// there.
const NONSENSE: &str = "keys:20 f1 n o n s e n s e ret";

/// The mouse moves windows and gives them another size, on the screen of a person's
/// window ([`dm_screens::the_drags`]). Each step waits for the picture: the hollow
/// rectangle at its place to the pixel, and after the release the window there.
///
/// **Keys and the mouse have no order between them,** since each has a driver of its
/// own. So a key comes only once the screen shows what the mouse did, and the other
/// way round.
const DM_DRAG: Run = Run {
    name: "dm-drag",
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready processes run 1", ""),
        ("screen:Press F12.", "keys:20 f12"),
        ("screen:Do not type one. Press Enter.", "keys:20 ret"),
        // The right side, the lower one, all of it, the left side and the upper one.
        // The window stays where it is until the button is up.
        (
            "screen:$ && window:pad0000@0,30,725,964 && window:Console@725,30,555,964",
            pulls!("724,500", "524,500"),
        ),
        ("screen:hollow:0,30,525,964 && line:pad0000@7,35", LETS_GO),
        (
            "screen:window:pad0000@0,30,525,964",
            pulls!("250,993", "250,693"),
        ),
        ("screen:hollow:0,30,525,664 && line:pad0000@7,35", LETS_GO),
        (
            "screen:window:pad0000@0,30,525,664",
            pulls!("250,44", "450,144"),
        ),
        (
            "screen:hollow:200,130,525,664 && line:pad0000@7,35",
            LETS_GO,
        ),
        (
            "screen:window:pad0000@200,130,525,664 && window:Console@725,30,555,964",
            pulls!("200,400", "150,400"),
        ),
        ("screen:hollow:150,130,575,664", LETS_GO),
        (
            "screen:window:pad0000@150,130,575,664",
            pulls!("400,130", "400,100"),
        ),
        ("screen:hollow:150,100,575,694", LETS_GO),
        // Each corner, and the sign.
        (
            "screen:window:pad0000@150,100,575,694",
            pulls!("150,100", "110,60"),
        ),
        ("screen:hollow:110,60,615,734", LETS_GO),
        (
            "screen:window:pad0000@110,60,615,734",
            pulls!("724,60", "704,90"),
        ),
        ("screen:hollow:110,90,595,704", LETS_GO),
        (
            "screen:window:pad0000@110,90,595,704",
            pulls!("110,793", "140,753"),
        ),
        ("screen:hollow:140,90,565,664", LETS_GO),
        (
            "screen:window:pad0000@140,90,565,664",
            pulls!("704,753", "684,733"),
        ),
        ("screen:hollow:140,90,545,644", LETS_GO),
        (
            "screen:window:pad0000@140,90,545,644",
            pulls!("677,726", "577,626"),
        ),
        ("screen:hollow:140,90,445,544", LETS_GO),
        // The console's window: two sides, and then under the pad, which lies above it,
        // and out again. It goes no further than the screen does.
        (
            "screen:window:pad0000@140,90,445,544",
            pulls!("725,500", "825,500"),
        ),
        ("screen:hollow:825,30,455,964", LETS_GO),
        (
            "screen:window:Console@825,30,455,964",
            pulls!("1000,993", "1000,593"),
        ),
        ("screen:hollow:825,30,455,564", LETS_GO),
        (
            "screen:window:Console@825,30,455,564",
            pulls!("1000,44", "650,244"),
        ),
        ("screen:hollow:475,230,455,564", LETS_GO),
        (
            "screen:window:pad0000@140,90,445,544 && line:R@822,235 && !Console",
            pulls!("700,244", "1279,1023"),
        ),
        ("screen:hollow:825,430,455,564", LETS_GO),
        // It has the focus, and is hidden: it has new lines now and then, and the
        // pictures that are compared have none.
        (
            "screen:window:Console@825,430,455,564 && window:pad0000@140,90,445,544",
            "keys:20 +shift f3 -shift",
        ),
        // A page of help has no text cursor, which would blink. The arrows bring it
        // somewhere, partly over the pad.
        (
            "screen:Hidden: Console && !line:Console@832,435",
            "keys:20 +shift f9 -shift",
        ),
        (
            "screen:window:pad0001  Help@725,30,555,964",
            "keys:20 f4 left*7 up*10 +shift left*7 -shift ret",
        ),
        (
            "screen:window:pad0001  Help@725,30,485,774",
            "keys:20 +shift f4 -shift left*31 down*5 +shift left -shift ret",
        ),
        ("screen:window:pad0001  Help@445,125,485,774", NONSENSE),
        (
            "screen:window:pad0001  Help@445,125,485,774 && There is no command nonsense",
            dump!("keys", "gpu"),
        ),
        // The mouse brings it away, in place and in size, and back.
        (IS_UP, pulls!("700,139", "900,189")),
        ("screen:hollow:645,175,485,774", LETS_GO),
        (
            "screen:window:pad0001  Help@645,175,485,774",
            pulls!("1125,943", "1025,843"),
        ),
        ("screen:hollow:645,175,385,674", LETS_GO),
        (
            "screen:window:pad0001  Help@645,175,385,674",
            pulls!("645,175", "445,125"),
        ),
        ("screen:hollow:445,125,585,724", LETS_GO),
        (
            "screen:window:pad0001  Help@445,125,585,724",
            pulls!("1029,848", "929,898"),
        ),
        ("screen:hollow:445,125,485,774", LETS_GO),
        ("screen:window:pad0001  Help@445,125,485,774", NONSENSE),
        (
            "screen:window:pad0001  Help@445,125,485,774 && There is no command nonsense",
            dump!("mouse", "gpu"),
        ),
        // Two clicks, one of them with a hand that shakes. Neither is on the text, or the
        // text cursor would go there and blink. The drag behind them shows
        // that they are over, and that the window is where it was.
        (
            IS_UP,
            "keys:20 at:700,139 button:left at:445,400 +button:left at:447,402 -button:left \
             at:700,139 +button:left at:800,189",
        ),
        (
            "screen:hollow:545,175,485,774 && line:pad0001  Help@452,130",
            "keys:20 at:700,139 -button:left",
        ),
        (
            "screen:window:pad0001  Help@445,125,485,774",
            dump!("clicked", "gpu"),
        ),
        // Escape gives it up. What the button does then is nobody's, until the next
        // press, which is a drag again.
        (IS_UP, pulls!("700,139", "800,189")),
        ("screen:hollow:545,175,485,774", "keys:20 esc"),
        (
            "screen:window:pad0001  Help@445,125,485,774",
            "keys:20 at:600,400 -button:left at:929,500 +button:left at:829,500",
        ),
        ("screen:hollow:445,125,385,774", "keys:20 esc"),
        (
            "screen:window:pad0001  Help@445,125,485,774",
            dump!("escaped", "gpu"),
        ),
        // And so does F12.
        (
            IS_UP,
            "keys:20 at:600,400 -button:left at:700,139 +button:left at:800,189",
        ),
        ("screen:hollow:545,175,485,774", "keys:20 f12"),
        (
            "screen:Enter or Escape goes back. && !Help",
            "keys:20 at:600,400 esc",
        ),
        (
            "screen:window:pad0001  Help@445,125,485,774 && !Escape goes",
            dump!("f12", "gpu"),
        ),
        // Nothing of it is left.
        (
            IS_UP,
            "keys:20 at:700,500 -button:left at:700,139 +button:left at:700,149",
        ),
        ("screen:hollow:445,135,485,774", LETS_GO),
        ("screen:window:pad0001  Help@445,135,485,774", "poweroff"),
    ],
    look: Some(|_| dm_screens::the_drags(&out().join("run-dm-drag"))),
    ..DM
};

/// The largest size that `--resolution` takes, with more windows than have pixels there
/// (ADR 0103, rule 7). The mouse pulls the four that lie on the first one to the side.
/// That one has had nobody's attention for the longest, so it has no text and says so,
/// and a click there shows it.
///
/// A picture of this size takes so long that the text cursor may have blinked by the
/// next one, so two that are the same may never come. Most steps take the first one
/// that has what they wait for, `soon:`.
const DM_LARGE: Run = Run {
    name: "dm-large",
    card: Some("1920x1200"),
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready processes run 1", ""),
        ("screen:Press F12.", "keys:20 f12"),
        ("screen:Do not type one. Press Enter.", "keys:20 ret"),
        (
            "screen:$ && window:pad0000@0,30,725,1140 && window:Console@725,30,1195,1140",
            NEW_PAD,
        ),
        ("soon:pad0001", NEW_PAD),
        ("soon:pad0002", NEW_PAD),
        ("soon:pad0003", NEW_PAD),
        ("soon:pad0004", NEW_PAD),
        ("soon:pad0005", NEW_PAD),
        ("soon:pad0006", NEW_PAD),
        ("soon:pad0007", NEW_PAD),
        ("soon:pad0008", pulls!("300,156", "800,156")),
        ("screen:hollow:500,142,725,1028", LETS_GO),
        (
            "soon:!hollow:500,142,725,1028",
            pulls!("300,128", "800,128"),
        ),
        ("screen:hollow:500,114,725,1056", LETS_GO),
        (
            "soon:!hollow:500,114,725,1056",
            pulls!("300,100", "800,100"),
        ),
        ("screen:hollow:500,86,725,1084", LETS_GO),
        ("soon:!hollow:500,86,725,1084", pulls!("300,72", "800,72")),
        ("screen:hollow:500,58,725,1112", LETS_GO),
        (
            "soon:line:No room for its text.@7,66 \
             && line:Click here to show it.@7,85",
            "keys:20 at:300,600 +button:left -button:left",
        ),
        (
            "soon:window:pad0000@0,30,725,1140 && !No room for its text. && $",
            "line:wd",
        ),
        ("soon:$ wd", "poweroff"),
    ],
    look: None,
    ..DM
};
/// Shift-F1.
const NEW_PAD: &str = "keys:20 +shift f1 -shift";

/// Ten ends in a row of the shell of one pad (ADR 0082, rule 1; C46a). dm says after
/// each end in how long at most the next one starts, and it does: after the tenth
/// that is 53 s. No other shell takes the pad over.
const DM_SHELL_ENDS: Run = Run {
    name: "dm-shell-ends",
    require: &["process-manager: program 11: ready"],
    order: &[(
        "process-manager: ended program run 10: exit status 1",
        "process-manager: program 11: ready",
    )],
    reject: &[
        "FAILED: ",
        " panicked: ",
        ": fault ",
        "started dm run 2",
        "started display-svg run 2",
        "started processes run 2",
        "stays stopped",
    ],
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready processes run 1", ""),
        ("screen:Press F12.", "keys:20 f12"),
        ("screen:Do not type one. Press Enter.", "keys:20 ret"),
        // The process ends in the middle of the line after this one.
        (
            "screen:$ && Test image: nobody is logged in",
            "line:test-die",
        ),
        ("", "line:ld /services"),
        ("process-manager: program 2: ready", "line:test-die"),
        ("", "line:ld /services"),
        ("process-manager: program 3: ready", "line:test-die"),
        ("", "line:ld /services"),
        ("process-manager: program 4: ready", "line:test-die"),
        ("", "line:ld /services"),
        ("process-manager: program 5: ready", "line:test-die"),
        ("", "line:ld /services"),
        ("process-manager: program 6: ready", "line:test-die"),
        ("", "line:ld /services"),
        ("process-manager: program 7: ready", "line:test-die"),
        ("", "line:ld /services"),
        ("process-manager: program 8: ready", "line:test-die"),
        ("", "line:ld /services"),
        ("process-manager: program 9: ready", "line:test-die"),
        ("", "line:ld /services"),
        ("process-manager: program 10: ready", "line:test-die"),
        ("", "line:ld /services"),
        // It isn't there again much sooner either.
        ("screen:at most 53 seconds.", "keys:2000 rest*20"),
        ("", "jobs"),
        ("jobs of processes: ", ""),
        ("process-manager: program 11: started", ""),
        ("process-manager: program 11: ready", "line:ld /services"),
        ("screen:2 entries", "poweroff"),
    ],
    // What dm said is so: 40 of the 53 s, in which the next shell starts, are gone
    // by then.
    soon: &[("process-manager: program 11: started", 13)],
    look: Some(|_| dm_screens::the_waits_get_longer(&out().join("run-dm-shell-ends"), 3)),
    ..DM
};

/// What dm answers while others don't: a shell that loops in the first pad, a
/// program that floods the third, and one in the fourth that has asked for keys and
/// takes none. Each `soon:` is measured.
const DM_HANG: Run = Run {
    name: "dm-hang",
    images: Images::DmClients,
    require: &["process-manager: ended program run 1: exit status 4"],
    reject: &[
        "FAILED: ",
        " panicked: ",
        ": fault ",
        "started dm run 2",
        "started display-svg run 2",
        "started flood run 2",
        "started silent run 2",
        "started processes run 2",
        "display-svg: the thread that takes keys is held up",
    ],
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready processes run 1", ""),
        ("screen:Press F12.", "keys:20 f12"),
        ("screen:Do not type one. Press Enter.", "keys:20 ret"),
        (
            "screen:$ && Test image: nobody is logged in",
            "keys:20 +shift f1 -shift",
        ),
        ("screen:pad0001 && $ && !Test image", "start flood"),
        // No third shell takes the pad.
        ("ready flood run 1", "keys:20 +shift f1 -shift"),
        ("test-dm: flood: it has pad 3", "start silent"),
        ("ready silent run 1", "keys:20 +shift f1 -shift"),
        // More keys than dm keeps for a program that takes none.
        ("test-dm: silent: it has pad 4", "keys:5 a*150 f2"),
        ("soon:pad0000 && Test image", "line:test-loop"),
        // The console's window is between the two. The shell would end by itself
        // 12 s from here.
        ("soon:loops", "keys:20 f2 f2 e l m"),
        ("soon:$ elm", "keys:20 f12"),
        ("soon:Enter or Escape goes back.", "keys:20 ret"),
        ("soon:$ elm && !Escape goes", "keys:20 +shift f2 f2 -shift"),
        ("soon:loops", "keys:20 +shift f8 -shift"),
        ("soon:What runs in this pad is told to stop.", ""),
        // The shell gives its line two seconds.
        ("soon:The shell has ended.", ""),
        (
            "ever:process-manager: program 3: ready",
            "keys:20 b i r c h",
        ),
        ("soon:$ birch", "keys:20 f2 f2 backspace*3 l d ret"),
        ("soon:$ ld && services", "line:pst -r 3600"),
        (
            "soon:$ pst -r 3600 && processes",
            "keys:20 +shift f8 -shift",
        ),
        ("soon:Stopped.", ""),
        ("test-dm: flood: ", "poweroff"),
    ],
    look: Some(|seen| {
        dm_screens::answers_all_the_same(
            seen,
            &[
                "$ elm",
                "Stopped.",
                "Enter or Escape goes back.",
                "What runs in this pad is told to stop.",
            ],
        )
    }),
    ..DM
};

/// dm crashes twice, with two pads open, with half a line typed in one of them and
/// with a change under way in the other. Its next run says what is gone, takes F12,
/// and everything works in it. What was typed is in no memory by then, and neither
/// is what is typed later in a pad that is closed while dm goes on. The servers that
/// dm uses keep hardly anything of a run ([`dm_screens::nothing_is_left`]).
const DM_RESTART: Run = Run {
    name: "dm-restart",
    require: &["ready dm run 3", "ready processes run 3"],
    reject: &[
        "FAILED: ",
        " panicked: ",
        "started dm run 4",
        "started display-svg run 2",
        "started names run 2",
        "started node run 2",
        "display-svg: the thread that takes keys is held up",
        "not started ",
        "stays stopped",
        "no answer from ",
    ],
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready processes run 1", ""),
        // A machine that is stopped says no more.
        (IS_UP, ""),
        ("screen:Press F12.", "qemu:stop"),
        (IS_UP, DUMP_BEFORE),
        (IS_UP, "qemu:cont"),
        (IS_UP, "keys:20 f12"),
        ("screen:Do not type one. Press Enter.", "keys:20 ret"),
        (
            "screen:$ && Test image: nobody is logged in",
            "line:ld /services",
        ),
        ("screen:2 entries", "keys:20 +shift f1 -shift"),
        // The first look at what is in use, with as many windows as a run ever has.
        ("screen:pad0001 && $ && !Test image", "jobs"),
        ("jobs of processes: ", "keys:20 a s p e n 4 kp_multiply f2"),
        ("screen:Test image && $", "line:test-call 0 stop"),
        ("", "line:crd lab"),
        ("soon:in a call", "fault dm"),
        ("ended dm run 1: ", ""),
        ("soon:!pad0000 && !pad0001", ""),
        ("ready dm run 2", ""),
        ("soon:dm has started again, and all windows are gone.", ""),
        // On the hypervisor it may be ready before the picture is there.
        ("ever:ready processes run 2", "qemu:stop"),
        (IS_UP, DUMP_ENDED),
        (IS_UP, "qemu:cont"),
        ("screen:Press F12. && dm has started again", "keys:20 f12"),
        ("screen:Press Enter. && dm has started again", "keys:20 ret"),
        (
            "screen:$ && Test image: nobody is logged in && !started again",
            "line:ld /services",
        ),
        ("screen:2 entries && !lab", "jobs"),
        ("jobs of processes: ", "keys:20 +shift f1 -shift"),
        ("screen:pad0001 && $ && !Test image", "fault dm"),
        ("ready dm run 3", ""),
        ("screen:Press F12. && dm has started again", "keys:20 f12"),
        ("screen:Press Enter.", "keys:20 ret"),
        (
            "screen:$ && Test image: nobody is logged in && !started again",
            "line:ld /services",
        ),
        ("screen:2 entries", "jobs"),
        ("jobs of processes: ", "keys:20 +shift f1 -shift"),
        (
            "screen:pad0001 && $ && !Test image",
            "keys:20 a s p e n 4 kp_multiply",
        ),
        // As large as the screen, so that the whole pad is drawn anew, in a change
        // too long for the registers. Then the pad is closed, and dm lives on.
        // No step names what was typed, since each is in the log. (dm's own room for
        // that change is overwritten by the next long one anyway, the root document's
        // here. That it is cleared without one is a host test of `aspis-session`.)
        (IS_UP, "keys:1500 rest*2"),
        (IS_UP, "keys:20 f11"),
        ("screen:pad0001 && !Console", "keys:20 +shift f10 -shift"),
        ("screen:A program runs in pad0001.", "keys:20 ret"),
        ("screen:Test image && !pad0001", "keys:1500 rest*2"),
        (IS_UP, "qemu:stop"),
        (IS_UP, DUMP_CLOSED),
        (IS_UP, "qemu:cont"),
        (IS_UP, "line:pst"),
        ("screen:$ pst && 23 processes", "poweroff"),
    ],
    look: Some(|seen| {
        let run = out().join("run-dm-restart");
        let after = ["ended.mem", "closed.mem"].map(|name| run.join(name));
        typed::not_in_memory(&run.join("before.mem"), &after)?;
        typed::driver_says_little(seen)?;
        typed::is_said_nowhere(seen, "aspen")?;
        dm_screens::nothing_is_left(seen)
    }),
    ..DM
};

/// What [`DM_TIMES`] does, on a screen whose first pad has its input line in the row
/// `$line` and its text in `$high` rows below its title.
macro_rules! dm_times {
    ($line:literal, $high:literal) => {
        &[
            BOTH_DRIVERS,
            BOTH_DRIVERS,
            ("ever:ready processes run 1", ""),
            ("screen:Press F12.", "keys:20 f12"),
            ("screen:Do not type one. Press Enter.", "keys:20 ret"),
            ("screen:$ && Test image: nobody is logged in", "keys:20 f24"),
            (LETTERS_SAID, concat!("took:letter 100 22,", $line, ",9,19")),
            ("measured: a letter, ", "keys:20 f24"),
            (
                LETTERS_SAID,
                concat!(
                    "took:line 10 4,34,700,",
                    $high,
                    "+31,",
                    $line,
                    ",9,19 ld /services"
                ),
            ),
            (
                "measured: the line ",
                concat!("took:line 10 4,34,700,", $high, "+31,", $line, ",9,19 help"),
            ),
            (
                "measured: the line ",
                concat!("took:line 10 4,34,700,", $high, "+31,", $line, ",9,19 pst"),
            ),
            ("measured: the line ", "line:test-measure"),
            ("shell: measured: processor time", "keys:20 f24"),
            (A_MINUTE, ""),
            (A_MINUTE, ""),
            (A_MINUTE, "line:test-measure"),
            ("shell: measured: processor time", "keys:20 f24"),
            (LETTERS_SAID, "keys:20 +shift f1 -shift"),
            ("screen:pad0001 && $", "start flood"),
            ("ready flood run 1", "keys:20 +shift f1 -shift"),
            ("test-dm: flood: it has pad 3", "keys:5000 f24*2"),
            (LETTERS_SAID, ""),
            (LETTERS_SAID, "keys:20 f2"),
            // The first letter's way beside it.
            (
                "soon:pad0000",
                concat!("took:letter 100 22,", $line, ",9,19"),
            ),
            ("measured: a letter, ", ""),
            (A_MINUTE, ""),
            ("dm: measured: heaps ", "poweroff"),
        ]
    };
}
/// How long what is typed takes to the screen, and what dm, Display SVG and the
/// shell use meanwhile: `crate::took` says the numbers. It only measures, so it
/// runs by its name alone.
///
/// A line is looked for in the pad's text and in the cell of its second letter, which
/// Enter empties and where the cursor never blinks. The text alone can be the same
/// afterwards: a window full of the same answers moves by one of them.
///
/// After the letters and the lines nobody types for two minutes, of which dm says
/// what it used. Then a program floods the third pad, and Display SVG says how many
/// frames it drew in 10 s of that.
const DM_TIMES: Run = Run {
    name: "dm-times",
    images: Images::DmClients,
    card: None,
    when: When::ByHand,
    require: &[],
    script: dm_times!("714", "680"),
    look: None,
    limit_s: 1_500,
    ..DM_HANG
};
/// The same on the graphics card, at the size of a person's window.
const DM_TIMES_GPU: Run = Run {
    name: "dm-times-gpu",
    card: Some(qemu::PERSONS_SIZE),
    script: dm_times!("970", "936"),
    ..DM_TIMES
};

/// So often the same text.
macro_rules! five {
    ($one:expr) => {
        concat!($one, $one, $one, $one, $one)
    };
}
macro_rules! six {
    ($one:expr) => {
        concat!($one, $one, $one, $one, $one, $one)
    };
}
/// What [`DM_DRAG_TIMES`] does, by the places of the pointer: on the title of the
/// console's window, two that are 40 and 60 pixels to the left of that, and one in
/// the first pad. `$line` is as in `dm_times`, and `$around` ten places in a drag.
macro_rules! dm_drag_times {
    ($title:literal, $first:literal, $second:literal, $pad:literal, $line:literal,
     $around:literal) => {
        &[
            BOTH_DRIVERS,
            BOTH_DRIVERS,
            ("ever:ready processes run 1", ""),
            ("screen:Press F12.", "keys:20 f12"),
            ("screen:Do not type one. Press Enter.", "keys:20 ret"),
            ("screen:$ && Test image: nobody is logged in", "keys:20 f24"),
            (LETTERS_SAID, concat!("took:letter 50 22,", $line, ",9,19")),
            (
                "measured: a letter, ",
                concat!(
                    "took:acts 50 655,300,45,20 a movement of a drag | ",
                    $title,
                    " +button:left ",
                    $first,
                    " | ",
                    $second,
                    " | ",
                    $title,
                    " -button:left"
                ),
            ),
            (
                "measured: a movement of a drag, ",
                concat!(
                    "took:acts 50 18,",
                    $line,
                    ",9,19 a letter as a drag begins | ",
                    $pad,
                    " button:left | x ",
                    $title,
                    " +button:left ",
                    $first,
                    " ",
                    $second,
                    " | ",
                    $title,
                    " -button:left ",
                    $pad,
                    " button:left rest backspace"
                ),
            ),
            // F24 gives a drag up, so none has begun yet.
            ("measured: a letter as a drag begins, ", "keys:20 f24"),
            // 300 places in 4.8 seconds.
            (
                LETTERS_SAID,
                concat!(
                    "keys:16 ",
                    $title,
                    " +button:left ",
                    six!(five!($around)),
                    "f24"
                ),
            ),
            (LETTERS_SAID, concat!("keys:20 ", $title, " -button:left")),
            (IS_UP, "poweroff"),
        ]
    };
}
/// How long a window's outline takes to follow the mouse, how many frames there are
/// in a second of that, and what another pad's letter waits for as a drag begins.
/// The console's window is dragged, beside the first pad. A click in that one is in the
/// line where a person types: elsewhere it moves the text cursor away, and Backspace
/// takes no letter back. It only measures, so it runs by its name alone.
const DM_DRAG_TIMES: Run = Run {
    name: "dm-drag-times",
    images: Images::Dm,
    script: dm_drag_times!(
        "place:25600,1877",
        "place:24320,1877",
        "place:23680,1877",
        "place:9600,30976",
        "714",
        "place:24960,1877 place:24000,1877 place:23040,1877 place:23680,1877 place:24640,1877 \
         place:23360,1877 place:24320,1877 place:22720,1877 place:25280,1877 place:23840,1877 "
    ),
    ..DM_TIMES
};
/// The same on the graphics card, at the size of a person's window.
const DM_DRAG_TIMES_GPU: Run = Run {
    name: "dm-drag-times-gpu",
    card: Some(qemu::PERSONS_SIZE),
    script: dm_drag_times!(
        "place:20480,1408",
        "place:19456,1408",
        "place:18944,1408",
        "place:7680,31392",
        "970",
        "place:19968,1408 place:19200,1408 place:18432,1408 place:18944,1408 place:19712,1408 \
         place:18688,1408 place:19456,1408 place:18176,1408 place:20224,1408 place:19072,1408 "
    ),
    ..DM_TIMES
};
/// The last line that Display SVG says after F24.
const LETTERS_SAID: &str = "display-svg: measured: stacks: ";
const A_MINUTE: &str = "dm: measured: in the last minute";

/// The same on the smaller screen, where the windows lie over each other.
const DM_TIMES_SMALL: Run = Run {
    name: "dm-times-small",
    resolution: None,
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready processes run 1", ""),
        ("screen:Press F12.", "keys:20 f12"),
        ("screen:Do not type one. Press Enter.", "keys:20 ret"),
        ("screen:$ && Test image: nobody is logged in", ""),
        ("", "took:letter 100 22,546,9,19"),
        (
            "measured: a letter, ",
            "took:line 10 4,34,780,510+31,546,9,19 ld /services",
        ),
        (
            "measured: the line ",
            "took:line 10 4,34,780,510+31,546,9,19 help",
        ),
        (
            "measured: the line ",
            "took:line 10 4,34,780,510+31,546,9,19 pst",
        ),
        ("measured: the line ", "keys:20 +shift f1 -shift"),
        ("screen:pad0001 && $", "start flood"),
        ("ready flood run 1", "keys:20 +shift f1 -shift"),
        ("test-dm: flood: it has pad 3", "keys:5000 f24*2"),
        (LETTERS_SAID, ""),
        (LETTERS_SAID, ""),
        (A_MINUTE, "poweroff"),
    ],
    ..DM_TIMES
};

/// A program with a pad that tries to get out of it ([`dm_screens::nothing_gets_out`]).
/// `programs/test-dm/src/clients.rs` says what it does.
const DM_HOSTILE: Run = Run {
    name: "dm-hostile",
    images: Images::DmClients,
    require: &[
        "test-dm: hostile: with an older session: not_current",
        "test-dm: hostile: a line before there is a pad: no_pad",
        "test-dm: hostile: a prompt: it worked; in the place of dm's lines: cannot_replace; \
         a line that nobody typed: wrong_number",
        // Neither the keys that are dm's, nor what was typed in the other pad.
        "test-dm: hostile: all that was typed here: elmz",
    ],
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready processes run 1", ""),
        ("screen:Press F12.", "keys:20 f12"),
        ("screen:Do not type one. Press Enter.", "keys:20 ret"),
        (
            "screen:$ && Test image: nobody is logged in",
            "keys:20 +shift f1 -shift",
        ),
        ("screen:pad0001 && $ && !Test image", "start hostile"),
        ("ready hostile run 1", "keys:20 +shift f1 -shift"),
        ("test-dm: hostile: it takes every key", ""),
        ("screen:pad0002 && over the bar", "keys:20 e l m f5 f9 f12"),
        ("screen:Enter or Escape goes back.", "keys:20 ret f9 f2"),
        ("ever:hostile", "keys:20 b i r c h"),
        // The first pad's right side is pulled over this program's pad. Whatever is
        // typed meanwhile is nobody's, and Escape, which comes behind it, gives it up.
        ("screen:$ birch", pulls!("724,500", "1000,500")),
        ("screen:hollow:0,30,1001,964", "keys:20 q w esc"),
        (
            "screen:window:pad0000@0,30,725,964 && line:$ birch@4,970",
            "keys:20 -button:left at:724,500 +button:left at:1000,500",
        ),
        // And now it is let go over there.
        ("screen:hollow:0,30,1001,964", LETS_GO),
        // The same with the title of the program's own window.
        (
            "screen:window:pad0000@0,30,1001,964 && line:$ birch@4,970",
            pulls!("1100,72", "1050,72"),
        ),
        ("screen:hollow:675,58,555,936", "keys:20 q w esc"),
        (
            "screen:window:pad0002  pad0000  Console   Nobody is logged in@725,58,555,936",
            LETS_GO,
        ),
        // The focus went to it with the drag.
        (IS_UP, "keys:20 z"),
        ("test-dm: hostile: all that was typed here", "poweroff"),
    ],
    look: Some(|seen| dm_screens::nothing_gets_out(&out().join("run-dm-hostile"), seen)),
    ..DM
};

const SHELL_1_CORE: Run = Run {
    name: "shell-1-core",
    smp: 1,
    when: When::Nightly,
    ..SHELL
};

const SHELL_8_CORES: Run = Run {
    name: "shell-8-cores",
    config: "max-v3",
    smp: 8,
    when: When::Nightly,
    ..SHELL
};

/// The IP server and its clients on QEMU's user network (C75), whose router
/// announces `fec0::/64`.
///
/// - A gateway that can't be read is ignored, and the node has a network.
/// - `t-udp` gets 20 datagrams back from the host, and 5 in each later round.
///   `t-udp-confined` may send none there.
/// - The script starts `t-udp` again. Its next run opens the flow again.
/// - The node is restored: the server draws new random octets, checks its
///   addresses again, and goes on.
/// - The IP server is started again, and then the card's driver. `t-udp`
///   checks that the address stays the same, which the IP server's next run
///   has from its keep memory.
const NET_USER: Run = Run {
    images: Images::Net,
    network: qemu::Network::User,
    args: "root.ip-server.gateway=nonsense",
    require: &[
        "ip-server: the setting gateway can't be read, and is ignored",
        "virtio-net: ready: ",
        "ip-server: ready",
        "ip-server run 1 reports waiting, detail 0, for the network",
        "t-udp: the flow of a session that ended is gone",
        "t-udp-confined: fec0::2 is refused, and 2001:db8:c75:3::1 isn't",
        "ip-server: ready, again",
        "ready t-udp run 2",
    ],
    order: &[
        ("the condition gate holds", "started ip-server run 1"),
        ("ready virtio-net run 1", "started ip-server run 1"),
        // Its report of waiting comes from another thread of the root server's,
        // before this line or after it.
        ("ready ip-server run 1", "started t-udp run 1"),
        (
            "ip-server: has the address fec0::",
            "ip-server run 1 reports running",
        ),
        (
            "ip-server: restored: every address is checked again",
            "t-udp: round 2: 5 echoes",
        ),
        ("ready ip-server run 2", "t-udp: round 3: 5 echoes"),
        ("ready virtio-net run 2", "t-udp: round 4: 5 echoes"),
    ],
    reject: &[
        " panicked: ",
        ": fault ",
        "late ",
        "not started ",
        "ip-server: a copy of another machine",
        // Each of them is started again once, as the script asks. One more
        // run would be a restart after a crash.
        "started ip-server run 3",
        "started virtio-net run 3",
        "started t-udp run 3",
        "started t-udp-confined run 2",
    ],
    script: &[
        ("t-udp: round 1: 20 echoes", "restart t-udp"),
        ("t-udp: round 1: 20 echoes", "start t-restore"),
        ("t-udp: round 2: 5 echoes", ""),
        // A server reports rarely, and may not have had its turn yet.
        ("ever:ip-server run 1 reports running", "restart ip-server"),
        ("t-udp: round 3: 5 echoes", "restart virtio-net"),
    ],
    echo: true,
    limit_s: NET_USER_LIMIT,
    // The first step waits for a whole boot, and for 20 echoes.
    script_step: WHOLE_BOOT,
    end: End::Line("t-udp: round 4: 5 echoes"),
    ..EMPTY
};

/// A call between two nodes (C29). The other one is `tools/rpc-peer` on this
/// machine, at the guest's `fec0::2`. The guest dials it. Then each node's
/// client does the same at the other's manager, on the one connection
/// (`crates/rpc-trial/src/round.rs`): it gives a session away, which is called
/// back; it has 64 KiB turned round; it makes its `[readonly]` calls; and it
/// makes calls whose answers are kept until one finds no place, and is told
/// how long to wait. The guest gives its session first, and the peer waits for
/// that.
///
/// **Nothing may be left of it at either end.** The guest says so in the line
/// that ends the run, and the peer in its last one ([`rpc_peer::Peer`]). Both
/// counted the connections, and each manager what it ran.
///
/// The date comes from the hardware clock, an hour after the build. With 50
/// `[readonly]` calls each way the run took 68 s on a laptop, so there are 20.
const RPC_CALL: Run = Run {
    images: Images::Rpc,
    network: qemu::Network::User,
    rtc: Some(3_600),
    args: "root.time.trust=1",
    rpc: Some(20),
    require: &[
        "network-server: ready: ",
        "t-rpc-client: all is right: 20 calls in us: ",
        "t-rpc-server: all is right: ",
        "network-server: measured handshake: ",
    ],
    reject: &[
        " panicked: ",
        ": fault ",
        "late ",
        "not started ",
        "waits for an identity",
    ],
    // The network server's pages, for whoever reads the log.
    script: &[("t-rpc-client: all is right: ", "jobs")],
    // The first step waits for the boot and nearly all else, 45 to 60 s on a
    // laptop.
    script_step: LIMIT - 10,
    also: &["jobs of network-server: "],
    end: End::Line("network-server: rests: 1 connection, and nothing is left of it"),
    // The peer hears of the end of the last sessions, and says so.
    linger_ms: 2_000,
    ..EMPTY
};

/// The time service with no hardware clock, and its clients, of which
/// `t-admin` plays the clock and the person who vouches for it (C34a).
///
/// - `t-wait` waits from the start, and the confirmation wakes it.
/// - `t-no-role` may hand in readings, but its grant makes it no clock.
/// - `t-network` is what `network-time` will be, with the one group it needs.
/// - `t-read` logs how long a call of `now` takes, alone and while `t-flood`
///   calls as fast as it can.
const TIME: Run = Run {
    images: Images::Time,
    require: &[
        "time: ready",
        "t-wait: the time came after ",
        "t-no-role: a caller is no clock because it says so",
        "t-admin: a clock alone gives no time",
        "t-admin: a confirmation gives the time",
        "t-admin: a clock that jumps stops the time, and heals it",
        "t-admin: only go_back lowers the floor",
        "t-network: public servers may agree with a person, and not overrule one",
        "t-read: a reader may confirm nothing",
        "t-flood: asked without end for 4 s, ",
    ],
    order: &[
        ("ready time run 1", "started t-wait run 1"),
        ("time run 1 reports waiting", "time run 1 reports running"),
        ("ready t-read run 1", "t-flood: asked without end for 4 s, "),
    ],
    reject: &[" panicked: ", ": fault ", "late ", "ended ", "not started "],
    // Whichever is done first. The service reports at most once in 5 s. If
    // it was in dispute at that moment, `running` comes 5 s later, and by
    // then all the others may be done.
    also: &[
        "t-read: the flood keeps nobody from the date",
        "time run 1 reports running",
    ],
    end: End::Line("boot complete: 7 entries"),
    ..EMPTY
};

/// The same on one core, where the service and its clients share it. The
/// clock then falls silent, and the service says so by itself: that alone
/// takes 35 s, so no change waits for it.
const TIME_1_CORE: Run = Run {
    name: "time-1-core",
    smp: 1,
    when: When::Nightly,
    args: "root.t-admin.silence=1",
    require: &[
        "time: ready",
        "t-wait: the time came after ",
        "t-no-role: a caller is no clock because it says so",
        "t-admin: a clock that jumps stops the time, and heals it",
        "t-admin: only go_back lowers the floor",
        "t-admin: a silent clock leaves a time that is less and less sure",
        "t-network: public servers may agree with a person, and not overrule one",
    ],
    ..TIME
};

/// The time service with a hardware clock, whose driver the device manager
/// asks for. The clock says a date 30 days after the build, so nothing here
/// ages, and the hook of test builds vouches for it.
///
/// The driver is started again, and hands in its readings again. Then the
/// service is: the new run knows no date until the driver has found it, so the
/// date that `t-clock` gets then shows that both are back. Each date is held
/// against this machine's own ([`dated`]).
const CLOCK: Run = Run {
    name: "clock",
    images: Images::Clock,
    rtc: Some(30 * DAY),
    args: "root.time.trust=1",
    require: &[
        "the device manager asks for pl031: 1 regions, 0 interrupts",
        "pl031: ready: a PL031, read every 10 s",
        "t-clock: it is ",
    ],
    script: &[
        ("boot complete: 3 entries", "restart pl031"),
        ("ended pl031 run 1", ""),
        (CLOCK_TAKEN, "restart time"),
        ("ended time run 1", ""),
    ],
    // The boot takes 16 s on a laptop.
    script_step: 100,
    also: &["ready pl031 run 2", "ready time run 2"],
    dates: Some("it is "),
    // Each is started again once, by the script.
    reject: &[
        " panicked: ",
        ": fault ",
        "late ",
        "not started ",
        " run 3 ",
    ],
    end: End::Line("t-clock: a new run says that it is "),
    ..EMPTY
};
const CLOCK_TAKEN: &str = "pl031: the time service takes the clock's readings";
const DAY: i64 = 86_400;

/// The same with a clock that says a day before the build. The service passes
/// it over, though the hook vouches for it, until `t-clock` plays the person
/// who says the date. That may be sooner than the service logs again, so no
/// line of the service's is looked for: `t-clock` asks it. The hook then has
/// every program's clock an hour ahead.
const CLOCK_BACK: Run = Run {
    name: "clock-back",
    config: "max-v3",
    when: When::Nightly,
    rtc: Some(-DAY),
    args: "root.time.trust=1 root.time.offset-ms=3600000 root.t-clock.ahead=3600",
    require: &[
        "t-clock: a clock that was set back gives no time",
        "t-clock: a person puts it right",
    ],
    script: &[],
    also: &[],
    dates: None,
    reject: &[" panicked: ", ": fault ", "late ", "ended ", "not started "],
    end: End::Line("boot complete: 3 entries"),
    ..CLOCK
};

/// The time service with a disk to keep its record on, booted three times. In
/// this first one the clock says 30 days after the build, and `t-kept` is the
/// person who confirms it. It is ready once the disk has that, so the node is
/// then shut down, and the disk looked at.
///
/// Nobody vouches for the clock but that person: no run has the time hook's
/// arguments. What each boot must do is in
/// `programs/test-entry/src/timed/t_kept.rs`.
const TIME_KEPT: Run = Run {
    types: FIRST_START,
    args: "root.t-kept.boot=1",
    require: &[
        "storage: formatted a new volume of 16384 blocks, generation ",
        "t-kept: the disk has what a person confirmed",
        TIME_FINISHED,
        STORE_FINISHED,
    ],
    store: Some(Store::Again(&TIME_KEPT_LATER)),
    ..TIME_KEPT_ALL
};

/// What the three boots of [`TIME_KEPT`]'s disk have in common.
const TIME_KEPT_ALL: Run = Run {
    name: "time-kept",
    images: Images::TimeKept,
    when: When::Nightly,
    rtc: Some(30 * DAY),
    types: LATER_START,
    dates: Some("it is "),
    floor: Some("the floor is "),
    reject: &[
        " panicked: ",
        ": fault ",
        "late ",
        "not started ",
        "storage: the volume has stopped",
        TWICE,
    ],
    script_step: WHOLE_BOOT,
    script: &[(COMPLETE, "poweroff")],
    end: End::Off(OPERATOR),
    off_within_s: 60,
    limit_s: 360,
    ..EMPTY
};
/// Each boot has the record written once more (ADR 0088, rule 5).
const TIME_FINISHED: &str = "shutdown: time: finished, after ";
const STORE_FINISHED: &str = "storage: the volume is finished, generation ";

/// The second boot of [`TIME_KEPT`]'s disk, a day later. Nobody confirms
/// anything.
const TIME_KEPT_LATER: Run = Run {
    rtc: Some(31 * DAY),
    args: "root.t-kept.boot=2",
    require: &[
        "storage: mounted the volume of 16384 blocks, generation ",
        "t-kept: the date is there with nobody's help",
        TIME_FINISHED,
        STORE_FINISHED,
    ],
    store: Some(Store::Again(&TIME_KEPT_BACK)),
    ..TIME_KEPT_ALL
};

/// The third, with a clock that was set back to a day before the first.
const TIME_KEPT_BACK: Run = Run {
    rtc: Some(29 * DAY),
    args: "root.t-kept.boot=3",
    require: &[
        "storage: mounted the volume of 16384 blocks, generation ",
        "t-kept: a clock that was set back gives no time",
        TIME_FINISHED,
        STORE_FINISHED,
    ],
    dates: None,
    ..TIME_KEPT_ALL
};

/// A node with no network card. The boot goes on without the IP server and
/// without its clients, and the log says so.
const NET_NONE: Run = Run {
    images: Images::Net,
    network: qemu::Network::None,
    require: &[
        "not started ip-server: ",
        "not started t-udp: ",
        "not started t-udp-confined: ",
    ],
    reject: &[
        " panicked: ",
        " run 2",
        "started virtio-net",
        "ready ip-server",
    ],
    limit_s: NET_LIMIT,
    end: End::Line(COMPLETE),
    ..EMPTY
};
const NET_LIMIT: u64 = 120;

/// The IP server on the link of [`link_peer`], with an address and a gateway
/// that an operator set.
///
/// - The node makes itself an address in the network that the router
///   announces, and has the one that was set too.
/// - `t-udp` gets 20 datagrams back from a neighbor.
/// - `t-udp-confined` gets 5 back from a node in its prefix, which only the
///   gateway leads to, and may send none to the neighbor.
/// - [`plain`] says what the link must have seen of all this.
const NET_PLAIN: Run = Run {
    images: Images::Net,
    network: qemu::Network::Peer,
    peer: Some(plain),
    args: "root.ip-server.address=[2001:db8:c75:2::7]/64 \
           root.ip-server.gateway=[fe80::c75:b] \
           root.ip-server.dns=[2001:db8:c75:1::2] \
           root.t-udp.host=2001:db8:c75:1::2 root.t-udp.port=7 \
           root.t-udp-confined.host=2001:db8:c75:1::2 root.t-udp-confined.port=7",
    require: &[
        "ip-server: the address 2001:db8:c75:2::7 is set",
        "ip-server: the gateway fe80::c75:b is set",
        "ip-server: the name server 2001:db8:c75:1::2 is set",
        "ip-server: has the address 2001:db8:c75:1:",
        "ip-server: has the address 2001:db8:c75:2::7",
        "ip-server: the router fe80::c75:a is new",
        "t-udp: the flow of a session that ended is gone",
        "t-udp-confined: 2001:db8:c75:1::2 is refused, and 2001:db8:c75:3::1 isn't",
        PLAIN[0],
        PLAIN[1],
    ],
    reject: &[
        " panicked: ",
        ": fault ",
        "late ",
        "not started ",
        "ip-server: the setting ",
        "is ignored",
        " run 2",
    ],
    limit_s: NET_PLAIN_LIMIT,
    end: End::Line(PLAIN[0]),
    also: &[PLAIN[1]],
    ..EMPTY
};
/// The two clients' last lines, which come in either order.
const PLAIN: [&str; 2] = [
    "t-udp: round 1: 20 echoes",
    "t-udp-confined: 2001:db8:c75:3::1 sent 5 datagrams back",
];
const NET_PLAIN_LIMIT: u64 = 180;
/// The address that [`NET_PLAIN`] sets.
const SET: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xc75, 2, 0, 0, 0, 7);
/// The port of `t-udp-confined` (`aspis_net::policy`).
const CONFINED_PORT: u16 = 51517;

/// What the link peer must have seen in [`NET_PLAIN`].
fn plain(t: &Tally) -> Result<(), String> {
    let of = |to| t.of(to).count();
    if t.cut > 0 {
        return Err("a datagram of QEMU's wasn't one whole frame".into());
    }
    if of(NEIGHBOR) < 20 || of(FAR) < 5 {
        return Err("fewer datagrams than the clients say".into());
    }
    // To its neighbor the node sends from the address that it made itself,
    // and through the gateway from the one that was set with it.
    let mut wrong = t.of(NEIGHBOR).filter(|e| !link_peer::in_prefix(e.from.0));
    if let Some(e) = wrong.next().or(t.of(FAR).find(|e| e.from.0 != SET)) {
        return Err(format!("from the wrong address: {e:?}"));
    }
    // The announced router passes nothing on, so a stray may be a datagram
    // that went there. One of the confined client's for anybody else was
    // refused.
    let mut all = t.echoes.iter().chain(&t.strays);
    match all.find(|e| e.from.1 == CONFINED_PORT && e.to.0 != FAR) {
        Some(e) => Err(format!("the confined client's: {e:?}")),
        None => Ok(()),
    }
}
/// What the rows with scenes of the link peer's have in common: `t-udp` sends
/// to a neighbor and to a node behind the announced router without end, and
/// ends with a panic at a datagram that it didn't ask for. In the script each
/// scene waits for two groups of its echoes, since the first may have begun
/// before the last scene was over.
///
/// **They are judged by what goes on working, and by what the peer saw.** The IP
/// server logs at most 10 lines a minute about its network, so most of these
/// rows wait for none of them.
const NET_SCENES: Run = Run {
    images: Images::Net,
    network: qemu::Network::Peer,
    args: "root.t-udp.mode=steady root.t-udp.port=7 \
           root.t-udp.host=2001:db8:c75:1::2 root.t-udp.far=2001:db8:c75:4::1 \
           root.t-udp.near=fe80::c75:2",
    require: &[ASSIGNED],
    reject: &NET_NEVER,
    script_step: 240,
    end: End::Line("link-peer: over done"),
    ..EMPTY
};
/// The beginning of each line of `t-udp` about five echoes.
const GROUP: &str = "t-udp: group ";
/// What such a line ends with when the node used an address in the announced
/// network, or its link-local address.
const ASSIGNED: &str = " sent again, to 2001:db8:c75:1:";
const LINK_LOCAL: &str = " sent again, to fe80::";
const NET_NEVER: [&str; 7] = [
    " panicked: ",
    ": fault ",
    "late ",
    "not started ",
    "ended ip-server ",
    "link-peer: failed",
    TWICE,
];
/// The IP server gave the card's driver up. **At the start of a boot an honest
/// one may be slow:** on a machine at half of a laptop's speed `open` had no
/// answer in a second while the root server checked the next program. The IP
/// server then asks again.
const NO_DRIVER: &str = "ip-server: no driver";

/// A node without a clock gets its date from five time servers behind a router
/// (C34c; ADR 0088, rule 11, proposed). The first that it asks lies by an hour,
/// the second is silent, and the others say the time slowly, in small pieces.
/// No image has the real servers' names, and nothing here has a socket on this
/// machine's network ([`link_peer::outside`]).
///
/// [`first_date`] looks at what it says.
const NTS_FIRST: Run = Run {
    name: "nts-first",
    images: Images::Nts,
    network: qemu::Network::Peer,
    peer: Some(link_peer::time),
    servers: Some(Servers {
        scene: "first",
        ahead: 10 * DAY,
    }),
    require: &["boot complete: 6 entries", "ready network-time run 1"],
    reject: &NTS_NEVER,
    // A round may take 240 s, and the next may begin half a minute later.
    script_step: 280,
    look: Some(first_date),
    limit_s: 300,
    end: End::Line(DATE),
    // The client may read the date before the program has logged that it gave
    // it. **Two programs' lines have no order,** so no row compares them.
    also: &[SET_FIRST],
    ..EMPTY
};

/// No run with time servers shows these. The last two are the root server's
/// word that a program doesn't answer it in time, or only just.
const NTS_NEVER: [&str; 9] = [
    "ended ",
    " panicked: ",
    ": fault ",
    "late ",
    "not started ",
    "link-peer: failed",
    "nts-peer: failed",
    " in time, ending it",
    ", more than half of what it has",
];

/// A node that is lied to in each way (C34c). One server lies by an hour, one
/// answers too late, one has another's certificate, and one's comes from
/// another root, so the fifth stays alone. Then all five answer and don't
/// agree. The client looks that there is no date in either case. At last all
/// are honest, and the date comes. [`refused`] looks at the reasons.
const NTS_REFUSED: Run = Run {
    name: "nts-refused",
    servers: Some(Servers {
        scene: "refused",
        ahead: 10 * DAY,
    }),
    args: "root.t-date.mode=refused",
    // Three rounds took up to 160 s on the development Mac.
    limit_s: 400,
    when: When::Nightly,
    order: &[(TOO_FEW, NO_AGREEMENT), (NO_AGREEMENT, SET_FIRST)],
    script: &[
        (
            "t-date: too few servers gave a time, and there is no date",
            "peer:disagree",
        ),
        (
            "t-date: the servers don't agree, and there is no date",
            "peer:honest",
        ),
        ("link-peer: honest done", ""),
    ],
    look: Some(refused),
    ..NTS_FIRST
};
const SET_FIRST: &str = "network-time: the servers agree, and the clock is set (number 1): ";
const SET_THIRD: &str = "network-time: the servers agree, and the clock is set (number 3): ";
const TOO_FEW: &str = "network-time: too few servers gave a time";
const NO_AGREEMENT: &str = "network-time: the servers don't agree on a time";

/// A node with no router at first (C34c). Its boot ends all the same. A person
/// says a date that is a year ahead, and the servers, once there is a way to
/// them, dispute it, so there is none. The person then insists on going back,
/// and the servers agree.
const NTS_LATE: Run = Run {
    name: "nts-late",
    servers: Some(Servers {
        scene: "honest",
        ahead: 10 * DAY,
    }),
    args: "root.t-date.mode=late root.t-date.days=10",
    when: When::Nightly,
    also: &[SET_THIRD],
    order: &[
        (
            "t-date: a person said a date that is a year ahead",
            "nts-peer: ",
        ),
        (
            "network-time: the servers agree, and the time service refuses their time: it is before ",
            SET_THIRD,
        ),
        (
            "t-date: the servers differ, and there is no date",
            "t-date: the person puts it right",
        ),
    ],
    script: &[
        ("", "peer:alone"),
        ("boot complete: ", ""),
        (
            "ever:t-date: a person said a date that is a year ahead",
            "peer:there",
        ),
        ("t-date: the person puts it right", ""),
    ],
    look: Some(the_servers_date),
    ..NTS_FIRST
};

/// A node with a disk and a hardware clock (C34c), booted twice. In this first
/// one the servers give the date, and the disk keeps it. The storage server has
/// a test's cache, all of it reserved, since no table with time servers has the
/// memory server.
const NTS_AGAIN: Run = Run {
    types: FIRST_START,
    args: "root.t-date.mode=again root.t-date.boot=1 root.t-date.days=10",
    rtc: Some(10 * DAY),
    script: &[(
        "t-date: the disk has what the servers agreed on",
        "poweroff",
    )],
    store: Some(Store::Again(&NTS_AGAIN_LATER)),
    ..NTS_AGAIN_BOTH
};

/// The second, with a hardware clock that is a year ahead. The node believes
/// it, since it was right before, until it reaches the servers. **They must
/// win, so their certificates can't be judged by the node's own date** (ADR
/// 0088, rule 11): at that one they are past their end.
///
/// **Their time has gone on by [`BETWEEN`] since the first boot began,** which
/// is longer than that boot may take. Otherwise their first agreement would be
/// before the floor that the first boot stored, and the time service would
/// refuse it.
const NTS_AGAIN_LATER: Run = Run {
    types: LATER_START,
    args: "root.t-date.mode=again root.t-date.boot=2",
    servers: Some(Servers {
        scene: "honest",
        ahead: 10 * DAY + BETWEEN,
    }),
    // An hour more than the servers, so that whole days can be counted.
    rtc: Some(375 * DAY + BETWEEN + 3_600),
    order: &[
        ("t-date: before anybody is asked it is ", SET_FIRST),
        (
            "t-date: before anybody is asked it is ",
            "t-date: the servers won over the hardware clock",
        ),
    ],
    script: &[
        ("", "peer:alone"),
        ("t-date: before anybody is asked it is ", "peer:there"),
        (
            "t-date: the disk has what the servers agreed on",
            "poweroff",
        ),
    ],
    ..NTS_AGAIN_BOTH
};

/// From the start of the first boot of `nts-again` to that of the second, in
/// seconds of the servers' time.
const BETWEEN: i64 = 1_800;

const NTS_AGAIN_BOTH: Run = Run {
    name: "nts-again",
    images: Images::NtsKept,
    when: When::Nightly,
    servers: Some(Servers {
        scene: "honest",
        ahead: 10 * DAY,
    }),
    require: &[SET_FIRST, TIME_FINISHED, STORE_FINISHED],
    reject: &[
        // The first agreement counts, in both boots.
        "the time service refuses their time",
        // The root server's word alone: the entropy service says at the end that
        // it "ended with" so many rescues.
        "user:1: ended ",
        " panicked: ",
        ": fault ",
        "late ",
        "not started ",
        "link-peer: failed",
        "nts-peer: failed",
        " in time, ending it",
        ", more than half of what it has",
        "storage: the volume has stopped",
    ],
    look: Some(the_servers_date),
    floor: Some("the floor is "),
    end: End::Off(OPERATOR),
    off_within_s: 60,
    limit_s: 360,
    ..NTS_FIRST
};

/// What stands between a node and its date ends, one after the other, and comes
/// back (C34c): the time service, and the IP server in the middle of a round
/// that follows from that, then the program itself. The date comes back each
/// time, and nothing is lost. The entropy service isn't ended, since that ends
/// the boot (ADR 0082).
const NTS_RESTARTS: Run = Run {
    name: "nts-restarts",
    servers: Some(Servers {
        scene: "honest",
        ahead: 10 * DAY,
    }),
    args: "root.t-date.mode=back",
    require: &[
        "boot complete: 6 entries",
        "ended time run 1: fault ",
        "ended ip-server run 1: fault ",
        "ended network-time run 1: fault ",
        "network-time: there is no session with the time service",
        "network-time: there is no session with the network's server",
    ],
    reject: &[
        " panicked: ",
        "late ",
        "not started ",
        "link-peer: failed",
        "nts-peer: failed",
        " in time, ending it",
        ", more than half of what it has",
        "started time run 3",
        "started ip-server run 3",
        "started network-time run 3",
        "started entropy run 2",
        "started virtio-net run 2",
        "started virtio-rng run 2",
        "started pcie run 2",
        "started device-manager run 2",
        "started t-date run 2",
        // All are honest, and the network's end isn't their fault.
        "no time from ",
    ],
    script: &[
        (AGREED, ""),
        ("ever:t-date: it is ", "jobs"),
        ("jobs of t-date: ", "peer:honest"),
        ("link-peer: honest done", "fault time"),
        ("ready time run 2", ""),
        // The next round, which the end of the IP server breaks off.
        (" is right", ""),
        (" is right", "fault ip-server"),
        ("ready ip-server run 2", ""),
        (AGREED, "jobs"),
        ("jobs of t-date: ", "fault network-time"),
        ("ready network-time run 2", ""),
        (AGREED, "jobs"),
        ("jobs of t-date: ", "poweroff"),
    ],
    times: &[("t-date: it is ", 2), ("t-date: the date is gone", 1)],
    steady: &[
        "jobs of the root server: ",
        "jobs of entropy: ",
        "jobs of device-manager: ",
        "jobs of pcie: ",
        "jobs of virtio-net: ",
        "jobs of time: ",
        "jobs of ip-server: ",
        "jobs of network-time: ",
        "jobs of t-date: ",
    ],
    look: Some(restarted),
    end: End::Off(OPERATOR),
    off_within_s: 60,
    limit_s: 360,
    when: When::Nightly,
    ..NTS_FIRST
};
const AGREED: &str = "network-time: the servers agree, and the clock is set (number ";

/// An operator who wants no time from outside (C34c): the node has its address
/// and asks nobody, not even a name server.
const NTS_NONE: Run = Run {
    name: "nts-none",
    peer: Some(link_peer::no_time),
    servers: Some(Servers {
        scene: "honest",
        ahead: 10 * DAY,
    }),
    args: "root.network-time.servers=none root.t-date.mode=none",
    require: &[
        "boot complete: 6 entries",
        "network-time: the time isn't asked for: servers=none",
    ],
    order: &[(
        "ip-server: has the address 2001:db8:c75:1:",
        "t-date: nobody was asked, and there is no date",
    )],
    look: None,
    end: End::Line("t-date: nobody was asked, and there is no date"),
    also: &[],
    ..NTS_FIRST
};

/// The date that the node's client got.
const DATE: &str = "t-date: it is ";

/// Whether the node named the liar and the silent one, and nobody else, and
/// whether the date is the servers' time.
fn first_date(seen: &str) -> Result<(), String> {
    blamed(
        seen,
        &[
            (
                " lies by an hour",
                "gave a time that the others don't agree with",
            ),
            (" is silent", "no time from "),
        ],
    )?;
    one(seen, SET_FIRST)?;
    the_servers_date(seen)
}

/// The same for the servers of `nts-refused`. The liar has no reason of its
/// own: with one honest server beside it, nobody can say who of the two lies.
/// [`first_date`] has the round that can.
fn refused(seen: &str) -> Result<(), String> {
    blamed(
        seen,
        &[
            (" is late", "the way there and back took too long"),
            (
                " has another's certificate",
                "the certificate isn't for this name",
            ),
            (
                " is under another root",
                "the chain doesn't reach the server's root",
            ),
        ],
    )?;
    // Nobody else is refused.
    let all = words_after(seen, "network-time: no time from ");
    if all.len() != 3 {
        return Err(format!("{} servers gave no time, not 3", all.len()));
    }
    the_servers_date(seen)
}

/// The one line with a text.
fn one<'a>(seen: &'a str, text: &str) -> Result<&'a str, String> {
    let lines = seen.lines().filter(|l| l.contains(text));
    match lines.collect::<Vec<_>>()[..] {
        [line] => Ok(line),
        ref all => Err(format!("{} lines with \"{text}\"", all.len())),
    }
}

/// Whether the node says of each server what is wrong with it, once. `nts-peer`
/// says which one it is, since the node draws the order.
fn blamed(seen: &str, all: &[(&str, &str)]) -> Result<(), String> {
    for (is, says) in all {
        let name = one(seen, is)?.trim_start_matches("nts-peer: ");
        let name = name.trim_end().trim_end_matches(is);
        let line = one(seen, says)?;
        if !line.contains(&format!(" {name} (a boot test)")) {
            return Err(format!("{name}{is}, and the node says \"{line}\""));
        }
    }
    Ok(())
}

/// Whether each date that the client logged is the servers' time. `nts-peer`
/// says once a second what that is. None of this is about this machine's date.
fn the_servers_date(seen: &str) -> Result<(), String> {
    let number = |last: Option<&str>| -> Result<i64, String> {
        let last = last.ok_or("no time of the servers'")?;
        last.parse().map_err(|_| format!("{last} is no date"))
    };
    let mut dates = 0;
    for (at, _) in seen.match_indices(DATE) {
        let (before, after) = seen.split_at(at);
        let date = number(words_after(after, DATE).first().copied())?;
        let truth = number(words_after(before, "nts-peer: its time is ").pop())?;
        if !(truth - EARLY_BY..=truth + LATE_BY).contains(&date) {
            return Err(format!(
                "the date {date}, when the servers' time was {truth}"
            ));
        }
        eprintln!("xtask: the date is {date}, and the servers' last word was {truth}");
        dates += 1;
    }
    if dates == 0 {
        return Err("no date".into());
    }
    Ok(())
}

/// Whether the dates are right, and each round that ended with an agreement left
/// as many slots free as the one before. One that was broken off has more, since
/// the program has no sessions then. A slot whose session the runtime keeps to
/// close it later counts as free: there are never more than a few.
fn restarted(seen: &str) -> Result<(), String> {
    the_servers_date(seen)?;
    let mut free = Vec::new();
    for after in seen.split(AGREED).skip(1) {
        let number = |before: &str| -> Result<u64, String> {
            let word = words_after(after, before).first().copied();
            let word = word.ok_or("a round doesn't say what it left")?;
            word.parse().map_err(|_| format!("{word} is no number"))
        };
        free.push(number(" ms of them; ")? + number(" slots are free, and ")?);
    }
    if free.len() != 3 || free.iter().any(|n| *n != free[0]) {
        return Err(format!(
            "the slots that are free after each round: {free:?}"
        ));
    }
    Ok(())
}

/// How far the date may be behind the servers' last word, in seconds: the node's
/// line may come a little later than theirs.
const EARLY_BY: i64 = 2;

/// Lies (ADR 0089, rule 13). [`link_peer::peer`] says what the link must have
/// seen.
///
/// - No router at first: the node is usable, with its link-local address.
/// - Another node has the first address that it makes itself.
/// - One claim on its address, its own frames sent back, bad frames, and
///   whatever a liar says in the router's and the neighbor's names.
/// - Made-up routers beside the honest one.
/// - All the time a datagram for a dead neighbor waits beside the others.
const NET_PEER: Run = Run {
    name: "net-peer",
    peer: Some(link_peer::peer),
    args: "root.t-udp.mode=steady root.t-udp.port=7 \
           root.t-udp.host=2001:db8:c75:1::2 root.t-udp.far=2001:db8:c75:4::1 \
           root.t-udp.near=fe80::c75:2 root.t-udp.dead=2001:db8:c75:1::dead",
    require: &[
        LINK_LOCAL,
        ASSIGNED,
        "of them while a datagram for 2001:db8:c75:1::dead waited",
    ],
    script: &[
        ("", "peer:alone"),
        ("link-peer: alone done", ""),
        ("ip-server run 1 reports running", ""),
        (GROUP, ""),
        (GROUP, "peer:taken"),
        ("link-peer: taken done", ""),
        (GROUP, ""),
        (GROUP, "peer:claimed"),
        ("link-peer: claimed done", ""),
        (GROUP, ""),
        (GROUP, "peer:echoed"),
        ("link-peer: echoed done", ""),
        (GROUP, ""),
        (GROUP, "peer:bad"),
        ("link-peer: bad done", ""),
        (GROUP, ""),
        (GROUP, "peer:lies"),
        ("link-peer: lies done", ""),
        (GROUP, ""),
        (GROUP, "peer:made-up"),
        ("link-peer: made-up done", ""),
        (GROUP, ""),
        (GROUP, "peer:over"),
    ],
    limit_s: 300,
    ..NET_SCENES
};

/// What takes longer ([`link_peer::routers`]): made-up routers that come
/// before the honest one, two routers of which the one in use dies, an address
/// that is claimed twice within 10 s, and a network that gets another number.
const NET_PEER_ROUTERS: Run = Run {
    name: "net-peer-routers",
    when: When::Nightly,
    peer: Some(link_peer::routers),
    script: &[
        ("", "peer:strangers"),
        ("link-peer: strangers done", ""),
        (GROUP, ""),
        (GROUP, "peer:second"),
        ("link-peer: second done", ""),
        (GROUP, ""),
        (GROUP, "peer:dies"),
        ("link-peer: dies done", ""),
        (GROUP, ""),
        (GROUP, "peer:claimed"),
        ("link-peer: claimed done", "peer:claimed-again"),
        ("link-peer: claimed-again done", ""),
        (GROUP, ""),
        (GROUP, "peer:renumbered"),
        ("link-peer: renumbered done", ""),
        (GROUP, ""),
        (GROUP, "peer:over"),
    ],
    whenever: &[STOP_CONFINED],
    limit_s: 600,
    ..NET_SCENES
};
/// This client waits 90 s at most for an address, and has no part in these
/// rows.
const STOP_CONFINED: (&str, &str, usize) = ("ready t-udp-confined run 1", "stop t-udp-confined", 1);

/// A lease (ADR 0089, rule 15; [`link_peer::lease`]). The router says that
/// addresses come from DHCPv6, and the peer's server gives one, which the node
/// sends from, and has extended after T1.
const NET_DHCP: Run = Run {
    name: "net-dhcp",
    peer: Some(link_peer::lease),
    require: &[
        "ip-server: the DHCPv6 server fe80::c75:d gives the address 2001:db8:c75:1::5:1",
        " sent again, to 2001:db8:c75:1::5:1",
    ],
    script: &[
        ("", "peer:managed"),
        ("link-peer: managed done", ""),
        (GROUP, ""),
        (GROUP, "peer:renewed"),
        ("link-peer: renewed done", ""),
        (GROUP, ""),
        (GROUP, "peer:over"),
    ],
    limit_s: 300,
    ..NET_SCENES
};

/// DHCPv6 that goes wrong ([`link_peer::lease_lies`]): no server, one whose
/// address another node has, one that is first and gives nothing, and one that
/// has only name servers.
const NET_DHCP_LIES: Run = Run {
    name: "net-dhcp-lies",
    when: When::Nightly,
    peer: Some(link_peer::lease_lies),
    require: &[
        LINK_LOCAL,
        "says that addresses come from DHCPv6, and no server answers",
        " sent again, to 2001:db8:c75:1::5:2",
        ASSIGNED,
    ],
    script: &[
        ("", "peer:no-server"),
        ("link-peer: no-server done", ""),
        (GROUP, ""),
        (GROUP, "peer:objected"),
        ("link-peer: objected done", ""),
        (GROUP, ""),
        (GROUP, DOWN),
        ("t-udp: no address will do", "peer:rogue"),
        ("link-peer: rogue done", UP),
        ("", "peer:leased"),
        ("link-peer: leased done", ""),
        (GROUP, ""),
        (GROUP, DOWN),
        ("t-udp: no address will do", "peer:settings"),
        ("link-peer: settings done", UP),
        ("t-udp: the name server is 2001:db8:c75:1::53", ""),
        (ASSIGNED, ""),
        (ASSIGNED, "peer:over"),
    ],
    whenever: &[STOP_CONFINED],
    limit_s: 600,
    ..NET_SCENES
};

/// Floods ([`link_peer::floods`]), of bad datagrams, of solicitations and of
/// made-up routers, for 10 s each and more on a slow machine. The client's
/// groups go on, the address stays, a router and a neighbor still hear that the
/// node is there, and the card's driver isn't given up once the client has had
/// its first answers.
const NET_FLOOD: Run = Run {
    name: "net-flood",
    when: When::Nightly,
    peer: Some(link_peer::floods),
    script: &[
        ("", "peer:open"),
        ("link-peer: open done", ""),
        (ASSIGNED, ""),
        (ASSIGNED, "peer:bad-sums"),
        ("link-peer: bad-sums done", ""),
        (GROUP, ""),
        (GROUP, "peer:askers"),
        ("link-peer: askers done", ""),
        (GROUP, ""),
        (GROUP, "peer:routers"),
        ("link-peer: routers done", ""),
        (GROUP, ""),
        (GROUP, "peer:over"),
    ],
    never_after: Some((ASSIGNED, NO_DRIVER)),
    limit_s: 600,
    ..NET_SCENES
};

/// The same with a third of the time that the IP server gives the card's
/// driver and the entropy service. On a slow machine that may be too little for
/// an honest driver, so one that is given up is only counted, in the
/// run's log. Then it must come back, since the groups go on. If that happens
/// among the made-up routers, their flood ends after a minute
/// (`FLOOD_ANEW` in `link_peer/scenes.rs`): no node could count on a way out.
///
/// Once the server gives it up for no reason, when the network works, and looks
/// itself whether its thread has let the driver's eventcount go. No other boot
/// could show that: a dead driver's goes by itself, and ours takes it back.
const NET_FLOOD_THIRD: Run = Run {
    name: "net-flood-third",
    args: "root.t-udp.mode=steady root.t-udp.port=7 \
           root.t-udp.host=2001:db8:c75:1::2 root.t-udp.far=2001:db8:c75:4::1 \
           root.t-udp.near=fe80::c75:2 root.ip-server.hurry=3",
    require: &[
        ASSIGNED,
        "its limits of time are divided by 3",
        NO_DRIVER,
        // The server says so after its look, so a run without that fails.
        "the driver's eventcount is let go",
    ],
    never_after: None,
    ..NET_FLOOD
};

/// Everything under the IP server is started again, one after the other, on a
/// network whose addresses come from DHCPv6 ([`link_peer::again`]): the server
/// itself, the card's driver, the bus, which takes the driver with it, and the
/// entropy service, right before the node is restored.
///
/// The client is quiet but for a round of echoes when its network changed, and
/// the peer says nothing by itself. After each the client's next round must
/// come with no other command, and `t-udp` checks that the address is the
/// same.
const NET_RESTART: Run = Run {
    name: "net-restart",
    when: When::Nightly,
    peer: Some(link_peer::again),
    args: "root.t-udp.port=7 root.t-udp.host=2001:db8:c75:1::2",
    require: &["t-udp: round 1: 20 echoes", "ip-server: ready, again"],
    reject: &NET_RESTART_NEVER,
    script: &[
        ("", "peer:managed"),
        ("link-peer: managed done", ""),
        ("ever:t-udp: round 1: 20 echoes", "peer:quiet"),
        ("link-peer: quiet done", "restart ip-server"),
        ("ready ip-server run 2", ""),
        (ROUND, "restart virtio-net"),
        ("ready virtio-net run 2", ""),
        (ROUND, "restart pcie"),
        ("ready virtio-net run 3", ""),
        (ROUND, "restart entropy"),
        ("ready entropy run 2", "start t-restore"),
        // It ends at once, so on one core the root server may never say that it
        // is ready. It writes this itself, before the node is restored.
        ("t-restore: the node is restored now", ""),
        (ROUND, "peer:over"),
    ],
    whenever: &[STOP_CONFINED],
    look: Some(|seen| {
        nobody_fell(seen, &["ip-server"])?;
        let drivers = ["virtio-net", "virtio-rng"];
        match lines::fell(seen, &drivers, BUS_GOES.0, BUS_GOES.1) {
            Some(line) => Err(format!("a driver ended by itself: \"{line}\"")),
            None => Ok(()),
        }
    }),
    limit_s: 600,
    ..NET_SCENES
};
/// What ends either of the runs with restarts at once. A driver may panic while
/// the bus goes, so [`nobody_fell`] looks at the rest at the end.
const NET_RESTART_NEVER: [&str; 4] = [
    "late ",
    "link-peer: failed",
    "t-udp panicked: ",
    "ip-server panicked: ",
];
/// The beginning of each line of `t-udp` about a round.
const ROUND: &str = "t-udp: round ";

/// Whether none of `names`, nor of the entries that no row of the network's
/// may lose, ended but by a stop.
fn nobody_fell(seen: &str, names: &[&str]) -> Result<(), String> {
    const ALL: [&str; 5] = [
        "device-manager",
        "pcie",
        "entropy",
        "t-udp",
        "t-udp-confined",
    ];
    // No text is after this one, so all of them count.
    let fell = |names| lines::fell(seen, names, "\0", "\0");
    match fell(&ALL).or(fell(names)) {
        Some(line) => Err(format!("ended by itself: \"{}\"", line.trim_end())),
        None => Ok(()),
    }
}

/// The card's driver is started again five times while datagrams flow. Its
/// memory goes with it, and if the IP server touches that in the same moment,
/// the server ends by a fault (ADR 0089, rule 18). The root server then starts
/// it again, and the groups go on. [`ends_with_its_driver`] says how often.
///
/// The root server does so three times in 60 s at most
/// (`aspis_boot::supervise`). So a minute passes before the driver's fourth
/// restart, and the row passes however often the server ends.
const NET_RESTART_LOAD: Run = Run {
    name: "net-restart-load",
    when: When::Nightly,
    peer: Some(link_peer::drivers),
    reject: &NET_RESTART_NEVER,
    script: &[
        ("", "peer:open"),
        ("link-peer: open done", ""),
        (ASSIGNED, ""),
        (ASSIGNED, "restart virtio-net"),
        ("ready virtio-net run 2", ""),
        (ASSIGNED, ""),
        (ASSIGNED, "restart virtio-net"),
        ("ready virtio-net run 3", ""),
        (ASSIGNED, ""),
        (ASSIGNED, "restart virtio-net"),
        ("ready virtio-net run 4", ""),
        (ASSIGNED, "peer:minute"),
        ("link-peer: minute done", ""),
        (ASSIGNED, "restart virtio-net"),
        ("ready virtio-net run 5", ""),
        (ASSIGNED, ""),
        (ASSIGNED, "restart virtio-net"),
        ("ready virtio-net run 6", ""),
        (ASSIGNED, ""),
        (ASSIGNED, "peer:over"),
    ],
    whenever: &[STOP_CONFINED],
    look: Some(|seen| {
        let n = ends_with_its_driver(seen)?;
        eprintln!(
            "xtask: the IP server ended with its driver {n} times of 5, and went on {} times",
            5 - n
        );
        Ok(())
    }),
    limit_s: 600,
    ..NET_SCENES
};

/// How often the IP server ended by a fault. It may end in no other way, and
/// nothing else may end but by a stop. A panic of its worker looks like a fault
/// too, with the syndrome of the instruction by which a program ends itself.
fn ends_with_its_driver(seen: &str) -> Result<usize, String> {
    nobody_fell(seen, &["virtio-net", "virtio-rng"])?;
    if seen.contains("ip-server panicked") {
        return Err("the IP server panicked".into());
    }
    let ends = seen.lines().filter(|l| l.contains("ended ip-server run "));
    let (faults, others): (Vec<_>, Vec<_>) =
        ends.partition(|l| l.contains(": fault ") && !l.contains("syndrome 0xf2000e00"));
    match others.first() {
        Some(line) => Err(format!("\"{}\"", line.trim_end())),
        None if faults.len() > 5 => Err(format!("{} faults for 5 restarts", faults.len())),
        None => Ok(faults.len()),
    }
}

/// Numbers for the network server (C29): datagrams in a second, and how long
/// each takes there and back. `t-udp` prints them, and nobody judges them.
/// **They are QEMU's on this machine,** so run it with nothing else beside it.
const NET_LOAD: Run = Run {
    name: "net-load",
    when: When::ByHand,
    peer: Some(|t| match t.cut {
        0 => Ok(()),
        n => Err(format!("{n} frames that aren't whole")),
    }),
    args: "root.t-udp.mode=load root.t-udp.port=7 root.t-udp.host=2001:db8:c75:1::2",
    require: &[],
    whenever: &[STOP_CONFINED],
    end: End::Line("t-udp: load: all is measured"),
    limit_s: 900,
    ..NET_SCENES
};

/// Whether QEMU's picture of the screen is what the kernel wrote into the
/// framebuffer, 1,500 times: on the hypervisor the host reads that memory
/// through its caches. By hand, since it says something of a machine, and
/// nothing of a change.
const PICTURES: Run = Run {
    name: "pictures",
    when: When::ByHand,
    args: "test.pictures",
    resolution: Some("1024x768"),
    // It gives the run an input. The test's own code answers.
    script: &[("pictures: ready, ", "")],
    pictures: Some(Pictures {
        count: 1_500,
        load: 0,
    }),
    ..EMPTY
};

/// Three times what a run with the network takes on a developer's machine,
/// for CI's runners.
const NET_USER_LIMIT: u64 = 240;

/// Two threads with Rust's `std`, and each way in which a program with it ends
/// (C26a; ADR 0090, rule 7). Of its entries only the first two end well. The
/// second asks Cedar itself: an allow, a deny, and a policy that is too deep.
const PDP_ENDS: Run = Run {
    name: "pdp-ends",
    images: Images::PdpEnds,
    require: &[
        "pdp: two threads passed a value 1000 times",
        "pdp: each thread has its own values",
        "pdp: a file, a socket, a thread and a process: Unsupported",
        "ended pdp-std run 1: exit status 0",
        "pdp: ada read plans: allow, by readers",
        "pdp: bob read plans: deny, by plans",
        "pdp: too deep: refused, expression depth 66 exceeds the configured limit of 32",
        "ended pdp-trial run 1: exit status 0",
        "std: a hash map before its secret key",
        "ended pdp-early-map run 1: exit status 101",
        "a panic with the number 42",
        "ended pdp-panic run 1: exit status 101",
        "ended pdp-exit run 1: exit status 7",
        "ended pdp-abort run 1: exit status 101",
        "ended pdp-full-heap run 1: exit status 101",
        "ended pdp-deep-stack run 1: fault 2 at",
    ],
    reject: &[" run 2", "not started pdp", "late "],
    end: End::Line("boot complete: "),
    here_s: 60,
    ..EMPTY
};

/// The policy decision point with the worst inputs that are known, at the
/// limits (C26a; ADR 0090, rule 9). What it logs of each is for people to
/// read: it holds itself to its bounds, and ends with status 0 only then.
const PDP_LIMITS: Run = Run {
    name: "pdp-limits",
    images: Images::PdpLimits,
    when: When::Nightly,
    require: &[
        "pdp: within every bound",
        "ended pdp-limits run 1: exit status 0",
    ],
    // Some of what it logs is about a template.
    reject: &[" panicked: ", " run 2", "not started pdp", "late pdp"],
    end: End::Line("boot complete: 1 entries"),
    limit_s: 600,
    here_s: 240,
    ..EMPTY
};

/// The slowest questions that are known, at the 40% of a core that the service
/// has (C32), and how long the policy service needs to validate templates. Its lines are for
/// people to read. It fails if one piece of a question takes far longer than
/// was measured.
const PDP_TIMES: Run = Run {
    name: "pdp-times",
    images: Images::PdpTimes,
    require: &[
        "pdp: within every bound",
        "ended pdp-times run 1: exit status 0",
    ],
    ..PDP_LIMITS
};

/// The largest tree that the policy decision point keeps, read a second time to
/// its last page, while it answers the largest question about the first, with
/// policies and a schema at their limits (C32; ADR 0090, rule 11). It holds its
/// heap, its stack and its longest turn to bounds, and panics over one. Each of
/// the questions has to be decided to its end, for which it may take longer here
/// than on a node.
///
/// **Only the stand-in can do this:** it makes a tree of that size by itself, and
/// holds back its last page. The real service takes 64 changes in one set at
/// most, and stores and signs each set.
const PDP_SIZES: Run = Run {
    name: "pdp-sizes",
    images: Images::PdpSizes,
    config: "max-v3",
    when: When::Nightly,
    require: &[
        "p-sizes: the first tree after ",
        "p-sizes: the largest question, with all but a page of the next tree: ",
        "p-sizes: the next tree after ",
        "p-sizes: and its largest question: ",
        "pdp: at most ",
    ],
    order: &[
        ("the condition gate holds", "started pdp run 1"),
        ("pdp: run 1 is ready", "pdp: decides, from epoch 1 on"),
        (
            "p-sizes: the largest question, with",
            "p-sizes: the next tree after ",
        ),
    ],
    reject: &[
        " panicked: ",
        " panics: ",
        "started pdp run 2",
        "pdp: its tree is too old",
        "pdp: denies everything",
        "not started ",
        "late ",
        "no answer from ",
    ],
    end: End::Line("p-sizes: all of it was as it should be"),
    limit_s: 400,
    here_s: 300,
    ..EMPTY
};

/// The policy decision point at work (C32; ADR 0092, proposed), with a small
/// realm's tree from a stand-in for the authorization service. `p-asks` has
/// the questions, and panics if an answer isn't what the realm says.
///
/// The stand-in is started again, and the decision point follows the new run.
/// It has to hear of a grant that is gone by itself, from each run, sooner than
/// it would ask without being told. In the end that one is stopped, whom nobody else needs.
///
/// `max-v3` has RNDRRS, which opens the entropy service's gate without a
/// device.
///
/// [`CHAIN`] has the real service. **This row stays on the stand-in,** whose client
/// says when there is a tree and which epoch it is, for a new run of it too. The
/// real service has a tree from its founding on, and the same one after a start.
/// It doesn't fit on the one core of `pdp-serves-1-core` either.
const PDP_SERVES: Run = Run {
    name: "pdp-serves",
    images: Images::PdpServes,
    config: "max-v3",
    require: &[
        "p-asks: before the tree: tree_too_stale",
        "p-asks: ann looks at the book: permit",
        "p-asks: bob looks at the book: deny",
        "p-asks: a grant, a policy, and somebody whom nobody knows",
        "p-asks: another manager's type: deny",
        "p-asks: a batch of 64, ",
        "p-asks: a search in 2 pages: all 70 of them",
        "p-asks: what ann may do: look, and nothing else",
        "p-asks: half a request: bad_request, syntax",
        "p-asks: a role that may not search: decides, and binds no search",
        "p-asks: an unknown role: no session",
        "p-asks: a manager places its directories, and a move is told",
        "p-asks: ann looks at the book, whose grant is gone: deny",
        "p-asks: a manager hears of the new epoch, and what became of a path",
        "p-asks: that was heard after ",
        "p-asks: bob looks at the book, by the next run's tree: permit",
        "p-asks: bob looks at the book no more: deny, after ",
    ],
    order: &[
        ("the condition gate holds", "started pdp run 1"),
        ("pdp: run 1 is ready", "p-asks: before the tree: "),
        ("p-asks: before the tree: ", "pdp: decides, from epoch "),
        ("ended tree run 1: stopped", "test-tree: run 2 has a realm"),
        (
            "test-tree: run 2 has a realm",
            "p-asks: bob looks at the book, by the next run's tree: ",
        ),
    ],
    reject: &[
        " panicked: ",
        " panics: ",
        "started pdp run 2",
        "pdp: its tree is too old",
        "pdp: denies everything",
        "not started ",
        "late ",
        "no answer from ",
    ],
    script: &[
        // Two steps on the way: on a slow machine the boot alone may take most
        // of a step's time.
        ("the condition gate holds", ""),
        ("started pdp run 1 ", ""),
        ("p-asks: waits for another run of the tree", "restart tree"),
        ("p-asks: all of it was as it should be", "stop pdp"),
    ],
    end: End::Line("ended pdp run 1: stopped"),
    limit_s: 240,
    here_s: 60,
    ..EMPTY
};

/// The machine is restored at least five times within a minute, once between
/// two questions and four times in the middle of a decision (ADR 0090, rule 8).
/// Each time there is no answer, the policy decision point ends by itself with
/// the status for it, and the root server starts it again, also after the
/// fifth: such an end doesn't count (ADR 0082, rule 1). The new run answers
/// with another key: no two runs have the same word after [`KEYS_WORD`].
///
/// `restored` ends with that status too, though there was no restore since its
/// start, and is given up. Then the entropy service is stopped, and the
/// decision point ends once more, since nobody can say whether a restore came.
///
/// It would take restores with the real service ([`CHAIN`]) too, once a realm is
/// founded. This row stays on the stand-in since it also runs on one core, where
/// both don't fit, and a founding would add 20 s and say nothing of restores.
const PDP_RESTORE: Run = Run {
    name: "pdp-restore",
    images: Images::PdpRestore,
    config: "max-v3",
    require: &[
        "ended entropy run 1: stopped",
        " restores within ",
        "p-restores: another run has answered after each restore",
        "not started pdp: the condition gate doesn't hold",
    ],
    order: &[
        ("the condition gate holds", "started pdp run 1"),
        (
            "ended pdp run 1: exit status 5",
            "p-restores: run 2 answers",
        ),
        (
            "p-restores: a restore between two questions: no answer",
            "p-restores: run 2 answers",
        ),
        (
            "p-restores: run 2 answers",
            "p-restores: a restore in the middle of a decision: no answer",
        ),
        (
            "ended pdp run 5: exit status 5",
            "p-restores: run 6 answers",
        ),
    ],
    times: &[(
        "p-restores: a restore in the middle of a decision: no answer",
        4,
    )],
    reject: &[
        " panicked: ",
        " panics: ",
        "pdp ended ",
        "late ",
        "no answer from ",
    ],
    script: &[
        // Two steps on the way: on a slow machine the boot alone may take most
        // of a step's time.
        ("the condition gate holds", ""),
        ("started pdp run 1 ", ""),
        ("p-restores: another run has answered", ""),
        ("ever:restored ended 4 times in 60 s", "stop entropy"),
    ],
    end: End::Line("pdp starts once the condition gate holds"),
    also: &["p-restores: nobody can say whether a restore came: no answer"],
    look: Some(|seen| {
        let ends: Vec<&str> = (seen.lines())
            .filter(|l| l.contains("ended pdp run "))
            .collect();
        let others = ends.iter().find(|l| !l.contains(": exit status 5"));
        let said =
            seen.matches("pdp: the machine was restored, or nobody can say: no more answers");
        match (others, said.count()) {
            (Some(line), _) => Err(format!("\"{}\"", line.trim_end())),
            (None, n) if n != ends.len() => Err(format!("{n} runs of {} said why", ends.len())),
            _ => Ok(()),
        }
    }),
    limit_s: 240,
    here_s: 60,
    unlike: Some(KEYS_WORD),
    ..EMPTY
};
const KEYS_WORD: &str = "pdp: its key makes ";

/// The policy decision point as it will ship: it has no other key than the
/// entropy service's, and no enterprise number, so that it takes no tree
/// (ADR 0083, rule 9). It serves all the same, and the root server hears more
/// than once that it does. No production image has it yet.
///
/// All that this row needs is somebody who offers a tree, so it stays on the
/// stand-in, which needs no disk and no founding. A production build of the real
/// service has no number either, and so never a tree to offer.
const PDP_PRODUCTION: Run = Run {
    name: "pdp-production",
    images: Images::PdpProduction,
    config: "max-v3",
    when: When::Nightly,
    require: &["pdp run 1 answered after "],
    order: &[
        ("the condition gate holds", "started pdp run 1"),
        ("pdp: run 1 is ready", "p-alive: there is a tree"),
    ],
    reject: &[
        " panicked: ",
        " panics: ",
        "ended ",
        "not started ",
        "late ",
        "no answer from ",
        "pdp: decides",
        KEYS_WORD,
    ],
    end: End::Line("p-alive: there is a tree, and after 15 s still tree_too_stale"),
    limit_s: 240,
    here_s: 60,
    ..EMPTY
};

/// A manager that checks its clients' tokens and asks the policy decision
/// point (C39a; ADR 0099, proposed), with a small realm that has a key for
/// tokens. `p-buys` signs them, and panics if anything isn't as the realm says
/// (`programs/test-tree/src/checked.rs`). In the end the decision point is
/// stopped, whom the manager needs only for who is new.
///
/// How long things take, and what the manager has of its heap and its stack, are
/// for people to read.
///
/// The stand-in serves each epoch when the client says so, so that it can count
/// who is asked about again after which. [`CHAIN`] has the real service, and
/// counts nobody. This row runs on one core too, where that one doesn't fit.
const ENFORCE: Run = Run {
    name: "enforce",
    images: Images::Enforce,
    when: When::Nightly,
    config: "max-v3",
    require: &[
        "p-buys: without tokens: bind_refused",
        "p-buys: a program for nobody: no_such_object",
        "p-buys: eve, who has no right: no_such_object",
        "p-buys: signs two tokens in ",
        "p-buys: ann has a session after ",
        "p-buys: ann's session is renewed",
        "p-buys: a tree with somebody else: nobody is asked about",
        "p-buys: bob joins a group: only he is asked about, and goes on",
        "p-buys: ann's right is gone, and so is her session; bob's goes on",
        "p-buys: a policy changes: 7 sessions are asked about and go on",
        "p-buys: nobody new gets in without it, and bob's session goes on",
        "p-shop: asked again ",
        "p-shop: at most ",
    ],
    order: &[("the condition gate holds", "started pdp run 1")],
    reject: &[
        " panicked: ",
        " panics: ",
        "started pdp run 2",
        "started tree run 2",
        "started p-shop run 2",
        "pdp: its tree is too old",
        "pdp: denies everything",
        "not started ",
        "late ",
        "no answer from ",
    ],
    script: &[
        // Steps on the way: on a slow machine what comes before the last one
        // takes more than a step's time.
        ("the condition gate holds", ""),
        ("started pdp run 1 ", ""),
        ("p-buys: ann's session is renewed", ""),
        ("p-buys: waits for the decision point to end", "stop pdp"),
    ],
    end: End::Line("p-buys: all of it was as it should be"),
    also: &["ended pdp run 1: stopped"],
    limit_s: 240,
    here_s: 120,
    ..EMPTY
};

/// Two people who use a node through the node manager (C39a), in the realm that
/// the ceremony founds: its first administrator, and a guest without a group.
/// `p-people` signs their tokens, does each task of the shell's with a session of
/// its own, and panics if anybody may do what isn't theirs, or may not do what
/// is. In the end the guest can't shut the node down, and the administrator
/// does.
///
/// How long each task takes is for people to read, and so is what the node
/// manager has of its heap and its stack. Its share is the one that is proposed
/// for production, and the other servers have production's.
const NODE: Run = Run {
    name: "node",
    images: Images::Node,
    when: When::Nightly,
    config: "max-v3",
    require: &[
        "p-people: strangers get nothing",
        "p-people: a guest, date: a session after ",
        "p-people: a guest, netstat: a session after ",
        "p-people: a guest, pst: a session after ",
        "p-people: a guest, calendar: bind_refused",
        "p-people: a guest, logs: bind_refused",
        "p-people: a guest, shut: bind_refused",
        "p-people: a guest who may read the time sets no clock",
        "p-people: the administrator, date: a session after ",
        "p-people: the administrator, netstat: a session after ",
        "p-people: the administrator, pst: a session after ",
        "p-people: the administrator, calendar: a session after ",
        "p-people: the administrator, logs: a session after ",
        "p-people: the administrator, logs: the answer after ",
        "p-people: the administrator, shut: a session after ",
        "p-people: the administrator sets the clock, and going back is a second question",
        "p-people: all of it was as it should be, and now the node goes off",
        " asks to turn the node off: it begins",
        "shutdown: off, reason 1 (an operator), asked for by node; ",
        "node: at most ",
    ],
    order: &[
        ("the condition gate holds", "started pdp run 1"),
        ("started pdp run 1", "started node run 1"),
        ("shutdown: phase 2 workloads", "shutdown: phase 3 servers"),
        ("shutdown: phase 3 servers", "shutdown: node: finished"),
    ],
    reject: &[
        " panicked: ",
        " panics: ",
        "started pdp run 2",
        "started tree run 2",
        "started node run 2",
        "pdp: its tree is too old",
        "pdp: denies everything",
        "not started ",
        "late ",
        "no answer from ",
    ],
    script: &[
        // Steps on the way, as in `enforce`, and the node manager's pages.
        ("the condition gate holds", ""),
        ("started pdp run 1 ", ""),
        (
            "p-people: a guest who may read the time sets no clock",
            "jobs",
        ),
    ],
    also: &["jobs of node: "],
    end: End::Off(OPERATOR),
    off_within_s: 20,
    limit_s: 240,
    here_s: 120,
    ..EMPTY
};

/// People who use a node's names (C39a; ADR 0078, rule 6), in the realm that the
/// ceremony founds: its first administrator, and a guest, who has no right.
/// `p-names` signs their tokens, does what the shell's `ld`, `crd` and `obty` do
/// with a session of its own each, and panics if anything isn't as the first
/// tree's policies say. The script stops the policy decision point, starts it
/// again, and then the name service. `t-names`, a server below the bootstrap line, has its
/// names all the while without a token.
///
/// How long each takes is for people to read, and so are what `t-names` waited
/// at the most, and what the name service has of its heap and its stack.
const NAMES_PEOPLE: Run = Run {
    name: "names-people",
    images: Images::NamesPeople,
    when: When::Nightly,
    config: "max-v3",
    types: FIRST_START,
    require: &[
        "p-names: strangers get nothing",
        "p-names: the administrator, ld /services: a session after ",
        "p-names: the administrator, ld /: a session after ",
        "p-names: the administrator, crd people in /: a session after ",
        "p-names: the administrator, crd ann in /people: a session after ",
        "p-names: the administrator, obty: a session after ",
        "p-names: a guest gets nothing",
        "names: at most ",
        // Its session with the root server isn't one of a person's.
        "names run 1 answered after ",
        "trusted: of 100 calls the longest look took ",
    ],
    order: &[
        // The policy decision point needs one that waits for a server with
        // names, so a node has its names before anybody can check people.
        ("the condition gate holds", "started names run 1"),
        (
            "trusted: has its names without a token",
            "started tree run 1",
        ),
        ("started tree run 1", "started pdp run 1"),
        (
            "names: start: made the root",
            "names: /services has the servers",
        ),
        (
            "trusted: has its names without a token",
            "p-names: the name",
        ),
        (
            "started pdp run 2",
            "p-names: a new decision point knows where the directories are",
        ),
        // The root server writes that the second run started after it runs, so
        // maybe later than the run's own lines. The end of the first is before.
        ("ended names run 1: stopped", "names: start: found the root"),
        (
            "names: start: found the root",
            "p-names: a new name service has the directories, and says so",
        ),
        (
            "ended names run 1: stopped",
            "trusted: has its names again after a restart",
        ),
    ],
    reject: &[
        " panicked: ",
        " panics: ",
        "started pdp run 3",
        "started names run 3",
        "started tree run 2",
        "started p-names run 2",
        "pdp: its tree is too old",
        "pdp: denies everything",
        "names: start: no root",
        "names: trouble: ",
        "/services is left as it is",
        "not started ",
        "late ",
        "no answer from ",
    ],
    script: &[
        // Steps on the way, as in `node`.
        ("the condition gate holds", ""),
        ("started names run 1 ", ""),
        ("p-names: the name service knows the realm", ""),
        ("p-names: waits for the decision point to stop", "stop pdp"),
        (
            "p-names: nobody gets in without a decision point",
            "restart pdp",
        ),
        ("p-names: a new decision point knows", ""),
        ("p-names: waits for the name service to start again", ""),
        // On a fast machine all of the above is over before the root server
        // first asks whether the name service still answers.
        ("ever:names run 1 answered after ", "restart names"),
    ],
    // The storage server writes its second root record 10 s after the last
    // change. Neither may be half written when the machine is cut off.
    also: &["trusted: changes no more names"],
    linger_ms: 12_000,
    end: End::Line("p-names: all of it was as it should be"),
    limit_s: LONG,
    store: Some(Store::Once),
    ..EMPTY
};

/// The same with the 1% of a core that the name service has in production's row
/// today: how long a person waits then.
const NAMES_PEOPLE_SLOW: Run = Run {
    name: "names-people-slow",
    images: Images::NamesPeopleSlow,
    when: When::Nightly,
    script_step: LONGER - 10,
    limit_s: LONGER,
    ..NAMES_PEOPLE
};

/// The kernel's last line before `test.panic=reset`'s reset, and before
/// `test.on-panic=halt`'s halt.
const RESETTING: &str = "panic: resetting, as test.panic=reset asks";
const HALTING: &str = "panic: halting, as test.on-panic=halt asks";
/// What the root server puts before each line of the report that the last boot
/// left, on the UART: the badge says that it is no other writer's line.
const LAST_BOOT: &str = "user:3: last boot: ";
/// What it says when the last boot didn't settle and left no report.
const SILENT: &str = "user:3: last boot: ended without a word";
/// Its line once it has read the region again and the report is gone.
const CLEARED: &str = "user:1: last boot: its report is cleared";
/// What it says of the 8 MiB behind the panic region.
const KEPT: &str = "keeps: all 2048 pages behind the panic region are as the last boot wrote them";
/// The most seconds from that reset to the end of the second boot.
const SECOND_BOOT: u64 = 90;

/// The reason that `test.power` gives.
const TEST_POWER: u32 = 0xc72;
/// `aspis.root`'s reason `operator`, which the boot monitor gives.
const OPERATOR: u32 = 1;
/// `failure`, which the root server gives when it reboots the node by itself.
const FAILURE: u32 = 4;
/// And `test`, which `programs/test-entry` gives.
const TEST: u32 = 6;
/// The reason of a power-off that a second press of the power key asked for.
const POWER_KEY_AGAIN: u32 = 7;
/// `power_key`: somebody pressed the key once.
const POWER_KEY: u32 = 2;

/// How the last line of a boot begins.
const COMPLETE: &str = "boot complete: ";
/// How the root server's first line in each boot begins.
const STARTS: &str = "user:1: the root server starts: ";
/// How the root server's first line about a shutdown begins.
const REQUEST: &str = "shutdown: ";

/// The most seconds a run may take, unless its row says otherwise.
const LIMIT: u64 = 180;
/// The most a run of the kernel's take-down alone may take, the whole boot.
const KERNEL_LIMIT: u64 = 60;

/// Where the images and the runs are.
fn out() -> PathBuf {
    build_dir().join("boot-test")
}

/// `cargo xtask boot-test [NAME...]`. A name may also be one of the other boots
/// of `cargo xtask test`, so that one that failed there can be made again.
pub fn run(names: &[String]) {
    let known = || {
        let rows = RUNS.iter().map(|r| r.name);
        rows.chain(PRODUCTION.map(|(name, _)| name))
    };
    let is_known = |n: &String| known().any(|k| k == *n) || crate::is_another_boot(n);
    if let Some(n) = names.iter().find(|n| !is_known(n)) {
        let known: Vec<&str> = known().collect();
        fail(format!("no run named {n}; there are {}", known.join(", ")));
    }
    build(Flavor::Test);
    let named = |name: &str| names.iter().any(|n| n == name);
    let all = |r: &Run| names.is_empty() && r.when != When::ByHand;
    let mut boots = rows(|r| all(r) || named(r.name));
    boots.extend(production_boots(|name| names.is_empty() || named(name)));
    boots.extend(crate::other_boots_named(names));
    eprintln!("xtask: {}", side_by_side::all_of(&boots, "the boot test"));
}

/// The rows of every change, for `cargo xtask test`, after a test build: those
/// of one shard, or all.
pub fn for_test(shard: Option<usize>) -> Vec<Boot> {
    rows(|r| r.runs(When::Change, shard))
}

/// The other rows, for `cargo xtask matrix`, after a test build: those of one
/// shard, or all.
pub fn for_matrix(shard: Option<usize>) -> Vec<Boot> {
    let mut boots = rows(|r| r.runs(When::Nightly, shard));
    if shard.is_none_or(|i| i == PRODUCTION_SHARD) {
        boots.extend(production_boots(|_| true));
    }
    boots
}

/// Does the row or the production run `name` in this process, if it is one, and
/// gives the words that are compared, or its name if it failed.
pub fn one_boot(name: &str) -> Option<Result<Vec<String>, Vec<String>>> {
    let row = RUNS.iter().find(|r| r.name == name);
    let production = PRODUCTION.iter().find(|(n, _)| *n == name);
    let done = match (row, production) {
        (Some(r), _) => boot(r).map(|seen| {
            let words = r.unlike.map_or(Vec::new(), |of| words_after(&seen, of));
            words.into_iter().map(String::from).collect()
        }),
        (None, Some((_, run))) => run().map(|()| Vec::new()),
        (None, None) => return None,
    };
    Some(done.map_err(|e| {
        eprintln!("xtask: boot test {name}: {e}");
        vec![format!("boot test {name}")]
    }))
}

/// The runs of production images, nightly. They aren't among [`RUNS`]: a
/// production kernel has no monitor to shut the node down with, so each boot
/// ends by the power key or by a power cut.
type Production = (&'static str, fn() -> Result<(), String>);
const PRODUCTION: [Production; 3] = [
    (PRODUCTION_PROMPT, production_prompt),
    (PRODUCTION_NO_DISK, production_no_disk),
    (PRODUCTION_ELSEWHERE, production_elsewhere),
];
const PRODUCTION_PROMPT: &str = "production-prompt";
const PRODUCTION_NO_DISK: &str = "production-no-disk";
const PRODUCTION_ELSEWHERE: &str = "production-elsewhere";
/// The shard that has them.
const PRODUCTION_SHARD: usize = 1;
/// The limit of each of their boots, in seconds. The stub derives a key at the
/// real cost, twice after a wrong try, in an emulator, which took 1.4 s each
/// time on a developer's machine.
const PROMPT_LIMIT: u64 = 900;

/// What the row `r` needs of its machine, by its kind: this is what decides
/// whether a developer's Mac runs it on the hypervisor ([`accel::place`]). A new
/// row needs nothing here.
///
/// - **A row in [`accel::NOT_THERE`]** needs the emulator.
/// - **[`FOR_THE_ITS`]** stays emulated, since the hypervisor's machine has no
///   Interrupt Translation Service (ITS). Its other half goes there then.
/// - **One of a pair,** whose names end with [`ON_BOTH`], is there twice for the
///   two configurations. The one with the GICv2, which is the Raspberry Pi 4's,
///   stays emulated. On the hypervisor both would be the same boot. If the other
///   needs the emulator, this one is all that runs there.
/// - **All others** name the usual configuration, or the other so that both have
///   some rows, and it is not what they test.
fn need(r: &Run) -> Need {
    if let Some(why) = accel::not_there(r.name) {
        return Need::Emulator(why);
    }
    if r.name == FOR_THE_ITS {
        return Need::Rather("it is there for the ITS");
    }
    let [first, second] = ON_BOTH;
    let pair = r.name.strip_suffix(first).map(|of| format!("{of}{second}"));
    let is_there = |name: &str| {
        let mut rows = RUNS.iter();
        let goes_there = accel::not_there(name).is_none() && name != FOR_THE_ITS;
        goes_there && rows.any(|o| o.name == name && o.when == r.when)
    };
    match pair {
        Some(other) if is_there(&other) => Need::Rather(FOR_THE_GICV2),
        _ => Need::Nothing,
    }
}

/// The rows that hold what they measure to a bound, or whose numbers are for
/// people, each with what that is. Nothing else runs beside them. Those of
/// [`When::ByHand`] all do.
const MEASURES: &[(&str, &str)] = &[
    ("authz-full", "how long the largest sets take"),
    ("display-speed", "how long the driver copies"),
    ("dm", "how long dm runs in a minute at rest"),
    ("dm-hang", "how soon dm answers while a shell loops"),
    ("entropy-load", "how soon eight clients are answered"),
    ("entropy-load-1-core", "how soon eight clients are answered"),
    ("pdp-limits", "how long each piece of a question takes"),
    ("pdp-sizes", "its longest turn"),
    ("pdp-sizes-1-core", "its longest turn"),
    ("pdp-sizes-8-cores", "its longest turn"),
    ("pdp-times", "how long the slowest questions take"),
    ("screen-echo", "how soon a letter is on the screen"),
    ("screen-flood", "how soon the pad comes in a flood"),
    ("store-pressure-1-core", "how long a large object takes"),
];

/// What the row `r` measures, if it does.
fn measures(r: &Run) -> Option<&'static str> {
    let mut rows = MEASURES.iter();
    let named = rows.find(|(name, _)| *name == r.name);
    let by_hand = (r.when == When::ByHand).then_some("all that it is there for");
    named.map(|(_, what)| *what).or(by_hand)
}

/// How the names of two rows end that differ in their configuration alone.
const ON_BOTH: [&str; 2] = ["-a72-v2", "-max-v3"];
/// The row whose PCIe driver has its interrupts through the ITS: several functions
/// at once, and drivers that start again. It is the only one of a change's that a
/// Mac runs so.
const FOR_THE_ITS: &str = "devices-pci-max-v3";
/// Why the first of them is emulated.
pub const FOR_THE_GICV2: &str = "it is there for the GICv2";

/// The configuration of each run of [`PRODUCTION`].
const PRODUCTION_CONFIG: &str = "a72-v2";

/// Those runs of [`PRODUCTION`] that `which` picks, with all that they need
/// built.
fn production_boots(which: impl Fn(&str) -> bool) -> Vec<Boot> {
    let names = PRODUCTION.into_iter().map(|(name, _)| name);
    let names: Vec<&str> = names.filter(|name| which(name)).collect();
    if !names.is_empty() {
        build(Flavor::Production);
    }
    if names.contains(&PRODUCTION_PROMPT) {
        // For the disk that a test build makes ([`refuses_weak`]).
        let programs = MADE.images.programs();
        make(MADE.images, &programs::build(Flavor::Test, programs));
    }
    let boots = names.into_iter().map(|name| Boot {
        name: name.into(),
        what: format!("boot test {name}"),
        config: PRODUCTION_CONFIG.into(),
        need: accel::not_there(name).map_or(Need::Nothing, Need::Emulator),
        // Two of them have a boot with 8.
        cores: match name {
            PRODUCTION_NO_DISK => 4,
            _ => 8,
        },
        memory_mib: 1024,
        ships: true,
        alone: None,
        unlike: None,
    });
    boots.collect()
}

/// What every boot of a node says that has nothing to store on: it goes on,
/// and nobody was asked for anything.
fn without_a_store(mut o: qemu::Options) -> qemu::Options {
    o.expect = Some(production_booted(o.smp, false));
    let refused = [
        "disk key: ",
        "assphrase",
        "ready storage ",
        "started storage run 2",
        " panicked: ",
    ];
    o.reject.extend(refused.map(String::from));
    o.reject.extend(OF_A_SLOT_KEY.map(String::from));
    ready_for_the_key(&mut o);
    o
}

/// Has a run that ends by the power key press it only once the key's driver is
/// ready, and so are the other drivers that must finish then. The boot may be
/// complete before the key's driver is, which forgets an earlier press.
fn ready_for_the_key(o: &mut qemu::Options) {
    if o.ends_by_key.is_empty() {
        return;
    }
    o.also.push("power-key: ready: ".into());
    for driver in ["virtio-blk", "bootfb"] {
        let finishes = format!("shutdown: {driver}: finished, ");
        if o.ends_by_key.iter().any(|l| l.starts_with(&finishes)) {
            o.also.push(format!("{driver}: ready: "));
        }
    }
}

/// One production boot of every change, of the images that are built, with
/// the options `o`: on a disk without a store, or the first start of a disk
/// with one. The first ends what its storage server has to do with status 3,
/// and is as complete as before there was one.
pub fn production(o: qemu::Options, store: bool) -> Result<(), String> {
    if !store {
        let mut o = without_a_store(o);
        let ends = [
            "storage: this node has no disk to store on, and goes on without",
            "ended storage run 1: exit status 3",
        ];
        o.require.extend(ends.map(String::from));
        return shows_the_notice(&o);
    }
    let node = Node::new(&format!("production-{}", o.config))?;
    node.first_start(o).map(drop)
}

/// A run that must end well, and show the version's name, the copyright line and
/// the rights legend on the way (ADR 0023, rule 5).
fn shows_the_notice(o: &qemu::Options) -> Result<(), String> {
    match qemu::run_capturing(o) {
        (0, seen) => notice::on_the_serial_line(&seen),
        (status, _) => Err(format!("status {status}, not 0")),
    }
}

/// A node with the production images that are built, and a disk with a store
/// whose passphrase is this run's alone. It isn't shown if the run fails.
struct Node {
    /// The run's directory, under `build/`.
    dir: String,
    disk: PathBuf,
    phrase: String,
}

impl Node {
    fn new(run: &str) -> Result<Self, String> {
        let dir = side_by_side::work(run);
        let work = build_dir().join(&dir);
        fs::create_dir_all(&work).map_err(|e| format!("{}: {e}", work.display()))?;
        let disk = work.join("store.img");
        let images = Flavor::Production.out();
        image::write(&disk, &images, &esp::Boot::default(), STORE_MIB);
        let phrase = phrase::random()?;
        Ok(Self { dir, disk, phrase })
    }

    /// The boot that makes the volume.
    fn first_start(&self, mut o: qemu::Options) -> Result<Volume, String> {
        o.require
            .push("storage: formatted a new volume of 16384 blocks, generation ".into());
        self.boot(o, FIRST_START)
    }

    /// One that mounts the volume that `before` was. It must have another seed
    /// then, or the next boot would start from the same one.
    fn mounts(
        &self,
        mut o: qemu::Options,
        types: &[(&str, &str)],
        before: &Volume,
    ) -> Result<Volume, String> {
        let says = [
            "storage: mounted the volume of 16384 blocks, generation ",
            SEED_MIXED,
        ];
        o.require.extend(says.map(String::from));
        o.reject.push("storage: formatted ".into());
        let now = self.boot(o, types)?;
        store_disk::went_on(before, &now)?;
        Ok(now)
    }

    /// Boots the disk, types `types`, and looks at what the boot left there.
    fn boot(&self, mut o: qemu::Options, types: &[(&str, &str)]) -> Result<Volume, String> {
        let phrases = phrase::phrases(&self.phrase);
        o.flavor = Flavor::Production;
        o.work = Some(self.dir.clone());
        o.expect = Some(production_booted(o.smp, true));
        // The root server starts one after the other.
        o.order.extend(pairs(&[
            (KEY_FROM_STUB, GATE_OPEN),
            (GATE_OPEN, "started storage run 1"),
            ("ready storage run 1", "started names run 1"),
        ]));
        let refused = ["KERNEL PANIC", " panicked: ", "storage run 2", SEED_KEPT];
        o.reject.extend(refused.map(String::from));
        // Production has no key service yet, so the stub makes no page for one.
        o.reject.extend(OF_A_SLOT_KEY.map(String::from));
        o.script = Script::new(pairs(types), Duration::from_secs(PROMPT_LIMIT / 2))
            .typing(phrases.clone());
        o.timeout = Some(PROMPT_LIMIT);
        ready_for_the_key(&mut o);
        let ends_in_order = !o.ends_by_key.is_empty();
        let (status, seen) = qemu::run_capturing(&on_disk(o, &self.disk, None));
        if let Some(line) = phrase::shown(&seen, &phrases) {
            qemu::failed_for_good();
            return Err(format!("line {line} of the log has a passphrase"));
        }
        if status != 0 {
            return Err(format!("status {status}, not 0"));
        }
        notice::on_the_serial_line(&seen)?;
        let keys = store_disk::unlock(&self.disk, &self.phrase)?;
        if keys.is_weak {
            return Err("a production stub made a lock at the weak cost of tests".into());
        }
        no_key_in(&seen, &keys)?;
        let volume = store_disk::look(&self.disk, &keys.key)?;
        eprintln!("xtask: the disk has {volume:?}");
        // After an orderly end the disk has what the server said last.
        let said = last_number(&seen, "storage: the volume is finished, generation ");
        if ends_in_order && said.map(u64::from) != Some(volume.generation) {
            return Err(format!("the server finished generation {said:?}"));
        }
        Ok(volume)
    }
}

/// The life of a production node with a store (C22): its first start, a boot
/// with a wrong passphrase first, so that the log says how long a try takes,
/// and one each on 1 and on 8 cores. The first two end by a power cut, and the
/// others by the power key (C72). Every boot mounts the volume that the one
/// before left, and leaves another seed. The stub makes the lock at the real
/// cost, and takes no other.
fn production_prompt() -> Result<(), String> {
    let node = Node::new(PRODUCTION_PROMPT)?;
    let of = |n: u32| move |e: String| format!("boot {n}: {e}");
    let made = node.first_start(qemu::Options::default()).map_err(of(1))?;
    let second = [(phrase::PRESENT, "type:1"), (phrase::PRESENT, "type:0")];
    // With the keyboards and the tablet of a window. No production table has a
    // driver for these yet, which the node says, and it starts as without.
    let no_driver = ["virtio-input-0", "virtio-input-1"]
        .map(|d| format!("the manifest has no driver {d} to start on request"));
    let o = qemu::Options {
        keyboards: true,
        require: no_driver.to_vec(),
        ..qemu::Options::default()
    };
    let mut last = node.mounts(o, &second, &made).map_err(of(2))?;
    for (n, smp) in [(3, 1), (4, 8)] {
        let o = qemu::Options {
            smp,
            ends_by_key: &KEY_ENDS,
            ..qemu::Options::default()
        };
        last = node.mounts(o, LATER_START, &last).map_err(of(n))?;
    }
    refuses_weak(&Flavor::Production.out(), &node.dir)
}

/// A production node without any disk of its own: the firmware boots it from a
/// USB stick, for which there is no driver. Storage waits as long as a disk's
/// driver may take, and then the boot goes on without it. The power key turns
/// the node off in order all the same (C72).
fn production_no_disk() -> Result<(), String> {
    from_usb(qemu::Options {
        work: Some(side_by_side::work(PRODUCTION_NO_DISK)),
        ..qemu::Options::default()
    })
}

/// That boot, with the options `o`.
fn from_usb(o: qemu::Options) -> Result<(), String> {
    let mut o = qemu::Options {
        flavor: Flavor::Production,
        usb: true,
        timeout: Some(LONG),
        ends_by_key: &KEY_ENDS_DISKLESS,
        ..o
    };
    o.require.push("ready names run 1".into());
    let refused = [
        "KERNEL PANIC",
        "rebooting: ",
        "started storage ",
        "virtio-blk: ready",
    ];
    o.reject.extend(refused.map(String::from));
    shows_the_notice(&without_a_store(o))
}

/// The boot stub's line for a store that the storage server won't get.
const ELSEWHERE: &str = ", which this version can't use.";

/// A production node whose one store is on a disk that the storage server
/// doesn't get. The stub says so, and asks nobody for a passphrase that nothing
/// would use. The boot goes on without a store, ends by the power key (C72), and
/// leaves that disk as it is.
///
/// 1. On 8 cores, it is on the second virtio disk.
/// 2. On 1 core, it is on the USB stick that the node boots from, which is all
///    that `cargo xtask image` writes.
fn production_elsewhere() -> Result<(), String> {
    let Node { dir, disk, .. } = Node::new(PRODUCTION_ELSEWHERE)?;
    let before = store_disk::partition(&disk)?;
    let file = std::path::absolute(&disk).map_err(|e| e.to_string())?;
    let o = || qemu::Options {
        flavor: Flavor::Production,
        work: Some(dir.clone()),
        require: vec![ELSEWHERE.into()],
        ..qemu::Options::default()
    };
    let second = qemu::Options {
        smp: 8,
        qemu: second_disk(&file.display().to_string()).into(),
        timeout: Some(LONG),
        ends_by_key: &KEY_ENDS_STORELESS,
        ..o()
    };
    let stick = qemu::Options {
        smp: 1,
        disk: Some(disk.clone()),
        ..o()
    };
    let boots = [
        ("the second disk", production(second, false)),
        ("a USB stick", from_usb(stick)),
    ];
    for (of, booted) in boots {
        booted.map_err(|e| format!("with the store on {of}: {e}"))?;
    }
    match store_disk::partition(&disk)? == before {
        true => Ok(()),
        false => Err(format!("{} was written to", disk.display())),
    }
}

/// A production stub refuses a disk with the weak cost of tests, which
/// anybody could open by guessing, and asks nobody.
fn refuses_weak(images: &Path, dir: &str) -> Result<(), String> {
    let of = |e: std::io::Error| format!("{PRODUCTION_PROMPT}: {e}");
    let disk = build_dir().join(dir).join("weak.img");
    image::write(&disk, images, &esp::Boot::default(), STORE_MIB);
    // The volume that a test build made, in the production image's disk.
    let made = Run {
        name: PRODUCTION_PROMPT,
        ..MADE
    };
    let tests = Disk {
        run: &made,
        dir: build_dir().join(dir),
        image: build_dir().join(dir).join("tests.img"),
    };
    tests.blank();
    let seen = tests.boot(&made, 1)?;
    tests.look(1, &seen)?;
    store_disk::put(&disk, &store_disk::partition(&tests.image)?)?;
    let _ = fs::remove_file(&tests.image).map_err(of);
    let before = store_disk::partition(&disk)?;
    let o = qemu::Options {
        flavor: Flavor::Production,
        images: Some(images.into()),
        work: Some(dir.into()),
        expect: Some(LOCKED.into()),
        require: vec!["The lock of this disk asks for more or less work than".into()],
        reject: vec![ASKS.into(), "KERNEL PANIC".into(), "root server: ".into()],
        timeout: Some(LIMIT),
        disk: Some(disk.clone()),
        ..qemu::Options::default()
    };
    let (status, _) = qemu::run_capturing(&o);
    if status != 0 {
        return Err(format!(
            "the disk with the weak cost: status {status}, not 0"
        ));
    }
    match store_disk::partition(&disk)? == before {
        true => Ok(()),
        false => Err("the disk with the weak cost was written to".into()),
    }
}

/// The rows that `which` picks, with all that they need built.
fn rows(which: impl Fn(&Run) -> bool) -> Vec<Boot> {
    let runs: Vec<&Run> = RUNS.iter().filter(|r| which(r)).collect();
    let mut images: Vec<Images> = runs.iter().map(|r| r.images).collect();
    let founds = |r: &&Run| matches!(r.store, Some(Store::Founds(_)));
    if runs.iter().any(founds) {
        images.extend(ceremony::IMAGES);
        let mut tool = cargo();
        run_cmd(tool.args(["build", "--locked", "--quiet", "-p", "first-login"]));
    }
    let at_a_screen = |r: &&Run| match r.store {
        Some(Store::Founds(ceremony::Then::LogsIn(way))) => Some(way),
        _ => None,
    };
    for way in runs.iter().filter_map(at_a_screen) {
        images.extend(way.images());
        login_rows::forget().unwrap_or_else(|e| fail(e));
    }
    if runs.iter().any(|r| at_a_screen(r).is_some()) {
        let mut tool = cargo();
        run_cmd(tool.args(["build", "--locked", "--quiet", "-p", "pad-check"]));
    }
    images.sort_unstable();
    images.dedup();
    for i in images {
        make(i, &i.build());
    }
    if runs.iter().any(|r| r.servers.is_some()) {
        link_peer::outside::build();
    }
    if runs.iter().any(|r| r.rpc.is_some()) {
        rpc_peer::issue();
    }
    let replays = |s: Store| matches!(s, Store::AuthzPower | Store::FillsTree(_));
    if runs.iter().any(|r| r.store.is_some_and(replays)) {
        let mut tool = cargo();
        run_cmd(tool.args(["build", "--locked", "--quiet", "-p", "authz-replay"]));
    }
    let boots = runs.into_iter().map(|r| Boot {
        name: r.name.into(),
        what: format!("boot test {}", r.name),
        config: r.config.into(),
        need: need(r),
        cores: r.smp,
        memory_mib: side_by_side::mib(r.memory),
        ships: false,
        alone: measures(r),
        unlike: r.unlike,
    });
    boots.collect()
}

/// `cargo`, in the workspace.
fn cargo() -> Command {
    let mut c = Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    c.current_dir(root());
    c
}

/// The initial image of a boot with no entries, whose root server is every
/// row's, after a test build.
pub fn empty_image() -> Vec<u8> {
    image(Images::Empty)
}

/// That of a boot with the policy decision point and the stand-in for the
/// authorization service.
pub fn pdp_image() -> Vec<u8> {
    image(Images::PdpServes)
}

/// That of a boot with a manager that checks tokens, and with who signs them.
pub fn enforce_image() -> Vec<u8> {
    image(Images::Enforce)
}

/// That of a boot with the entropy service and the IP server.
pub fn net_image() -> Vec<u8> {
    image(Images::Net)
}

/// That of a boot that gets its date from time servers.
pub fn nts_image() -> Vec<u8> {
    image(Images::Nts)
}

/// That of a boot with a node of the test realm.
pub fn rpc_image() -> Vec<u8> {
    image(Images::Rpc)
}

/// That of a boot with the time service.
pub fn time_image() -> Vec<u8> {
    image(Images::Time)
}

fn image(images: Images) -> Vec<u8> {
    make(images, &images.build());
    let file = out().join(images.name()).join("initfs.img");
    fs::read(&file).unwrap_or_else(|e| fail(format!("{}: {e}", file.display())))
}

/// That of the runs with a keyboard and a tablet.
pub fn input_image() -> Vec<u8> {
    image(Images::Input)
}

/// That of the runs of Display SVG.
pub fn screen_image() -> Vec<u8> {
    image(Images::Screen)
}

/// The image of the shell's runs, for the same.
pub fn shell_image() -> Vec<u8> {
    image(Images::Shell)
}

/// That of dm's runs.
pub fn dm_image() -> Vec<u8> {
    image(Images::Dm)
}

/// That of the image that shows which keys arrive.
pub fn show_keys_image() -> Vec<u8> {
    image(Images::InputShow)
}

/// Has a `cargo xtask run` boot that image, after a test build. The machine is
/// the run's own, and there is no limit but the one that was asked for.
pub fn show_keys(o: &mut qemu::Options) {
    show(o, Images::InputShow);
}

/// What a person at the window has to know.
const SCREEN_SAYS: &str = "\
xtask: click into QEMU's window first. Only then all keys reach ASPIS, on a Mac too, which
xtask: keeps some of them otherwise. Control-Option-G lets the mouse go again.
xtask: once the bar says so, press F12, and Enter when the pad is ready. Then click a window
xtask: and type. F1 to F11 are the window manager's, and F12 leads to the pad again.
xtask: this is a test image: type no real passphrase.";

/// What `--show-screen` boots: the image of the runs `screen-typing` and
/// `gpu-pointer`. It has the drivers of the keyboard and of the tablet, and a
/// window manager that waits for a person's keys. That of `gpu-screen` has neither.
const PERSONS: Images = Images::ScreenInput;

/// The same with [`PERSONS`], whose window manager does what a person tries.
pub fn show_screen(o: &mut qemu::Options) {
    let size = persons_machine(o);
    show(o, PERSONS);
    eprintln!("{SCREEN_SAYS}\n{}", screens_size(&size, o.gpu));
}

/// The machine of everybody who sits before one: that of `--login`, of `--dm` and of
/// `--show-screen`. It has a virtio GPU, unless the person wants none. What comes back
/// is the size of its screen.
///
/// - **The size** is the GPU's: the one that was asked for, or else
///   [`qemu::PERSONS_SIZE`]. It has it from the first moment on, so the firmware's
///   text and the passphrase's prompt have it too. The firmware's other screen keeps
///   [`qemu::FIRMWARES_SIZE`], and GRUB is told no size that it lacks. The kernel's
///   text has that one, and without the GPU everything has.
/// - **A panic halts,** or the window would close at once, with its report. A
///   person who gives that argument decides it.
pub fn persons_machine(o: &mut qemu::Options) -> String {
    let asked = o.resolution.replace(qemu::FIRMWARES_SIZE.into());
    o.gpu = !o.no_gpu;
    let size = match o.gpu {
        true => asked.unwrap_or(qemu::PERSONS_SIZE.into()),
        false => qemu::FIRMWARES_SIZE.into(),
    };
    if o.gpu {
        o.args = format!("root.virtio-gpu.mode={size} {}", o.args);
        o.gpus_size = Some(size.clone());
    }
    if !o.args.contains("test.on-panic=") {
        o.args = format!("test.on-panic=halt {}", o.args);
    }
    o.args.truncate(o.args.trim_end().len());
    size
}

/// What a person is told of the screen, and of what the window shows until dm, or
/// whoever has the windows, has it.
pub fn screens_size(size: &str, has_gpu: bool) -> String {
    if !has_gpu {
        return format!(
            "\
xtask:
xtask: The screen has {size}, and can't have more without the GPU."
        );
    }
    format!(
        "\
xtask:
xtask: The screen has {size}. With --resolution it has another of these sizes:
xtask:   {}
xtask: QEMU's window begins small, and all that is on the screen is fitted into it. {LARGER}
xtask: The firmware comes first. Then the window says for a moment that the display output isn't
xtask: active. The kernel's text is next, on a screen of {}, and then the windows come.",
        qemu::gpus_sizes(),
        qemu::FIRMWARES_SIZE
    )
}

/// How a person makes QEMU's window larger. On a Mac it has 640x480 points at first,
/// and each new size of the screen is fitted into what the window has by then
/// (`resizeWindow` in `ui/cocoa.m` of QEMU 11.1.3).
const LARGER: &str = match cfg!(target_os = "macos") {
    true => {
        "Pull
xtask: its corner to make it larger, or choose Enter Fullscreen in the menu View."
    }
    false => {
        "Pull
xtask: its corner to make it larger."
    }
};

/// What `--dm` says before it builds.
pub const DM_BUILDS: &str = "\
xtask: builds the kernel and every program of this image. The first time takes some minutes,
xtask: and later ones less than one. Then QEMU's window opens, and this says what to press.";

/// What a person at dm's window has to know.
const DM_SAYS: &str = "\
xtask: this is a test image. Nobody logs in, and everybody has its keys: type no passphrase,
xtask: and nothing that nobody may read. It asks for the disk's passphrase once, which xtask
xtask: types. The disk is new at each start, and nothing on it stays.
xtask:
xtask: 1. Click into QEMU's window. Only then all keys reach ASPIS, on a Mac too, which keeps
xtask:    some of them otherwise. Control-Option-G lets the mouse go again.
xtask: 2. Wait until the pad in the middle says \"Press F12.\" Press F12, and then Enter.
xtask:    On a laptop, hold fn for every function key.
xtask: 3. The first pad opens. Type help, ld, pst, obty /, or netstat, each with Enter.
xtask:    For the first one the node looks up who you are, so it takes a moment longer.
xtask: 4. The function keys, and the commands of dm that they stand for, which can also be typed
xtask:    after F1, in the line at the bottom left:
xtask:      F1   to that line (tdm)              Shift-F1   a new pad (cp)
xtask:      F2   the next window (tn)            Shift-F2   the window before (tlw)
xtask:      F3   to the front or the back (wp)   Shift-F3   hide, or show again (wi)
xtask:      F4   the size (wge)                  Shift-F4   move (wme)
xtask:      F5   begin to mark (dr)
xtask:      F6   copy (xc)                       Shift-F6   cut (xd)
xtask:      F7   paste (xp)                      Shift-F7   undo
xtask:      F8   the line again (ag)             Shift-F8   stop what runs (dq)
xtask:      F9   hold the view (wh)              Shift-F9   help
xtask:      F10  close the window (wc)           Shift-F10  stop what runs, and close
xtask:      F11  fill the screen (wfull)         F12        dm's own pad
xtask:    A click gives a window the keys.
xtask: 5. To move and size a window:
{MOVES}
xtask: 6. Four shells run at once, so a fifth pad says that no shell is free.
xtask: 7. Close QEMU's window to end it, or press Control-C here.";

/// How a person at dm's windows moves and sizes them, for `--dm` and `--login`.
pub const MOVES: &str = "\
xtask:      with the mouse:  pull its title to move it. Pull a side, a corner, or the three
xtask:                       steps in the lower right corner to size it. Escape gives it up.
xtask:      with the keys:   Shift-F4 to move it, or F4 to size it. Then the arrows, and Enter.
xtask:                       Escape gives it up. On a Mac laptop hold fn with F4.";

/// Has a `cargo xtask run --dm` boot the image of the run `dm`.
pub fn show_dm(o: &mut qemu::Options) {
    let size = persons_machine(o);
    show(o, Images::Dm);
    eprintln!("{}\n{}", dm_says(), screens_size(&size, o.gpu));
}

fn dm_says() -> String {
    DM_SAYS.replace("{MOVES}", MOVES)
}

fn show(o: &mut qemu::Options, images: Images) {
    make(images, &images.build());
    o.images = Some(out().join(images.name()));
    o.args = format!("test.boot {}", o.args).trim_end().into();
    if !o.timeout_given {
        o.timeout = None;
    }
}

/// The initial image of the authorization service's runs, after a test build.
pub fn authz_image() -> Vec<u8> {
    image(Images::Authz)
}

/// The same of the image that founds a realm.
pub fn founding_image() -> Vec<u8> {
    image(Images::Founding)
}

/// The directory of the images that found a realm, made after a test build.
pub fn founding_images() -> PathBuf {
    made(Images::Founding)
}

/// That of the images that a founded realm's node boots from then on.
pub fn founded_images() -> PathBuf {
    made(Images::Founded)
}

/// One boot has them from its parent, which makes them for all ([`rows`]).
fn made(images: Images) -> PathBuf {
    if !side_by_side::is_one_boot() {
        make(images, &images.build());
    }
    out().join(images.name())
}

/// That of the runs in which somebody logs in.
pub fn login_image() -> Vec<u8> {
    image(Images::Login)
}

/// That of a node on whose screen people log in.
pub fn login_window_image() -> Vec<u8> {
    image(Images::LoginWindow)
}

/// Its directory.
pub fn login_window_images() -> PathBuf {
    made(Images::LoginWindow)
}

/// The same of the key service's runs.
pub fn keys_image() -> Vec<u8> {
    image(Images::Keys)
}

/// The initial image of the storage server's runs, after a test build.
pub fn store_image() -> Vec<u8> {
    image(Images::StoreStart)
}

/// The same of the runs of the name service with stored directories.
pub fn names_image() -> Vec<u8> {
    image(Images::NamesKept)
}

/// Puts one set of images in its directory, with its programs, `built`.
fn make(images: Images, built: &[programs::Built]) {
    side_by_side::only_the_parent("make an image");
    let dir = out().join(images.name());
    fs::create_dir_all(&dir).unwrap();
    fs::copy(Flavor::Test.out().join("aspis.efi"), dir.join("aspis.efi"))
        .unwrap_or_else(|e| fail(format!("no test build's aspis.efi: {e}")));
    let mut built = built.to_vec();
    if images == Images::Failures {
        let program = built.iter().find(|p| p.entry == "test-entry");
        let file = program.expect("BOOT_TEST has it").file.clone();
        built.push(programs::Built {
            entry: FORGED,
            file,
        });
    }
    if matches!(
        images,
        Images::Dm | Images::DmClients | Images::LoginWindow | Images::LoginHostile
    ) {
        without_debugging(&mut built, &dir.join("programs"));
    }
    // What an entry of the table reads. The tool refuses an image with more of it
    // or less.
    let data = match images {
        Images::Main
        | Images::ScreenMemory
        | Images::ScreenInput
        | Images::GpuScreen
        | Images::FullScreen
        | Images::Dm
        | Images::DmClients
        | Images::LoginWindow
        | Images::LoginHostile => fonts::data(),
        _ => Vec::new(),
    };
    let names = data.iter().map(|(name, _)| *name);
    let has: Vec<&str> = names.flat_map(|name| ["--data", name]).collect();
    let manifest = match images {
        Images::Empty | Images::WrongDigest => read_boot_manifest(Flavor::Test),
        Images::Broken => tool_manifest(&dir, &["--broken"], &built),
        Images::Main
        | Images::Failures
        | Images::Hold
        | Images::Devices
        | Images::Faults
        | Images::Power
        | Images::Hang
        | Images::Press
        | Images::Due
        | Images::Memory
        | Images::Attack
        | Images::Entropy
        | Images::EntropyBus
        | Images::StoreStart
        | Images::Store
        | Images::StorePower
        | Images::StoreMemory
        | Images::StorePressure
        | Images::DisplayNone
        | Images::Display
        | Images::DisplayHold
        | Images::DisplayBusy
        | Images::DisplayTree
        | Images::DisplaySpeed
        | Images::Gpu
        | Images::Supervise
        | Images::Names
        | Images::NamesSlow
        | Images::NamesKept
        | Images::NamesKeptSlow
        | Images::NamesFull
        | Images::NamesLate
        | Images::Loop
        | Images::Watched
        | Images::Unwatched
        | Images::StopsLong
        | Images::StopsLonger
        | Images::Servers
        | Images::PdpServes
        | Images::PdpEnds
        | Images::PdpLimits
        | Images::PdpTimes
        | Images::PdpSizes
        | Images::PdpRestore
        | Images::PdpProduction
        | Images::Enforce
        | Images::Node
        | Images::NamesPeople
        | Images::NamesPeopleSlow
        | Images::Net
        | Images::Nts
        | Images::NtsKept
        | Images::Rpc
        | Images::Time
        | Images::Clock
        | Images::TimeKept
        | Images::Key
        | Images::KeyTwice
        | Images::KeyWaits
        | Images::EntropyLoad
        | Images::Keys
        | Images::KeysPurposes
        | Images::KeysWait
        | Images::KeysRoot
        | Images::Full
        | Images::Input
        | Images::InputShow
        | Images::Authz
        | Images::AuthzMemory
        | Images::Screen
        | Images::ScreenMemory
        | Images::Chain
        | Images::Shell
        | Images::ShellNode
        | Images::Dm
        | Images::DmClients
        | Images::ScreenInput
        | Images::GpuScreen
        | Images::FullScreen
        | Images::Founding
        | Images::Founded
        | Images::FoundedAsked
        | Images::Login
        | Images::LoginWindow
        | Images::LoginHostile
        | Images::JobHanded => {
            let flags = [&["--table", images.name()][..], &has].concat();
            tool_manifest(&dir, &flags, &built)
        }
    };
    let mut img = initfs(&dir, Flavor::Test, manifest, &built, data);
    let flipped = match images {
        Images::WrongDigest => Some(None),
        Images::Failures => Some(Some(FORGED)),
        _ => None,
    };
    if let Some(of) = flipped {
        flip_digest(&mut img, of).unwrap_or_else(|e| fail(e));
        fs::write(dir.join("initfs.img"), img).unwrap();
    }
}

/// Leaves only what is loaded in copies of these programs, in `dir`. **An image
/// with every server doesn't fit into the ESP otherwise,** and the stub takes
/// longer to read and to check what nobody needs there. A debugger has the whole
/// ones in `build/test/programs`.
fn without_debugging(built: &mut [programs::Built], dir: &Path) {
    let of = |file: &Path, e: String| -> ! { fail(format!("{}: {e}", file.display())) };
    fs::create_dir_all(dir).unwrap_or_else(|e| of(dir, e.to_string()));
    for p in built {
        let whole = fs::read(&p.file).unwrap_or_else(|e| of(&p.file, e.to_string()));
        let alone = programs::loaded_alone(&whole).unwrap_or_else(|e| of(&p.file, e));
        p.file = dir.join(format!("{}.elf", p.entry));
        fs::write(&p.file, alone).unwrap_or_else(|e| of(&p.file, e.to_string()));
    }
}

/// The record that `tools/boot-manifest` writes for a test build with
/// `flags`, for an image with the programs `built`.
fn tool_manifest(dir: &Path, flags: &[&str], built: &[programs::Built]) -> Vec<u8> {
    let file = dir.join("boot-manifest.bin");
    crate::run_cmd(
        Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
            .current_dir(root())
            .args(["run", "--locked", "--quiet", "--release"])
            .args(["-p", "boot-manifest", "--", "--test"])
            .args(flags)
            .arg("--out")
            .arg(&file)
            .args(built.iter().map(|p| {
                let mut arg = std::ffi::OsString::from(format!("{}=", p.entry));
                arg.push(&p.file);
                arg
            })),
    );
    fs::read(&file).unwrap_or_else(|e| fail(format!("{}: {e}", file.display())))
}

/// Flips one octet of a digest in the initial image `img`: the manifest's,
/// or that of the executable `of`. The table still parses, and the entry
/// doesn't match it.
fn flip_digest(img: &mut [u8], of: Option<&str>) -> Result<(), String> {
    let parse = |img: &[u8]| -> Result<(usize, bool), String> {
        let image = initfs::Image::parse(img).map_err(|e| format!("the initial image: {e}"))?;
        let m = match of {
            None => image.manifest(),
            Some(name) => image.entry(name).ok_or(format!("no entry {name}"))?,
        };
        let at = m.digest.as_ptr() as usize - img.as_ptr() as usize;
        Ok((at, m.verify()))
    };
    let (at, good) = parse(img)?;
    if !good {
        return Err("the entry didn't match its digest to begin with".into());
    }
    img[at] ^= 0xff;
    match parse(img)? {
        (_, false) => Ok(()),
        (_, true) => Err("the entry still matches its digest".into()),
    }
}

/// The most seconds that a run may take on this machine.
fn limit(r: &Run, on_ci: bool) -> u64 {
    if on_ci {
        r.limit_s
    } else {
        r.limit_s.min(r.here_s)
    }
}

/// What [`qemu`] is asked for a run.
fn options(r: &Run) -> qemu::Options {
    // Such a run may have rebooted before, by shutdowns of its own.
    let request = match r.require.contains(&KEY_OFF) {
        true => KEY_OFF,
        false => REQUEST,
    };
    let o = qemu::Options {
        flavor: Flavor::Test,
        config: r.config.into(),
        smp: r.smp,
        memory: r.memory.into(),
        args: match r.card {
            Some(size) => format!("test.boot root.virtio-gpu.mode={size} {}", r.args),
            None => format!("test.boot {}", r.args),
        }
        .trim_end()
        .into(),
        images: Some(out().join(r.images.name())),
        work: Some(side_by_side::work(r.name)),
        timeout: Some(limit(r, env::var_os("CI").is_some())),
        limit_from: (r.off_within_s > 0)
            .then(|| (request.into(), Duration::from_secs(r.off_within_s))),
        qemu: r.qemu.iter().map(|&a| a.into()).collect(),
        scratch: r.scratch,
        disk_serial: r.disk_serial.map(String::from),
        framebuffer: r.framebuffer,
        gpu: r.gpu || r.card.is_some(),
        iommu: r.iommu,
        resolution: r.resolution.map(String::from),
        picture: r.picture.map(|check| qemu::Picture {
            path: side_by_side::dir(r.name).join("screen.ppm"),
            device: r.gpu.then_some(qemu::GPU_ID),
            check,
        }),
        keyboards: r.keyboards,
        network: r.network,
        peer: r.peer,
        servers: r.servers,
        rtc: r.rtc,
        named: named_by(r),
        ..qemu::Options::default()
    };
    let reject = |more: Option<&str>| {
        let never = NEVER.iter().copied().filter(|t| !r.once.contains(t));
        let all = more.into_iter().chain(never);
        all.chain(r.reject.iter().copied())
            .map(String::from)
            .collect()
    };
    match r.end {
        End::Line(line) => qemu::Options {
            expect: Some(line.into()),
            also: r.also.iter().map(|&l| l.into()).collect(),
            require: r.require.iter().map(|&l| l.into()).collect(),
            order: pairs(r.order),
            reject: reject(Some("KERNEL PANIC")),
            script: script(r),
            linger: Duration::from_millis(r.linger_ms),
            ..o
        },
        // The panic ends QEMU, so the whole report is seen first.
        End::Panic => qemu::Options {
            reject: reject(Some("boot complete")),
            script: script(r),
            ..o
        },
        // QEMU ends by itself, after a panic's whole report too, or a limit
        // ends it. Then [`judge`] looks for the lines.
        End::Off(_) | End::Reset(_) | End::Halted => qemu::Options {
            reject: reject(None),
            script: script(r),
            no_reboot: matches!(r.end, End::Reset(_)),
            ..o
        },
        // More than one panic is [`judge`]'s to see.
        End::PanicRebooted | End::PanicReset => {
            let last = last_words(r.end);
            qemu::Options {
                expect: Some(COMPLETE.into()),
                expect_after: Some(last.into()),
                limit_from: Some((last.into(), Duration::from_secs(SECOND_BOOT))),
                reject: reject(None),
                script: script(r),
                linger: Duration::from_millis(r.linger_ms),
                ..o
            }
        }
        End::Boots { after, expect, .. } => qemu::Options {
            expect: Some(expect.into()),
            expect_after: Some(after.into()),
            reject: reject(Some("KERNEL PANIC")),
            script: script(r),
            linger: Duration::from_millis(r.linger_ms),
            ..o
        },
        End::PanicHalted => qemu::Options {
            expect: Some(HALTING.into()),
            stays: true,
            reject: reject(None),
            script: script(r),
            linger: Duration::from_millis(r.linger_ms),
            ..o
        },
        End::Rebooted(n) => qemu::Options {
            expect: Some(COMPLETE.into()),
            expect_after: Some(format!("power: reset, reason {n}")),
            reject: reject(Some("KERNEL PANIC")),
            script: script(r),
            linger: Duration::from_millis(r.linger_ms),
            ..o
        },
    }
}

/// What is typed at the prompts, and then the row's own script.
fn steps(r: &Run) -> impl Iterator<Item = (&'static str, &'static str)> {
    r.types.iter().chain(r.script).copied()
}

/// The texts that a step of a script waits for, without the word before it.
fn awaited(r: &Run) -> impl Iterator<Item = String> {
    let plain = |t: &'static str| {
        if let Some(shows) = t.strip_prefix(lines::SCREEN) {
            return format!("{}{shows}", lines::SHOWN);
        }
        if let Some(shows) = t.strip_prefix(lines::SOON) {
            return format!("{}{shows}", lines::SHOWN);
        }
        let ever = t.strip_prefix(lines::EVER);
        ever.or(t.strip_prefix(lines::PROMPT)).unwrap_or(t).into()
    };
    // One that only waited is in no log, but the step after it is.
    let texts = steps(r).filter(|(text, _)| !text.starts_with(lines::RESTS));
    texts.map(move |(text, _)| plain(text))
}

/// Everything that the row `r` waits for or counts, whoever looks for it. So the
/// end of a program that is part of the row is told from one that isn't.
fn named_by(r: &Run) -> Vec<String> {
    let whenever = r.whenever.iter().map(|(text, ..)| *text);
    let times = r
        .times
        .iter()
        .filter(|(_, n)| *n > 0)
        .map(|(text, _)| *text);
    let order = r.order.iter().flat_map(|&(a, b)| [a, b]);
    let all = r.require.iter().chain(r.also).chain(r.once).copied();
    let all = all.chain(whenever).chain(times).chain(order);
    all.map(String::from).chain(awaited(r)).collect()
}

fn script(r: &Run) -> Script {
    let within = |&(text, s): &(&str, u64)| (text.into(), Duration::from_secs(s));
    let rule = |&(when, send, most): &(&str, &str, usize)| (when.into(), send.into(), most);
    let steps = steps(r).map(|(when, send)| (when.into(), send.into()));
    let mut steps: Vec<_> = steps.collect();
    steps.extend(r.restarts.iter().flat_map(Restarts::script));
    Script::new(steps, Duration::from_secs(r.script_step))
        .typing(phrase::phrases(FIXED))
        .on_screen(r.screen())
        .whenever(r.whenever.iter().map(rule).collect())
        .soon(r.soon.iter().map(within).collect())
}

fn pairs(of: &[(&str, &str)]) -> Vec<(String, String)> {
    of.iter().map(|&(a, b)| (a.into(), b.into())).collect()
}

/// The words that follow `before` in `seen`.
fn words_after<'s>(seen: &'s str, before: &str) -> Vec<&'s str> {
    let each = seen.split(before).skip(1);
    each.filter_map(|rest| rest.split_whitespace().next())
        .collect()
}

/// Whether each date that follows `before` in a server's line is one that a
/// clock showed which was started at `base`, in seconds since 1970, and then
/// ran for no longer than the run took. The kernel knows no date, and its
/// rights legend says what "it is" too.
fn dated(seen: &str, before: &str, base: i64, took: Duration) -> Result<(), String> {
    let servers = seen.lines().filter(|l| l.starts_with(notice::SERVER));
    let words: Vec<_> = servers.flat_map(|l| words_after(l, before)).collect();
    if words.is_empty() {
        return Err(format!("no date after \"{before}\""));
    }
    let last = base + took.as_secs() as i64 + LATE_BY;
    for word in words {
        let date: i64 = word.parse().map_err(|_| format!("{word} is no date"))?;
        if !(base..=last).contains(&date) {
            return Err(format!("the date {date} isn't from {base} to {last}"));
        }
    }
    Ok(())
}

/// How far a date may be past the end of the run, in seconds: the clock is
/// read to the second, and the service says the middle of what it knows.
const LATE_BY: i64 = 5;

/// What is wrong if a word that follows one of the texts `same` isn't the same
/// each time in `seen`, or if a text never came.
fn same_words(seen: &str, same: &[&str]) -> Option<String> {
    same.iter().find_map(|&before| {
        let words = words_after(seen, before);
        let Some(first) = words.first() else {
            return Some(format!("no word after {before}"));
        };
        let other = words.iter().find(|w| *w != first)?;
        Some(format!("{before}{other}, and before that {first}"))
    })
}

/// Boots one run, and returns what it showed.
fn boot(r: &Run) -> Result<String, String> {
    let mut r = *r;
    if let Some(restarts) = &mut r.restarts {
        if let Ok(seed) = env::var(SEED) {
            restarts.seed = seed.parse().map_err(|e| format!("{SEED}: {e}"))?;
        }
        eprintln!("xtask: {}", restarts.said());
    }
    if let Some(Store::Founds(then)) = r.store {
        return ceremony::founds(&r, then);
    }
    if let Some(store) = r.store {
        return boot_store(&r, store);
    }
    let mut options = options(&r);
    if let Some(p) = r.pictures {
        return pictures::boot(&options, p);
    }
    let echo = r.echo.then(Echo::start).transpose();
    let echo = echo.map_err(|e| format!("no UDP echo on [::1]: {e}"))?;
    if let Some(e) = &echo {
        options.args += &format!(" root.t-udp.port={}", e.port);
    }
    let date = qemu::from_build(r.rtc.unwrap_or(0));
    let far = r
        .rpc
        .map(|calls| rpc_peer::Peer::start(date, calls).map(|p| (p, calls)));
    let far = far.transpose()?;
    if let Some((peer, calls)) = &far {
        options.args += &peer.args(*calls);
    }
    let began = Instant::now();
    let (status, seen) = qemu::run_capturing(&options);
    let took = began.elapsed();
    if let Some(e) = echo {
        eprintln!("xtask: {} datagrams went back", e.sent());
    }
    judge(&r, status, &seen)?;
    if !r.framebuffer {
        // The one place where the notice's width is no screen's.
        notice::on_the_serial_line(&seen)?;
    }
    if r.network == qemu::Network::Peer {
        let n = seen.matches(NO_DRIVER).count();
        eprintln!("xtask: the IP server gave its driver up {n} times");
    }
    if let Some((peer, _)) = far {
        peer.end()?;
    }
    right_dates(&r, &seen, took)?;
    if matches!(r.end, End::PanicRebooted | End::PanicReset) {
        // The report that the second boot found is as good as the first's:
        // `cargo xtask symbolize` names its frames (ADR 0061, rule 2).
        // The kernel's own panic comes from its start, and one that the root
        // server brings about from the fault that nobody handles.
        let frame = match r.end {
            End::PanicRebooted => "kernel_main at ",
            _ => "aspis_kernel::sched::fault::no_handler at ",
        };
        named(&found(&seen).join("\n"), frame)?;
    }
    Ok(seen)
}

/// Whether the dates that a run is to show are its hardware clock's.
fn right_dates(r: &Run, seen: &str, took: Duration) -> Result<(), String> {
    match (r.dates, r.rtc) {
        (Some(before), Some(ahead)) => dated(seen, before, qemu::from_build(ahead), took),
        _ => Ok(()),
    }
}

/// Whether `symbolize` names the frame `frame` of the panic report `report`.
fn named(report: &str, frame: &str) -> Result<(), String> {
    let out = symbolize::log(report, None);
    if let Some(w) = out.warnings.first() {
        return Err(format!("symbolize on the report found: {w}"));
    }
    let mut lines = out.text.lines();
    match lines.any(|l| l.trim_start().starts_with(frame)) {
        true => Ok(()),
        false => Err(format!("symbolize names no {frame}in\n{}", out.text)),
    }
}

/// Where QEMU is killed, for [`Store::Cut`]: when the first block comes of each
/// thing that a format writes, by its number in the store's partition. A format
/// writes them in this order, with a flush after each (`aspis_store::mount::
/// format`). So whatever the machine's speed, **the last cut leaves a volume,**
/// of which the newer root record is torn or just whole. After the first the
/// partition still counts as empty, and after the second it is one or the
/// other.
const CUTS: [(u64, &str); 3] = [
    (DATA_START, "the format's tree"),
    (SLOTS[1], "its first root record"),
    (SLOTS[0], "its second root record"),
];

/// A run's disk, and its directory.
struct Disk<'r> {
    run: &'r Run,
    dir: PathBuf,
    image: PathBuf,
}

/// What a boot left on the disk.
struct Left {
    volume: Volume,
    keys: Unlocked,
    /// What the genesis slot has inside, of a node with the key service.
    inside: Option<Inside>,
}

impl Disk<'_> {
    /// Makes the disk again, with an empty partition for the store.
    fn blank(&self) {
        let images = out().join(self.run.images.name());
        let mib = self.run.store.map_or(STORE_MIB, Store::mib);
        image::write(&self.image, &images, &esp::Boot::default(), mib);
    }

    /// `r` for this disk: another row's boot, or a second one, on this row's
    /// machine.
    fn on(&self, r: &Run) -> Run {
        Run {
            name: self.run.name,
            config: self.run.config,
            smp: self.run.smp,
            ..*r
        }
    }

    /// Boot `n` of the disk. No phrase may be in the log, a wrong one neither.
    fn boot(&self, r: &Run, n: u32) -> Result<String, String> {
        self.boot_with(r, n, |o| o)
    }

    fn boot_with(
        &self,
        r: &Run,
        n: u32,
        with: impl FnOnce(qemu::Options) -> qemu::Options,
    ) -> Result<String, String> {
        let random = random(r, n);
        let o = with(on_disk(options(r), &self.image, random));
        let is_cut = o.cut.is_some();
        let began = Instant::now();
        let (status, seen) = qemu::run_capturing(&o);
        let took = began.elapsed();
        let judged = match is_cut {
            true if status == 0 && !seen.contains("KERNEL PANIC") => Ok(()),
            true => Err(format!("status {status}, not 0")),
            false => judge(r, status, &seen).and_then(|()| right_dates(r, &seen, took)),
        };
        // Also of a run that failed: its log is kept too.
        let of = |e| format!("boot {n}: {e}");
        if let Some(line) = phrase::shown(&seen, &phrase::phrases(FIXED)) {
            qemu::failed_for_good();
            return Err(of(format!("line {line} of the log has a passphrase")));
        }
        judged.map_err(of)?;
        match (seen.contains(TEST_NUMBERS), random.is_some()) {
            (true, false) => Err(of("it has a test's random numbers".into())),
            (false, true) if !is_cut => Err(of("its random numbers aren't the test's".into())),
            _ => Ok(seen),
        }
    }

    /// Looks at the disk after boot `n`, which showed `seen`: the volume must
    /// be whole, and none of its keys in the log. Of a node with the key service
    /// the genesis slot must open, and nothing that was inside may be on the
    /// disk in the open ([`slot::sealed`]).
    fn look(&self, n: u32, seen: &str) -> Result<Left, String> {
        self.look_with(n, seen, store_disk::look, slot::sealed)
    }

    /// The same after boot `n`, which was `r`. If that ends with a line, QEMU
    /// was ended there, whatever the storage server was writing.
    fn look_after(&self, r: &Run, n: u32, seen: &str) -> Result<Left, String> {
        match r.end {
            End::Line(_) => {
                let slot = slot::sealed_after_a_stop;
                self.look_with(n, seen, store_disk::look_after_a_stop, slot)
            }
            _ => self.look(n, seen),
        }
    }

    fn look_with(
        &self,
        n: u32,
        seen: &str,
        look: fn(&Path, &[u8; 32]) -> Result<Volume, String>,
        sealed: fn(&Path, &Unlocked) -> Result<Inside, String>,
    ) -> Result<Left, String> {
        let left = self.look_beside_the_slot(n, seen, look)?;
        if !self.run.images.has_slot_key() {
            return Ok(left);
        }
        let of = |e| format!("the disk after boot {n}: {e}");
        let inside = sealed(&self.image, &left.keys).map_err(of)?;
        let told = the_node_is(seen, &inside).map_err(of)?;
        eprintln!(
            "xtask: after boot {n}: {inside:?} opens, and none of its keys is on the disk in the open; {told}"
        );
        Ok(Left {
            inside: Some(inside),
            ..left
        })
    }

    /// The same without the slot.
    fn look_beside_the_slot(
        &self,
        n: u32,
        seen: &str,
        look: fn(&Path, &[u8; 32]) -> Result<Volume, String>,
    ) -> Result<Left, String> {
        let of = |e| format!("the disk after boot {n}: {e}");
        let keys = store_disk::unlock(&self.image, FIXED).map_err(of)?;
        let volume = look(&self.image, &keys.key).map_err(of)?;
        eprintln!("xtask: after boot {n}: {volume:?}");
        no_key_in(seen, &keys).map_err(of)?;
        Ok(Left {
            volume,
            keys,
            inside: None,
        })
    }

    /// Puts another slot on the disk in place of the node's `own`, and boots
    /// `r`, after which the slot must be there octet for octet.
    fn refuses(
        &self,
        r: &Run,
        n: u32,
        other: Other,
        keys: &Unlocked,
        own: &[u8],
    ) -> Result<String, String> {
        let put = other.put(&self.image, &keys.key, own)?;
        let seen = self.boot(&self.on(r), n)?;
        self.look_beside_the_slot(n, &seen, store_disk::look)?;
        let octets = store_disk::partition(&self.image)?;
        if store_disk::slots(&octets, &keys.key)? != put {
            return Err(format!("boot {n} changed a slot that it can't open"));
        }
        eprintln!("xtask: after boot {n}: the slot ({other:?}) is as it was");
        Ok(seen)
    }

    /// Boots `r`, whose partition must be the same after it.
    fn unchanged(&self, r: &Run, n: u32) -> Result<String, String> {
        let before = store_disk::partition(&self.image)?;
        let seen = self.boot(r, n)?;
        if store_disk::partition(&self.image)? != before {
            return Err("the store's partition was written to".into());
        }
        eprintln!("xtask: the store's partition is as it was");
        Ok(seen)
    }
}

/// Makes the disk of a run, boots it as often as `store` says, and looks at
/// it after each boot. Gives what the last one showed.
fn boot_store(r: &Run, store: Store) -> Result<String, String> {
    let dir = side_by_side::dir(r.name);
    fs::create_dir_all(&dir).unwrap();
    let disk = Disk {
        run: r,
        image: dir.join("store.img"),
        dir,
    };
    disk.blank();
    match store {
        Store::Once | Store::Numbered => {
            let seen = disk.boot(r, 1)?;
            let left = disk.look(1, &seen)?;
            if matches!(store, Store::Numbered) {
                let mut numbers = Numbers::default();
                for file in MIDWAY.map(|name| disk.dir.join(name)) {
                    numbers.add_disk(&file, &left.keys.key)?;
                    let _ = fs::remove_file(file);
                }
                numbers.add_disk(&disk.image, &left.keys.key)?;
                all_differ(&numbers);
            }
            Ok(seen)
        }
        Store::Again(_) | Store::Names(_) => {
            let mut kept = matches!(store, Store::Names(_)).then(names_kept::Kept::default);
            let mut compare = |seen: &str| kept.as_mut().map_or(Ok(()), |k| k.boot(seen));
            let first = disk.boot(r, 1)?;
            compare(&first)?;
            let (mut seen, mut was) = (first.clone(), disk.look_after(r, 1, &first)?);
            let mut all = first.clone();
            for (next, n) in later(r).zip(2..) {
                seen = disk.boot(&disk.on(next), n)?;
                compare(&seen)?;
                let is = disk.look_after(next, n, &seen)?;
                store_disk::went_on(&was.volume, &is.volume)?;
                was = is;
                if let Some(before) = next.floor {
                    no_lower(before, &first, &seen).map_err(|e| format!("boot {n}: {e}"))?;
                }
                all.push_str(&seen);
            }
            match same_words(&all, r.same) {
                Some(why) => Err(format!("between the boots: {why}")),
                None => Ok(seen),
            }
        }
        Store::Searched(next) => searched(&disk, next),
        Store::Slots(others) => {
            let mut seen = disk.boot(r, 1)?;
            let left = disk.look(1, &seen)?;
            let octets = store_disk::partition(&disk.image)?;
            let [own, _] = store_disk::slots(&octets, &left.keys.key)?;
            for (n, (other, next)) in (2..).zip(others) {
                seen = disk.refuses(next, n, *other, &left.keys, &own)?;
            }
            Ok(seen)
        }
        Store::SomethingElse => {
            store_disk::put_something_else(&disk.image)?;
            disk.unchanged(r, 1)
        }
        Store::Changed(change) => {
            let seen = disk.boot(&disk.on(&MADE), 1)?;
            disk.look(1, &seen)?;
            store_disk::change(&disk.image, change)?;
            disk.unchanged(r, 2)
        }
        Store::Two => two(&disk),
        Store::BesideDead => {
            let (dead, rule) = (disk.dir.join("dead.img"), disk.dir.join("dead.conf"));
            let of = |e: std::io::Error| format!("the dead disk: {e}");
            let made = fs::File::create(&dead).and_then(|f| f.set_len(16 << 20));
            made.map_err(of)?;
            // Each read fails, with EIO (5).
            let each = "[inject-error]\nevent = \"read_aio\"\nerrno = \"5\"\n";
            fs::write(&rule, each).map_err(of)?;
            let rule = std::path::absolute(&rule).map_err(of)?;
            let dead = std::path::absolute(&dead).map_err(of)?;
            let file = format!("blkdebug:{}:{}", rule.display(), dead.display());
            let seen = disk.boot_with(r, 1, |mut o| {
                o.qemu.extend(second_disk(&file));
                o
            })?;
            disk.look(1, &seen)?;
            Ok(seen)
        }
        Store::Erased => {
            let seen = disk.boot(&disk.on(&MADE), 1)?;
            let first = disk.look(1, &seen)?;
            let mut said = Vec::new();
            erase_node::erase_node(&disk.image, false, &mut &b"erase\n"[..], &mut said)?;
            if erase_node::look(&disk.image)? != Holds::Empty {
                return Err("the disk isn't empty after erase-node".into());
            }
            let seen = disk.boot(r, 2)?;
            let second = disk.look(2, &seen)?;
            if second.volume.uuid == first.volume.uuid || second.keys.key == first.keys.key {
                return Err("the new volume has something of the old one".into());
            }
            Ok(seen)
        }
        Store::LosesPower(next) => lose_power(&disk, next),
        Store::AuthzPower => authz_power(&disk),
        Store::FillsTree(next) => fills_tree(&disk, next),
        Store::Founds(_) => Err("a founding makes its own disk".into()),
        Store::NamesPower { next, torn } => lose_names(&disk, next, torn),
        Store::Cut => {
            let mut last = String::new();
            let mut volumes = 0;
            for (n, place) in (1..).step_by(2).zip(CUTS) {
                disk.blank();
                let types = match cut(&disk, n, place)? {
                    Holds::Empty => FIRST_START,
                    Holds::Encrypted(_) => {
                        volumes += 1;
                        LATER_START
                    }
                    is => return Err(format!("a format that was cut left {is:?}")),
                };
                last = disk.boot(&Run { types, ..*r }, n + 1)?;
                disk.look(n + 1, &last)?;
            }
            // Otherwise no cut came within a format's writes.
            if volumes == 0 {
                return Err("no cut left a volume".into());
            }
            Ok(last)
        }
    }
}

/// The lines in which a client or the service of a test says which node this
/// is, as far as there are any.
const NODE_IS: [&str; 2] = [KEYS_SAME[0], HAS_IDENTITY];

/// Whether each line of a boot that says which node it is means the one whose
/// slot is on the disk. Gives how many there are.
fn the_node_is(seen: &str, inside: &Inside) -> Result<String, String> {
    let node = inside.node.to_string();
    let words = NODE_IS.map(|before| words_after(seen, before)).concat();
    match words.iter().find(|w| **w != node) {
        Some(other) => Err(format!("{inside:?}, and the log says {other}")),
        None => Ok(format!("lines of the log that name it: {}", words.len())),
    }
}

/// The boots of a run's disk after its first one, in their order.
fn later(r: &Run) -> impl Iterator<Item = &'static Run> {
    let next = |r: &Run| match r.store {
        Some(Store::Again(next) | Store::Names(next)) => Some(next),
        _ => None,
    };
    std::iter::successors(next(r), move |r| next(r))
}

/// Whether the number after `before` in a boot is no lower than the one in
/// the first boot. Each shows it once.
fn no_lower(before: &str, first: &str, later: &str) -> Result<(), String> {
    let number = |seen: &str| -> Result<i64, String> {
        match words_after(seen, before)[..] {
            [word] => word.parse().map_err(|_| format!("{word} is no number")),
            ref words => Err(format!("{} numbers after \"{before}\"", words.len())),
        }
    };
    let (first, later) = (number(first)?, number(later)?);
    if later < first {
        return Err(format!("{before}{later}, and it was {first}"));
    }
    Ok(())
}

/// The seed of the places where the power goes, unless [`SEED`] is set.
const LOSSES: u64 = 0xc22;

/// Boots the disk until the run's last line, ends that QEMU, and judges what a
/// loss of power would have left there. Then `next`, if there is one, boots
/// from two of these disks. The first boot's log and its disk as it was before
/// are kept in the run's directory.
fn lose_power(disk: &Disk<'_>, next: Option<&Run>) -> Result<String, String> {
    let lost = Losing::boot(disk)?;
    let (seen, key, seed) = (&lost.seen, &lost.key, lost.seed);
    let told = last_number(seen, "power: commit ").ok_or("no commit is done")?;
    eprintln!("xtask: the power goes after commit {told}");

    let began = Instant::now();
    let found = power::replay(&lost.log, lost.was()?, key, &power::SET, told, seed)?;
    let s = began.elapsed().as_secs_f32();
    eprintln!("xtask: {}, judged in {s:.1} s", found.said);

    let Some(next) = next else {
        return Ok(lost.seen);
    };
    for (n, (what, partition, commit)) in (2..).zip(found.images) {
        eprintln!("xtask: boots again after {what}, at commit {commit}");
        lost.put(&partition)?;
        let end = commit + MORE;
        let finds = [
            format!("power: found commit {commit}"),
            format!("power: commit {end}"),
        ];
        let passed = disk
            .boot(&disk.on(next), n)
            .and_then(|seen| lines::missing(&seen, &finds, &[]).map_or(Ok(()), Err))
            .and_then(|()| store_disk::partition(&disk.image))
            .and_then(|left| power::look(left, key, &power::SET));
        match passed.map_err(|e| format!("boot {n}, after {what}: {e}"))? {
            is if is == power::Stage::commit(end) => {}
            is => return Err(format!("boot {n}, after {what}, left {is}, not {end}")),
        }
    }
    Ok(lost.seen)
}

/// Boots the disk until the run's last line, ends that QEMU, and has
/// `tools/authz-replay` cut the power at every write of the run. It starts the
/// authorization service's own library on what each cut leaves, and holds that to
/// the client's lines: which body each epoch has, and how much of the log was
/// there when its answer was.
fn authz_power(disk: &Disk<'_>) -> Result<String, String> {
    let lost = Losing::boot(disk)?;
    let (log, told) = (disk.dir.join("writes.log"), disk.dir.join("marks.txt"));
    authz_replay("replay", &lost.before, &lost.key, &lost.seen, |c| {
        c.arg("--log").arg(log).arg("--told").arg(told);
        c.args(["--seed", &lost.seed.to_string()]);
    })?;
    Ok(lost.seen)
}

/// Boots the disk, fills the tree of the realm that is there, and boots `next`
/// ([`Store::FillsTree`]).
fn fills_tree(disk: &Disk<'_>, next: &Run) -> Result<String, String> {
    let seen = disk.boot(disk.run, 1)?;
    let left = disk.look_after(disk.run, 1, &seen)?;
    authz_replay("fill", &disk.image, &left.keys.key, &seen, |_| {})?;
    let seen = disk.boot(&disk.on(next), 2)?;
    let is = disk.look(2, &seen)?;
    store_disk::went_on(&left.volume, &is.volume)?;
    Ok(seen)
}

/// Runs `tools/authz-replay` on the disk of a run that showed `seen`. It is a
/// program of its own, so that xtask doesn't build what makes composite
/// signatures (ADR 0069, rule 2).
fn authz_replay(
    does: &str,
    image: &Path,
    key: &[u8; 32],
    seen: &str,
    more: impl FnOnce(&mut Command),
) -> Result<(), String> {
    let place = image::partition(image, Guid::ASPIS_STORE)?;
    let [realm] = words_after(seen, REALM_ID)[..] else {
        return Err("the client didn't say the realm's ID once".into());
    };
    let mut c = cargo();
    c.stdin(Stdio::piped());
    c.args(["run", "--locked", "--quiet", "-p", "authz-replay", "--"]);
    c.arg(does).arg("--image").arg(image);
    c.args(["--first", &place.first.to_string()]);
    c.args(["--last", &place.last.to_string(), "--node", realm]);
    more(&mut c);
    let key: String = key.iter().map(|o| format!("{o:02x}")).collect();
    let ended = c.spawn().and_then(|mut tool| {
        // The test disk's key, on no command line.
        let sent = tool.stdin.take().map(|mut to| writeln!(to, "{key}"));
        sent.unwrap_or(Ok(())).and(tool.wait())
    });
    match ended {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(format!("tools/authz-replay: {status}")),
        Err(e) => Err(format!("tools/authz-replay: {e}")),
    }
}

/// Boots the disk until the run's last line, ends that QEMU, and boots what a
/// loss of power left ([`Store::NamesPower`]).
fn lose_names(disk: &Disk<'_>, next: &Run, torn: bool) -> Result<String, String> {
    let mut lost = Losing::boot(disk)?;
    let mut kept = names_kept::Kept::default();
    kept.boot(&lost.seen)?;
    let (was, log) = (lost.was()?, std::mem::take(&mut lost.log));
    let left = power::at_the_end(log, was, lost.seed)?;
    eprintln!("xtask: the power goes: {}", left.said);
    let again = |n: u32, what: &str, partition: &[u8], mut kept: names_kept::Kept| {
        let of = |e| format!("after a loss of power, {what}: {e}");
        lost.put(partition)?;
        let seen = disk.boot(&disk.on(next), n).map_err(of)?;
        kept.boot(&seen).map_err(of)?;
        disk.look(n, &seen).map_err(of)?;
        Ok::<_, String>(kept)
    };
    let found = again(2, "at the last flush", &left.flushed, kept.clone())?;
    if torn {
        let from = if left.is_earlier {
            found.before_the_last()
        } else {
            kept
        };
        again(3, "with the last writes torn", &left.torn, from)?;
    }
    Ok(lost.seen)
}

/// A boot that ended with a loss of power.
struct Losing<'d> {
    disk: &'d Disk<'d>,
    /// What it showed.
    seen: String,
    key: [u8; 32],
    log: power::Log,
    /// The disk as it was before.
    before: PathBuf,
    seed: u64,
}

impl<'d> Losing<'d> {
    fn boot(disk: &'d Disk<'d>) -> Result<Losing<'d>, String> {
        let seed = match env::var(SEED) {
            Ok(seed) => seed.parse().map_err(|e| format!("{SEED}: {e}"))?,
            Err(_) => LOSSES,
        };
        let before = disk.dir.join("before.img");
        copy(&disk.image, &before)?;
        let log = disk.dir.join("writes.log");
        let seen = disk.boot_with(disk.run, 1, |o| qemu::Options {
            write_log: Some(log.clone()),
            marks: Some(disk.dir.join("marks.txt")),
            ..o
        })?;
        let keys = store_disk::unlock(&disk.image, FIXED)?;
        no_key_in(&seen, &keys)?;
        let key = keys.key;
        let place = image::partition(&before, Guid::ASPIS_STORE)?;
        let log = power::Log::read(&log, &place)?;
        Ok(Losing {
            disk,
            seen,
            key,
            log,
            before,
            seed,
        })
    }

    /// The store's partition as it was before.
    fn was(&self) -> Result<Vec<u8>, String> {
        store_disk::partition(&self.before)
    }

    /// Makes the disk as it was before, with this in the store's partition.
    fn put(&self, partition: &[u8]) -> Result<(), String> {
        copy(&self.before, &self.disk.image)?;
        store_disk::put(&self.disk.image, partition)
    }
}

fn copy(from: &Path, to: &Path) -> Result<(), String> {
    let done = fs::copy(from, to).map(drop);
    done.map_err(|e| format!("{} to {}: {e}", from.display(), to.display()))
}

/// The number after the last `before` in `seen`.
fn last_number(seen: &str, before: &str) -> Option<u32> {
    let (_, rest) = seen.rsplit_once(before)?;
    let digits = rest.split(|c: char| !c.is_ascii_digit()).next()?;
    digits.parse().ok()
}

/// Kills QEMU while boot `n` formats the disk, when something comes to `block` of
/// the store's partition. Gives what the disk holds then.
fn cut(disk: &Disk<'_>, n: u32, (block, what): (u64, &'static str)) -> Result<Holds, String> {
    let place = image::partition(&disk.image, Guid::ASPIS_STORE)?;
    let at = place.first * SECTOR_SIZE as u64 + block * BLOCK_SIZE as u64;
    disk.boot_with(&disk.on(&MADE), n, |o| qemu::Options {
        cut: Some(qemu::Cut { at, what }),
        ..o
    })?;
    let is = erase_node::look(&disk.image)?;
    eprintln!("xtask: a cut at {what} left {is:?}");
    Ok(is)
}

/// QEMU's arguments for a second disk, whose image `file` is.
fn second_disk(file: &str) -> [String; 4] {
    [
        "-drive".into(),
        format!("if=none,id=second,format=raw,file={file}"),
        "-device".into(),
        format!("virtio-blk-pci,{},drive=second", qemu::VIRTIO),
    ]
}

/// Boots with a second disk that has a store's partition too.
fn two(disk: &Disk<'_>) -> Result<String, String> {
    let second = disk.dir.join("second.img");
    let images = out().join(disk.run.images.name());
    image::write(&second, &images, &esp::Boot::default(), STORE_MIB);
    let before = store_disk::partition(&second)?;
    let file = std::path::absolute(&second).map_err(|e| e.to_string())?;
    let file = file.display().to_string();
    let seen = disk.boot_with(disk.run, 1, |mut o| {
        o.qemu.extend(second_disk(&file));
        o
    })?;
    for of in [&disk.image, &second] {
        if store_disk::partition(of)? != before {
            return Err(format!("{} was written to", of.display()));
        }
    }
    Ok(seen)
}

/// What is searched and compared in the boots of [`DISK_FIRST`] and
/// [`KEYS_MEMORY`].
struct Searched;

impl Searched {
    /// The machine's memory, once a boot is complete, or its keys have signed.
    const UP: &str = "up.mem";
    /// The same once the pages with keys are cleared.
    const CLEARED: &str = "cleared.mem";
    const KEY: &str = "the volume's key";
    const SLOT_KEY: &str = "the slot's key";
    const OBJECT: &str = "an object";
    /// Where the slot's key is in its page (`aspis_seal::slot`).
    const IN_PAGE: u64 = 16;
    /// How often it is somewhere else while the node is up: once, in the heap of
    /// the key service. This was measured on 2026-12-26.
    const COPIES: usize = 1;
}

fn searched(disk: &Disk<'_>, next: &Run) -> Result<String, String> {
    let mut numbers = Numbers::default();
    let mut first: Option<Left> = None;
    let (mut seen, mut all) = (String::new(), String::new());
    let has_slot_key = disk.run.images.has_slot_key();
    for (n, r) in [(1, *disk.run), (2, disk.on(next))] {
        for file in [Searched::UP, Searched::CLEARED] {
            let _ = fs::remove_file(disk.dir.join(file));
        }
        seen = disk.boot(&r, n)?;
        all.push_str(&seen);
        let left = disk.look(n, &seen)?;
        for file in [Searched::UP, Searched::CLEARED] {
            // The first boot has no second one.
            if file == Searched::UP || n == 2 {
                let up = file == Searched::UP;
                memory(&disk.dir.join(file), &left, up, has_slot_key)?;
            }
        }
        // Nothing of the object, as the memory has it, and no key.
        let mut secrets = Secrets::new();
        secrets.octets(Searched::OBJECT, &AUTHORITY);
        for (what, key) in left.keys.each() {
            secrets.octets(what, key);
        }
        let octets = store_disk::partition(&disk.image)?;
        let found = secrets.find(&octets[..]).map_err(|e| e.to_string())?;
        if let Some((what, at)) = found.first() {
            return Err(format!("{what} can be read on the disk, at {at:#x}"));
        }
        // With what the last boot had in the same blocks.
        numbers.add_disk(&disk.image, &left.keys.key)?;
        if let Some(first) = &first {
            store_disk::went_on(&first.volume, &left.volume)?;
        }
        first = Some(left);
    }
    all_differ(&numbers);
    match same_words(&all, disk.run.same) {
        Some(why) => Err(format!("between the boots: {why}")),
        None => Ok(seen),
    }
}

/// The authority of the test's objects, which is in the ID of each
/// (`aspis_storage::test_start::AUTHORITY`).
const AUTHORITY: [u8; Uuid::LEN] = *b"aspis-\x80t\x80est-aut";

/// Searches the machine's memory in `file`, and removes it.
fn memory(file: &Path, left: &Left, up: bool, has_slot_key: bool) -> Result<(), String> {
    let mut secrets = Secrets::new();
    phrase::phrases(FIXED)
        .iter()
        .for_each(|p| secrets.phrase(&p.0));
    for (what, key) in left.keys.each() {
        secrets.octets(what, key);
    }
    if let Some(inside) = &left.inside {
        inside.wrapping_keys(&mut secrets);
    }
    secrets.octets(Searched::OBJECT, &AUTHORITY);
    let of = |e| format!("{}: {e}", file.display());
    let found = fs::File::open(file).and_then(|f| secrets.find(f));
    let found = found.map_err(of)?;
    // How often each page with a key is mapped, by its place in the memory.
    let mut mapped = Vec::new();
    if up && has_slot_key {
        let pages = found.iter().map(|(_, at)| at & !0xfff);
        for page in pages.collect::<std::collections::BTreeSet<_>>() {
            let times = fs::File::open(file).and_then(|f| phrase::mapped(f, RAM + page));
            mapped.push((page, times.map_err(of)?.len()));
        }
    }
    let _ = fs::remove_file(file);
    let count = |of: &str| found.iter().filter(|(what, _)| *what == of).count();
    let name = file.file_name().unwrap_or_default().to_string_lossy();
    let named = [
        Searched::KEY,
        Searched::SLOT_KEY,
        slot::WRAPPING_KEY,
        Searched::OBJECT,
    ]
    .map(count);
    let [key, slot_key, wrapping, object] = named;
    eprintln!(
        "xtask: {name}: {key} halves of the volume's key, {slot_key} of the slot's, {wrapping} of \
         rows' wrapping keys, {object} of an object's ID, and {} of anything else",
        found.len() - named.iter().sum::<usize>(),
    );
    let bad = wrong_in_memory(&found, &mapped, up, has_slot_key);
    match bad.is_empty() {
        true => Ok(()),
        false => Err(format!("in {name}: {}", bad.join(", "))),
    }
}

/// What is wrong with what was `found` in a machine's memory: what it is, and
/// its place. `mapped` says of each page with such a thing how often it is
/// mapped, if there is a page for the slot's key.
///
/// - **While the node is `up`,** the volume's key must be there, or the search
///   is no good. If the boot stub made a page for the slot's key
///   (`has_slot_key`), that is there [`Searched::COPIES`] times beside that
///   page, in one piece each, and no process has the page mapped any more. A
///   row's wrapping key is there too. Otherwise the client's objects are
///   there, and no slot's key.
/// - **Once the pages are cleared,** no key is there.
/// - Nothing else that was looked for is there at any time.
fn wrong_in_memory(
    found: &[(&str, u64)],
    mapped: &[(u64, usize)],
    up: bool,
    has_slot_key: bool,
) -> Vec<String> {
    let at = |of: &str| -> Vec<u64> {
        let of = found.iter().filter(|(what, _)| *what == of);
        of.map(|(_, at)| *at).collect()
    };
    let allowed = |what: &str| match what {
        Searched::OBJECT => true,
        Searched::KEY => up,
        Searched::SLOT_KEY | slot::WRAPPING_KEY => up && has_slot_key,
        _ => false,
    };
    let mut bad: Vec<String> = found
        .iter()
        .filter(|(what, _)| !allowed(what))
        .map(|(what, at)| format!("{what} at {:#x}", RAM + at))
        .collect();
    if !up {
        return bad;
    }
    if at(Searched::KEY).is_empty() {
        bad.push("no volume's key, so the search is no good".into());
    }
    if !has_slot_key {
        if at(Searched::OBJECT).is_empty() {
            bad.push("no object, so the search is no good".into());
        }
        return bad;
    }

    let times = |at: u64| {
        let mut of = mapped.iter().filter(|(page, _)| *page == at & !0xfff);
        of.next().map(|(_, times)| *times)
    };
    // Each whole key by its first half, whose second one is behind it.
    let halves = at(Searched::SLOT_KEY);
    let (firsts, others): (Vec<_>, Vec<_>) = halves.chunks(2).partition(|k| match k {
        [a, b] => a + 16 == *b,
        _ => false,
    });
    let in_page = |key: &&&[u64]| key[0] & 0xfff == Searched::IN_PAGE && times(key[0]) == Some(0);
    if !others.is_empty() {
        bad.push("half a slot's key".into());
    }
    if firsts.iter().filter(in_page).count() != 1 {
        bad.push("the slot's key isn't in a page that nobody has mapped".into());
    }
    if firsts.len() != 1 + Searched::COPIES {
        let places: Vec<String> = halves.iter().map(|at| format!("{:#x}", RAM + at)).collect();
        bad.push(format!("the slot's key at {}", places.join(" and ")));
    }
    // The storage server keeps the page with the volume's key.
    if at(Searched::KEY).iter().all(|at| times(*at) == Some(0)) {
        bad.push("no page with a key is mapped, so the search for that is no good".into());
    }
    if at(slot::WRAPPING_KEY).is_empty() {
        bad.push("no row's wrapping key, so the search is no good".into());
    }
    bad
}

/// Where the `virt` machine's memory begins.
const RAM: u64 = 1 << 30;

fn all_differ(numbers: &Numbers) {
    eprintln!(
        "xtask: {} blocks, each with a number of its own",
        numbers.len()
    );
}

/// Looks for each key of a disk in what its boot showed: the volume's, the
/// genesis slot's, and those that both come from.
fn no_key_in(seen: &str, keys: &Unlocked) -> Result<(), String> {
    let mut each = keys.each().into_iter();
    let found = each.find_map(|(what, key)| Some((what, shows(seen, key)?)));
    match found {
        Some((what, line)) => Err(format!("{what} is in the log: \"{line}\"")),
        None => Ok(()),
    }
}

/// The first line of `seen` with eight octets of `key` in a row, written in
/// hexadecimal digits, as octets or as the word that a register has of them,
/// or as Rust's `Debug` has octets.
pub fn shows<'s>(seen: &'s str, key: &[u8]) -> Option<&'s str> {
    let digits = |octets: &mut dyn Iterator<Item = &u8>| -> String {
        octets.map(|o| format!("{o:02x}")).collect()
    };
    let numbers = |octets: &[u8]| {
        let each: Vec<String> = octets.iter().map(u8::to_string).collect();
        each.join(", ")
    };
    let parts: Vec<String> = key
        .windows(8)
        .flat_map(|w| {
            let back = digits(&mut w.iter().rev());
            [digits(&mut w.iter()), back, numbers(w)]
        })
        .collect();
    seen.lines().find(|line| {
        let line = line.to_lowercase();
        parts.iter().any(|p| line.contains(p.as_str()))
    })
}

/// What the random numbers of the storage server follow from in boot `n` of a
/// row's disk, or None if it draws them ([`Images::draws`]).
fn random(r: &Run, n: u32) -> Option<[u8; 32]> {
    (!r.images.draws()).then(|| test_value(r.name, n))
}

/// The options of a run for a boot of its disk. With `random` all of the storage
/// server's random numbers follow from that. The kernel logs its arguments, so
/// it shows in a test's log (`aspis_storage::test_start`).
fn on_disk(o: qemu::Options, disk: &Path, random: Option<[u8; 32]>) -> qemu::Options {
    let mut args = o.args;
    if let Some(random) = random {
        let random: String = random.iter().map(|o| format!("{o:02x}")).collect();
        args = format!("{args} root.storage.test-random={random}");
    }
    qemu::Options {
        args,
        disk: Some(disk.into()),
        ..o
    }
}

/// What a storage server with such numbers says.
const TEST_NUMBERS: &str = "storage: its random numbers are a test's";

/// A value of a run's own for a number, the same each time, so that a run can
/// be made again. No two of them are the same. For the number of a boot, it
/// is what that boot's random numbers follow from.
fn test_value(run: &str, of: u32) -> [u8; 32] {
    use aspis_crypto::hash::Sha3_256;
    let mut hash = Sha3_256::new();
    hash.update(b"ASPIS boot test\0");
    hash.update(&of.to_be_bytes());
    hash.update(run.as_bytes());
    hash.finalize()
}

/// Whether a run that ended with `status` and showed `seen` passed.
fn judge(r: &Run, status: i32, seen: &str) -> Result<(), String> {
    judge_end(r, status, seen)?;
    slot_key(r.images, matches!(r.end, End::Off(_)), seen).map_or(Ok(()), Err)
}

/// What is wrong with what a boot of `images` says of the page with the key of
/// the genesis slot. **With a key service** the kernel has the page before the
/// first run, and no run starts without it. If the boot ends `in_order`, the
/// page is cleared once, after that service's memory, and otherwise never. And
/// each run has looked: it got that page, not the storage server's, and can't
/// write there. **Without one there is no such page,** also where the storage
/// server has one.
fn slot_key(images: Images, in_order: bool, seen: &str) -> Option<String> {
    if !images.has_slot_key() {
        return lines::counted(seen, &OF_A_SLOT_KEY.map(|text| (text, 0)));
    }
    let order = [
        (SLOT_KEY_FROM_STUB, "started keys run 1"),
        (
            "shutdown: keys's memory is cleared, after ",
            SLOT_KEY_CLEARED,
        ),
    ];
    let order = pairs(&order[..1 + usize::from(in_order)]);
    let times = [
        (SLOT_KEY_FROM_STUB, 1),
        (SLOT_KEY_CLEARED, usize::from(in_order)),
        (NO_SLOT_KEY, 0),
        (OWN_SLOT_KEY, seen.matches(KEYS_STARTED).count()),
    ];
    lines::missing(seen, &[], &order).or_else(|| lines::counted(seen, &times))
}

/// The shutdown says itself how long it took, and that is no less than this: a
/// row that ends in order for lack of a long shutdown shows nothing.
fn took_at_least(seen: &str, ms: u64) -> Result<(), String> {
    let took = seen.lines().find_map(|l| {
        let (_, rest) = l.split_once("shutdown: ")?;
        rest.split_once(" ms, ")?.0.parse::<u64>().ok()
    });
    match took {
        Some(n) if n >= ms => Ok(()),
        Some(n) => Err(format!("the shutdown took {n} ms, not {ms}")),
        None => Err("the shutdown doesn't say how long it took".into()),
    }
}

/// Whether a run ended as it should, and showed what its row says.
fn judge_end(r: &Run, status: i32, seen: &str) -> Result<(), String> {
    let want = match r.end {
        End::Line(_) | End::Off(_) | End::Reset(_) | End::Rebooted(_) => 0,
        End::PanicRebooted | End::PanicReset | End::PanicHalted | End::Boots { .. } => 0,
        End::Panic => 101,
        End::Halted => 103,
    };
    if status != want {
        return Err(format!("status {status}, not {want}"));
    }
    if matches!(r.end, End::Panic) && !seen.contains("KERNEL PANIC") {
        return Err("no \"KERNEL PANIC\"".into());
    }
    match r.end {
        End::Line(_) | End::Panic => {}
        End::PanicRebooted | End::PanicReset => survived(seen, last_words(r.end))?,
        End::Boots { boots, .. } => match seen.matches(STARTS).count() {
            n if n == boots => {}
            n => return Err(format!("{n} boots, not {boots}")),
        },
        End::PanicHalted => one_panic(seen)?,
        End::Off(n) => ended(seen, &format!("power: off, reason {n}"))?,
        End::Reset(n) => ended(seen, &format!("power: reset, reason {n}"))?,
        End::Rebooted(n) => {
            let last = format!("power: reset, reason {n}");
            let first = seen.find(&last).ok_or(format!("no \"{last}\""))?;
            ended(&seen[..first + last.len()], &last)?;
        }
        End::Halted => {
            // Halted, a test build ends the run itself.
            let before = seen.trim_end().strip_suffix("test exit: 103");
            let before = before.ok_or("the last line isn't the test's end")?;
            ended(before, "power: the firmware returned -1, halted")?;
        }
    }
    // A machine that went off early may not have come to the end of a script.
    let require = r.require.iter().map(|l| (*l).into());
    let require: Vec<String> = require.chain(awaited(r)).collect();
    let missing = lines::missing(seen, &require, &pairs(r.order));
    let after = || {
        let (from, never) = r.never_after?;
        let came = lines::comes_after(seen, never, Some(from));
        came.then(|| format!("\"{never}\" after \"{from}\""))
    };
    let once: Vec<(&str, usize)> = r.once.iter().map(|&t| (t, 1)).collect();
    let counted = || lines::counted(seen, r.times).or_else(|| lines::counted(seen, &once));
    let changed = || lines::changed(seen, r.steady, "; its run's");
    let sick = || lines::last(seen, r.healthy, "running and ready");
    let fell = || {
        let drivers = r.restarts?.under_pcie;
        let line = lines::fell(seen, drivers, BUS_GOES.0, BUS_GOES.1)?;
        Some(format!("a driver ended by itself: \"{}\"", line.trim_end()))
    };
    // Nothing takes the PCIe driver with it, so it never ends by itself, and
    // is never not started but for the one thing that it loses.
    let bus = || {
        r.restarts?;
        let lost = lines::lost_start(LOSES.0, LOSES.1);
        let others = seen.lines().filter(|l| !l.contains(&lost));
        let fell = lines::by_itself(others, &[LOSES.0]);
        let fell = fell.map(|l| format!("{} ended by itself: \"{}\"", LOSES.0, l.trim_end()));
        fell.or_else(|| lines::lost_for_good(seen, LOSES.0, LOSES.1, ASKED))
    };
    // A crash first: the rest may only follow from it.
    let bad = fell()
        .or_else(bus)
        .or(missing)
        .or_else(after)
        .or_else(counted);
    let same = || same_words(seen, r.same);
    match bad.or_else(changed).or_else(sick).or_else(same) {
        Some(why) => Err(why),
        None => r.look.map_or(Ok(()), |look| look(seen)),
    }
}

/// A kernel panic's first line, at the start of a line. A line of a report
/// that a later boot found has [`LAST_BOOT`] before it.
const PANIC: &str = "KERNEL PANIC: ";

/// Whether there was one panic, no more and no less.
fn one_panic(seen: &str) -> Result<(), String> {
    match seen.lines().filter(|l| l.starts_with(PANIC)).count() {
        1 if !seen.contains("panic while panicking") => Ok(()),
        1 => Err("a panic in the panic path".into()),
        n => Err(format!("{n} panics, not 1")),
    }
}

/// The last line of a kernel that panicked, for a run that ends so.
fn last_words(end: End) -> &'static str {
    match end {
        End::PanicRebooted => RESETTING,
        _ => HALTING,
    }
}

/// The lines of the report that the second boot found.
fn found(seen: &str) -> Vec<&str> {
    let lines = seen.lines().map(str::trim_end);
    lines.filter_map(|l| l.strip_prefix(LAST_BOOT)).collect()
}

/// Whether the second boot's log has the first one's report, all of it and
/// once: the same lines, from the message to the backtrace's last frame. The
/// kernel says in its log that the first boot found none, and the second one.
/// The report is cleared after its last line, and not before.
///
/// `last` is what the first boot's kernel said last.
fn survived(seen: &str, last: &str) -> Result<(), String> {
    one_panic(seen)?;
    let (first, second) = seen.split_once(last).ok_or(format!("no \"{last}\""))?;
    if !first.contains("no panic report (") {
        return Err("the first boot doesn't say that it found no report".into());
    }
    if !second.contains("an earlier boot's panic report, whole") {
        return Err("the second boot doesn't say that it found a report".into());
    }
    let lines = first.lines().map(str::trim_end);
    let written: Vec<&str> = lines
        .skip_while(|l| !l.starts_with(PANIC))
        .take_while(|l| !l.starts_with("stopped "))
        .collect();
    let frames = written.iter().filter(|l| l.starts_with("  #")).count();
    if frames == 0 || !written.iter().any(|l| l.starts_with("kernel build ")) {
        return Err("the first boot's report has no backtrace".into());
    }
    let found = found(second);
    if found != written {
        return Err(format!(
            "the second boot found {} lines of the report's {}:\n{}",
            found.len(),
            written.len(),
            found.join("\n")
        ));
    }
    match second.split_once(CLEARED) {
        None => Err("the second boot doesn't clear the report".into()),
        Some((_, after)) if after.contains(LAST_BOOT) => {
            Err("the second boot clears the report before it has logged it".into())
        }
        Some(_) => Ok(()),
    }
}

/// Whether the kernel took the machine down as it should: its last line is
/// `last`, no panic came before it, and no core missed the stop. The status
/// alone doesn't say so, since a crash of QEMU's guest can end with 0 too.
///
/// The programs beside the guest write into the same log, and one that writes
/// each second can do so between the kernel's last line and QEMU's end. So
/// their lines don't count.
fn ended(seen: &str, last: &str) -> Result<(), String> {
    for bad in ["KERNEL PANIC", "other cores stopped in 100 ms"] {
        if seen.contains(bad) {
            return Err(format!("\"{bad}\""));
        }
    }
    let beside = |l: &str| {
        ["nts-peer: ", "link-peer: "]
            .iter()
            .any(|p| l.starts_with(p))
    };
    let mut lines = seen.lines().map(str::trim_end);
    match lines.rfind(|l| !l.is_empty() && !beside(l)) {
        Some(l) if l.ends_with(last) => Ok(()),
        l => Err(format!(
            "the last line is \"{}\", not \"{last}\"",
            l.unwrap_or_default()
        )),
    }
}

#[cfg(test)]
mod tests {
    use aspis_store::numbers::{Answer, Numbers, PREFIX_LEN, Source};
    use aspis_store::{Block, IoError, KEY_LEN, LOCK_LEN, Work, mount};

    use super::*;

    /// What a person gets with `--show-screen`: the size is the GPU's, never GRUB's,
    /// and a panic halts, unless the person says otherwise.
    #[test]
    fn a_persons_machine() {
        let made = |line: &str| {
            let args: Vec<String> = line.split('|').map(String::from).collect();
            let mut o = qemu::Options::try_parse(&args).unwrap();
            let size = persons_machine(&mut o);
            // The firmware's screen is the same on each.
            assert_eq!(o.resolution.as_deref(), Some("1024x768"));
            assert_eq!(o.gpus_size.as_ref(), o.gpu.then_some(&size));
            (o.gpu, size, o.args)
        };
        let on = |size: &str, args: &str| (true, size.to_string(), args.to_string());
        for shown in [
            "--window|--show-screen",
            "--window|--dm",
            "--window|--login",
        ] {
            let halts = "test.on-panic=halt";
            let usual = "root.virtio-gpu.mode=1280x1024";
            assert_eq!(made(shown), on("1280x1024", &format!("{halts} {usual}")));
            assert_eq!(
                made(&format!("{shown}|--resolution|1920x1080|--args|a=b")),
                on(
                    "1920x1080",
                    &format!("{halts} root.virtio-gpu.mode=1920x1080 a=b")
                )
            );
            let old = (false, "1024x768".to_string(), halts.to_string());
            assert_eq!(made(&format!("{shown}|--no-gpu")), old);
            let same = made(&format!("{shown}|--no-gpu|--resolution|1024x768"));
            assert_eq!(same, old);
            let exits = "test.on-panic=exit";
            let own = made(&format!("{shown}|--args|{exits}"));
            assert_eq!(own, on("1280x1024", &format!("{usual} {exits}")));
        }
    }

    /// What `--dm` and `--show-screen` say fits on a terminal, with both ways to move
    /// a window, the size of the screen and what else it can have.
    #[test]
    fn a_person_is_told_of_the_screen() {
        let dm = dm_says();
        for word in ["pull its title", "three\n", "Shift-F4 to move", "hold fn"] {
            assert!(dm.contains(word), "{word}");
        }
        let large = screens_size("1280x1024", true);
        let small = screens_size("1024x768", false);
        assert!(large.contains("has 1280x1024.") && large.contains("1920x1200, "));
        assert!(small.contains("has 1024x768,") && !small.contains("--resolution"));
        for text in [&dm, &large, &small, SCREEN_SAYS, DM_BUILDS] {
            for line in text.lines() {
                assert!(line.starts_with("xtask:") && line.len() <= 96, "{line}");
            }
        }
    }

    /// The person's keys and clicks reach the image that `--show-screen` boots, and
    /// it has the GPU's driver, and the service that reads its fonts. The run with the pointer on the GPU has the same one.
    #[test]
    fn a_persons_image() {
        let has = |entry| PERSONS.programs().iter().any(|p| p.name == entry);
        assert!(has("virtio-input") && has("virtio-gpu") && has("bootfb"));
        assert!(has("font-service") && has("display-svg"));
        let same = ["screen-typing", "gpu-pointer"];
        for r in RUNS.iter().filter(|r| same.contains(&r.name)) {
            assert_eq!(r.images, PERSONS, "{}", r.name);
        }
    }

    /// The jobs of CI, which run a shard each, together run every row once: a
    /// change's or the night's.
    #[test]
    fn every_row_is_in_one_shard() {
        let shards = [(When::Change, SHARDS), (When::Nightly, NIGHT_SHARDS)];
        for r in RUNS {
            for (when, all) in shards {
                let of = (1..=all).filter(|&i| r.runs(when, Some(i))).count();
                let is = when == r.when;
                assert_eq!(of, usize::from(is), "{}", r.name);
                // Without a shard, a command runs them all.
                assert_eq!(r.runs(when, None), is, "{}", r.name);
            }
        }
        for (when, all) in shards {
            for i in 1..=all {
                let rows = RUNS.iter().filter(|r| r.runs(when, Some(i))).count();
                assert!(rows > 0, "shard {i} has no row");
            }
            // What two rows draw after the same words is compared, so one job
            // has them both.
            let drawn = || RUNS.iter().filter(|r| r.when == when && r.unlike.is_some());
            for (a, b) in drawn().flat_map(|a| drawn().map(move |b| (a, b))) {
                let together = a.images.shard(when) == b.images.shard(when);
                assert!(together || a.unlike != b.unlike, "{}, {}", a.name, b.name);
            }
        }
        const { assert!(PRODUCTION_SHARD >= 1 && PRODUCTION_SHARD <= NIGHT_SHARDS) };
    }

    /// Each run that isn't on the hypervisor is there in emulation, and is named
    /// once, with its reason.
    #[test]
    fn what_the_hypervisor_lacks_is_a_run() {
        let known = |name: &str| {
            RUNS.iter().any(|r| r.name == name) || PRODUCTION.iter().any(|(n, _)| *n == name)
        };
        for (i, (name, why)) in accel::NOT_THERE.iter().enumerate() {
            assert!(known(name) && !why.is_empty(), "{name}");
            let mut others = accel::NOT_THERE[i + 1..].iter();
            assert!(others.all(|(n, _)| n != name), "{name} twice");
        }
    }

    /// A Mac that has the hypervisor still boots some rows of a change with the
    /// Raspberry Pi 4's GICv2, each beside one that does the same there. All
    /// others but those of the table go there.
    #[test]
    fn a_pair_has_one_row_on_each_machine() {
        let row = |name: &str| RUNS.iter().find(|r| r.name == name).unwrap();
        for of in ["empty", "main", "devices", "faults"] {
            let [first, second] = ON_BOTH.map(|end| row(&format!("{of}{end}")));
            assert_eq!(need(first), Need::Rather(FOR_THE_GICV2), "{of}");
            assert_eq!(need(second), Need::Nothing, "{of}");
            assert_eq!([first.config, second.config], ["a72-v2", "max-v3"]);
        }
        // The one that is there for the ITS changes places with its other half.
        assert!(matches!(need(row(FOR_THE_ITS)), Need::Rather(_)));
        assert_eq!(row(FOR_THE_ITS).config, "max-v3");
        assert_eq!(need(row("devices-pci-a72-v2")), Need::Nothing);
        for name in ["store", "keys-purposes", "memory-a72-v2", "main-1-core"] {
            assert_eq!(need(row(name)), Need::Nothing, "{name}");
        }
        for r in RUNS {
            match need(r) {
                Need::Nothing => {}
                Need::Rather(_) if r.name == FOR_THE_ITS => {}
                Need::Rather(_) => assert_eq!(r.config, "a72-v2", "{}", r.name),
                Need::Emulator(why) => assert_eq!(accel::not_there(r.name), Some(why)),
            }
        }
    }

    /// Every row that is said to measure is there, once, and no name of a boot is
    /// that of another, so none has another's directory.
    #[test]
    fn a_row_that_measures_is_a_run() {
        for (i, (name, what)) in MEASURES.iter().enumerate() {
            let row = RUNS.iter().find(|r| r.name == *name);
            assert_eq!(row.and_then(measures), Some(*what), "{name}");
            assert!(MEASURES[i + 1..].iter().all(|(n, _)| n != name), "{name}");
        }
        let by_hand = RUNS.iter().filter(|r| r.when == When::ByHand);
        assert!(by_hand.clone().count() > 0);
        assert!(by_hand.clone().all(|r| measures(r).is_some()));
        assert!(measures(&EMPTY).is_none());
        let rows = RUNS.iter().map(|r| r.name);
        for name in rows.chain(PRODUCTION.map(|(name, _)| name)) {
            let is_another = crate::is_another_boot(name) || name.starts_with(crate::MATRIX);
            assert!(!is_another, "{name}");
        }
    }

    /// The run `dm-look` lets a shell start again after its pad, and after no other
    /// end: a panic, a thread that didn't start, a line that didn't stop.
    #[test]
    fn dm_look_sees_a_shell_that_ends_badly() {
        let look = DM_LOOK.look.unwrap();
        for status in [1, 3, 4, 101] {
            let line = format!("user:1: ended shell run 1: exit status {status}");
            let seen = format!("{line}\r\nuser:1: started shell run 2\r\n");
            assert_eq!(look(&seen), Err(format!("a program ended badly: {line}")));
        }
    }

    /// No press comes before the key's driver is ready, or before a driver
    /// that must finish then.
    #[test]
    fn a_press_waits_for_the_drivers() {
        let waits = |ends_by_key: &'static [&'static str]| {
            let mut o = qemu::Options {
                ends_by_key,
                ..qemu::Options::default()
            };
            ready_for_the_key(&mut o);
            o.also
        };
        let [key, disk, screen] =
            ["power-key", "virtio-blk", "bootfb"].map(|d| format!("{d}: ready: "));
        let all = [key.clone(), disk, screen.clone()];
        assert_eq!(waits(&KEY_ENDS), all);
        assert_eq!(waits(&KEY_ENDS_STORELESS), all);
        assert_eq!(waits(&KEY_ENDS_DISKLESS), [key, screen]);
        assert!(waits(&[]).is_empty());
    }

    /// The drivers of a keyboard come last in a boot. A first step that waits for
    /// them once took 19 s on a developer's machine, and 113 when that one ran
    /// slowly.
    #[test]
    fn a_first_step_that_waits_for_a_keyboard_has_a_whole_boot() {
        let begins = |r: &&Run| r.script.first().is_some_and(|(w, _)| *w == BOTH_DRIVERS.0);
        let rows: Vec<&Run> = RUNS.iter().filter(begins).collect();
        assert!(rows.len() >= 7, "{}", rows.len());
        for r in rows {
            assert!(r.script_step >= WHOLE_BOOT, "{}", r.name);
            assert!(r.limit_s > r.script_step, "{}", r.name);
        }
    }

    #[test]
    fn a_long_shutdown_says_how_long_it_took() {
        let line = "user:1: shutdown: 15234 ms, 12 of them for its own work; 3 finished\n";
        let before = "user:1: shutdown: off, reason 6 (a test); it takes 50000 ms at the most\n";
        let seen = [before, line].concat();
        assert_eq!(took_at_least(&seen, 15_234), Ok(()));
        assert!(took_at_least(&seen, 15_235).is_err());
        assert!(took_at_least(before, 0).is_err());
    }

    /// The rows that look for a shutdown's longest time have the phases' of
    /// their table, or what a hurried one leaves of them, and the root server's
    /// own work.
    #[test]
    fn a_shutdowns_longest_time_is_the_root_servers() {
        let rows = [
            ("power-off", 13_500),
            ("power-now", 4_000),
            ("shutdown-long", 9_000 + 3 * 7_000),
            ("shutdown-longer", 9_000 + 2 * 80_000),
        ];
        for (name, phases) in rows {
            let r = RUNS.iter().find(|r| r.name == name).unwrap();
            let longest = phases + aspis_boot::shutdown::WORK_MS;
            let says = format!("; it takes {longest} ms at the most");
            assert!(
                r.require.iter().any(|t| t.ends_with(&says)),
                "{name}: {says}"
            );
        }
    }

    /// Every step of every row can be read: what it types and where it points, on the
    /// row's own screen, and what it waits for there.
    #[test]
    fn every_step_can_be_read() {
        for r in RUNS.iter().chain(login_rows::ALL) {
            for &(when, send) in r.script {
                let wants = [lines::SCREEN, lines::SOON].map(|of| when.strip_prefix(of));
                for want in wants.into_iter().flatten() {
                    assert!(dm_screens::can_be_read(want), "{}: {when}", r.name);
                }
                if let Some(keys) = send.strip_prefix(lines::KEYS) {
                    let typed = keys::Typed::on(keys, r.screen());
                    assert!(typed.is_ok(), "{}: {typed:?}", r.name);
                }
            }
        }
    }

    /// The rows of dm and of the login have the screen of a person's window, on the
    /// graphics card, but for a few with the firmware's, so that both ways are kept.
    /// Those that only measure are on both.
    #[test]
    fn dms_rows_have_a_persons_screen() {
        let on_the_firmwares = |r: &&Run| r.card.is_none();
        let of_dm = [Images::Dm, Images::DmClients];
        let dms = RUNS.iter().filter(|r| of_dm.contains(&r.images));
        let names: Vec<_> = dms.filter(on_the_firmwares).map(|r| r.name).collect();
        assert_eq!(
            names,
            ["dm-look", "dm-times", "dm-drag-times", "dm-times-small"]
        );
        for r in RUNS.iter().filter(|r| of_dm.contains(&r.images)) {
            // And one at the largest size that a person may choose.
            let size = match r.name {
                "dm-large" => (1920, 1200),
                _ => (1280, 1024),
            };
            assert!(r.card.is_none() || r.screen() == Some(size), "{}", r.name);
            assert_ne!(r.when, When::Change, "{}", r.name);
            // Three times the longest on a developer's machine.
            assert!(r.limit_s >= 3 * 235, "{}", r.name);
        }
        let logins = login_rows::ALL.into_iter().filter(on_the_firmwares);
        let logins: Vec<_> = logins.map(|r| r.script).collect();
        assert_eq!(
            logins,
            login_rows::ON_THE_FIRMWARES_SCREEN.map(|r| r.script)
        );
    }

    #[test]
    fn every_run_has_a_name_of_its_own() {
        let mut names: Vec<&str> = RUNS.iter().map(|r| r.name).collect();
        names.extend(PRODUCTION.map(|(name, _)| name));
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), RUNS.len() + PRODUCTION.len());
        for r in RUNS {
            assert!(["a72-v2", "a72-v3", "max-v2", "max-v3"].contains(&r.config));
            assert!(options(r).args.starts_with("test.boot"), "{}", r.name);
            // A script that sends nothing more ends with what its last
            // line brings, which nothing brought before.
            if let (End::Line(end), Some(_)) = (r.end, r.script.last()) {
                assert!(r.script.iter().all(|(when, _)| !when.contains(end)));
            }
            // Each line of a program has its number and its name in front,
            // so no rule can go over the end of a line.
            let rules = [r.require, r.reject].concat();
            let rules = rules.into_iter().chain(r.times.iter().map(|t| t.0));
            let rules = rules.chain(r.order.iter().flat_map(|(a, b)| [*a, *b]));
            for rule in rules {
                assert!(!rule.trim_start().contains('\n'), "{}: {rule:?}", r.name);
            }
            // A panic's row says which.
            assert!(!matches!(r.end, End::Panic) || !r.require.is_empty());
        }
    }

    /// A key in a log is found, however its
    /// octets are printed. A part too short to be one is no find.
    #[test]
    fn a_key_in_a_log_is_found() {
        let key = test_value("store", 0);
        let hex = |o: &[u8]| -> String { o.iter().map(|o| format!("{o:02x}")).collect() };
        let clean = format!("storage: mounted\nx {}\n", hex(&key[3..10]));
        assert_eq!(shows(&clean, &key), None);
        let mut word: [u8; 8] = key[16..24].try_into().unwrap();
        word.reverse();
        for bad in [
            format!("x0 {:#x}", u64::from_be_bytes(word)),
            format!("page: {}", hex(&key[5..13]).to_uppercase()),
            format!("boot: arguments: root.disk={} a=b", hex(&key)),
            format!("key: {:?}", &key[7..15]),
        ] {
            let seen = format!("{clean}{bad}\nmore\n");
            assert_eq!(shows(&seen, &key), Some(bad.as_str()));
        }
    }

    /// What a person is told to press is what the keys do.
    #[test]
    fn a_person_at_dm_is_told_the_right_keys() {
        use aspis_dm::keys::TABLE;
        let says = dm_says();
        for row in TABLE.iter().filter(|r| !r.alone.is_empty()) {
            let plain = row.alone;
            let words = says.lines().find(|l| {
                let mut words = l.split_whitespace().skip(1);
                words.next() == Some(row.name) && l.contains(&format!("({plain})"))
            });
            assert!(words.is_some(), "{} is {plain}", row.name);
            let shifted = row.shifted;
            if !shifted.is_empty() && !shifted.contains(' ') {
                let key = format!("Shift-{} ", row.name);
                let rest = says.split_once(&key).expect(&key).1;
                let rest = rest.lines().next().unwrap();
                assert!(rest.contains(shifted), "{key} is {shifted}, not {rest}");
            }
        }
    }

    /// What a boot says of the page with the genesis slot's key is judged in
    /// every row, by its image and by whether the boot ends in order.
    #[test]
    fn the_page_with_the_slots_key_is_judged_by_the_image() {
        let with: std::collections::BTreeSet<_> = RUNS
            .iter()
            .map(|r| r.images)
            .filter(|i| i.has_slot_key())
            .collect();
        let with: Vec<_> = with.into_iter().collect();
        assert_eq!(
            with,
            [
                Images::Keys,
                Images::KeysPurposes,
                Images::KeysWait,
                Images::KeysRoot,
                Images::Full,
                Images::Authz,
                Images::AuthzMemory,
                Images::Chain,
                Images::FullScreen,
                Images::Founding,
                Images::FoundedAsked,
                Images::Login,
                Images::LoginWindow
            ]
        );
        // The key service's own rows end in order, so the page is cleared. Some
        // of those with the authorization service end with a hard stop.
        for r in RUNS.iter().filter(|r| r.images.has_slot_key()) {
            let off = matches!(r.end, End::Off(_));
            let hard = matches!(
                r.images,
                Images::Authz | Images::AuthzMemory | Images::Chain | Images::Login
            );
            // Each boot of these says itself how it ends.
            let founds = matches!(r.store, Some(Store::Founds(_)));
            assert!(off || hard || founds, "{}", r.name);
        }
        let cleared = "shutdown: keys's memory is cleared, after 9 ms";
        let good = [
            SLOT_KEY_FROM_STUB,
            "started keys run 1",
            OWN_SLOT_KEY,
            "started keys run 2",
            OWN_SLOT_KEY,
            cleared,
            SLOT_KEY_CLEARED,
        ];
        assert_eq!(slot_key(Images::Keys, true, &good.join("\n")), None);
        // Without the kernel's line, either run's own, or the root server's.
        for without in [0, 2, 4, 5, 6] {
            let mut less = good.to_vec();
            less.remove(without);
            assert!(slot_key(Images::Keys, true, &less.join("\n")).is_some());
        }
        // The root server says it of the first run, and of a later one.
        let later = format!("{NO_SLOT_KEY} in run 2");
        for more in [NO_SLOT_KEY, later.as_str(), SLOT_KEY_CLEARED, OWN_SLOT_KEY] {
            let more = [&good[..], &[more]].concat();
            assert!(slot_key(Images::Keys, true, &more.join("\n")).is_some());
        }
        let early = [&good[..5], &[SLOT_KEY_CLEARED, cleared]].concat();
        assert!(slot_key(Images::Keys, true, &early.join("\n")).is_some());
        // After a hard stop nothing is cleared.
        let hard = |lines: &[&str]| slot_key(Images::Authz, false, &lines.join("\n"));
        assert_eq!(hard(&good[..5]), None);
        assert!(hard(&good).is_some());
        assert!(hard(&good[1..5]).is_some());
        // The storage server's page alone.
        for images in [Images::StoreStart, Images::Power] {
            let only = [KEY_FROM_STUB, KEY_CLEARED];
            assert_eq!(slot_key(images, true, &only.join("\n")), None);
            for more in [SLOT_KEY_FROM_STUB, SLOT_KEY_CLEARED] {
                assert!(slot_key(images, true, more).is_some());
            }
        }
    }

    /// What a search of a machine's memory may find, and must.
    #[test]
    fn what_is_found_in_a_memory_is_judged() {
        let (key, slot, object) = (Searched::KEY, Searched::SLOT_KEY, Searched::OBJECT);
        let row = slot::WRAPPING_KEY;
        let wrong = |found: &[(&str, u64)], up, has| {
            let mapped = [(0x5000, 1), (0x7000, 0), (0x9000, 1), (0xc000, 1)];
            wrong_in_memory(found, &mapped, up, has).len()
        };
        // With the storage server alone.
        let store = [(key, 0x5010), (key, 0x5020), (object, 0x9000)];
        assert_eq!(wrong(&store, true, false), 0);
        assert_eq!(wrong(&store[..2], true, false), 1);
        assert_eq!(wrong(&store[2..], true, false), 1);
        assert_eq!(wrong(&store[2..], false, false), 0);
        assert_eq!(wrong(&store[1..], false, false), 1);
        // A slot's key that no program is there for.
        let page = [(slot, 0x7010), (slot, 0x7020)];
        assert_eq!(wrong(&[&store[..], &page].concat(), true, false), 2);

        // With the key service: the page, its own copy, and a row's key.
        let own = [(slot, 0x9ca0), (slot, 0x9cb0)];
        let good = [&store[..2], &page, &own, &[(row, 0x9e00)]].concat();
        assert_eq!(wrong(&good, true, true), 0);
        assert_eq!(wrong(&good, false, true), 7);
        assert_eq!(wrong(&[], false, true), 0);
        assert_eq!(wrong(&store[2..], false, true), 0);
        // Without any one of these, or with half of another copy or all of it.
        for n in 0..good.len() {
            let mut less = good.clone();
            less.remove(n);
            assert_eq!(wrong(&less, true, true) == 0, n < 2, "without {n}");
        }
        assert!(wrong(&good[2..], true, true) > 0);
        let another = [(slot, 0x9cd0), (slot, 0x9ce0)];
        for more in [&another[..], &another[..1], &another[1..]] {
            let more = [&good[..6], more, &good[6..]].concat();
            assert!(wrong(&more, true, true) > 0, "{more:x?}");
        }
        // The page is still mapped, or its place isn't the page's.
        for elsewhere in [0xc010, 0x7110] {
            let page = [(slot, elsewhere), (slot, elsewhere + 0x10)];
            let found = [&store[..2], &page, &own, &[(row, 0x9e00)]].concat();
            assert_eq!(wrong(&found, true, true), 1, "{elsewhere:#x}");
        }
        // A search for mapped pages that finds none.
        let none = [(0x5000, 0), (0x7000, 0), (0x9000, 0)];
        assert_eq!(wrong_in_memory(&good, &none, true, true).len(), 1);

        // What the stub derived on the way, and a phrase.
        for what in ["the unlock key", "a passphrase, in octets"] {
            for (up, has) in [(true, true), (true, false), (false, true), (false, false)] {
                let found = match (up, has) {
                    (true, true) => &good[..],
                    (true, false) => &store,
                    _ => &[],
                };
                let found = [found, &[(what, 0x100)]].concat();
                assert_eq!(wrong(&found, up, has), 1);
            }
        }
    }

    /// The root server's last line before a reset is the one looked for.
    #[test]
    fn the_line_before_a_reset_is_the_root_servers() {
        let text = include_str!("../../crates/boot/src/shutdown.rs");
        assert!(text.contains(&format!("\"{PASSPHRASE_NEXT}\"")));
    }

    /// The storage server of an image with the entropy service draws from that,
    /// and no boot gives it anything else. Of the others no two boots of a disk
    /// have the same random numbers, and no two disks. So no two disks have one
    /// key, which is one of these numbers.
    #[test]
    fn every_boot_of_a_disk_has_its_own_numbers() {
        let disk = Path::new("d");
        let mut seen = Vec::new();
        let mut longest = 0;
        let rows = || RUNS.iter().filter(|r| r.store.is_some());
        let (mut draw, mut given) = (0, 0);
        for r in rows() {
            match r.images.draws() {
                true => draw += 1,
                false => given += 1,
            }
            for n in 1..=6 {
                let random = random(r, n);
                assert_eq!(random.is_none(), r.images.draws(), "{}", r.name);
                let o = on_disk(options(r), disk, random);
                assert_eq!(o.disk.as_deref(), Some(disk));
                if random.is_none() {
                    assert!(!o.args.contains("root.storage."), "{}", r.name);
                    continue;
                }
                let name = "root.storage.test-random=";
                let value = o.args.split(' ').find_map(|a| a.strip_prefix(name));
                let value = value.expect("the value").to_string();
                assert_eq!(value.len(), 64, "{value}");
                assert!(value.bytes().all(|o| o.is_ascii_hexdigit()), "{value}");
                assert_eq!(o.args.matches("root.storage.").count(), 1);
                seen.push(value);
            }
            if let Some(
                Store::Searched(next)
                | Store::LosesPower(Some(next))
                | Store::NamesPower { next, .. },
            ) = r.store
            {
                assert_eq!(next.images, r.images);
                assert!(next.store.is_none());
            }
            if let Some(Store::Slots(others)) = r.store {
                assert!(!others.is_empty());
                for (_, next) in others {
                    assert_eq!((next.name, next.images), (r.name, r.images));
                    assert!(next.store.is_none());
                }
            }
            // A run that names itself would go on for ever.
            let rest: Vec<&Run> = later(r).take(9).collect();
            for next in &rest {
                assert_eq!(next.images, r.images);
                // Rows on other machines share the second boot of the stored
                // names, of the key service's disk and of a realm's.
                // `Disk::on` gives it the row's name.
                let shared = matches!(
                    r.images,
                    Images::Keys | Images::KeysPurposes | Images::Authz | Images::AuthzMemory
                );
                if !matches!(r.store, Some(Store::Names(_))) && !shared {
                    assert_eq!(next.name, r.name);
                }
                assert!(matches!(next.store, None | Some(Store::Again(_))));
            }
            longest = longest.max(1 + rest.len());
        }
        // The eleven that boot production's own table draw too, and the four in
        // which the name service checks people.
        assert_eq!((draw, given, longest), (120, 10, 3));
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), 6 * given, "two of one value");
    }

    /// Which images have which numbers. An image that has the storage server
    /// and isn't one of these has no row with a disk.
    #[test]
    fn the_rows_without_the_entropy_service_have_a_tests_numbers() {
        for r in RUNS.iter().filter(|r| r.store.is_some()) {
            let given = matches!(
                r.images,
                Images::Store
                    | Images::StorePower
                    | Images::StoreMemory
                    | Images::StorePressure
                    | Images::TimeKept
            );
            assert_eq!(r.images.draws(), !given, "{}", r.name);
        }
        // Those without the server have no disk for it.
        for r in RUNS.iter().filter(|r| !r.images.draws()) {
            let server = programs::STORAGE_SERVER.package;
            let has = r.images.programs().iter().any(|p| p.package == server);
            assert_eq!(has, r.store.is_some(), "{}", r.name);
        }
    }

    #[test]
    fn a_floor_never_goes_down_between_boots() {
        let is = |first, later| no_lower("floor is ", first, later);
        assert_eq!(is("a: floor is 20 now", "b: floor is 20 now"), Ok(()));
        assert_eq!(is("floor is 20", "x\r\nfloor is 21\r\n"), Ok(()));
        for (first, later) in [
            ("floor is 20", "floor is 19"),
            ("floor is 20", "nothing"),
            ("nothing", "floor is 20"),
            ("floor is 20", "floor is 20, floor is 21"),
            ("floor is 20", "floor is x"),
        ] {
            assert!(is(first, later).is_err(), "{later}");
        }
    }

    /// Every row whose image has a storage server types a passphrase, or
    /// stands for a disk that nobody is asked for, or for a person. None has a phrase in its
    /// arguments, or in what it waits for or sends.
    #[test]
    fn every_disk_is_asked_for_or_says_why_not() {
        for r in RUNS {
            let silent = r.reject.contains(&ASKS);
            let is_cut = matches!(r.store, Some(Store::Cut));
            // The scripted person of a founding types it themself.
            let is_founding = matches!(r.store, Some(Store::Founds(_)));
            let asks = r.store.is_some() && !silent && !is_founding;
            assert_eq!(!r.types.is_empty(), asks || is_cut, "{}", r.name);
            let said = format!("{r:?} {:?}", options(r));
            assert_eq!(phrase::shown(&said, &phrase::phrases(FIXED)), None);
        }
    }

    /// A format writes the places of [`CUTS`] in that order, and each only once
    /// a flush covers the one before. So a cut finds the machine where the row
    /// says.
    #[test]
    fn a_format_comes_past_the_cuts_in_order() {
        /// What each flush covers, by block.
        struct Records(Vec<Vec<u64>>);
        impl aspis_store::BlockDevice for Records {
            fn blocks(&self) -> u64 {
                16384
            }
            fn read(&mut self, _: u64, into: &mut Block) -> Result<(), IoError> {
                into.0.fill(0);
                Ok(())
            }
            fn write(&mut self, block: u64, _: &Block) -> Result<(), IoError> {
                self.0.last_mut().unwrap().push(block);
                Ok(())
            }
            fn flush(&mut self) -> Result<(), IoError> {
                self.0.push(Vec::new());
                Ok(())
            }
        }
        struct Prefix;
        impl Source for Prefix {
            fn ask(&mut self, sealed: Option<u32>) -> Answer {
                match sealed {
                    None => Answer::New([7; PREFIX_LEN]),
                    Some(_) => Answer::Keep,
                }
            }
        }
        let mut disk = Records(vec![Vec::new()]);
        let mut work = Box::new(Work::NEW);
        let mut numbers = Numbers::new(Prefix).unwrap();
        let uuid = Uuid::from_octets(AUTHORITY);
        let (key, lock) = ([1; KEY_LEN], [2; LOCK_LEN]);
        mount::format(&mut disk, &mut work, uuid, &key, &lock, &mut numbers).unwrap();
        let first = disk.0.iter().filter_map(|of| of.first().copied());
        assert!(first.eq(CUTS.map(|(block, _)| block)), "{:?}", disk.0);
    }

    /// The run with time servers wants the liar and the silent one named, and
    /// nobody else, and the date within seconds of the servers'.
    #[test]
    fn a_nodes_first_date() {
        const GOOD: &str = "nts-peer: b.example.test lies by an hour\n\
            nts-peer: d.example.test is silent\n\
            nts-peer: a.example.test is right and slow\n\
            nts-peer: its time is 5000\r\n\
            user:8b: network-time: no time from d.example.test (a boot test): it doesn't answer\n\
            nts-peer: its time is 9000\n\
            user:8b: network-time: b.example.test (a boot test) gave a time that the others don't agree with\n\
            user:8b: network-time: the servers agree, and the clock is set (number 1): x\n\
            user:8c: t-date: it is 9001 now\n\
            nts-peer: its time is 9900\n";
        assert_eq!(first_date(GOOD), Ok(()));
        for (from, to) in [
            // By an hour, and by less.
            ("it is 9001", "it is 12601"),
            ("it is 9001", "it is 8997"),
            ("it is 9001", "it is 9006"),
            ("it is 9001 now", ""),
            // Another liar, none, and one too many.
            ("b.example.test (a", "a.example.test (a"),
            ("gave a time", "gave no time"),
            ("clock is set (number 1): x", "clock is set (number 2): x"),
            ("from d.", "from a."),
            (
                "nts-peer: its time is 9000",
                "user:8b: network-time: no time from a.example.test (a boot test): why",
            ),
            ("nts-peer: its time is", "nobody's time is"),
        ] {
            assert!(GOOD.contains(from), "{from}");
            assert!(first_date(&GOOD.replace(from, to)).is_err(), "{from}: {to}");
        }
    }

    /// Each server that is refused is named with its own reason, and nobody
    /// else is.
    #[test]
    fn why_servers_were_refused() {
        const GOOD: &str = "nts-peer: a.example.test lies by an hour\n\
            nts-peer: b.example.test is right\n\
            nts-peer: c.example.test is late\n\
            nts-peer: d.example.test has another's certificate\n\
            nts-peer: e.example.test is under another root\n\
            no time from c.example.test (a boot test): the way there and back took too long\n\
            no time from d.example.test (a boot test): its certificates aren't good: the certificate isn't for this name\n\
            no time from e.example.test (a boot test): its certificates aren't good: the chain doesn't reach the server's root\n\
            nts-peer: a.example.test lies by an hour\n\
            nts-peer: b.example.test lies by an hour\n\
            nts-peer: its time is 9000\n\
            t-date: it is 9001 now\n";
        let good = GOOD.replace("no time from", "network-time: no time from");
        assert_eq!(refused(&good), Ok(()));
        for (from, to) in [
            ("no time from c.", "no time from b."),
            ("isn't for this name", "is too long"),
            (
                "the chain doesn't",
                "the certificate isn't for this name, it doesn't",
            ),
            (
                "nts-peer: b.example.test is right",
                "network-time: no time from a.example.test (a boot test): it doesn't answer",
            ),
            ("it is 9001", "it is 12601"),
        ] {
            assert!(good.contains(from), "{from}");
            assert!(refused(&good.replace(from, to)).is_err(), "{from}: {to}");
        }
    }

    /// Every round that ends leaves the same number of slots, and every date is
    /// right.
    #[test]
    fn what_the_restarts_leave() {
        let round = |free: u32, kept: u32| {
            format!(
                "network-time: a round took 9 ms, and its turns 5 ms of them; {free} slots are free, and {kept} are kept\r\n"
            )
        };
        let agreed = |free: u32, kept: u32| format!("{AGREED}1): x\r\n{}", round(free, kept));
        let dated = |servers: u32, is: u32| {
            format!("nts-peer: its time is {servers}\r\nt-date: it is {is} now\r\n")
        };
        let run = |ends: [(u32, u32); 3], second: u32| {
            let [a, b, c] = ends.map(|(free, kept)| agreed(free, kept));
            let (first, second) = (dated(5_000, 5_001), dated(5_050, second));
            [a, first, round(96, 0), b, second, c].concat()
        };
        let all = [(90, 0); 3];
        assert_eq!(restarted(&run(all, 5_050)), Ok(()));
        assert_eq!(restarted(&run([(90, 0), (89, 1), (90, 0)], 5_050)), Ok(()));
        assert!(restarted(&run(all, 5_056)).is_err());
        assert!(restarted(&run([(90, 0), (90, 0), (89, 0)], 5_050)).is_err());
        assert!(restarted(&run([(91, 0), (90, 0), (90, 0)], 5_050)).is_err());
        let two = [agreed(90, 0), dated(5_000, 5_000), agreed(90, 0)].concat();
        assert!(restarted(&two).is_err());
    }

    /// The authority that is looked for on a disk and in memory is the one
    /// that the tests' objects have.
    #[test]
    fn the_authority_is_the_tests() {
        let text = include_str!("../../crates/storage/src/test_start.rs");
        assert!(text.contains(r#"Uuid::from_octets(*b"aspis-\x80t\x80est-aut")"#));
        assert_eq!(AUTHORITY, *b"aspis-\x80t\x80est-aut");
        // And the node's, in the rows of the name service.
        let digits: String = AUTHORITY.iter().map(|o| format!("{o:02x}")).collect();
        assert_eq!(TEST_NODE, format!("root.names.test-node={digits}"));
        for r in [NAMES_POWER, NAMES_POWERED, NAMES_WAIT] {
            assert_eq!(r.args.split(' ').next(), Some(TEST_NODE), "{}", r.name);
        }
    }

    /// A boot with stored directories in which nobody restarts anything has no
    /// second run of any entry: one that failed would hide behind it.
    #[test]
    fn a_second_run_is_no_accident() {
        let mut boots = 0;
        for r in RUNS {
            let next = match r.store {
                Some(Store::Names(next) | Store::NamesPower { next, .. }) => next,
                Some(Store::Again(next)) if r.images == Images::NamesLate => next,
                _ if r.images == Images::NamesFull => r,
                _ => continue,
            };
            for r in [r, next] {
                let restarts = r
                    .script
                    .iter()
                    .any(|(_, send)| send.starts_with("restart "));
                assert_ne!(r.times.contains(&(TWICE, 0)), restarts, "{}", r.name);
                boots += 1;
            }
        }
        assert_eq!(boots, 2 * 8);
    }

    #[test]
    fn a_date_is_the_clocks_at_a_moment_of_the_run() {
        let took = Duration::from_millis(9_900);
        let is = |seen: &str| dated(seen, "it is ", 1_000, took);
        let good = "user:a: it is 1000 now\r\nuser:b: it is 1014 now\r\n";
        assert_eq!(is(good), Ok(()));
        // The kernel's own lines have no date, whatever words they use.
        let legend = "kernel: it is commercial computer software\r\n";
        assert_eq!(is(&[legend, good].concat()), Ok(()));
        for bad in [
            "user:a: it is 999 now",
            "user:a: it is 1010, it is 1015 now",
            "user:a: it is so",
            "user:a: no word of it",
            "kernel: it is 1000 now",
        ] {
            assert!(is(bad).is_err(), "{bad}");
        }
        // Only a row whose clock is set can say what the date must be.
        let mut boots = RUNS.iter().flat_map(|r| [r].into_iter().chain(later(r)));
        assert!(boots.all(|r| r.dates.is_none() || r.rtc.is_some()));
        assert_eq!(options(&CLOCK).rtc, Some(30 * DAY));
    }

    /// The servers of a second boot are past any floor that the first one can
    /// have stored, however slow it was.
    #[test]
    fn the_time_servers_dont_go_back() {
        let ahead = |r: &Run| r.servers.map(|s| s.ahead);
        let mut seen = 0;
        for r in RUNS {
            let boots: Vec<_> = [r].into_iter().chain(later(r)).collect();
            for two in boots.windows(2) {
                if let (Some(one), Some(next)) = (ahead(two[0]), ahead(two[1])) {
                    let limit = i64::try_from(two[0].limit_s).unwrap();
                    assert!(next >= one + limit, "{}", r.name);
                    seen += 1;
                }
            }
        }
        assert_eq!(seen, 3);
    }

    /// No row whose image asks public time servers has a way out, and only the
    /// rows whose clients talk to QEMU's user network have that one.
    #[test]
    fn no_row_leads_to_the_internet() {
        let boots = RUNS.iter().flat_map(|r| [r].into_iter().chain(later(r)));
        for r in boots.filter(|r| r.network == qemu::Network::User) {
            let asks = |p: &programs::Program| p.entry == crate::way_out::ASKS;
            assert!(!r.images.programs().iter().any(asks), "{}", r.name);
            assert!(
                matches!(
                    r.images,
                    Images::Devices | Images::Faults | Images::Servers | Images::Net | Images::Rpc
                ),
                "{}",
                r.name
            );
        }
        // By whatever else a row gives QEMU, neither.
        for r in RUNS {
            assert!(r.qemu.iter().all(|a| !a.contains("net")), "{}", r.name);
        }
    }

    /// Only a touch of what is gone counts as an end with the driver.
    #[test]
    fn a_server_that_ends_with_its_driver() {
        let stop = "user:1: ended virtio-net run 1: stopped\r\n";
        let fault = "user:1: ended ip-server run 1: fault 2 at 0x5000, syndrome 0x92000006\r\n";
        assert_eq!(ends_with_its_driver(stop), Ok(0));
        assert_eq!(ends_with_its_driver(&[stop, fault].concat()), Ok(1));
        for other in [
            "ended ip-server run 1: fault 10 at 0x45e1d4, syndrome 0xf2000e00",
            "ended ip-server run 1: exit status 0",
            "ip-server panicked: here",
            "ended virtio-net run 1: fault 2 at 0x0, syndrome 0x82000006",
            "ended pcie run 1: fault 2 at 0x0, syndrome 0x82000006",
        ] {
            let seen = [stop, other, "\r\n"].concat();
            assert!(ends_with_its_driver(&seen).is_err(), "{other}");
        }
    }

    /// A row with scenes asks for those that its check is for, waits for the end
    /// of each, and fails if one fails.
    #[test]
    fn the_rows_with_scenes() {
        let mut checked = [0; link_peer::CHECKED.len()];
        for r in RUNS {
            let sent = r.script.iter().map(|(_, send)| *send);
            let names: Vec<_> = sent.filter_map(|s| s.strip_prefix(lines::PEER)).collect();
            if names.is_empty() {
                continue;
            }
            assert!(r.reject.contains(&"link-peer: failed"), "{}", r.name);
            // The scenes of a run with time servers only begin something, and
            // the script waits for what comes of it.
            if r.servers.is_some() {
                let ours = |n: &&str| *n == "alone" || link_peer::SERVERS.contains(n);
                assert!(names.iter().all(ours), "{}", r.name);
                continue;
            }
            let check = r.peer.unwrap() as usize;
            let mut all = link_peer::CHECKED.iter();
            let at = all.position(|(c, _)| *c as usize == check).unwrap();
            checked[at] += 1;
            assert_eq!(names, link_peer::CHECKED[at].1, "{}", r.name);
            let mut waits = r.script.iter().map(|(when, _)| *when);
            let End::Line(end) = r.end else {
                panic!("{}", r.name)
            };
            for name in names {
                let done = format!("link-peer: {name} done");
                assert!(
                    waits.any(|w| w == done) || end == done,
                    "{}: {name}",
                    r.name
                );
            }
        }
        assert!(checked.iter().all(|n| *n > 0), "{checked:?}");
    }

    #[test]
    fn a_run_may_have_a_shorter_limit_at_home() {
        let both = |r| (limit(r, true), limit(r, false));
        assert_eq!(both(&PDP_ENDS), (180, 60));
        assert_eq!(both(&PDP_SERVES), (240, 60));
        for r in RUNS.iter().filter(|r| {
            !["pdp-", "enforce", "node"]
                .iter()
                .any(|n| r.name.starts_with(n))
        }) {
            assert_eq!(limit(r, false), limit(r, true), "{}", r.name);
        }
    }

    #[test]
    fn a_random_word_comes_once() {
        let mut known = Vec::new();
        let mut run = |name, seen| {
            let words = words_after(seen, "key ").into_iter().map(String::from);
            let words: Vec<String> = words.collect();
            side_by_side::differ(&mut known, name, &words, "key ")
        };
        assert_eq!(run("a", "x: key 12 of it\r\nx: key 34 of it"), Ok(()));
        let e = Err("key what it was in b".into());
        assert_eq!(run("b", "x: key 56 of it\r\nx: key 56 of it"), e);
        let e = Err("key what it was in a".into());
        assert_eq!(run("c", "x: key 34"), e);
        assert_eq!(run("d", "x: nothing"), Err("no word after key ".into()));
    }

    /// Each entry is started again once, in the order that the seed gives,
    /// and every row has an order of its own.
    #[test]
    fn a_seed_gives_an_order() {
        let mut orders = Vec::new();
        for r in RUNS.iter().filter_map(|r| r.restarts) {
            let order = r.order();
            assert_eq!(order, r.order());
            assert!(order.last().is_some_and(|(_, ready)| *ready));
            let mut names: Vec<&str> = order.iter().map(|(e, _)| *e).collect();
            let steps = r.script();
            let at = |e: &str| {
                let sent = format!("restart {e}");
                let mut found = (0..steps.len()).filter(|&n| steps[n].1 == sent);
                let n = found.next().expect("a restart of each");
                assert_eq!(found.next(), None);
                n
            };
            for (n, e) in names.iter().enumerate() {
                let next = &steps[at(e) + 1].0;
                assert!(next.ends_with(&format!(" {e} run ")), "{next}");
                // A driver that ended with `pcie` is started again by itself
                // first (seed 4 asked before that).
                let waits = steps[at(e)].0 == format!("ever:ready {e} run 2");
                let after = names[..n].contains(&"pcie") && r.under_pcie.contains(e);
                assert_eq!(waits, after, "{e}");
            }
            names.sort_unstable();
            let mut all = r.entries.to_vec();
            all.sort_unstable();
            assert_eq!(names, all);
            orders.push(order);
        }
        assert_eq!(orders.len(), 6);
        assert!((1..6).all(|n| !orders[..n].contains(&orders[n])));
    }

    /// What `jobs` says of an entry must be the same each time, and it isn't
    /// before the entry has a run. So a script asks only once each one has.
    #[test]
    fn jobs_are_asked_for_once_all_have_a_run() {
        for r in [&DEVICES, &DEVICES_PCI, &FAULTS] {
            let first = r.script.iter().position(|(_, send)| *send == "jobs");
            let before = &r.script[..first.expect("it asks")];
            for of in &r.steady[1..] {
                let name = of.strip_prefix("jobs of ").and_then(|n| n.split_once(':'));
                let wait = format!("ever:started {} run 1 ", name.expect("a name").0);
                assert!(before.contains(&(wait.as_str(), "")), "{}: {wait}", r.name);
            }
        }
    }

    /// The load on the entropy service is judged by both of its limits. A count
    /// of rescues that misses any that must be there is found, and one that has
    /// too many.
    #[test]
    fn the_load_on_the_entropy_service_adds_up() {
        let log = |alone: u64, cut: u64, rescues: u64| {
            let mut s = format!(
                "user:8f: load-1: alone, the longest of 32 requests took {alone} us, and half of them 9 us\r\n"
            );
            let said = |i: usize, name: &str, n: usize| {
                let tags: Vec<String> = (0..n).map(|n| format!("{i}a{n:010}")).collect();
                let lines = tags.chunks(35).map(<[String]>::concat);
                let lines = lines.map(|l| format!("user:8{i}: {name}: answers {l}\r\n"));
                lines.collect::<String>()
            };
            for (i, name) in PATIENT.iter().enumerate() {
                s += &said(i, name, 200 - i);
                s += &format!(
                    "user:8{i}: {name}: 200 requests, {i} without an answer, the longest \
                     30{i} us, from 10{i} to 20{i} on the clock\r\n"
                );
            }
            s += &said(8, "hasty", 9);
            s + &format!(
                "user:88: hasty: 200 requests, {cut} cut in the service, 90 before it, 9 \
                 answered, from 1 to 2 on the clock\r\nuser:84: entropy: ended with {rescues} rescues\r\n"
            )
        };
        // Twice 1,400 requests of a tenth of the budget, 20, and the 10.
        assert_eq!(load(&log(500, 10, 10)), Ok(()));
        assert_eq!(load(&log(500, 10, 310)), Ok(()));
        for (cut, rescues) in [(10, 9), (10, 0), (10, 311), (0, 5)] {
            assert!(load(&log(500, cut, rescues)).is_err(), "{cut} {rescues}");
        }
        // A request alone that the host held up allows no more than one cut in
        // each of the others, twice.
        assert_eq!(load(&log(106_390, 10, 2_830)), Ok(()));
        assert!(load(&log(106_390, 10, 2_831)).is_err());
        let good = log(500, 10, 10);
        for (from, to) in [
            // One answer of two clients, of the hasty one and another, and of
            // one client twice.
            ("6a0000000007", "5a0000000190"),
            ("8a0000000003", "0a0000000003"),
            ("3a0000000036", "3a0000000035"),
            // One that nobody knows of.
            ("8a0000000008", ""),
            // One begins when another is done.
            ("from 106 to 206", "from 200 to 206"),
            ("load-3: 200 requests", "load-3: 199 requests"),
            ("ended with 10 rescues", "ended"),
            ("hasty", "slow"),
        ] {
            assert!(good.contains(from), "{from}");
            assert!(load(&good.replace(from, to)).is_err(), "{from}");
        }
    }

    /// The line that ends the first boot is of the last large commit, and the
    /// arguments of the others say how many more they make.
    #[test]
    fn a_loss_of_power_comes_after_the_large_commits() {
        let End::Line(last) = STORE_POWER.end else {
            panic!("it ends with a line");
        };
        let (from, to) = power::SET.large;
        assert_eq!(last, format!("power: commit {to}"));
        assert_eq!(STORE_CAME_BACK.args, format!("root.power.commits={MORE}"));
        assert!(to - from >= 3 && to - from < MORE);
        let seen = format!("a\n{last}\r\npower: commits {to}5\r\n");
        assert_eq!(last_number(&seen, "power: commit "), Some(to));
        assert_eq!(last_number("power: commit \n", "power: commit "), None);
        assert_eq!(last_number("", "power: commit "), None);
    }

    /// What the root server couldn't say may have been that it failed.
    #[test]
    fn a_dropped_line_fails_every_run() {
        let seen = "user:1: (2 lines dropped) started store run 1 spawn 1";
        for r in RUNS {
            let hit = lines::any_of(seen, &options(r).reject).map(String::from);
            assert_eq!(hit.as_deref(), Some(" lines dropped) "), "{}", r.name);
        }
        assert_eq!(
            lines::any_of("started store run 1", &options(&MAIN).reject),
            None
        );
    }

    #[test]
    fn the_words_after_a_text() {
        let seen = "user:4: draws: its first draw is 0f1e\r\nuser:4: ready draws run 1\r\n";
        let words = |before| words_after(seen, before);
        assert_eq!(words("draws: its first draw is "), ["0f1e"]);
        assert_eq!(words("draws-too: its first draw is "), [""; 0]);
        assert_eq!(words("run 1"), [""; 0]);
        assert_eq!(words("user:4: "), ["draws:", "ready"]);
    }

    #[test]
    fn a_run_is_judged_by_its_lines_and_its_status() {
        let line = Run {
            require: &["a warning"],
            ..EMPTY
        };
        let booted = "a warning\nboot complete: 0 entries\n";
        assert_eq!(judge(&line, 0, booted), Ok(()));
        assert!(judge(&line, 0, "boot complete: 0 entries").is_err());
        assert!(judge(&line, 101, booted).is_err());
        assert!(judge(&line, 124, booted).is_err());

        let panic = Run {
            require: &["the reason"],
            end: End::Panic,
            ..EMPTY
        };
        let seen = "panic: the reason\nKERNEL PANIC: a fault\n";
        assert_eq!(judge(&panic, 101, seen), Ok(()));
        assert!(judge(&panic, 0, seen).is_err());
        assert!(judge(&panic, 101, "KERNEL PANIC: another").is_err());
        assert!(judge(&panic, 101, "the reason").is_err());

        let ordered = Run {
            order: &[("first", "second")],
            ..EMPTY
        };
        assert_eq!(judge(&ordered, 0, "first\nsecond\n"), Ok(()));
        assert!(judge(&ordered, 0, "second\nfirst\n").is_err());
        assert!(judge(&ordered, 0, "first\n").is_err());
    }

    /// The first flood row fails if the driver is given up during a flood, and
    /// not if it was slow at the start.
    #[test]
    fn a_text_may_come_only_before_another() {
        let run = |never_after| Run {
            never_after,
            ..EMPTY
        };
        let (early, late) = ("lost\ngroup\nbooted\n", "group\nlost\nbooted\n");
        let one = run(Some(("group", "lost")));
        assert_eq!(judge(&one, 0, early), Ok(()));
        assert!(judge(&one, 0, late).unwrap_err().contains("after"));
        assert_eq!(judge(&run(None), 0, late), Ok(()));
    }

    /// A driver that crashes under load, and that the script then starts
    /// again, fails a fault run, though everything is well at the end.
    #[test]
    fn a_driver_that_crashes_by_itself_fails_the_run() {
        let r = Run {
            restarts: FAULTS.restarts,
            ..EMPTY
        };
        let end = "boot complete: 0 entries\n";
        let crash = "user:1: virtio-blk panicked: crates/driver/src/blk.rs:300: a bug\r\n\
                     user:1: ended virtio-blk run 1: exit status 101\r\n";
        let goes = "user:2: asking for restart pcie\r\nuser:1: ended pcie run 1: stopped\r\n";
        let back = "user:1: ready pcie run 2\r\nuser:1: ended virtio-blk run 2: stopped\r\n";
        assert_eq!(judge(&r, 0, &[goes, crash, back, end].concat()), Ok(()));
        for seen in [
            [crash, goes, back, end].concat(),
            [goes, back, crash, end].concat(),
        ] {
            let why = judge(&r, 0, &seen).unwrap_err();
            assert!(why.contains("virtio-blk panicked"), "{why}");
        }
        // A start under way when the bus goes, recorded (seed 2).
        let lost = "user:1: not started virtio-rng: it needs pcie, which isn't ready\r\n";
        assert_eq!(judge(&r, 0, &[goes, lost, back, end].concat()), Ok(()));
        for seen in [
            [lost, goes, back, end].concat(),
            [goes, back, lost, end].concat(),
        ] {
            let why = judge(&r, 0, &seen).unwrap_err();
            assert!(why.contains("not started virtio-rng"), "{why}");
        }
        // The rows leave it to this rule for those drivers and `pcie` alone.
        let named = |e: &str| FAULTS.reject.contains(&format!("not started {e}").as_str());
        let drivers = FAULTS.restarts.unwrap();
        for e in drivers.entries {
            let judged = drivers.under_pcie.contains(e) || *e == "pcie";
            assert_ne!(named(e), judged, "{e}");
        }
        // The rows' own texts are what the monitor and the plan say.
        assert!(FAULTS.require.contains(&"ended pcie run 1: "));
        let pcie = FAULTS.restarts.unwrap().script();
        assert!(pcie.iter().any(|(_, send)| send == "restart pcie"));
    }

    /// A start of the PCIe driver under way when the device manager goes
    /// (recorded, seed 48; the lines about what comes back are C73's).
    #[test]
    fn a_pcie_driver_that_loses_a_start_must_come_back_by_itself() {
        let r = Run {
            restarts: FAULTS.restarts,
            ..EMPTY
        };
        let end = "boot complete: 0 entries\n";
        let bus = "user:2: asking for restart pcie\r\nuser:1: ended pcie run 1: stopped\r\n";
        let goes = "user:2: asking for restart device-manager\r\n\
                    user:1: ended device-manager run 1: stopped\r\n";
        let lost = "user:1: not started pcie: it needs device-manager, which isn't ready\r\n";
        let says = "user:1: pcie starts once device-manager is ready\r\n";
        let back = "user:1: ready device-manager run 2\r\n\
                    user:1: the device manager asks for pcie: 2 regions, 0 interrupts\r\n\
                    user:1: started pcie run 3 spawn 20, which logs as user:185\r\n\
                    user:1: ready pcie run 3\r\n";
        for seen in [
            [bus, goes, lost, says, back, end].concat(),
            [bus, lost, says, goes, back, end].concat(),
            [bus, goes, back, end].concat(),
        ] {
            assert_eq!(judge(&r, 0, &seen), Ok(()));
        }
        // It stays away; or it comes back only since somebody asks.
        let asked = "user:2: asking for start pcie\r\n";
        let again = "user:2: asking for restart pcie\r\n";
        for seen in [
            [bus, goes, lost, end].concat(),
            [bus, goes, lost, says, end].concat(),
            [bus, goes, back, lost, says, end].concat(),
            [bus, goes, lost, says, asked, back, end].concat(),
            [bus, goes, lost, says, again, back, end].concat(),
        ] {
            let why = judge(&r, 0, &seen).unwrap_err();
            assert!(why.contains("not started pcie"), "{why}");
        }
        // Any other loss, or an end that nobody asked for.
        for other in [
            "user:1: not started pcie: its spawn failed with error 2\r\n",
            "user:1: ended pcie run 3: exit status 101\r\n",
        ] {
            for seen in [
                [bus, goes, other, back, end].concat(),
                [bus, goes, lost, says, back, other, end].concat(),
            ] {
                let why = judge(&r, 0, &seen).unwrap_err();
                assert!(why.contains("pcie ended by itself"), "{why}");
            }
        }
        // One that isn't well at the end fails the run too.
        assert!(FAULTS.healthy.contains(&"entry pcie: "));
    }

    /// What `kernel-off` and `kernel-returns` showed last, with the lines
    /// before them (recorded; C72).
    const OFF: &str = "debug: 6 breakpoints and 4 watchpoints per thread\n\
         smp: 4 of 4 cores online\n\
         power: off, reason 3186\n";
    const RETURNED: &str = "debug: 6 breakpoints and 4 watchpoints per thread\n\
         smp: 1 of 1 cores online\n\
         power: off, reason 3186\n\
         power: the firmware returned -1, halted\n\
         test exit: 103\n";

    #[test]
    fn a_power_off_is_told_from_a_crash() {
        let row = |name: &str| RUNS.iter().find(|r| r.name == name).unwrap();
        let (off, reset) = (row("kernel-off"), row("kernel-reset"));
        let reset_text = OFF.replace("power: off", "power: reset");
        assert_eq!(judge(off, 0, OFF), Ok(()));
        assert_eq!(judge(reset, 0, &reset_text), Ok(()));
        // Each is only itself.
        assert!(judge(off, 0, &reset_text).is_err());
        assert!(judge(reset, 0, OFF).is_err());

        // A crash: the firmware reset or QEMU ended with 0, but the kernel
        // never said that it would.
        let crash = &OFF[..OFF.rfind("power: ").unwrap()];
        assert!(judge(off, 0, crash).is_err());
        let line = crash.trim_end().rsplit_once('\n').unwrap().0;
        assert!(judge(off, 0, line).is_err());
        assert!(judge(off, 0, "").is_err());
        // A hang, a panic's status, and semihosting's 103.
        for status in [124, 101, 103, 1] {
            assert!(judge(off, status, OFF).is_err(), "{status}");
        }
        // Another reason, one that only starts the same, and a line after.
        assert!(judge(off, 0, &OFF.replace("3186", "2")).is_err());
        assert!(judge(off, 0, &OFF.replace("3186", "31860")).is_err());
        assert!(judge(off, 0, &format!("{OFF}one more\n")).is_err());
        // One of a program beside the guest doesn't count, and doesn't stand
        // for the kernel's.
        let beside = "nts-peer: its time is 1799006489\nlink-peer: there done\n";
        assert_eq!(judge(off, 0, &format!("{OFF}{beside}")), Ok(()));
        assert!(judge(off, 0, &format!("{crash}{beside}")).is_err());
        // A panic before it, and a core that missed the stop.
        assert!(judge(off, 0, &format!("KERNEL PANIC: a fault\n{OFF}")).is_err());
        let missed = "power: only 2 of 3 other cores stopped in 100 ms\n";
        assert!(judge(off, 0, &format!("{missed}{OFF}")).is_err());
    }

    #[test]
    fn a_firmware_that_returns_is_told_from_a_power_off() {
        let r = RUNS.iter().find(|r| r.name == "kernel-returns").unwrap();
        assert_eq!(judge(r, 103, RETURNED), Ok(()));
        assert!(judge(r, 0, RETURNED).is_err());
        assert!(judge(r, 103, OFF).is_err());
        // Halted, without having said why.
        let no_why = "power: the firmware returned -1, halted\ntest exit: 103\n";
        assert!(judge(r, 103, no_why).is_err());
        // Halted, and no word that the test ended.
        assert!(judge(r, 103, &RETURNED.replace("test exit: 103\n", "")).is_err());
        assert!(judge(r, 103, &format!("KERNEL PANIC: a fault\n{RETURNED}")).is_err());
    }

    /// The run without a screen is the one that says so.
    #[test]
    fn one_run_has_no_framebuffer() {
        let without = RUNS.iter().filter(|r| !options(r).framebuffer);
        let names: Vec<&str> = without.map(|r| r.name).collect();
        assert_eq!(names, ["display-none"]);
        assert!(qemu::Options::default().framebuffer);
    }

    /// The two answers about the driver's jobs must be there, and be the same.
    #[test]
    fn the_driver_that_loses_memory_is_seen() {
        let line =
            |free: u32| format!("user:2: jobs of bootfb: 0 free; its run's: {free} free\r\n");
        let look = |lines: &[String]| the_driver_keeps_its_memory(&lines.concat());
        assert_eq!(look(&[line(107), "else\n".into(), line(107)]), Ok(()));
        assert!(look(&[line(107), line(106)]).is_err());
        assert!(look(&[line(107)]).is_err() && look(&[]).is_err());
        for r in RUNS.iter().filter(|r| r.images == Images::Display) {
            assert!(r.look.is_some(), "{}", r.name);
        }
    }

    /// Of the display's rows four are made for each change. A row whose last
    /// client makes the kernel panic says so in its arguments, keeps QEMU for
    /// the picture, and asks for one that fits its end. The one that draws a
    /// document has a picture too, on a screen of the size that it is for.
    #[test]
    fn the_displays_rows() {
        let rows = || RUNS.iter().filter(|r| r.name.starts_with("display-"));
        let change = rows().filter(|r| r.when == When::Change);
        let names: Vec<&str> = change.map(|r| r.name).collect();
        assert_eq!(
            names,
            [
                "display-none",
                "display-panic",
                "display-hold",
                "display-tree"
            ]
        );
        assert_eq!(rows().count(), 10);
        for r in rows() {
            let o = options(r);
            assert!(r.reject.contains(&" panicked: "), "{}", r.name);
            let with = r.args.split("root.end.with=").nth(1);
            let line = match with {
                Some("panic") => "panic: on the screen",
                Some("retire") => "panic: the screen is retired",
                Some(w) => panic!("{}: {w}", r.name),
                None => {
                    let draws = r.images == Images::DisplayTree;
                    assert_eq!(o.picture.is_some(), draws, "{}", r.name);
                    let large = draws || r.images == Images::DisplaySpeed;
                    let size = large.then(|| "1024x768".to_string());
                    assert_eq!(o.resolution, size, "{}", r.name);
                    assert!(!o.stays, "{}", r.name);
                    continue;
                }
            };
            assert!(r.require.contains(&line), "{}", r.name);
            assert!(o.args.contains(" test.on-panic=halt "), "{}", r.name);
            assert!(o.stays, "{}", r.name);
            let check = o.picture.expect("a picture").check;
            // All of one color, the test's: right after a retire alone.
            let mut file = b"P6\n1 1\n255\n".to_vec();
            file.extend([0x20, 0xd0, 0x60]);
            let untouched = Ppm::parse(&file).expect("a picture");
            assert_eq!(check(&untouched).is_ok(), with == Some("retire"));
        }
    }

    /// The rows with a virtio GPU are the night's. Each has the same table, and all
    /// but one the device, whose screen its pictures are of. One has no IOMMU, and
    /// no other row of all has none.
    #[test]
    fn the_gpus_rows() {
        let rows: Vec<&Run> = RUNS.iter().filter(|r| r.images == Images::Gpu).collect();
        let names: Vec<&str> = rows.iter().map(|r| r.name).collect();
        assert_eq!(
            names,
            [
                "gpu-draw",
                "gpu-none",
                "gpu-revoke",
                "gpu-restart",
                "gpu-no-iommu",
                "gpu-shutdown"
            ]
        );
        for r in RUNS {
            let o = options(r);
            let is_one = r.name.starts_with("gpu-") || r.card.is_some();
            assert_eq!(o.gpu, is_one && r.name != "gpu-none", "{}", r.name);
            if is_one && r.when != When::ByHand {
                assert_eq!(r.when, When::Nightly, "{}", r.name);
            }
            assert_eq!(o.iommu, r.name != "gpu-no-iommu", "{}", r.name);
        }
        for r in rows {
            assert_eq!(r.when, When::Nightly, "{}", r.name);
            assert!(r.reject.contains(&" panicked: "), "{}", r.name);
            let o = options(r);
            // A picture at the end, or some on the way, which name the device.
            let dumps = r.script.iter().filter(|(_, s)| s.contains("screendump"));
            let dumps: Vec<_> = dumps.map(|(_, s)| *s).collect();
            assert_eq!(o.picture.is_none(), o.gpu, "{}", r.name);
            let count = match r.name {
                "gpu-none" => 0,
                "gpu-shutdown" => 1,
                _ => 3,
            };
            assert_eq!(dumps.len(), count, "{}", r.name);
            let of_it = format!("\"device\": \"{}\"", qemu::GPU_ID);
            assert!(dumps.iter().all(|s| s.contains(&of_it)), "{}", r.name);
        }
    }

    /// The screen's picture is judged by the document's checksums, and there
    /// must be one for its size.
    #[test]
    fn a_picture_of_another_document_is_refused() {
        let file = |width: usize, height: usize| {
            let mut file = format!("P6\n{width} {height}\n255\n").into_bytes();
            file.resize(file.len() + width * height * 3, 0);
            Ppm::parse(&file).expect("a picture")
        };
        let e = the_test_picture(&file(1024, 768)).unwrap_err();
        assert!(e.ends_with(", and not 0xdd4ea3051f980315"), "{e}");
        let e = the_test_picture(&file(768, 1024)).unwrap_err();
        assert_eq!(e, "no checksums for (768, 1024)");
    }

    #[test]
    fn only_a_reset_needs_no_reboot() {
        for r in RUNS {
            let o = options(r);
            assert_eq!(o.no_reboot, matches!(r.end, End::Reset(_)), "{}", r.name);
            if matches!(r.end, End::Off(_) | End::Reset(_) | End::Halted) {
                assert_eq!(o.expect, None, "{}", r.name);
            }
            // The kernel's rows are short, and never get to the servers.
            let kernels = r.args.contains("test.power=");
            assert_eq!(r.name.starts_with("kernel-"), kernels, "{}", r.name);
            // A test build's own ways to end are looked at at night.
            let halts = matches!(r.end, End::PanicHalted);
            assert_eq!(o.stays, halts, "{}", r.name);
            if kernels && !matches!(r.end, End::Panic) {
                let when = if halts { When::Nightly } else { When::Change };
                assert_eq!((o.timeout, r.when), (Some(60), when), "{}", r.name);
                assert!(o.reject.iter().any(|t| t == COMPLETE), "{}", r.name);
            }
            // Every orderly shutdown has a limit of its own.
            let ordered =
                !kernels && matches!(r.end, End::Off(_) | End::Reset(_) | End::Rebooted(_));
            let limited = ordered || matches!(r.end, End::PanicRebooted | End::PanicReset);
            assert_eq!(o.limit_from.is_some(), limited, "{}", r.name);
        }
    }

    #[test]
    fn a_second_boot_is_told_from_the_first() {
        let r = Run {
            end: End::Rebooted(OPERATOR),
            ..EMPTY
        };
        let reset = "power: reset, reason 1\n";
        let twice = format!("boot complete: 0 entries\n{reset}boot complete: 0 entries\n");
        assert_eq!(judge(&r, 0, &twice), Ok(()));
        assert!(judge(&r, 124, &twice).is_err());
        assert!(judge(&r, 0, &twice.replace("reason 1", "reason 2")).is_err());
        assert!(judge(&r, 0, &twice.replace("power: reset", "power: off")).is_err());
        assert!(judge(&r, 0, "boot complete: 0 entries\n").is_err());
        let o = options(&r);
        let after = o.expect_after.as_deref();
        assert!(lines::comes_after(
            &twice,
            o.expect.as_ref().unwrap(),
            after
        ));
        assert!(!o.no_reboot);
    }

    /// Two boots of `test.panic=reset`, as the UART shows them.
    const SURVIVED: &str = "\
        panic region at 0x48000000: no panic report (Nothing)\n\
        \n\
        KERNEL PANIC: forced by test.panic, to show the panic path (main.rs:3)\n\
        kernel build 0011\n\
        backtrace, as offsets from the kernel's start:\n  \
        #0  +0x0001a2c4 aspis_kernel::kernel_main+0x44\n\
        stopped 3 of 3 other cores\n\
        panic: on the screen\n\
        panic: resetting, as test.panic=reset asks\n\
        aspis stub 0.1 at EL1\n\
        keeps: all 2048 pages behind the panic region are as the last boot wrote them, in 9 us\n\
        panic region at 0x48000000: an earlier boot's panic report, whole, 166 bytes\n\
        user:3: last boot: KERNEL PANIC: forced by test.panic, to show the panic path (main.rs:3)\n\
        user:3: last boot: kernel build 0011\n\
        user:3: last boot: backtrace, as offsets from the kernel's start:\n\
        user:3: last boot:   #0  +0x0001a2c4 aspis_kernel::kernel_main+0x44\n\
        user:1: last boot: its report is cleared\n\
        boot complete: 0 entries\n";

    #[test]
    fn a_report_that_survived_is_told_from_one_that_did_not() {
        let r = &REGION;
        assert_eq!(judge(r, 0, SURVIVED), Ok(()));
        // As the UART has it.
        assert_eq!(judge(r, 0, &SURVIVED.replace('\n', "\r\n")), Ok(()));
        assert!(judge(r, 124, SURVIVED).is_err());
        assert!(judge(r, 101, SURVIVED).is_err());
        // A second panic, before the report was found or after.
        let again = "KERNEL PANIC: a fault\n";
        assert!(judge(r, 0, &format!("{SURVIVED}{again}")).is_err());
        assert!(judge(r, 0, &format!("{again}{SURVIVED}")).is_err());
        assert!(judge(r, 0, &format!("{SURVIVED}panic while panicking\n")).is_err());
        // Another panic than the one that was asked for.
        assert!(judge(r, 0, &SURVIVED.replace("forced by", "not")).is_err());
        // No reset, and nothing found after it.
        assert!(judge(r, 0, &SURVIVED.replace("panic: resetting", "")).is_err());
        let none = SURVIVED.replace("an earlier boot's panic report, whole", "no");
        assert!(judge(r, 0, &none).is_err());
        // The 8 MiB behind the report changed, or nobody looked at them.
        let changed = "keeps: 1 of 2048 pages behind the panic region changed, page 7 first";
        assert!(judge(r, 0, &SURVIVED.replace(KEPT, changed)).is_err());
        assert!(judge(r, 0, &SURVIVED.replace(KEPT, "")).is_err());
        // Every line of the report must be there, as it was, and no more.
        let lines: Vec<&str> = SURVIVED.lines().collect();
        for n in (0..lines.len()).filter(|&n| lines[n].starts_with(LAST_BOOT)) {
            let mut less = lines.clone();
            less.remove(n);
            assert!(judge(r, 0, &less.join("\n")).is_err(), "{n}");
            let mut other = lines.clone();
            let changed = lines[n].replace('0', "1") + "?";
            other[n] = &changed;
            assert!(judge(r, 0, &other.join("\n")).is_err(), "{n}");
        }
        assert!(judge(r, 0, &format!("{SURVIVED}{LAST_BOOT}more\n")).is_err());
        // Twice, and lines that another writer made up.
        let report = &lines[lines.iter().position(|l| l.starts_with(LAST_BOOT)).unwrap()..];
        let twice = format!("{SURVIVED}{}\n", report.join("\n"));
        assert!(judge(r, 0, &twice).is_err());
        assert!(judge(r, 0, &SURVIVED.replace(LAST_BOOT, "user:4: last boot: ")).is_err());
        // Never cleared, and cleared before its last line was in the log.
        assert!(judge(r, 0, &SURVIVED.replace(CLEARED, "")).is_err());
        let at = lines.iter().position(|l| *l == CLEARED).unwrap();
        let mut early = lines.clone();
        early.swap(at, at - 1);
        assert!(judge(r, 0, &early.join("\n")).is_err());
        // A report that came through without its backtrace isn't one.
        let text = SURVIVED.replace("#0", "0");
        assert!(judge(r, 0, &text).is_err());

        let o = options(r);
        let (end, after) = (o.expect.as_deref(), o.expect_after.as_deref());
        assert!(lines::comes_after(SURVIVED, end.unwrap(), after));
        assert!(!o.no_reboot && o.script.is_empty());
        assert!(o.args.contains("test.panic=reset"));
    }

    /// The same report, of a kernel that halted and that the watchdog reset.
    #[test]
    fn a_reset_by_the_watchdog_brings_the_report_too() {
        let r = Run {
            require: &[],
            script: &[],
            ..PANIC_RESET
        };
        let seen = SURVIVED.replace(RESETTING, HALTING);
        assert_eq!(judge(&r, 0, &seen), Ok(()));
        assert!(judge(&r, 0, SURVIVED).is_err());
        assert!(judge(&r, 0, &seen.replace(CLEARED, "")).is_err());
        assert!(!options(&r).stays);
    }

    /// A node that restarts itself once more than it may fails the run, and one
    /// that stops too soon.
    #[test]
    fn boots_are_counted() {
        let r = Run {
            require: &[],
            order: &[],
            times: &[],
            ..BOOT_LOOP
        };
        let boot = format!("{STARTS}4 cores online\n");
        for n in 1..7 {
            let seen = [boot.repeat(n), format!("{LIMITED}\n")].concat();
            assert_eq!(judge(&r, 0, &seen).is_ok(), n == 4, "{n}");
        }
        let o = options(&r);
        assert_eq!(o.expect_after.as_deref(), Some(LIMITED));
        assert!(!o.no_reboot && o.reject.iter().any(|t| t == "KERNEL PANIC"));
    }

    /// The line that a run is there to show doesn't end it, and comes once.
    #[test]
    fn a_line_may_come_once_in_the_run_that_shows_it() {
        let line = "the kernel's messages thread hasn't done Drop for 5 s\n";
        let of = |r: &Run| lines::any_of(line, &options(r).reject).is_some();
        assert!(!of(&HUNG_KERNEL) && of(&HUNG));
        let r = Run {
            script: &[],
            times: &[],
            require: &[],
            ..HUNG_KERNEL
        };
        let boots = format!("{STARTS}\n{STARTS}\n");
        for n in 0..3 {
            let seen = [boots.clone(), line.repeat(n)].concat();
            assert_eq!(judge(&r, 0, &seen).is_ok(), n == 1, "{n}");
        }
    }

    #[test]
    fn a_panic_that_halts_is_the_only_one() {
        let named = |r: &&Run| r.name == "kernel-panic-halts";
        let r = RUNS.iter().find(named).unwrap();
        let seen = format!(
            "KERNEL PANIC: test.power: a panic after the others stopped\n\
             stopped 3 of 3 other cores\n{HALTING}\n"
        );
        assert_eq!(judge(r, 0, &seen), Ok(()));
        // QEMU ended, as a test build's does without the argument.
        assert!(judge(r, 101, &seen).is_err());
        assert!(judge(r, 0, &format!("{seen}KERNEL PANIC: more\n")).is_err());
        assert!(judge(r, 0, HALTING).is_err());
        assert_eq!(options(r).expect.as_deref(), Some(HALTING));
    }

    #[test]
    fn a_script_must_have_come_to_its_end() {
        for ready in ["ready", "ever:ready"] {
            let r = Run {
                script: Box::leak(Box::new([(ready, "poweroff")])),
                ..*RUNS.iter().find(|r| r.name == "kernel-off").unwrap()
            };
            assert!(judge(&r, 0, OFF).is_err());
            assert_eq!(judge(&r, 0, &format!("ready\n{OFF}")), Ok(()));
        }
    }

    #[test]
    fn a_flipped_digest_no_longer_matches() {
        let mut b = initfs::Builder::new(initfs::MIN_ALIGNMENT);
        b.manifest(b"a manifest".to_vec());
        let mut img = b.build().unwrap();
        assert_eq!(flip_digest(&mut img, None), Ok(()));
        // Twice is refused, not undone.
        assert!(flip_digest(&mut img, None).is_err());
        assert!(flip_digest(&mut [0; 16], None).is_err());

        // An executable's, and nobody else's.
        let mut b = initfs::Builder::new(initfs::MIN_ALIGNMENT);
        b.manifest(b"a manifest".to_vec());
        for name in ["one", "two"] {
            let octets = b"a program".to_vec();
            b.add(name, initfs::Kind::Executable, octets).unwrap();
        }
        let mut img = b.build().unwrap();
        assert_eq!(flip_digest(&mut img, Some("two")), Ok(()));
        let image = initfs::Image::parse(&img).unwrap();
        assert!(image.manifest().verify() && image.entry("one").unwrap().verify());
        assert!(!image.entry("two").unwrap().verify());
        assert!(flip_digest(&mut img, Some("three")).is_err());
    }
}
