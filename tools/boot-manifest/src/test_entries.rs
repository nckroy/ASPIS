// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's tables (C19): entries that are all one program,
//! `programs/test-entry`, whose environment says what each does. The runs
//! that boot them, and what each run looks for, are in
//! `xtask/src/boot_test.rs`.
//!
//! - [`Table::Main`]: what works, and an entry that crashes, one that is
//!   late and one that takes too much, none of which stops the boot.
//! - [`Table::Failures`]: entries that harm the root server as they can. The
//!   boot must still reach the last one.
//! - [`Table::Hold`]: a critical entry that is never ready, which holds it.
//!   Before it, one that asks for memory past its limit again and again.
//! - [`Table::Devices`]: the device manager, its drivers and their clients,
//!   which are another program's (`crate::test_devices`);
//! - [`Table::Faults`]: the same with other clients, which never stop;
//! - [`Table::Power`], [`Table::Hang`], [`Table::Press`] and
//!   [`Table::Due`]: what an orderly shutdown finds (C72). Its phases are
//!   short there, so that a run is too. A question may take some 300 ms on
//!   one core of a laptop, with the shares that these entries have, and
//!   three times as long on a slow machine.
//! - [`Table::Memory`]: the memory server, as a production image has it, and
//!   entries that it lends to.
//! - [`Table::Attack`]: the memory server with little to lend, entries that
//!   attack it, and honest ones beside them.
//! - [`Table::Entropy`]: the entropy service, as a production image has it,
//!   with its clients (C21). There is no PCI bus, and so no other source than
//!   the processor's and the one that a client plays.
//! - [`Table::EntropyBus`]: the same with the driver of a virtio random number
//!   generator, and what that needs, as a production image has them.
//! - [`Table::EntropyLoad`]: the same with eight clients that ask it at once.
//! - [`Table::StoreStart`], [`Table::Store`], [`Table::StorePower`],
//!   [`Table::StoreMemory`] and [`Table::StorePressure`]: the storage server,
//!   the disk's drivers and the server's clients (`crate::test_store`). The
//!   first has the entropy service too.
//! - [`Table::DisplayNone`]: the display driver on a machine without a
//!   framebuffer, and a client, which is another program's
//!   (`crate::test_display`; C24).
//! - [`Table::Display`]: the display driver with more than production's share,
//!   and three of those clients, one after the other. [`Table::DisplayHold`]
//!   has one that draws while the script starts the driver and it again,
//!   [`Table::DisplayBusy`] one that starts while another draws, and
//!   [`Table::DisplaySpeed`] one that measures how fast the driver copies.
//! - [`Table::Gpu`]: the driver of a virtio GPU, what it needs, and one client
//!   (`crate::test_gpu`; C48).
//! - [`Table::Supervise`]: entries that end, and what the root server then
//!   does by itself (C73).
//! - [`Table::JobHanded`]: one entry with a job for programs
//!   (`crate::test_programs`).
//! - [`Table::Names`] and [`Table::NamesSlow`]: the name service with its
//!   clients (C23), with 5% of a core and with the share that a production
//!   image would give it.
//! - [`Table::NamesKept`] and [`Table::NamesKeptSlow`]: the name service with
//!   stored directories, the servers that it calls, and its clients, with the
//!   same two shares of a core (`crate::test_names`; C23b). [`Table::NamesFull`]
//!   and [`Table::NamesLate`] have other clients, and 5%.
//! - [`Table::Loop`], [`Table::Watched`] and [`Table::Unwatched`]: a node
//!   that restarts itself, in order or by its watchdog (C73). They have the
//!   device manager and the watchdog's driver as a production image has them,
//!   but for a timeout of 5 s, or no watchdog, and no PCIe driver.
//! - [`Table::StopsLong`] and [`Table::StopsLonger`]: the same node, whose
//!   shutdown takes longer than its watchdog waits, and whose watchdog refuses a
//!   longer time than its usual one: 5 s, and production's 60 s.
//! - [`Table::PdpServes`]: the policy decision point, what it needs, and a
//!   client that asks every kind of question (`crate::test_pdp`; C32).
//! - [`Table::PdpEnds`]: the same program, alone, under eight names (C26a). The
//!   first two show what it can do, and the others end badly, each in its own
//!   way.
//! - [`Table::PdpLimits`]: the same, which measures the worst inputs known.
//! - [`Table::PdpTimes`]: the same, which asks the slowest questions known.
//! - [`Table::PdpSizes`]: as `PdpServes`, with the largest tree that there can
//!   be, read anew while its largest question is asked.
//! - [`Table::PdpRestore`]: as `PdpServes`, with a client that says that the
//!   machine was restored, again and again.
//! - [`Table::PdpProduction`]: the same with the production build of the policy
//!   decision point, which no production image has yet.
//! - [`Table::Enforce`]: a manager that checks tokens and asks the policy
//!   decision point, with a client that signs them (C39a).
//! - [`Table::Node`]: the node manager and all that it asks, with a client that
//!   is two people (`crate::test_node`; C39a).
//! - [`Table::NamesPeople`] and [`Table::NamesPeopleSlow`]: the name service
//!   that checks people, with all that it asks (`crate::test_people`; C39a).
//! - [`Table::Keys`], [`Table::KeysPurposes`], [`Table::KeysWait`] and
//!   [`Table::KeysRoot`]: the key service with the storage server, the entropy
//!   service and its clients (`crate::test_keys`).
//! - [`Table::Full`]: production's table with the key service too
//!   ([`crate::test_keys::full`]).
//! - [`Table::Authz`]: the authorization service with the servers that it
//!   calls, and a client that founds a realm (`crate::test_authz`; C30a).
//!   [`Table::AuthzMemory`] has the memory server too, for a full tree.
//! - [`Table::Chain`]: that service and the policy decision point, which reads
//!   the tree from it, with whoever founds the realm and changes it, a manager
//!   that checks tokens, and its client (`crate::test_chain`).
//! - [`Table::Founding`]: a node that founds its realm, with the ceremony's
//!   program; [`Table::Founded`], the everyday image of such a node, and
//!   [`Table::FoundedAsked`], the same with a client that looks at the realm
//!   (`crate::test_ceremony`; C35).
//! - [`Table::Login`]: these, the realm's provider, and a program that logs
//!   people in (`crate::test_login`; C38).
//! - [`Table::Input`]: the drivers of a keyboard and of a tablet, with a test's
//!   server in Display SVG's place (`crate::test_input`; C86).
//!   [`Table::InputShow`] shows a person which keys arrive.
//! - [`Table::Screen`]: Display SVG with a stand-in for the window manager and
//!   its clients (`crate::test_screen`; C45a), [`Table::ScreenMemory`], the
//!   same with the memory server, [`Table::ScreenInput`], that with the
//!   drivers of a keyboard and of a tablet and with a virtio GPU's,
//!   [`Table::GpuScreen`], Display SVG with that last driver alone (C48), and
//!   [`Table::FullScreen`], every server of a node with all of that.
//! - [`Table::Shell`]: the shell with stand-ins for dm and for the node manager,
//!   and the name service, and [`Table::ShellNode`], the same with the real node
//!   manager (`crate::test_shell`; C87).
//! - [`Table::Dm`]: dm on the real screen, with its shells and all that a person's
//!   commands ask (`crate::test_dm`; C46a). [`Table::DmClients`] has programs too
//!   that flood their pad, hang and try to get out of it.
//! - [`Table::LoginWindow`]: a node of a founded realm, on whose screen people log
//!   in (`crate::test_login_window`; C38, C46a). [`Table::LoginHostile`] has a
//!   program too that plays the login in its window.
//! - [`Table::Net`]: the IP server and its clients (`crate::test_net`).
//! - [`Table::Nts`]: a node whose date comes from time servers alone, and
//!   [`Table::NtsKept`], one with a hardware clock and a disk too
//!   (`crate::test_nts`; C34c).
//! - [`Table::Rpc`]: the network server as a node of the test realm, with a
//!   manager for the other node and a client of the other one's
//!   (`crate::test_rpc`).
//! - [`Table::Time`]: the time service and its clients (`crate::test_time`).
//! - [`Table::Clock`]: the time service with the driver of the hardware clock,
//!   and a client.
//! - [`Table::TimeKept`]: the same with the storage server, on which the time
//!   service keeps its record.

use aspis_boot::check::{KEEP_ORIGINAL, NETWORK_ROLE, POOL_ORIGINALS, SERVICE_LIMIT};
use aspis_boot::manifest::types;
use aspis_boot::manifest::types::{Class, Manifest};
use aspis_boot::plan::SLOW_ANSWER_MS;
use aspis_boot::shutdown::PRESS_MS;
use aspis_boot::watchdog::PETS;
use aspis_devices::entries::WATCHDOG;
use aspis_interfaces::aspis::base::v1 as base;
use aspis_interfaces::aspis::directory::v1 as directory;
use aspis_interfaces::aspis::entropy::{
    source::v1 as source,
    v1::{self as randomness, types::SourceKind},
};
use aspis_object_id::ObjectId;
use idl_rt::wire::Id;

pub use crate::entries::pdp::PDP;
use crate::entries::{self, devices, entropy as service, names};
use crate::table::{
    self, Entry, Memory, Phases, Resource, StopPhase, Systype, Thread, allows, condition, ready,
};
use crate::{
    test_authz, test_ceremony, test_chain, test_devices, test_display, test_dm, test_gpu,
    test_input, test_keys, test_login, test_login_window, test_names, test_net, test_node,
    test_nts, test_pdp, test_people, test_programs, test_rpc, test_screen, test_shell, test_store,
    test_time,
};

/// The program's name in the image.
pub const PROGRAM: &str = "test-entry";
/// A copy of it, one octet of whose recorded digest the harness flips.
pub const FORGED: &str = "test-entry-forged";

/// The interfaces that `programs/test-entry` serves, under its `interfaces/`.
pub const STORE_ID: &str =
    "0e8a3c1f-5b7d-8e2a-9c4f-6d1b3a5e7c90-0000000000010ca2-01-0006-ca11ca11ca";
pub const COUNTER_ID: &str =
    "0e8a3c1f-5b7d-8e2a-9c4f-6d1b3a5e7c90-0000000000010ca3-01-0006-ca11ca11ca";

/// What `client-a` is to `store`, in the numbers of the test.
const ROLE_OF_A: u32 = 7;

/// What `store` must have heard, and from whom, before `done` says that the
/// test passed: the numbers are those of the clients' own files.
const DONE: &[(&str, u32)] = &[("client-a", 1), ("client-a", 2), ("client-b", 1)];

/// A table of the boot test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Table {
    Main,
    Failures,
    Hold,
    Devices,
    Faults,
    Power,
    Hang,
    Press,
    Due,
    Memory,
    Attack,
    Entropy,
    EntropyBus,
    StoreStart,
    Store,
    StorePower,
    StoreMemory,
    StorePressure,
    DisplayNone,
    Display,
    DisplayHold,
    DisplayBusy,
    DisplayTree,
    DisplaySpeed,
    Gpu,
    Supervise,
    Names,
    NamesSlow,
    NamesKept,
    NamesKeptSlow,
    NamesFull,
    NamesLate,
    Loop,
    Watched,
    Unwatched,
    StopsLong,
    StopsLonger,
    Servers,
    PdpServes,
    PdpEnds,
    PdpLimits,
    PdpTimes,
    PdpSizes,
    PdpRestore,
    PdpProduction,
    Enforce,
    Node,
    NamesPeople,
    NamesPeopleSlow,
    Net,
    Nts,
    NtsKept,
    Rpc,
    Time,
    Clock,
    TimeKept,
    Key,
    KeyTwice,
    KeyWaits,
    EntropyLoad,
    Keys,
    KeysPurposes,
    KeysWait,
    KeysRoot,
    Full,
    Input,
    InputShow,
    Authz,
    AuthzMemory,
    Screen,
    ScreenMemory,
    Chain,
    Shell,
    ShellNode,
    ScreenInput,
    GpuScreen,
    FullScreen,
    Founding,
    Founded,
    FoundedAsked,
    Login,
    Dm,
    DmClients,
    LoginWindow,
    LoginHostile,
    JobHanded,
}

/// The phases of a shutdown of 12 s: 3 s for the servers, 2 s for the
/// devices and 1 s for each other, of which storage has three.
const SHORT: Phases = [
    1_000, 1_000, 3_000, 1_000, 1_000, 1_000, 2_000, 1_000, 1_000,
];

impl Table {
    pub const ALL: [Table; 86] = [
        Table::Main,
        Table::Failures,
        Table::Hold,
        Table::Devices,
        Table::Faults,
        Table::Power,
        Table::Hang,
        Table::Press,
        Table::Due,
        Table::Memory,
        Table::Attack,
        Table::Entropy,
        Table::EntropyBus,
        Table::StoreStart,
        Table::Store,
        Table::StorePower,
        Table::StoreMemory,
        Table::StorePressure,
        Table::DisplayNone,
        Table::Display,
        Table::DisplayHold,
        Table::DisplayBusy,
        Table::DisplayTree,
        Table::DisplaySpeed,
        Table::Gpu,
        Table::Supervise,
        Table::Names,
        Table::NamesSlow,
        Table::NamesKept,
        Table::NamesKeptSlow,
        Table::NamesFull,
        Table::NamesLate,
        Table::Loop,
        Table::Watched,
        Table::Unwatched,
        Table::StopsLong,
        Table::StopsLonger,
        Table::Servers,
        Table::PdpServes,
        Table::PdpEnds,
        Table::PdpLimits,
        Table::PdpTimes,
        Table::PdpSizes,
        Table::PdpRestore,
        Table::PdpProduction,
        Table::Enforce,
        Table::Node,
        Table::NamesPeople,
        Table::NamesPeopleSlow,
        Table::Net,
        Table::Nts,
        Table::NtsKept,
        Table::Rpc,
        Table::Time,
        Table::Clock,
        Table::TimeKept,
        Table::Key,
        Table::KeyTwice,
        Table::KeyWaits,
        Table::EntropyLoad,
        Table::Keys,
        Table::KeysPurposes,
        Table::KeysWait,
        Table::KeysRoot,
        Table::Full,
        Table::Input,
        Table::InputShow,
        Table::Authz,
        Table::AuthzMemory,
        Table::Screen,
        Table::ScreenMemory,
        Table::Chain,
        Table::Shell,
        Table::ShellNode,
        Table::ScreenInput,
        Table::GpuScreen,
        Table::FullScreen,
        Table::Founding,
        Table::Founded,
        Table::FoundedAsked,
        Table::Login,
        Table::Dm,
        Table::DmClients,
        Table::LoginWindow,
        Table::LoginHostile,
        Table::JobHanded,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Table::Main => "main",
            Table::Failures => "failures",
            Table::Hold => "hold",
            Table::Devices => "devices",
            Table::Faults => "faults",
            Table::Power => "power",
            Table::Hang => "hang",
            Table::Press => "press",
            Table::Due => "due",
            Table::Memory => "memory",
            Table::Attack => "attack",
            Table::Entropy => "entropy",
            Table::EntropyBus => "entropy-bus",
            Table::StoreStart => "store-start",
            Table::Store => "store",
            Table::StorePower => "store-power",
            Table::StoreMemory => "store-memory",
            Table::StorePressure => "store-pressure",
            Table::DisplayNone => "display-none",
            Table::Display => "display",
            Table::DisplayHold => "display-hold",
            Table::DisplayBusy => "display-busy",
            Table::DisplayTree => "display-tree",
            Table::DisplaySpeed => "display-speed",
            Table::Gpu => "gpu",
            Table::Supervise => "supervise",
            Table::Names => "names",
            Table::NamesSlow => "names-slow",
            Table::NamesKept => "names-kept",
            Table::NamesKeptSlow => "names-kept-slow",
            Table::NamesFull => "names-full",
            Table::NamesLate => "names-late",
            Table::Loop => "loop",
            Table::Watched => "watched",
            Table::Unwatched => "unwatched",
            Table::StopsLong => "stops-long",
            Table::StopsLonger => "stops-longer",
            Table::Servers => "servers",
            Table::PdpServes => "pdp-serves",
            Table::PdpEnds => "pdp-ends",
            Table::PdpLimits => "pdp-limits",
            Table::PdpTimes => "pdp-times",
            Table::PdpSizes => "pdp-sizes",
            Table::PdpRestore => "pdp-restore",
            Table::PdpProduction => "pdp-production",
            Table::Enforce => "enforce",
            Table::Node => "node",
            Table::NamesPeople => "names-people",
            Table::NamesPeopleSlow => "names-people-slow",
            Table::Net => "net",
            Table::Nts => "nts",
            Table::NtsKept => "nts-kept",
            Table::Rpc => "rpc",
            Table::Time => "time",
            Table::Clock => "clock",
            Table::TimeKept => "time-kept",
            Table::Key => "key",
            Table::KeyTwice => "key-twice",
            Table::KeyWaits => "key-waits",
            Table::EntropyLoad => "entropy-load",
            Table::Keys => "keys",
            Table::KeysPurposes => "keys-purposes",
            Table::KeysWait => "keys-wait",
            Table::KeysRoot => "keys-root",
            Table::Full => "full",
            Table::Input => "input",
            Table::InputShow => "input-show",
            Table::Authz => "authz",
            Table::AuthzMemory => "authz-memory",
            Table::Screen => "screen",
            Table::ScreenMemory => "screen-memory",
            Table::Chain => "chain",
            Table::Shell => "shell",
            Table::ShellNode => "shell-node",
            Table::ScreenInput => "screen-input",
            Table::GpuScreen => "gpu-screen",
            Table::Dm => "dm",
            Table::DmClients => "dm-clients",
            Table::FullScreen => "full-screen",
            Table::Founding => "founding",
            Table::Founded => "founded",
            Table::FoundedAsked => "founded-asked",
            Table::Login => "login",
            Table::LoginWindow => "login-window",
            Table::LoginHostile => "login-hostile",
            Table::JobHanded => "job-handed",
        }
    }

    /// Every entry of it that `programs/test-entry`, `programs/test-device`,
    /// `programs/test-display`, `programs/test-picture`, `programs/test-input`,
    /// `programs/test-screen` or `programs/test-dm` is, by its name. The other
    /// entries are production's, or the policy decision point.
    pub fn whole(self) -> Vec<(&'static str, Entry)> {
        match self {
            Table::Main => main(),
            Table::Failures => failures(),
            Table::Hold => hold(),
            Table::Devices => test_devices::clients(),
            Table::Faults => test_devices::load(),
            Table::Power => power(),
            Table::Hang => hang(),
            Table::Press => press(),
            Table::Due => due(),
            Table::Memory => memory(),
            Table::Attack => attack(),
            Table::Entropy => entropy(),
            Table::EntropyBus => entropy_bus(),
            Table::StoreStart => test_store::first(),
            Table::Store => test_store::clients(),
            Table::StorePower => test_store::power(),
            Table::StoreMemory => test_store::large(),
            Table::StorePressure => test_store::pressed(),
            Table::DisplayNone => test_display::none(),
            Table::Display => test_display::display(),
            Table::DisplayHold => test_display::hold(),
            Table::DisplayBusy => test_display::busy(),
            Table::DisplayTree => test_display::tree(),
            Table::DisplaySpeed => test_display::speed(),
            Table::Gpu => test_gpu::client(),
            Table::Supervise => supervise(),
            Table::Names => names_clients(REPEATS),
            Table::NamesSlow => names_clients(FEW),
            Table::NamesKept | Table::NamesKeptSlow => test_names::kept(),
            Table::NamesFull => test_names::full(),
            Table::NamesLate => test_names::late(),
            Table::Loop => vec![storms()],
            Table::Watched => vec![doing("last", "last", 2)],
            Table::Unwatched => vec![dies()],
            Table::StopsLong => stops_long(3, LONG_STOP_MS),
            Table::StopsLonger => stops_long(2, LONGER_STOP_MS),
            Table::Servers => servers(),
            Table::PdpServes => test_pdp::serves_clients(),
            Table::PdpRestore => test_pdp::restore_clients(),
            Table::PdpProduction => test_pdp::production_clients(),
            Table::Enforce => test_pdp::enforce_clients(),
            Table::Node => test_node::clients(),
            Table::NamesPeople | Table::NamesPeopleSlow => test_people::clients().into(),
            Table::PdpSizes => test_pdp::sizes_clients(),
            Table::PdpEnds | Table::PdpLimits | Table::PdpTimes => Vec::new(),
            Table::Net => test_net::clients(),
            Table::Nts | Table::NtsKept => test_nts::clients(),
            Table::Rpc => test_rpc::clients(),
            Table::Time => test_time::clients(),
            Table::Clock => test_time::clock_client(),
            Table::TimeKept => test_time::kept_client(),
            Table::Key => key(),
            Table::KeyTwice => vec![holds()],
            Table::KeyWaits => vec![falls(), doing("last", "last", 2)],
            Table::EntropyLoad => entropy_load(),
            Table::Keys => test_keys::signs(),
            Table::KeysPurposes => test_keys::purposes(),
            Table::KeysWait => test_keys::waits(),
            Table::KeysRoot => test_keys::roots(),
            Table::Full
            | Table::FullScreen
            | Table::Dm
            | Table::DmClients
            | Table::LoginWindow
            | Table::LoginHostile
            | Table::JobHanded => Vec::new(),
            Table::Input => test_input::server(),
            Table::InputShow => test_input::shows(),
            Table::Authz | Table::AuthzMemory => test_authz::clients(),
            Table::Screen | Table::ScreenMemory | Table::GpuScreen => test_screen::stand_in(),
            Table::Chain => test_chain::clients(),
            Table::Shell => test_shell::clients(),
            Table::ShellNode => test_shell::clients_with_node(),
            Table::ScreenInput => test_screen::for_a_person(),
            Table::Founding | Table::Founded => Vec::new(),
            Table::FoundedAsked => test_ceremony::asked(),
            Table::Login => test_login::clients(),
        }
    }

    /// What the table says of the node's memory.
    pub fn memory(self) -> Memory {
        match self {
            Table::Attack => ATTACKED,
            // No memory server is there, and these borrow far more than an
            // entry usually does.
            Table::PdpLimits | Table::PdpTimes | Table::PdpSizes => Memory {
                headroom_pages: 32_768,
                ..Memory::default()
            },
            _ => Memory::default(),
        }
    }

    /// The entries that go into an image.
    pub fn entries(self) -> Vec<Entry> {
        match self {
            // The service, and then its clients, each of which knows its
            // place in this list ([`CLIENTS_FROM`]).
            Table::Entropy => {
                let clients = self.whole().into_iter().map(|(_, e)| e);
                [service::entropy()].into_iter().chain(clients).collect()
            }
            // `early` starts before anything can open the gate, and the
            // others after all that can.
            Table::EntropyBus => {
                let mut clients = self.whole().into_iter().map(|(_, e)| e);
                let early = clients.next();
                [service::entropy()]
                    .into_iter()
                    .chain(early)
                    .chain([devices::device_manager(), devices::pcie()])
                    .chain(service::sources())
                    .chain(clients)
                    .collect()
            }
            Table::Devices => test_devices::table(),
            Table::Faults => test_devices::faults(),
            Table::StoreStart => test_store::with_entropy(self.whole()),
            Table::Store | Table::StorePower => test_store::table(self.whole()),
            Table::StoreMemory => test_store::with_memory(self.whole()),
            Table::StorePressure => test_store::pressure(self.whole()),
            Table::DisplayNone => test_display::table(self.whole()),
            Table::Display => test_display::caught(self.whole()),
            Table::DisplayHold | Table::DisplayBusy | Table::DisplaySpeed | Table::DisplayTree => {
                test_display::quick(self.whole())
            }
            Table::Gpu => test_gpu::table(),
            Table::Names | Table::NamesSlow => {
                let clients = self.whole().into_iter().map(|(_, e)| e);
                [name_service(self)].into_iter().chain(clients).collect()
            }
            Table::NamesKept | Table::NamesFull | Table::NamesLate => {
                test_names::table(20_000, self.whole())
            }
            Table::NamesKeptSlow => test_names::table(100_000, self.whole()),
            Table::Loop | Table::Watched => {
                let clients = self.whole().into_iter().map(|(_, e)| e);
                watched(WATCH_MS).into_iter().chain(clients).collect()
            }
            Table::StopsLong | Table::StopsLonger => {
                let (usual, most) = match self {
                    Table::StopsLong => (WATCH_MS, WATCH_MS),
                    // What 32 bits count at QEMU's 62.5 MHz.
                    _ => (devices::WATCHDOG_MS, 68_000),
                };
                let refuses = |e: Entry| match e.is(WATCHDOG) {
                    true => e.env("MOST_MS", most.to_string()),
                    false => e,
                };
                let clients = self.whole().into_iter().map(|(_, e)| e);
                let watched = watched(usual).into_iter().map(refuses);
                watched.chain(clients).collect()
            }
            Table::Servers => {
                let clients = self.whole().into_iter().map(|(_, e)| e);
                without_network_time().chain(clients).collect()
            }
            Table::Key => {
                let clients = self.whole().into_iter().map(|(_, e)| e);
                entries::production().into_iter().chain(clients).collect()
            }
            Table::PdpServes => test_pdp::serves(),
            Table::PdpEnds => pdp_ends(),
            Table::PdpLimits => vec![pdp_limits()],
            Table::PdpTimes => vec![pdp_times()],
            Table::PdpSizes => test_pdp::sizes(),
            Table::PdpRestore => test_pdp::restore(),
            Table::PdpProduction => test_pdp::production(),
            Table::Enforce => test_pdp::enforce(),
            Table::Node => test_node::table(),
            Table::NamesPeople => test_people::table(test_people::FASTER),
            Table::NamesPeopleSlow => test_people::table(test_people::AS_PRODUCTION),
            Table::Net => test_net::table(),
            Table::Nts => test_nts::table(),
            Table::NtsKept => test_nts::kept_table(),
            Table::Rpc => test_rpc::table(),
            Table::Time => test_time::table(),
            Table::Clock => test_time::clock_table(),
            Table::TimeKept => test_time::kept_table(),
            Table::KeyTwice => {
                let server = self.whole().into_iter().map(|(_, e)| e);
                [devices::device_manager(), devices::power_key()]
                    .into_iter()
                    .chain(server)
                    .collect()
            }
            // The device manager's turn comes after what fails. It asks for
            // the watchdog's driver too, which gets no start.
            Table::KeyWaits => {
                let mut clients = self.whole().into_iter().map(|(_, e)| e);
                let first = clients.next();
                first
                    .into_iter()
                    .chain([
                        devices::device_manager(),
                        devices::watchdog(),
                        devices::power_key(),
                    ])
                    .chain(clients)
                    .collect()
            }
            Table::EntropyLoad => {
                let clients = self.whole().into_iter().map(|(_, e)| e);
                [
                    service::entropy(),
                    devices::device_manager(),
                    devices::pcie(),
                ]
                .into_iter()
                .chain(service::sources())
                .chain(clients)
                .collect()
            }
            Table::Keys | Table::KeysPurposes => test_keys::table(self.whole()),
            Table::KeysWait => test_keys::on_request(self.whole()),
            Table::KeysRoot => test_keys::with_a_second_disk(self.whole()),
            Table::Full => test_keys::full(),
            Table::Input => test_input::table(),
            Table::InputShow => test_input::show(),
            Table::Authz => test_authz::table(self.whole()),
            Table::AuthzMemory => test_authz::with_memory(self.whole()),
            Table::Screen => test_screen::table(),
            Table::ScreenMemory => test_screen::with_memory(),
            Table::Chain => test_chain::table(self.whole()),
            Table::Shell => test_shell::table(),
            Table::ShellNode => test_shell::table_with_node(),
            Table::ScreenInput => test_screen::with_input(),
            Table::GpuScreen => test_screen::with_gpu_and_keys(),
            Table::FullScreen => test_screen::full(),
            Table::Founding => test_ceremony::founding(),
            Table::Founded => test_ceremony::founded(),
            Table::FoundedAsked => test_ceremony::founded_asked(),
            Table::Login => test_login::table(self.whole()),
            Table::Dm => test_dm::table(),
            Table::DmClients => test_dm::with_clients(),
            Table::LoginWindow => test_login_window::table(),
            Table::LoginHostile => test_login_window::with_poser(),
            Table::JobHanded => test_programs::table(),
            _ => self.whole().into_iter().map(|(_, e)| e).collect(),
        }
    }

    /// The times of its shutdown's phases, for these entries of it.
    fn phases_ms(self, entries: &[Entry]) -> Phases {
        let servers = |ms| {
            let mut all = SHORT;
            // Phase 3 (`aspis_boot::shutdown::Phase::Servers`).
            all[2] = ms;
            all
        };
        match self {
            Table::Main
            | Table::Failures
            | Table::Hold
            | Table::Devices
            | Table::Faults
            | Table::Memory
            | Table::Attack
            | Table::Entropy
            | Table::EntropyBus
            | Table::StoreStart
            | Table::Store
            | Table::StorePower
            | Table::StoreMemory
            | Table::StorePressure
            | Table::DisplayNone
            | Table::Display
            | Table::DisplayHold
            | Table::DisplayBusy
            | Table::DisplayTree
            | Table::DisplaySpeed
            | Table::Gpu
            | Table::Supervise
            | Table::Names
            | Table::NamesSlow
            | Table::NamesKept
            | Table::NamesKeptSlow
            | Table::NamesFull
            | Table::NamesLate
            | Table::Servers
            | Table::PdpServes
            | Table::PdpEnds
            | Table::PdpLimits
            | Table::PdpTimes
            | Table::PdpSizes
            | Table::PdpRestore
            | Table::PdpProduction
            | Table::Enforce
            | Table::Node
            | Table::NamesPeople
            | Table::NamesPeopleSlow
            | Table::Net
            | Table::Nts
            | Table::NtsKept
            | Table::Rpc
            | Table::Time
            | Table::Clock
            | Table::TimeKept
            | Table::Key
            | Table::EntropyLoad
            | Table::Keys
            | Table::KeysPurposes
            | Table::KeysWait
            | Table::KeysRoot
            | Table::Full
            | Table::Input
            | Table::InputShow
            | Table::Authz
            | Table::AuthzMemory
            | Table::Screen
            | Table::ScreenMemory
            | Table::Chain
            | Table::Shell
            | Table::ShellNode
            | Table::ScreenInput
            | Table::GpuScreen
            | Table::Founding
            | Table::Founded
            | Table::FoundedAsked
            | Table::FullScreen
            | Table::Dm
            | Table::DmClients
            | Table::Login
            | Table::LoginWindow
            | Table::LoginHostile
            | Table::JobHanded => table::phases_of(entries),
            Table::Power => servers(4_500),
            Table::Hang => servers(LONG_FAULTY_MS + 3_000),
            Table::Press | Table::KeyTwice => servers(DEAF_MS),
            Table::Due => servers(SLOW_MS),
            Table::StopsLong => servers(3 * LONG_STOP_MS.1),
            Table::StopsLonger => servers(2 * LONGER_STOP_MS.1),
            Table::Loop | Table::Watched | Table::Unwatched | Table::KeyWaits => SHORT,
        }
    }

    /// The manifest that goes into an image.
    pub fn manifest(self) -> Manifest<'static> {
        let entries = self.entries();
        let phases_ms = self.phases_ms(&entries);
        table::manifest_with(entries, self.memory(), &phases_ms)
    }

    /// Whether the tool's rule 8, that an entry reserves what its spawn
    /// writes, is left out for the entry `name`: it is there to be too small.
    pub fn may_be_short(self, name: &str) -> bool {
        self == Table::Failures && name == "short"
    }
}

pub fn id(text: &str) -> Id {
    match text.parse::<ObjectId>() {
        Ok(id) => id.octets(),
        Err(e) => panic!("{text}: {e:?}"),
    }
}

/// An entry that does what the module of its name does, on `core`, with
/// 1 ms in 40 ms, and that may write to the log.
fn entry(name: &'static str, core: u16) -> (&'static str, Entry) {
    behaves(name, name, core)
}

/// The same for the module `behavior`.
fn behaves(name: &'static str, behavior: &str, core: u16) -> (&'static str, Entry) {
    let e = Entry::server(name, PROGRAM)
        .thread(Thread::on(core).budget_us(1_000, 40_000))
        .route("log", Resource::LogWrite)
        .env("BEHAVIOR", behavior);
    (name, e)
}

/// The same for an entry that does what another module does, and says its
/// own name.
fn doing(name: &'static str, does: &str, core: u16) -> (&'static str, Entry) {
    behaves(name, does, core).with(|e| e.env("NAME", name))
}

/// An entry that is asked to finish when the node shuts down, within
/// `within_ms`, and then `does` this, `after_ms` later (`stopping.rs`).
fn stopping(
    name: &'static str,
    core: u16,
    does: &str,
    after_ms: u32,
    within_ms: u32,
) -> (&'static str, Entry) {
    stopping_at(127, name, core, does, after_ms, within_ms)
}

/// The same for one that runs and serves at the priority `at`.
fn stopping_at(
    at: u8,
    name: &'static str,
    core: u16,
    does: &str,
    after_ms: u32,
    within_ms: u32,
) -> (&'static str, Entry) {
    let thread = Thread::on(core).priority(at).budget_us(1_000, 40_000);
    doing(name, "stopping", core).with(|e| {
        e.thread(thread)
            .serves("main", at)
            .lifecycle()
            .stop_within_ms(within_ms)
            .env("STOP", does)
            .env("STOP_MS", after_ms.to_string())
    })
}

/// A task: the end that its module has is what it is there for, and it isn't
/// started again (ADR 0082, rule 1). One that is never ready isn't ended
/// either.
fn once(of: (&'static str, Entry)) -> (&'static str, Entry) {
    of.with(|e| e.class(Class::Once))
}

/// Changes the entry of a pair.
trait With {
    fn with(self, f: impl FnOnce(Entry) -> Entry) -> Self;
}

impl With for (&'static str, Entry) {
    fn with(self, f: impl FnOnce(Entry) -> Entry) -> Self {
        (self.0, f(self.1))
    }
}

fn main() -> Vec<(&'static str, Entry)> {
    let store = |groups: &[&str]| vec![allows(id(STORE_ID), 1, Some(groups))];
    let expected: Vec<String> = DONE
        .iter()
        .map(|(who, what)| format!("{who}:{what}"))
        .collect();
    vec![
        entry("store", 0).with(|e| {
            // It answers its first `mint` 2 s late, on machines that may be
            // slow.
            e.thread(Thread::on(0).budget_us(1_000, 25_000))
                .serves("store", 127)
                .ready_within_ms(20_000)
        }),
        entry("offer", 1).with(|e| {
            e.thread(Thread::on(1).budget_us(1_000, 25_000))
                .serves("offer", 127)
                .keep_slots(5)
                .keep_pages(4)
                .env(KEEP_ORIGINAL, "1")
        }),
        entry("client-a", 1).with(|e| {
            e.grant("store", "store", "store", Some(ROLE_OF_A), {
                store(&["read", "write"])
            })
            .offered("counter", "offer", 1, id(COUNTER_ID), 1)
            .env("ROLE", ROLE_OF_A.to_string())
        }),
        entry("client-b", 2).with(|e| e.grant("store", "store", "store", None, store(&["write"]))),
        entry("gate", 2).with(|e| e.condition("gate-open", 1)),
        entry("after-gate", 3).with(|e| e.waits_for(condition("gate-open"))),
        entry("driver", 3).with(|e| e.on_request().env("note", "from the manifest")),
        // It touches 400 pages of its 512, and all of them would be past
        // its limit.
        once(entry("hungry", 2))
            .with(|e| e.pages(256, 512).env("BORROW", "400").env("OBJECT", "600")),
        entry("threads", 0).with(|e| e.share(0, 2_000, 40_000)),
        // Not one of them is there on every machine. It looks at its table
        // too, which is larger than the others'.
        entry("objects", 1).with(|e| {
            e.table_bits(10)
                .route("seed", Resource::Seed)
                .route("tree", Resource::DeviceTree)
                .route("information", Resource::BootInformation)
                .route("screen", Resource::Framebuffer)
                .image_data("image", &aspis_fonts::shipped::FILES)
        }),
        once(entry("late", 3)).with(|e| e.may_be_late().ready_within_ms(500)),
        once(entry("crash", 1)),
        entry("done", 0).with(|e| {
            e.env("EXPECT", expected.join(",")).grant(
                "store",
                "store",
                "store",
                None,
                store(&["read"]),
            )
        }),
    ]
}

fn failures() -> Vec<(&'static str, Entry)> {
    vec![
        // The root server lends down to its floor, and then refuses. The
        // limit is past all there is.
        once(entry("greedy", 3)).with(|e| {
            e.thread(Thread::on(3).budget_us(8_000, 40_000))
                .pages(256, 60_000)
                .env("BORROW", "3000")
                .env("OBJECT", "50000")
                .env("HOLD_MS", "1000")
        }),
        // Its reservation is there for it, whatever `greedy` has.
        entry("big", 2).with(|e| {
            e.thread(Thread::on(2).budget_us(4_000, 40_000))
                .pages(3_000, 3_000)
                .env("OBJECT", "2800")
        }),
        // Its job for programs is there when its spawn fails, and goes with it,
        // each of the four times.
        entry("short", 1).with(|e| {
            e.pages(16, 16)
                .pieces(19, 17)
                .programs(64, 64, 16)
                .programs_share(1, 1_000, 1_000_000)
                .never_debug()
        }),
        once(entry("forged", 1)).with(|e| e.executable(FORGED)),
        once(entry("panics", 2)),
        // While it runs, the next one starts, and it is over before `deaf`.
        // The root server first ends `greedy`, which takes it 2 s or more, so
        // the flood lasts longer than that on a slow host too.
        once(entry("flood", 3)).with(|e| {
            e.thread(Thread::on(3).budget_us(2_000, 40_000))
                .pages(1_200, 2_048)
                .env("PAGES", "1024")
                .env("FOR_MS", "5000")
        }),
        once(entry("crowd", 1)).with(|e| {
            // Its threads are on three cores, so that many fault before the
            // first fault has stopped them all.
            e.share(1, 2_000, 40_000)
                .share(2, 1_000, 40_000)
                .share(3, 1_000, 40_000)
                .sched_control("control_0", 1)
                .sched_control("control_1", 2)
                .sched_control("control_2", 3)
                .env("THREADS", "20")
                .env("AFTER_MS", "2000")
        }),
        entry("lender", 2).with(|e| {
            e.thread(Thread::on(2).budget_us(2_000, 40_000))
                .pages(256, 4_096)
                .ready_within_ms(20_000)
                .env("OBJECT", "1000")
                .env("STEP", "8")
                // `greedy` is over by then.
                .env("AFTER_MS", "1000")
                .env("EVERY_MS", "25")
        }),
        // It answers no `mint`, so each run is ended, and it runs again as
        // often as the default bound lets it.
        entry("deaf", 2).with(|e| e.serves("deaf", 127).ready_within_ms(1_000)),
        entry("deaf-client", 1).with(|e| {
            e.grant("deaf", "deaf", "deaf", None, {
                vec![allows(id(STORE_ID), 1, None)]
            })
        }),
        entry("last", 0),
    ]
}

fn hold() -> Vec<(&'static str, Entry)> {
    vec![
        // It handles its own thread's faults, so no refusal ends it.
        entry("asker", 1).with(|e| {
            e.share(1, 2_000, 40_000)
                .pages(512, 512)
                .ready_within_ms(20_000)
                .env("OBJECT", "600")
                .env("TIMES", "300")
        }),
        // It would be ended after four times as long, which is after the run.
        entry("never", 1).with(|e| e.critical().ready_within_ms(3_000)),
        // The harness refuses to see it start.
        entry("last", 0),
    ]
}

/// One entry for each way that a shutdown goes well (C72). `off` and `now`
/// ask for it. They are the first of the manifest, so the last of their
/// phase to be stopped: `off` still hears that its second request came too
/// late.
fn power() -> Vec<(&'static str, Entry)> {
    let asks = |name| {
        doing(name, "asks", 0).with(|e| e.on_request().route("power", Resource::RootInterface))
    };
    let still = |e: Entry| e.env("TURN_MS", "0");
    vec![
        asks("off"),
        asks("now").with(|e| e.env("WITHIN_MS", "0")),
        stopping("disk", 1, "finishes", 0, 2_000).with(|e| still(e).stops(StopPhase::Storage)),
        // The first question of `power-early` that anybody answers.
        stopping("files", 2, "finishes", 0, 1_500).with(still),
        stopping("names", 3, "finishes", 100, 1_000).with(still),
        stopping("half", 1, "unfinished", 0, 1_500).with(still),
        stopping("card", 2, "finishes", 0, 2_000).with(|e| still(e).stops(StopPhase::Device)),
        stopping("vault", 3, "finishes", 0, 1_000)
            .with(|e| still(e).stops(StopPhase::Secrets).never_debug()),
        // Neither is asked. A shutdown stops both.
        doing("plain", "last", 0),
        doing("work", "last", 1).with(|e| e.stops(StopPhase::Workload)),
    ]
}

/// How long `hang`'s `faulty` may take, which is longer than the whole
/// shutdown may in its run.
const LONG_FAULTY_MS: u32 = 60_000;

/// Entries that hold a shutdown up as they can (C72). B waits for `mute`'s
/// answer to a `mint` all the while, so `held` never starts.
fn hang() -> Vec<(&'static str, Entry)> {
    let still = |e: Entry| e.env("TURN_MS", "0");
    vec![
        // Each of its turns takes 600 ms, and 10 calls wait for theirs. It
        // serves above its clients.
        stopping_at(200, "busy", 0, "finishes", 0, 2_000).with(|e| {
            e.stops(StopPhase::Storage)
                .env("TURN_MS", "600")
                .env("MINTS", "1")
        }),
        stopping("mute", 0, "deaf", 0, 500)
            .with(|e| still(e).env("MINTS", "1").ready_within_ms(60_000)),
        stopping_at(254, "spinner", 0, "spins", 0, 500).with(still),
        // Nobody waits so long for one that has ended.
        stopping("faulty", 0, "faults", 0, LONG_FAULTY_MS).with(still),
        // It answers after nobody waits any more.
        stopping("tardy", 0, "finishes", 1_500, 1_000).with(still),
        stopping("vault", 0, "never", 0, 1_000)
            .with(|e| still(e).stops(StopPhase::Secrets).never_debug()),
        doing("callers", "callers", 0).with(|e| {
            e.share(0, 2_000, 40_000)
                .env("PRIORITY", "127")
                .env("PERIOD_US", "1000000")
                .stops(StopPhase::Workload)
                .ready_within_ms(30_000)
                .sched_control("control", 0)
                .grant("busy", "busy", "main", None, {
                    vec![allows(id(COUNTER_ID), 1, None)]
                })
        }),
        doing("held", "last", 0).with(|e| {
            e.grant("mute", "mute", "main", None, {
                vec![allows(id(COUNTER_ID), 1, None)]
            })
        }),
    ]
}

/// How long `press`'s one server doesn't answer.
const DEAF_MS: u32 = 30_000;

/// The power key, and a server that holds the shutdown up meanwhile (C72).
/// `noisy`, which only one run starts, calls the root server all the time,
/// just under the key. It is the last of its phase to be stopped.
fn press() -> Vec<(&'static str, Entry)> {
    vec![
        doing("noisy", "callers", 1).with(|e| {
            e.on_request()
                .route("power", Resource::RootInterface)
                .thread(Thread::on(1).priority(126).budget_us(1_000, 40_000))
                .share(1, 12_000, 40_000)
                .sched_control("control", 1)
                .env("PRIORITY", "126")
                // More than the root server can answer.
                .env("PERIOD_US", "40000")
        }),
        stopping("mute", 0, "deaf", 0, DEAF_MS).with(|e| e.env("TURN_MS", "0")),
        doing("key", "key", 0).with(|e| {
            e.on_request()
                .route("power", Resource::PowerKey)
                .stops(StopPhase::Last)
        }),
    ]
}

/// The place of the first client in `entropy`'s table: the service is before
/// it.
const CLIENTS_FROM: usize = 1;

/// The entropy service's clients (C21). By the order of the table, `sources`
/// sees the service before anything has opened its gate, on a processor
/// without RNDRRS. It is ready once it has seen it all, and then the others
/// start.
fn entropy() -> Vec<(&'static str, Entry)> {
    let of = |groups: &[&str]| vec![allows(randomness::ID, randomness::META.major, Some(groups))];
    let source = || vec![allows(source::ID, source::META.major, None)];
    let grant = |e: Entry, name: &str, role, what| {
        e.grant(name, service::ENTROPY, service::MAIN, role, what)
    };
    // A request for physical entropy takes at most 1 ms on a slow machine, so
    // that a budget of 2 ms has room for it.
    let client = |name, does| {
        doing(name, does, 0).with(|e| e.thread(Thread::on(0).budget_us(2_000, 40_000)))
    };
    // They wait for the gate, as every client in production will. Which of
    // the table's entries it is, since the number of its grant
    // follows from that, and the octets that the seed hook gives it from the
    // number.
    let draws = |name, at: usize| {
        client(name, "draws").with(|e| {
            let e = grant(e, "entropy", None, of(&["draw", "keys"]));
            e.waits_for(condition(service::GATE))
                .ready_within_ms(60_000)
                .env("ENTRY", (CLIENTS_FROM + at).to_string())
        })
    };
    vec![
        client("sources", "sources").with(|e| {
            let e = grant(e, "entropy", None, of(&["draw", "keys"]));
            // The role of a virtio random number generator, and of none.
            let e = grant(e, "source", Some(1), source());
            let e = grant(e, "unfit", Some(255), source());
            // A longer budget, as a source has, so that few of its requests
            // are cut (`programs/test-entry/src/sources.rs`).
            e.thread(Thread::on(0).budget_us(10_000, 100_000))
                .route("restore", Resource::RestoreSignal)
                .ready_within_ms(60_000)
        }),
        draws("draws", 1),
        // At the same time.
        draws("draws-too", 2).with(Entry::without_previous),
    ]
}

/// The clients of the entropy service where the driver of a virtio random
/// number generator is its source (C21), on a processor without RNDRRS. The
/// monitor starts the last two, while there is no source and no output.
fn entropy_bus() -> Vec<(&'static str, Entry)> {
    let draw = || {
        allows(
            randomness::ID,
            randomness::META.major,
            Some(&["draw", "keys"]),
        )
    };
    let client =
        |e: Entry, role, what| e.grant("entropy", service::ENTROPY, service::MAIN, role, what);
    let after = |e: Entry| {
        e.waits_for(condition(service::GATE))
            .ready_within_ms(60_000)
            .thread(Thread::on(0).budget_us(2_000, 40_000))
    };
    vec![
        doing("early", "prefix", 0).with(|e| e.env("PREFIX", "tagged")),
        // One grant for both interfaces, as the storage server has it. The
        // role is that of a seed which the last run kept.
        doing("kept", "kept", 0).with(|e| {
            let give = allows(source::ID, source::META.major, None);
            let role = Some(SourceKind::PERSISTED_SEED.0.into());
            client(after(e), role, vec![draw(), give]).keep_pages(1)
        }),
        doing("pause", "pause", 0).with(|e| {
            client(after(e), None, vec![draw()])
                .on_request()
                .route("restore", Resource::RestoreSignal)
        }),
        doing("in-the-pause", "prefix", 0).with(|e| after(e).on_request().env("PREFIX", "random")),
    ]
}

/// Eight clients that ask the entropy service at once
/// (`programs/test-entry/src/load.rs`; C21), each with 5 ms in 100 ms on a
/// core of its own, if there are as many. `load-1` is the last, so when it is
/// ready all the others wait for what it begins.
fn entropy_load() -> Vec<(&'static str, Entry)> {
    let clients = [
        ("hasty", "hasty"),
        ("load-2", "usual"),
        ("load-3", "keys"),
        ("load-4", "usual"),
        ("load-5", "usual"),
        ("load-6", "keys"),
        ("load-7", "usual"),
        ("load-1", "first"),
    ];
    let of = |groups| vec![allows(randomness::ID, randomness::META.major, Some(groups))];
    (0..)
        .zip(clients)
        .map(|(core, (name, load))| {
            doing(name, "load", core).with(|e| {
                let e = e
                    .waits_for(condition(service::GATE))
                    .ready_within_ms(60_000)
                    .thread(Thread::on(core).budget_us(5_000, 100_000))
                    .grant(
                        "entropy",
                        service::ENTROPY,
                        service::MAIN,
                        None,
                        of(&["draw", "keys"]),
                    )
                    .env("LOAD", load);
                match load {
                    "first" => e.route("restore", Resource::RestoreSignal),
                    _ => e,
                }
            })
        })
        .collect()
}

/// The name service of a table (C23): as [`names::server`] has it, and in
/// [`Table::Names`] with a budget five times as often.
fn name_service(of: Table) -> Entry {
    let e = names::server();
    if of == Table::NamesSlow {
        return e;
    }
    e.thread(
        Thread::on(names::CORE)
            .priority(names::NAMES_AT)
            .budget_us(1_000, 20_000),
    )
}

/// How often the clients of the name service make the calls that they repeat
/// (C23).
struct Repeats {
    /// Each of `names-a`'s three measured calls.
    calls: u32,
    /// The streams that `names-b` opens and closes.
    watches: u32,
}

/// More streams than the service's table has slots left, so a slot or an
/// eventcount that stays behind for each of them ends it.
const REPEATS: Repeats = Repeats {
    calls: 100,
    watches: 250,
};
/// With 1% of a core the service has some 5 turns in 100 ms.
const FEW: Repeats = Repeats {
    calls: 20,
    watches: 4,
};

/// The clients of the name service (C23), in the order that
/// `programs/test-entry/src/names/mod.rs` tells of. Each finds it at the
/// prefix `/` of its namespace, but for `names-crowd`, which has none.
///
/// **One client's start costs at most 6 calls of the root server's on the
/// service:** a `mint` for each grant, and an `allow` for each interface in
/// it. They have the service's 10 s together ([`names::server`]). `names-b`
/// has 6.
fn names_clients(repeat: Repeats) -> Vec<(&'static str, Entry)> {
    let client = |name, behavior, core| {
        behaves(name, behavior, core).with(|e| e.ready_within_ms(60_000).env("NAME", name))
    };
    let tree = |e: Entry, groups: &[&str]| {
        let allowed = allows(directory::ID, directory::META.major, Some(groups));
        e.grant("tree", names::NAMES, names::ENDPOINT, None, vec![allowed])
    };
    vec![
        client("names-crowd", "names/crowd", 1).with(|e| {
            // Two of its threads are on core 1, and one is on core 3, with
            // 1 ms in 20 ms each.
            tree(e, &["lookup"])
                .share(1, 5_000, 40_000)
                .share(3, 2_000, 40_000)
                .sched_control("control_1", 1)
                .sched_control("control_3", 3)
                .env("calls", "10000")
        }),
        client("names-a", "names/a", 1).with(|e| {
            tree(e, &["lookup", "list", "change"])
                .namespace("/", "tree")
                .namespace("/self", "tree")
                .systype(Systype::Native)
                .env("calls", repeat.calls.to_string())
                // A minute of them, four in a second.
                .env("ticks", "240")
        }),
        client("names-b", "names/b", 3).with(|e| {
            let list = || Some(&["lookup", "list"][..]);
            let network = allows(directory::ID, directory::META.major, list());
            let describes = allows(base::ID, base::META.major, None);
            tree(e, &["lookup", "list"])
                .grant(
                    "network",
                    names::NAMES,
                    names::ENDPOINT,
                    Some(NETWORK_ROLE),
                    vec![network],
                )
                .grant(
                    "service",
                    names::NAMES,
                    names::ENDPOINT,
                    None,
                    vec![describes],
                )
                .namespace("/", "tree")
                .namespace("//", "network")
                .env("watches", repeat.watches.to_string())
        }),
    ]
}

/// The policy decision point's program under the name `name`, on the core
/// `core`, with a share of it, and with no grant: it does what the variable
/// `BEHAVIOR` says, and ends (C26a).
///
/// Its heap of 48 MiB and its stack of 1 MiB take a page only when it is first
/// touched. The limit has room for as much of both as `pdp-ends` uses, whose
/// `full-heap` finds it. The two that measure may have as many as the service.
fn pdp_of(name: &str, core: u16, (budget, period): (u32, u32)) -> Entry {
    Entry::server(name, PDP)
        .thread(Thread::on(core).budget_us(budget, period))
        .pages(1_024, 8_192)
        .class(types::Class::Once)
        .ready_within_ms(150_000)
        .route("log", Resource::LogWrite)
}

/// Each way in which the policy decision point's process ends (C26a;
/// `std-programs/pdp/src/ends.rs`). None is critical, so the boot goes on.
/// Together they have 58% of a core, since on a machine with one core they all
/// share that. The first has a second thread, with a share of its own on
/// another core. The trial asks an engine with two policies, and loads a policy
/// that is too deep.
fn pdp_ends() -> Vec<Entry> {
    let share = (1_200, 20_000);
    let one =
        |name: &str, core, behavior: &str| pdp_of(name, core, share).env("BEHAVIOR", behavior);
    vec![
        one("pdp-std", 1, "std")
            .share(1, share.0, share.1)
            .share(2, 2_000, 20_000)
            .sched_control("control_0", 2),
        one("pdp-trial", 3, "trial"),
        one("pdp-early-map", 2, "early-map"),
        one("pdp-panic", 3, "panic"),
        one("pdp-exit", 1, "exit"),
        one("pdp-abort", 2, "abort"),
        one("pdp-full-heap", 3, "full-heap"),
        one("pdp-deep-stack", 1, "deep-stack"),
    ]
}

/// The worst inputs known, measured (C26a; `std-programs/pdp/src/limits.rs`).
/// It has as much of a core as the rules let it: the root server's threads
/// need the rest, on a machine with one core.
fn pdp_limits() -> Entry {
    pdp_of("pdp-limits", 2, LIMITS_SHARE)
        .pages(1_024, 14_336)
        .ready_within_ms(570_000)
        .env("BEHAVIOR", "limits")
}

/// The slowest questions known (C32; `std-programs/pdp/src/times.rs`), at the
/// share that the service has (`entries::pdp`).
fn pdp_times() -> Entry {
    pdp_of("pdp-times", 2, (8_000, 20_000))
        .pages(1_024, 14_336)
        .ready_within_ms(570_000)
        .env("BEHAVIOR", "times")
}

/// 66 % of a core, which is all that the root server's 34 % leave in a test
/// build.
const LIMITS_SHARE: (u32, u32) = (13_200, 20_000);

/// The most that `due`'s `slow` may take.
const SLOW_MS: u32 = 15_000;

/// An entry whose restart comes due while the node shuts down, since `slow`
/// takes 10 s to finish (C72).
fn due() -> Vec<(&'static str, Entry)> {
    vec![
        // First, so that its job is stopped after `slow`'s, and could run.
        doing("flaky", "flaky", 2)
            .with(|e| e.env("AFTER_MS", "1000").restart_bound(3, 60_000, 4_000)),
        stopping("slow", 1, "finishes", 10_000, SLOW_MS).with(|e| e.env("TURN_MS", "0")),
    ]
}

/// How long an entry of `supervise` may go without an answer: the least that
/// a manifest may say.
const LIVENESS_MS: u32 = 4_000;

/// What the root server does by itself when an entry ends (C73; ADR 0082,
/// rules 1 to 4).
///
/// - `two` ends the first run of `one` in the middle of `between`'s start,
///   which has its grant from `one` by then and waits for that of `two`. The
///   start is given up, and comes again once `one` is back.
/// - `follows` and `stays` hold a grant on `one` too. Only `follows` has it
///   with `restart_with`, so its run ends with `one`'s, and the other goes on.
/// - `fails` says that it failed, and `loops` ends in each run.
/// - The first runs of `mute` and `hollow` hang, and are ended for that (rule
///   7). `busy` works all the time, and is never ended, although its queue is
///   never empty: at the boot thread's own priority, no question would come
///   to its turn.
fn supervise() -> Vec<(&'static str, Entry)> {
    let on = |e: Entry, manager| {
        e.grant(manager, manager, "main", None, {
            vec![allows(id(COUNTER_ID), 1, None)]
        })
    };
    let manager = |name, core| {
        doing(name, "keeper", core).with(|e| e.serves("main", 127).ready_within_ms(20_000))
    };
    vec![
        manager("one", 0),
        doing("follows", "held", 1).with(|e| on(e, "one").restart_with()),
        doing("stays", "held", 2).with(|e| on(e, "one")),
        manager("two", 3).with(|e| on(e, "one").env("ENDS", "1")),
        doing("between", "last", 1).with(|e| on(on(e, "one"), "two")),
        entry("fails", 2),
        doing("loops", "flaky", 3).with(|e| e.env("AFTER_MS", "300")),
        // It stops taking calls after its first answer.
        stopping("mute", 2, "finishes", 0, 500).with(|e| {
            e.liveness_ms(LIVENESS_MS)
                .env("TURN_MS", "0")
                .env("DEAF_AFTER", "1")
        }),
        // Its worker loops, in the boot thread's second question.
        doing("hollow", "passive", 0).with(|e| {
            e.thread(Thread::on(0).priority(130).budget_us(1_000, 40_000))
                .share(0, 2_000, 40_000)
                .serves_passively("main", 120)
                .lifecycle()
                .liveness_ms(LIVENESS_MS)
                .env("SPINS_AT", "2")
        }),
        // It works, and ten threads at 127 wait for its turns at any moment.
        stopping_at(200, "busy", 0, "finishes", 0, 2_000).with(|e| {
            e.liveness_ms(LIVENESS_MS)
                .env("TURN_MS", "300")
                .env("MINTS", "1")
        }),
        doing("callers", "callers", 0).with(|e| {
            on(e, "busy")
                .share(0, 2_000, 40_000)
                .sched_control("control", 0)
                .env("PRIORITY", "127")
                .env("PERIOD_US", "1000000")
        }),
        doing("last", "last", 0),
    ]
}

/// How long the watchdog of these tables waits before its first stage runs
/// out, in milliseconds: the hardware resets the node after two of them. A
/// production node's waits longer, but there the PCIe driver has more time to
/// be ready, and nobody waits for the reset.
///
/// The run `hung-kernel` needs a line of the boot thread's before that reset,
/// and only one. It comes 5 s (`SLOW_ANSWER_MS`) after the thread asked for the
/// next pet, a quarter of this time after the last: so 3.7 s before the reset,
/// on a machine that takes no time itself. The next line would come 1.2 s after
/// it.
const WATCH_MS: u32 = 5_000;
const _: () = {
    let (watch, slow) = (WATCH_MS as u64, SLOW_ANSWER_MS);
    let asked = watch / PETS;
    assert!(asked + slow + 3_000 <= 2 * watch && asked + 2 * slow > 2 * watch);
};

/// The watchdog's driver, and the device manager that asks for it.
fn watched(timeout_ms: u32) -> [Entry; 2] {
    [
        devices::device_manager().ready_within_ms(WATCH_MS),
        devices::watchdog().critical().watches(timeout_ms),
    ]
}

/// After how long each server of [`Table::StopsLong`] finishes, and its deadline.
/// Three of them take 15 s, and the hardware waits for 10. The deadline is under
/// what one step may take with a watchdog of 5 s, 7.25 s
/// (`aspis_boot::guard::longest_step_ms`).
const LONG_STOP_MS: (u32, u32) = (5_000, 7_000);
/// The same of [`Table::StopsLonger`]: two of them take 140 s, and the hardware
/// waits for 120.
const LONGER_STOP_MS: (u32, u32) = (70_000, 80_000);
const _: () = assert!(3 * LONG_STOP_MS.0 > 2 * WATCH_MS);
const _: () = assert!(2 * LONGER_STOP_MS.0 > 2 * devices::WATCHDOG_MS);

/// So many servers that each take their time to finish, and an entry that asks
/// for a shutdown. **It gives a test as the reason:** after a request of a
/// person's the next boot says nothing of the last (`aspis_boot::reboots::ends`).
fn stops_long(servers: usize, (after, within): (u32, u32)) -> Vec<(&'static str, Entry)> {
    let slow = ["slow-1", "slow-2", "slow-3"].into_iter().take(servers);
    let slow = slow.zip(1..);
    let slow = slow.map(|(name, core)| {
        stopping(name, core, "finishes", after, within).with(|e| e.env("TURN_MS", "0"))
    });
    let off = doing("off", "asks", 0);
    let off = off.with(|e| e.on_request().route("power", Resource::RootInterface));
    slow.chain([off]).collect()
}

/// Production's entries without `network-time`, which has a table of its own
/// ([`Table::Nts`]). The runs of [`Table::Servers`] have the user network, and no
/// image that could ask a server on the internet may have a way there.
fn without_network_time() -> impl Iterator<Item = Entry> {
    let all = entries::production().into_iter();
    all.filter(|e| !e.is(entries::net::NETWORK_TIME))
}

/// The clients that keep a production image's servers busy: one of the fault
/// runs', for the boot disk, and one for the memory server and the entropy
/// service. All of production but `network-time` comes before them, with its
/// watch over the node.
/// The card's driver has the IP server, and takes one client at a time.
///
/// So has the boot disk (`aspis.block`), and one of these reads it all the
/// time. So the storage server, which has it otherwise, must have nothing to
/// write once it is ready: it has no client here.
fn servers() -> Vec<(&'static str, Entry)> {
    let of_drivers = test_devices::load().into_iter();
    let mut all: Vec<_> = of_drivers
        .filter(|(name, _)| *name == "t-load-boot-disk")
        .collect();
    let draw = allows(
        randomness::ID,
        randomness::META.major,
        Some(&["draw", "keys"]),
    );
    all.push(doing("uses", "uses", 2).with(|e| {
        e.waits_for(condition(service::GATE))
            .grant("entropy", service::ENTROPY, service::MAIN, None, vec![draw])
            .thread(Thread::on(2).budget_us(2_000, 40_000))
            .pages(256, 4_096)
            .ready_within_ms(60_000)
            .env("OBJECT", "3000")
            .env("EVERY_MS", "20")
    }));
    all
}

/// The same without the reader of the boot disk, whose one client is the
/// storage server then, as in a production image. That server has a client,
/// whose object the disk's next boot must find.
fn key() -> Vec<(&'static str, Entry)> {
    let mut all = servers();
    all.retain(|(name, _)| *name != "t-load-boot-disk");
    // Less time than in its own table, so that all of it fits on one core.
    let slow = |e: Entry| e.thread(Thread::on(1).budget_us(1_000, 40_000));
    let first = test_store::first().into_iter();
    all.extend(first.map(|(name, e)| (name, slow(e))));
    all
}

/// A critical entry that the root server can't keep running. It starts once
/// the watchdog is armed.
fn storms() -> (&'static str, Entry) {
    doing("storms", "flaky", 2).with(|e| {
        e.waits_for(ready(WATCHDOG))
            .env("AFTER_MS", "0")
            .critical()
            .restart_bound(1, 10_000, 100)
    })
}

/// A critical entry that is never ready, so that the boot never gets past it.
fn falls() -> (&'static str, Entry) {
    doing("falls", "crash", 2).with(|e| e.critical().restart_bound(1, 10_000, 100))
}

/// A server that holds up the shutdown that the power key began, until the key
/// is pressed once more. By then it is another press for certain, on the node's
/// own clock: `aspis_boot::shutdown::PRESS_MS` have passed since the
/// server was asked, which was after the first press.
fn holds() -> (&'static str, Entry) {
    stopping("holds", 0, "never", HOLDS_MS, DEAF_MS).with(|e| e.env("TURN_MS", "0"))
}
const HOLDS_MS: u32 = 1_500;
const _: () = assert!(HOLDS_MS as u64 > PRESS_MS);

/// One whose every end is a reboot.
fn dies() -> (&'static str, Entry) {
    doing("dies", "last", 1).with(|e| e.class(Class::Reboot))
}

/// The store starts with no more than its low watermark, so the first page
/// that the memory server lends has it give an original.
fn memory() -> Vec<(&'static str, Entry)> {
    let server = entries::memory::entries();
    let server = server.into_iter().map(|e| ("memory", e));
    let before = [entry("early", 0).with(|e| {
        // Over three minutes, one page after the other.
        e.pages(256, 5_600)
            .env("BORROW", "300")
            .env("OBJECT", "5000")
            .env("EVERY_MS", "40")
    })];
    let after = [
        // These run side by side, since each waits most of the time for its
        // own share of the server's. The first waits longest. It wants two
        // originals' worth of pages.
        once(entry("throng", 0)).with(|e| {
            e.without_previous()
                .waits_for(ready("memory"))
                .share(0, 4_200, 40_000)
                .table_bits(10)
                .pieces(20, 19)
                .pages(768, 40_000)
                .ready_within_ms(280_000)
                .env("EACH", "1000")
        }),
        // Room for one piece of each size, and not much more.
        once(entry("pieces", 0)).with(|e| {
            e.without_previous()
                .waits_for(ready("memory"))
                .share(0, 2_000, 40_000)
                .pages(256, 34_000)
                .ready_within_ms(280_000)
        }),
        entry("borrow", 2).with(|e| {
            e.without_previous()
                .waits_for(ready("memory"))
                .pages(256, 1_024)
                .ready_within_ms(280_000)
                .env("OBJECT", "400")
                .env("CALL", "100")
                .env("LIMIT", "1000")
        }),
        // Each has a pager of its own, and more pages than it may hold. They
        // too wait most of the time.
        paged("cache", 2).with(|e| {
            e.pages(256, 512)
                .env("OBJECT", "700")
                .env("CLEAN", "3")
                .env("ROUNDS", "2")
                .env("HOLDS", "0")
                .env("UP", "0")
        }),
        // Its service job may have what the run may, the piece of 64 pages
        // included, and has 64 pages beside the run.
        paged("narrow", 3).with(|e| {
            e.pages(256, 512)
                .env(SERVICE_LIMIT, (512 + 64).to_string())
                .env("OBJECT", "600")
                .env("CLEAN", "3")
                .env("ROUNDS", "1")
                .env("HOLDS", "0")
                .env("UP", "1")
        }),
        // The server gives its pager 5 s in all, and then refuses.
        paged("silent", 2).with(|e| {
            e.share(2, 1_000, 40_000)
                .pages(256, 512)
                .env("OBJECT", "700")
                .env("LEAST_MS", "4900")
                .env("MOST_MS", "10000")
        }),
        paged("liar", 3).with(|e| {
            e.share(3, 1_000, 40_000)
                .pages(256, 512)
                .env("OBJECT", "700")
                .env("LEAST_MS", "0")
                .env("MOST_MS", "10000")
        }),
        entry("last", 0).with(|e| {
            ["pieces", "throng", "cache", "narrow", "silent", "liar"]
                .into_iter()
                .fold(e, |e, name| e.waits_for(ready(name)))
        }),
    ];
    before.into_iter().chain(server).chain(after).collect()
}

/// An entry with a pager on a thread of its own, which starts once the memory
/// server is there, with a share for both threads.
fn paged(name: &'static str, core: u16) -> (&'static str, Entry) {
    entry(name, core).with(|e| {
        e.without_previous()
            .waits_for(ready("memory"))
            .share(core, 2_000, 40_000)
            .ready_within_ms(280_000)
            .env("CORE", core.to_string())
    })
}

/// What the memory server goes by in the table `attack`: little time for
/// reclaim and for a pager, so that each wait has a near end, but enough for
/// the pager of `cache` at its small share; batches of twice the default, so
/// that `greedy` soon has all; and the least low watermark, so that the store
/// takes no original early.
const ATTACKED: Memory = Memory {
    headroom_pages: 5_120,
    server: types::Memory {
        low_watermark_pages: 3_072,
        reclaim_within_ms: 2_000,
        pressure_wait_ms: 100,
        pager_within_ms: 2_000,
        lending_batch_pages: 128,
    },
};

/// How many originals the pool has in the table `attack`: one that `reuse`
/// uses, and another whole one, without which it would get no piece as large.
const ATTACKED_ORIGINALS: u64 = 2;
/// The pages of an original.
const ORIGINAL: u64 = 16_384;

/// A module of `programs/test-entry/src/attack/`.
fn attacks(name: &'static str, core: u16) -> (&'static str, Entry) {
    behaves(name, &format!("attack/{name}"), core)
}

fn attack() -> Vec<(&'static str, Entry)> {
    let server = entries::memory::entries();
    let server = server.into_iter().map(|e| {
        let e = e.env(POOL_ORIGINALS, ATTACKED_ORIGINALS.to_string());
        ("memory", e)
    });
    let after = [
        // It holds dirty pages that `greedy` can have, once its pager has
        // written them back.
        entry("cache", 2).with(|e| {
            // Its pager has twice the usual, since others wait for it.
            e.share(2, 3_000, 40_000)
                .env("PAGER_US", "2000")
                .pages(256, 2_048)
                .ready_within_ms(60_000)
                .condition("cache-is-whole", 1)
                .env("CORE", "2")
                .env("OBJECT", "500")
                .env("CLEAN", "0")
                .env("ROUNDS", "1")
                .env("HOLDS", "1")
        }),
        once(attacks("reuse", 0)).with(|e| {
            e.without_previous()
                .waits_for(ready("memory"))
                .pages(256, 20_000)
                .ready_within_ms(60_000)
        }),
        once(attacks("flood", 3)).with(|e| floods(e, 3, 8_192, 0)),
        // It grows while the other two flood the memory server. It is done
        // before `greedy` starts, since only 64 pages are promised to it.
        attacks("steady", 2).with(|e| {
            e.thread(Thread::on(2).priority(60).budget_us(1_000, 40_000))
                .pages(256, 4_096)
                .condition("steady-grew", 1)
                .env("TIMES", "40")
                .env("PAGES", "64")
                .env("EVERY_MS", "250")
        }),
        once(attacks("copier", 2)).with(|e| floods(e, 2, 2_048, 5_000)),
        once(attacks("late", 0)),
        attacks("quiet", 0).with(|e| e.condition("quiet-has-its-pages", 1)),
        attacks("greedy", 3).with(|e| {
            e.waits_for(condition("steady-grew"))
                .waits_for(ready("cache"))
                .thread(Thread::on(3).budget_us(1_000, 80_000))
                .share(3, 6_000, 40_000)
                .pages(256, 70_000)
                .ready_within_ms(120_000)
                .env("OBJECT", "65000")
                .env("LEAST", (ATTACKED_ORIGINALS * ORIGINAL).to_string())
        }),
        attacks("victim", 0).with(|e| e.ready_within_ms(60_000)),
        entry("last", 0).with(|e| {
            e.waits_for(condition("quiet-has-its-pages"))
                .waits_for(condition("cache-is-whole"))
        }),
    ];
    server.chain(after).collect()
}

/// `flood` and `copier`: room for 8,192 capabilities, and threads as high as
/// they may call.
fn floods(e: Entry, core: u16, copies: u32, copy_ms: u32) -> Entry {
    let main = Thread::on(core).budget_us(1_000, 80_000);
    e.thread(main.max_priority(190))
        .share(core, 2_000, 40_000)
        .pieces(20, 19)
        .ready_within_ms(60_000)
        .env("CORE", core.to_string())
        .env("COPIES", copies.to_string())
        .env("COPY_MS", copy_ms.to_string())
}
