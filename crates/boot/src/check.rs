// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot manifest's checks (ADR 0073, rules 2 and 8; C19).
//!
//! [`check`] is one function. `tools/boot-manifest` runs it on what it
//! writes, so a bad table fails the build, and the root server runs it on
//! what it reads, so a bad manifest stops the boot with its reason. What
//! differs between the two is in [`Inputs`].
//!
//! | Rule | What must hold |
//! |---|---|
//! | 1 | Names are unique, and `root.<entry>.<key>` reads in one way |
//! | 2 | Each executable is in the image |
//! | 3 | Entries need only earlier ones, or ones started on request, with no cycle |
//! | 4 | A server runs at least as high as its callers, the root server included |
//! | 5 | Each core's shares fit, with the root server's, and each main thread fits its share |
//! | 6 | Budgets are at least 1 ms, which every platform takes |
//! | 7 | The reserved pages fit in half of the smallest machine |
//! | 8 | An entry reserves what its spawn writes (the tool alone) |
//! | 9 | The service pieces fit in their half of the bank, and each piece holds its parts |
//! | 10 | The root server's slots hold the grants, endpoints and offers |
//! | 11 | A manager's and a client's tables hold the grants |
//! | 12 | The seed and the pool go to one entry. The restore eventcount goes to the entropy service, by its role, and to at most one other. A role is a node service's |
//! | 13 | An entry whose end reboots the node is critical |
//! | 14 | None. It refused what wasn't built yet, and all of that is built: a passive endpoint since C21, a cache job since C22 |
//! | 15 | No deadline is 0: nothing could meet it |
//! | 16 | A condition's entry isn't of class `once`: a condition ends with its run, so whoever waits would have to look in time. Nor is one that others have a grant or an offered session of: after its clean exit nothing starts it again, and they could never start |
//! | 17 | In a shutdown, no entry stops after one that it has a grant or an offered session of. One with `last` never stops |
//! | 18 | At most 4 routes give the root server's interface for shutdown: `root_interface` and `power_key` count together |
//! | 19 | A shutdown's phases, and the root server's own work beside them, take at most [`LONGEST_MS`] before the deadline scale. The phases that no request shortens have some time |
//! | 20 | The questions of a shutdown's phase fit in its time |
//! | 21 | An entry with the phase `secrets` has `never_debug`, so its memory is cleared. One with `last` hasn't: the shutdown would end it while others still use it |
//! | 22 | What the entries with `never_debug` may hold has a bound, since a shutdown ends their jobs |
//! | 23 | No route and no grant gives `aspis.lifecycle`: only the root server stops a server |
//! | 24 | A namespace's prefixes are clean paths, each once, and each has a grant of the entry's |
//! | 25 | An entry with a `power_key` route has the phase `last`: whoever says that the key was pressed again runs until the power goes |
//! | 26 | An entry with a `power_key` route calls above every thread of any other with `root_interface` or `status`: the three routes lead to one endpoint, whose callers wait by priority |
//! | 27 | The entry that gets the pool is the memory server: its end reboots the node, it serves an endpoint, and no other entry calls a server above the lowest of its endpoints |
//! | 28 | With such an entry, the low watermark covers what every job may always borrow, and the headroom covers the low watermark |
//! | 29 | A cache job's limit, its piece and the memory server's rows fit, and its entry comes after the memory server |
//! | 30 | A passive endpoint is served by another thread than the main one, which is its guardian: the main thread runs above it, and the entry's share has room for the guardian's spare context |
//! | 31 | `liveness_ms` is at least 4 s, and its entry has `lifecycle`, in whatever phase it stops: the question comes on that session |
//! | 32 | What a critical entry can't start without is critical: its managers, those that offer it a session, and the makers of the conditions it waits for. So one that stays away reboots the node by its own class |
//! | 33 | An entry with a `restart_with` grant is of class `restart` |
//! | 34 | A `restart_bound` allows 1 to 8 restarts, in a window of at least 1 s, after a first wait from 10 ms to the window. The waits together take at most half of the window: else a server that ends as soon as it is up never ends too often, and is started again until its run numbers are used up |
//! | 35 | The watchdog's entry is critical, since nobody else could pet an armed one. Its timeout is at least every manager's `ready_within_ms`: the root server pets it, and waits as long for a manager |
//! | 36 | A path prefix leads to the root that its path says. With a grant on the name service that names no object, `//` and what is below it takes the role [`NETWORK_ROLE`], and every other path no role or [`TRUSTED_ROLE`] |
//! | 37 | The page with the disk's key goes to one entry, whose program is the storage server ([`DISK_KEY_PROGRAM`]), and each entry of that program gets it. The entry has `never_debug` and stops in the phase `storage`, after which the page is cleared |
//! | 38 | Only the network server has a grant marked `remote`, by its program ([`NETWORK_PROGRAM`]). The grant's endpoint takes such grants, and no interface that it allows is `[local]` or `[kernel]`: what comes with it comes from other nodes |
//! | 39 | `fewest_cores` is 1 to 8. A critical entry may need more than one: it is critical where it starts. An entry has no less than one it can't start without: a manager of its, one that offers it a session, or the maker of a condition it waits for. Rule 5 leaves an entry out where there are fewer cores than it needs |
//! | 40 | The page with the genesis slot's key goes to one entry, whose program is the key service ([`SLOT_KEY_PROGRAM`]), and each entry of that program gets it. The entry has `never_debug`, so its memory is cleared in a shutdown, before the page is. It has a grant on the entry that gets the page with the disk's key, so a node without a store goes on without it, for want of its manager |
//! | 41 | An entry that reads the log (`log_read`) has it once, and has `never_debug`: the log may name people, and whoever reads it keeps some of it. The programs that may are those of [`LOG_READERS`], each in one entry. In a test build one entry of another program may too, such as the driver of a second console, which shows the log to whoever is at the line |
//! | 42 | At most one entry gets a session of `aspis.status` (`status`), and once. For rule 26 it is as one with `root_interface`, whose endpoint it calls |
//! | 43 | A grant with `start_without` isn't one with `restart_with`: a run that began without its manager can't end with it. The entry never waits for that manager, so rules 3, 17, 32 and 39 don't count such a grant. The others do |
//! | 44 | With a watchdog, no step of a shutdown may take longer than the hardware waits after the last time that it was armed ([`guard::longest_step_ms`]): neither a question's `stop_within_ms`, nor what the clear of an entry with `never_debug` should take at the most ([`slow_clear_ms`]) |
//! | 45 | Only the process manager is `never_given_up`, by its program ([`PROGRAMS_PROGRAM`](programs::PROGRAMS_PROGRAM)). It is of class `restart` and not critical, has `liveness_ms` and no `restart_bound`, and each grant of its is one with `restart_with` or `start_without`: so nothing but the end of its run numbers leaves it stopped, and it holds up no manager |
//! | 46 | None yet: the number is kept for a check that comes with the next part of the work on the Raspberry Pi 4 |
//! | 47 | A route to the initial image (`image_data`) names one entry of it or more, each once, and each is there and is data. In a production build the programs that get such a route are those of [`IMAGE_READERS`] |
//! | 48 | A programs' job goes to one entry, the process manager but in a test build, with sizes that fit, `never_debug`, the control of each core it has a share of, none of them the trusted one, and a grant on the entropy service if there is one |
//!
//! `lifecycle` counts as the entry's offer number 0, of `aspis.lifecycle`,
//! for rules 4 and 10. So do the pool as number 1, of `aspis.memory.manage`,
//! and being the watchdog's as number 1, of `aspis.watchdog`
//! ([`own_offers`]). No entry can be both.
//!
//! A manifest's bounds are its types', which the decoder holds. The
//! function also takes one made in memory, whose sequences no decoder
//! counted, so it counts the entries itself.

use core::fmt;

use aspis_object_id::well_known::{self, Use};
use kmem::untyped::{ENDPOINT_BITS, JOB_BITS, MEMORY_OBJECT_BITS, MIN_BITS, MIN_RADIX, SLOT_BITS};
use ksched::share::{Refused, Share, Used};
use ksched::time::{MAX_PERIOD_US, MAX_SHORTEST_US};

use crate::ENTRIES;
use crate::env;
use crate::guard;
use crate::manifest::types::{
    Class, Condition, Entry, Grant, Jobs, Manifest, Name, Resource, Served, Share as EntryShare,
    Start, StopPhase, Wait,
};
use crate::programs;
use crate::shutdown::{self, LONGEST_MS, Phase, WORK_MS, slow_clear_ms};
use crate::supervise::{MAX_RESTARTS, waits_ms};
use aspis_interfaces::LOCAL;
use aspis_interfaces::aspis::lifecycle::v1 as lifecycle;
use aspis_interfaces::aspis::memory::manage::v1 as manage;
use aspis_interfaces::aspis::watchdog::v1 as watchdog;
use idl_rt::view::Seq;
use idl_rt::wire::Id;

/// The most cores a node has, and so a manifest is checked for.
pub const MAX_CORES: usize = 8;

/// The priority of the root server's boot thread, which calls every
/// manager: the bottom of the system servers' band.
pub const BOOT_PRIORITY: u8 = 64;
/// The highest priority an entry may use. The root server's serving
/// threads run above it.
pub const MAX_PRIORITY: u8 = 254;

/// What each of the root server's threads takes of core 0, as a budget and
/// a period in microseconds: 30% in all.
pub const ROOT_SHARES: [(u32, u32); 3] = [
    // The boot thread. It works at the boot, and when an entry starts or
    // ends, so what it lacks costs time and nothing else.
    (3_000, 20_000),
    // The thread that serves `aspis.manager`.
    (1_000, 10_000),
    // The thread that takes the kernel's messages.
    (1_000, 20_000),
];
/// What a test build's boot monitor takes besides: 2%.
pub const MONITOR_SHARE: (u32, u32) = (1_000, 50_000);
/// What the thread that serves `aspis.device_authority` takes of core 0
/// (C20b): 1%. A device manager asks for some eight drivers in a boot. On
/// QEMU the first run's requests took 220 to 260 ms each, two or three of
/// these periods, and a later run's 36 to 104 ms. The drivers start side by
/// side meanwhile, so nothing waits for the last request but the last driver.
pub const DEVICES_SHARE: Option<(u32, u32)> = Some((1_000, 100_000));
/// What the thread that serves `aspis.root` takes of core 0 (C72): 1%. It
/// says when a shutdown begins, and keeps its share through one.
pub const SHUTDOWN_SHARE: Option<(u32, u32)> = Some((1_000, 100_000));
/// What the thread that runs a shutdown takes of core 0. It has nothing
/// before one begins. Then the boot thread, which is suspended, gives up
/// its share: this and [`BOOT_LEFT`] are exactly the first of
/// [`ROOT_SHARES`]. So nothing else is asked for less, or refused.
pub const RUNNER_SHARE: (u32, u32) = (2_800, 20_000);
/// What the suspended boot thread keeps in a shutdown: 1%. A server that it
/// was in a call to has its context, and goes on with this.
pub const BOOT_LEFT: (u32, u32) = (1_000, 100_000);

/// The shortest budget, in microseconds: the longest that any platform's
/// shortest budget may be, so every platform takes it.
pub const MIN_BUDGET_US: u32 = MAX_SHORTEST_US as u32;

/// The most pages the entries' reservations, their keep memory and the
/// store's headroom may take: 512 MiB, half of the smallest test machine.
pub const MAX_PAGES: u64 = (512 << 20) / kmem::PAGE_SIZE;
/// The free pages below which the root job lends no more: 4 MiB. The root
/// server's own threads' page tables come from them, and it must never fault.
pub const FLOOR_PAGES: u64 = 1024;
/// The pages a memory request gets at least, if they fit (ADR 0074, rule
/// 10).
pub const BATCH_PAGES: u64 = 64;
/// The least headroom of the store: the floor, and one batch to lend. With
/// less, an entry could be refused every page past its reservation, whatever
/// its limit says, on a machine whose memory leaves nothing over.
pub const MIN_HEADROOM_PAGES: u64 = FLOOR_PAGES + BATCH_PAGES;
/// The least low watermark of the store, with a memory server. Below the
/// watermark it lends only what some job has as its floor, so the pages that
/// it keeps back, and 64 for each of 32 jobs, are under it (ADR 0074, rule
/// 10). `aspis_memory` has the same number, which a test compares.
pub const MIN_LOW_WATERMARK_PAGES: u32 = 1_024 + 32 * 64;
/// The pages added to a keep object's and its page index's, for the
/// kernel's other records in the service job.
pub const KEEP_OTHER_PAGES: u64 = 7;

/// The entries' half of the bank, as a power of two in octets.
pub const BANK_BITS: u8 = 24;

/// The grants and offered sessions the root server has slots for.
pub const MAX_GIVEN: usize = 128;
/// The sessions one entry may offer.
pub const MAX_OFFERS: usize = 3;
/// The offer that an entry with `lifecycle` makes: its number, its
/// interface and its major.
pub const LIFECYCLE_OFFER: (u16, Id, u16) = (0, lifecycle::ID, lifecycle::MAJOR);
/// The offer that the entry with the pool makes, to the root server itself:
/// no route names it.
pub const MANAGE_OFFER: (u16, Id, u16) = (1, manage::ID, manage::MAJOR);
/// The same, of the watchdog's entry.
pub const WATCHDOG_OFFER: (u16, Id, u16) = (1, watchdog::ID, watchdog::MAJOR);
/// The grants one manager may have: `aspis-call`'s limit for now.
pub const MAX_MANAGER_GRANTS: usize = 16;

/// The role of a grant on the name service that leads to `//`. One without a
/// role leads to `/` (ADR 0078, rule 10). `aspis_names::server` has the same
/// number, which a test of `tools/boot-manifest` compares.
pub const NETWORK_ROLE: u32 = 1;
/// The role of a grant on the name service that leads to `/` without a token,
/// also where the name service checks people (ADR 0078, rule 6). It is for the
/// servers that the check itself needs. One without a role leads there too, but
/// such a name service wants tokens for it. `aspis_names::server` has the same
/// number, which the same test compares.
pub const TRUSTED_ROLE: u32 = 2;

/// The routes that may give the root server's interface, `aspis.root`.
pub const MAX_ROOT_HOLDERS: usize = 4;
/// The least time for the phases that stop devices and clear secrets.
pub const MIN_KEPT_PHASE_MS: u32 = 500;
/// The most pages that the entries with `never_debug` may hold together,
/// their pieces aside: 160 MiB. A shutdown ends their jobs, with no deadline.
/// 96 MiB are the display server's limit (C45a), of which it borrows nearly all,
/// and only for the pictures of the windows that are there. With each of its
/// limits reached it has 82 MiB, which took up to 4.0 s to clear in QEMU on the
/// development machine. [`WORK_MS`] has room for that
/// beside the other servers'. **Whoever raises this looks at that one again.**
///
/// Production's servers with the key service, the display server and the two
/// drivers of its keyboard and its tablet together may hold 136 MiB and 196
/// pages. **The rest, 23.2 MiB, is too little for the window manager:** it, the
/// process manager with its shells and the node manager may hold 47 MiB, so 23.8 are
/// missing, before a login has its servers. No production image can have them all
/// with this. A test of `tools/boot-manifest` has the sums.
///
/// The realm's provider doesn't fit either: it alone may hold 26,690 pages, which
/// are 104 MiB. **Production gets
/// 288 MiB once it has the login,** and 40 s for the root server's own work, after a
/// measurement with every server at its full size (ADR 0081, Consequences).
pub const MAX_CLEARED_PAGES: u64 = (160 << 20) / kmem::PAGE_SIZE;
/// The same in a test build, 320 MiB, for a node on which people log in (C38,
/// C46a; the boot test's table `login-window`): that one has the realm's provider
/// too, whose limit is 104 MiB, dm with 27 and the process manager with 17 for itself and
/// its shells, all with the rows that production is to have, and the display server with 138, for a screen of
/// up to 1920x1200. What is cleared is
/// what they have touched, and not their limits: 64 MiB of the provider's for a hash,
/// and of the display server's what the screen and the windows need. The boot test
/// measures it against [`WORK_MS`](crate::shutdown::WORK_MS).
pub const MAX_CLEARED_PAGES_OF_TESTS: u64 = (320 << 20) / kmem::PAGE_SIZE;

/// The objects that a storage server may have open, each of which needs
/// [`CACHE_ROW_BITS`] of the cache job's piece for its records
/// (`aspis-storage`'s table).
pub const CACHE_ROWS: u64 = 32;
/// What an open object's records take, as a power of two in octets.
pub const CACHE_ROW_BITS: u8 = MIN_BITS;
/// The least piece of a cache job, as a power of two in octets.
pub const MIN_CACHE_PIECE_BITS: u8 = CACHE_ROW_BITS + CACHE_ROWS.ilog2() as u8;
/// The jobs that a memory server lends to at most, besides its own: it has
/// 32 rows, and one is left for a job that ends while its entry's next run
/// starts (`aspis-memory`'s table; C83).
pub const MAX_LENT_JOBS: usize = 31;

/// The least `liveness_ms`: the root server asks four times as often, and
/// gives each question a second.
pub const MIN_LIVENESS_MS: u32 = 4_000;
/// The shortest window and the shortest first wait of a `restart_bound`.
pub const MIN_WINDOW_MS: u32 = 1_000;
pub const MIN_BACKOFF_MS: u32 = 10;

/// The capability table's sizes, as a power of two in slots: from what the
/// spawn engine makes to what the network server may need.
pub const TABLE_BITS: core::ops::RangeInclusive<u8> = 8..=12;

/// The program that calls from other nodes come through, and which alone may
/// have grants marked `remote`.
pub const NETWORK_PROGRAM: &str = "network-server";

/// The capabilities an entry with a keep node, or with keep memory, gets
/// besides its own.
pub const KEEP: &str = "keep";
pub const KEEP_MEMORY: &str = "keep_memory";
/// The capabilities an entry with a cache job gets besides its own: untyped
/// memory of that job, new in each run; and if a memory server lends to the
/// job, the session with which the process registers there as its pager
/// (`aspis.memory.pager`).
pub const CACHE_MEMORY: &str = "cache_memory";
pub const CACHE_PAGER: &str = "cache_pager";
/// The variable of the boot test's by which an entry gets an original of the
/// pool's in its keep node, at the slot that it says. A production root
/// server doesn't know it.
pub const KEEP_ORIGINAL: &str = "KEEP_ORIGINAL";
/// The variable of the boot test's by which the pool has only so many
/// originals, the largest. The others stay unused, and aren't in the store
/// either. An entry can then take all that there is in a short time. A
/// production root server doesn't know it.
pub const POOL_ORIGINALS: &str = "POOL_ORIGINALS";
/// The variable of the boot test's that sets the limit of an entry's service
/// job, in pages. Down to [`instance_limit`], the kernel takes it, and then
/// it binds before the run's own, since the service job's other memory counts
/// too. A production root server doesn't know it.
pub const SERVICE_LIMIT: &str = "SERVICE_LIMIT";

/// The executable whose entry gets the page with the disk's key (rule 37):
/// the boot stub gives a page exactly when the image has it
/// (`initfs::STORAGE_SERVER_NAME`).
pub const DISK_KEY_PROGRAM: &str = "storage-server";
/// The executable whose entry gets the page with the genesis slot's key (rule
/// 40): the boot stub makes that page exactly when the image has it
/// (`initfs::KEY_SERVICE_NAME`).
pub const SLOT_KEY_PROGRAM: &str = "key-service";
/// The executables that may read the log in every build (rule 41), each in one
/// entry: the display server, which shows it on the console, and the node
/// manager, which shows it to people who may see it. These are the names of the
/// programs, and not of their entries. A test of `tools/boot-manifest` compares
/// them.
pub const LOG_READERS: [&str; 2] = ["display-svg", "node-manager"];
/// The executables that may read the initial image's data entries in a
/// production build (rule 47): the font service, which reads the font files.
pub const IMAGE_READERS: [&str; 1] = ["font-service"];
/// The exit status of the storage server's run if there is nothing for it in
/// this boot: it was given no page, and the disk has no place for a store. The
/// root server then goes on without it ([`crate::plan`]). To every other
/// entry, and in a boot with a page, it is an exit like any other.
pub const NOTHING_TO_DO: u64 = 3;

/// Which numbers of online cores a manifest is checked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cores {
    /// Every number from 1 to [`MAX_CORES`]: the tool.
    Any,
    /// This many: the root server.
    Online(usize),
}

/// Which root server the manifest is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flavor {
    Production,
    /// With the boot monitor, which takes [`MONITOR_SHARE`].
    Test,
}

impl Flavor {
    /// The most pages that the entries with `never_debug` may hold together.
    pub const fn max_cleared_pages(self) -> u64 {
        match self {
            Flavor::Production => MAX_CLEARED_PAGES,
            Flavor::Test => MAX_CLEARED_PAGES_OF_TESTS,
        }
    }

    /// The root server's shares of core 0.
    fn root_shares(self) -> impl Iterator<Item = (u32, u32)> {
        let monitor = matches!(self, Flavor::Test).then_some(MONITOR_SHARE);
        ROOT_SHARES
            .into_iter()
            .chain(DEVICES_SHARE)
            .chain(SHUTDOWN_SHARE)
            .chain(monitor)
    }
}

/// What a spawn of an entry takes, which only the tool knows before the
/// spawn: it has the ELF files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spawn {
    /// The free pages the instance job needs (`aspis_spawn::pages`), with
    /// an environment of a page.
    pub pages: u64,
    /// The octets the spawn engine makes from the instance piece, with an
    /// environment and a table of 2^8 slots.
    pub skeleton: u64,
}

/// Gives what a spawn of an entry takes, or None for one that rule 8
/// leaves alone.
pub type SpawnOf<'i> = &'i dyn Fn(&Entry<'_>) -> Option<Spawn>;

/// What a check needs besides the manifest.
#[derive(Clone, Copy)]
pub struct Inputs<'i> {
    /// Whether the image has an executable of this name.
    pub executable: &'i dyn Fn(&str) -> bool,
    /// Whether it has an entry of this name that is data.
    pub data: &'i dyn Fn(&str) -> bool,
    pub cores: Cores,
    pub flavor: Flavor,
    /// Rule 8's: none at boot, where the same count is made as each entry
    /// starts, and a shortfall fails that entry alone.
    pub spawn: Option<SpawnOf<'i>>,
}

/// What a manifest that passes takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sums {
    /// The octets of the bank's half, of 2^[`BANK_BITS`].
    pub bank: u64,
    /// The pages, of [`MAX_PAGES`], the headroom included.
    pub pages: u64,
}

/// Why a manifest is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// The entry at fault, by its place in the manifest. None when it is
    /// the manifest as a whole, or a condition.
    pub entry: Option<usize>,
    pub reason: Reason,
}

/// A refusal's reason. Its [`fmt::Display`] is a sentence without a
/// subject, for a log line after the entry's name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// More entries than the type allows.
    TooManyEntries,
    // Rule 1.
    /// The entry's name, or a condition's, isn't one part of a kernel
    /// argument's key.
    BadName,
    DuplicateName,
    /// Two conditions have one name.
    DuplicateCondition,
    /// A capability's name isn't one.
    BadCapabilityName,
    /// Two capabilities of the entry have one name.
    DuplicateCapabilityName,
    /// The environment doesn't read, or sets a name the system gives.
    BadEnvironment(env::Error),
    // Rule 2.
    NoExecutable,
    // Rule 3.
    /// A wait, a grant, an offered route or a condition names no entry.
    UnknownEntry,
    /// A wait names no condition.
    UnknownCondition,
    /// What the entry needs starts in its turn, at or after the entry's.
    NotEarlier,
    /// The entry needs itself, through others.
    Cycle,
    // Rule 4.
    /// A priority isn't in order: the main thread's and `calls_at` are at
    /// most `max_priority`, which is at most [`MAX_PRIORITY`].
    BadPriority,
    /// The thread that serves an endpoint can't run at its `serves_at`.
    ServesTooHigh,
    /// The manager serves the entry below its `calls_at`.
    ServedTooLow,
    /// The entry is a manager, and serves the root server too low.
    ServesRootTooLow,
    /// A grant names an endpoint its manager doesn't serve, or a route an
    /// offer of an entry that serves nothing. Or the entry has `lifecycle`
    /// or the pool, or is the watchdog's, and serves nothing.
    UnknownEndpoint,
    // Rule 5.
    /// The shares of a core pass what the root server leaves of it.
    CoreFull {
        core: usize,
        cores: usize,
    },
    /// The main thread's budget doesn't fit the entry's share of its core.
    PastShare {
        cores: usize,
    },
    // Rule 6.
    /// A budget is under [`MIN_BUDGET_US`].
    ShortBudget,
    /// A period is under its budget, or over an hour.
    BadPeriod,
    // Rule 7.
    /// The manifest reserves more than [`MAX_PAGES`].
    TooManyPages,
    /// The store's headroom is under [`MIN_HEADROOM_PAGES`].
    ShortHeadroom,
    /// `limit_pages` is under `pages`.
    LimitUnderPages,
    // Rule 8.
    /// `pages` doesn't cover what the entry's spawn writes.
    TooFewPages {
        needed: u64,
    },
    /// The instance piece doesn't hold what its spawn makes.
    InstancePieceTooSmall,
    // Rule 9.
    /// A piece's size, or the keep node's, isn't one there can be.
    BadSize,
    /// The service pieces pass 2^[`BANK_BITS`] octets.
    BankFull,
    /// The service piece doesn't hold its parts.
    ServicePieceTooSmall,
    // Rule 10.
    /// More than [`MAX_GIVEN`] grants and offered routes in all.
    TooManyGiven,
    TooManyEndpoints,
    /// The entry offers more than [`MAX_OFFERS`] sessions, those for the
    /// root server among them ([`own_offers`]).
    TooManyOffers,
    /// One offer's number is given different interfaces, by two routes, or
    /// by a route and the root server.
    OfferMismatch,
    // Rule 11.
    /// The entry has more than [`MAX_MANAGER_GRANTS`] grants of it. The
    /// entropy service has one more than the manifest says, the root
    /// server's own.
    TooManyGrants,
    /// The entry gets more capabilities than a process can be given.
    TooManyCapabilities,
    /// A grant allows an interface and major twice.
    AllowedTwice,
    // Rule 12.
    /// Another entry gets the seed already.
    SecondSeed,
    /// Another entry gets the pool already.
    SecondPool,
    /// The restore eventcount goes to an entry, and none is the entropy
    /// service.
    RestoreWithoutService,
    /// The entropy service, or another entry, gets the restore eventcount
    /// already.
    SecondRestore,
    /// The role isn't a node service's number (ADR 0070, rule 5).
    UnknownRole,
    /// Another entry has the role already.
    DuplicateRole,
    /// The route has a core and isn't one for scheduling control, or the
    /// other way round; or so for an offer, or for the names of data.
    BadRoute,
    // Rule 13.
    RebootNotCritical,
    // Rule 15.
    /// `ready_within_ms`, `stop_within_ms`, `liveness_ms`, a condition's
    /// `within_ms` or the watchdog's time is 0.
    NoTime,
    // Rule 16.
    /// The entry makes a condition, and is of class `once`.
    ConditionOfOnce,
    /// The entry is a manager, and is of class `once`.
    ManagerOfOnce,
    // Rule 17.
    /// A shutdown stops the entry after one that it uses.
    StopsAfter,
    // Rule 18.
    /// More than [`MAX_ROOT_HOLDERS`] routes for `root_interface` and
    /// `power_key`.
    TooManyRootHolders,
    // Rule 19.
    /// With [`WORK_MS`], the phases pass [`LONGEST_MS`].
    LongPhase,
    /// Phase 7 or 8 is under [`MIN_KEPT_PHASE_MS`].
    ShortPhase,
    // Rule 20.
    /// With the entry's `stop_within_ms`, its phase's questions pass the
    /// phase's time.
    StopsTooLong,
    // Rule 21.
    /// The entry's phase is `secrets`, and it isn't marked `never_debug`.
    SecretsNotCleared,
    /// The entry is marked `never_debug`, so a shutdown ends its jobs, and
    /// its phase is `last`, so nothing but the power may end it.
    LastCleared,
    // Rule 22.
    /// With the entry, the marked ones may hold more than
    /// [`MAX_CLEARED_PAGES`].
    TooMuchToClear,
    // Rule 23.
    /// A route or a grant of the entry's gives another's `aspis.lifecycle`.
    GivesLifecycle,
    // Rule 24.
    /// More prefixes than a startup block carries.
    TooManyPrefixes,
    /// A prefix isn't a clean absolute path of 1 to 48 octets.
    BadPrefix,
    /// Two prefixes are one path.
    DuplicatePrefix,
    /// A prefix names no grant of the entry's.
    UnknownGrant,
    /// The entry has a value of `SYSTYPE` and no prefix.
    SystypeAlone,
    // Rule 25.
    /// The entry has a `power_key` route, and a phase stops it.
    PowerKeyStops,
    // Rule 26.
    /// The entry has a `power_key` route, and another with `root_interface` or
    /// `status` may call as high as it does, and so hold its calls up.
    PowerKeyWaits,
    // Rule 27.
    /// The entry gets the pool, and isn't of class `reboot`.
    PoolNotReboot,
    // Rule 28.
    /// The low watermark is under [`MIN_LOW_WATERMARK_PAGES`].
    LowWatermark,
    /// The store's headroom is under the low watermark.
    HeadroomUnderWatermark,
    // Rule 29.
    /// The entry has no cache job, and gives it a limit or a piece.
    CacheWithoutPages,
    /// `cache_limit_pages` is under `cache_pages`.
    CacheLimitUnderPages,
    /// The cache job's piece isn't of a size there can be, or doesn't hold
    /// [`CACHE_ROWS`] objects' records.
    BadCachePiece,
    /// There is a memory server, and it has no row for each of the other
    /// entries and the cache jobs.
    TooManyLentJobs,
    /// The entry has a cache job, and comes before the memory server. A
    /// process that runs already can't be given [`CACHE_PAGER`], so the server
    /// would lend to the job and couldn't ask anybody for its pages.
    CacheBeforeMemoryServer,
    // Rule 30.
    /// The main thread serves a passive endpoint: nobody would be its
    /// guardian.
    PassiveByMain,
    /// A passive endpoint is served as high as the main thread runs, or
    /// higher, so its guardian couldn't get ahead of it.
    PassiveTooHigh,
    /// The entry's share of its main thread's core, less that thread's own
    /// budget, is under [`MIN_BUDGET_US`]: there is no room for the spare
    /// context.
    NoSpareShare {
        cores: usize,
    },
    // Rule 31.
    /// `liveness_ms` is under [`MIN_LIVENESS_MS`].
    ShortLiveness,
    /// The entry has `liveness_ms` and not `lifecycle`.
    LivenessNotAsked,
    // Rule 32.
    /// The entry is critical, and can't start without one that isn't.
    NeedsUncritical,
    // Rule 33.
    /// The entry has a `restart_with` grant, and isn't of class `restart`.
    RestartWithClass,
    // Rule 34.
    /// Its numbers aren't ones there can be.
    BadRestartBound,
    /// Its waits take more than half of its window.
    LongRestartWaits,
    // Rule 35.
    /// The watchdog's entry isn't critical.
    WatchdogNotCritical,
    /// The watchdog's timeout is under a manager's `ready_within_ms`.
    ShortWatchdog,
    // Rule 36.
    /// A prefix at `//` or below it has a grant for `/`, or another prefix one
    /// for `//`, or the grant's role leads to neither.
    WrongRoot,
    // Rule 37.
    /// Another entry gets the page with the disk's key already, or this one
    /// gets it twice.
    SecondDiskKey,
    /// The entry gets that page, and isn't of [`DISK_KEY_PROGRAM`].
    DiskKeyNotStorage,
    /// The entry gets it, and isn't marked `never_debug`.
    DiskKeyDebugged,
    /// The entry gets it, and stops in another phase than `storage`.
    DiskKeyPhase,
    /// The entry is of [`DISK_KEY_PROGRAM`], and doesn't get the page.
    StorageWithoutDiskKey,
    // Rule 38.
    /// A grant is marked `remote`, and the entry isn't the network server.
    RemoteNotNetwork,
    /// A grant marked `remote` is for an endpoint that takes none.
    RemoteNotTaken,
    /// A grant marked `remote` allows an interface that is `[local]` or
    /// `[kernel]`.
    RemoteLocal,
    // Rule 39.
    /// `fewest_cores` isn't one of 1 to [`MAX_CORES`].
    BadFewestCores,
    /// A node starts the entry with fewer cores than one that it can't start
    /// without.
    NeedsLeftOut,
    // Rule 40.
    /// Another entry gets the page with the slot's key already, or this one
    /// gets it twice.
    SecondSlotKey,
    /// The entry gets that page, and isn't of [`SLOT_KEY_PROGRAM`].
    SlotKeyNotKeys,
    /// The entry gets it, and isn't marked `never_debug`.
    SlotKeyDebugged,
    /// The entry gets it, and has no grant on the one that gets the page with
    /// the disk's key.
    SlotKeyWithoutStore,
    /// The entry is of [`SLOT_KEY_PROGRAM`], and doesn't get the page.
    KeysWithoutSlotKey,
    // Rule 41.
    /// The entry reads the log, its program isn't one of [`LOG_READERS`], and the
    /// build is no test build.
    ReadsLog,
    /// Another entry of its program reads the log already, or, if the program
    /// isn't one of [`LOG_READERS`], another entry of such a program.
    TooManyLogReaders,
    /// The entry gets the log to read twice.
    LogReadTwice,
    /// The entry reads the log, and isn't marked `never_debug`.
    LogReaderDebugged,
    // Rule 42.
    /// Another entry gets the session of `aspis.status` already, or this one
    /// gets it twice.
    SecondStatus,
    // Rule 43.
    /// A grant is `start_without` and `restart_with`.
    StartWithoutRestart,
    // Rule 44.
    /// The entry's `stop_within_ms`, or the clear of its memory, may take longer
    /// than the watchdog waits.
    OutlastsWatchdog,
    // Rule 45.
    /// The entry is `never_given_up`, and isn't the process manager's, or one that
    /// could be left stopped all the same.
    NeverGivenUp,
    // Rule 47.
    /// A route names an entry that the image doesn't have, or one that isn't
    /// data.
    NoData,
    /// A route names one entry twice.
    DataTwice,
    /// The entry reads the image, its program isn't one of [`IMAGE_READERS`], and
    /// the build is no test build.
    ReadsImage,
    // Rule 48.
    /// The limit of the entry's programs' job is under its reservation.
    ProgramsLimitUnderPages,
    /// The piece of the entry's programs' job isn't of a size there can be, or
    /// holds no program's job.
    BadProgramsPiece,
    /// The entry has a programs' job, its program isn't
    /// [`PROGRAMS_PROGRAM`](programs::PROGRAMS_PROGRAM), and the build is no test
    /// build.
    NotProcessManager,
    /// Another entry has a programs' job already.
    SecondPrograms,
    /// The entry has a programs' job, and isn't marked `never_debug`.
    ProgramsDebugged,
    /// The entry's programs get no share of a core, or one of a core whose
    /// scheduling control the entry doesn't get: nothing could run there.
    ProgramsCantRun,
    /// The entry has a programs' job, and no grant on the entropy service, from
    /// which the programs' request-ID prefixes come.
    ProgramsWithoutPrefixes,
    /// The entry's programs get a share of the trusted core.
    ProgramsOnTrustedCore,
    // The marks of C25, C29 and C49.
    /// The capability table's size isn't in [`TABLE_BITS`].
    BadTable,
    /// The trusted core is core 0, which a node with one core shares with
    /// everything, or one no node has.
    BadTrustedCore,
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use Reason::*;
        f.write_str(match *self {
            TooManyEntries => "has more than 32 entries",
            BadName => "has a name that isn't a lowercase letter, then letters, digits and '-'",
            DuplicateName => "has another entry's name",
            DuplicateCondition => "names two conditions alike",
            BadCapabilityName => "gives a capability a name that isn't one",
            DuplicateCapabilityName => "gives two capabilities one name",
            BadEnvironment(e) => {
                return write!(f, "has a bad environment: {e:?}");
            }
            NoExecutable => "names an executable that the image doesn't have",
            UnknownEntry => "names an entry that there isn't",
            UnknownCondition => "waits for a condition that there isn't",
            NotEarlier => "needs an entry that comes no earlier",
            Cycle => "needs itself, through what it needs",
            BadPriority => "has priorities out of order, or over 254",
            ServesTooHigh => "serves an endpoint above what its thread may run at",
            ServedTooLow => "calls a manager that serves it at a lower priority",
            ServesRootTooLow => "is a manager that serves below the root server's 64",
            UnknownEndpoint => "names an endpoint that its manager doesn't serve",
            CoreFull { core, cores } => {
                return write!(f, "passes what is left of core {core} of {cores}");
            }
            PastShare { cores } => {
                return write!(
                    f,
                    "has a main thread that passes the entry's share, with {cores} cores"
                );
            }
            ShortBudget => "has a budget under 1 ms",
            BadPeriod => "has a period under its budget, or over an hour",
            TooManyPages => "reserves more than 512 MiB in all",
            ShortHeadroom => "leaves the root server less than 1088 pages to lend and to keep",
            LimitUnderPages => "has a limit under its reservation",
            TooFewPages { needed } => {
                return write!(f, "reserves too few pages: its spawn needs {needed}");
            }
            InstancePieceTooSmall => "has an instance piece too small for its spawn",
            BadSize => "asks for a piece or a keep node of a size there can't be",
            BankFull => "passes the 16 MiB for the service pieces",
            ServicePieceTooSmall => "has a service piece too small for its parts",
            TooManyGiven => "passes 128 grants and offered sessions in all",
            TooManyEndpoints => "serves more than 2 endpoints",
            TooManyOffers => "offers more than 3 sessions",
            OfferMismatch => "gives one offer two interfaces",
            TooManyGrants => "is a manager with more than 16 grants",
            TooManyCapabilities => "gets more than 64 capabilities",
            AllowedTwice => "has a grant that allows one interface twice",
            SecondSeed => "is the second to get the seed",
            SecondPool => "is the second to get the pool",
            PoolNotReboot => "gets the pool, and its end doesn't reboot the node",
            LowWatermark => "has a low watermark under 3072 pages",
            HeadroomUnderWatermark => "has a headroom under its low watermark",
            RestoreWithoutService => {
                "gets the restore eventcount, and no entry is the entropy service"
            }
            SecondRestore => "is one too many to get the restore eventcount",
            UnknownRole => "has a role that isn't a node service's",
            DuplicateRole => "has another entry's role",
            BadRoute => "has a route whose core, offer or data doesn't fit its resource",
            RebootNotCritical => "reboots the node when it ends, and isn't critical",
            BadTable => "asks for a capability table that isn't of 2^8 to 2^12 slots",
            NoTime => "has a deadline of 0 ms, which nothing can meet",
            ConditionOfOnce => "makes a condition, and is a task that ends",
            ManagerOfOnce => "is a manager, and a task that ends",
            StopsAfter => "stops after an entry that it uses, in a shutdown",
            TooManyRootHolders => "is past the 4 routes for the root server's interface",
            LongPhase => "has a shutdown that could take over 240 s",
            ShortPhase => "gives a shutdown under 500 ms to stop devices or to clear secrets",
            StopsTooLong => "takes its phase of a shutdown past the phase's time",
            SecretsNotCleared => "stops with the secrets, and isn't marked never_debug",
            LastCleared => "is marked never_debug, and only the power may end it in a shutdown",
            TooMuchToClear => "passes what a shutdown may clear: 160 MiB, and 320 in a test build",
            GivesLifecycle => "gets a session to stop a server, which only the root server may do",
            TooManyPrefixes => "has more than 8 path prefixes",
            BadPrefix => "has a path prefix that isn't a clean path of up to 48 octets",
            DuplicatePrefix => "has one path prefix twice",
            UnknownGrant => "has a path prefix for a grant that it doesn't have",
            SystypeAlone => "has a SYSTYPE and no path prefix",
            WrongRoot => "has a path prefix whose grant doesn't lead to the root of that path",
            PowerKeyStops => "says that the power key was pressed, and stops before the power goes",
            PowerKeyWaits => {
                "says that the power key was pressed, no higher than one that may ask for a \
                 shutdown can call"
            }
            CacheWithoutPages => "sizes a cache job that it doesn't have",
            CacheLimitUnderPages => "has a cache job with a limit under its reservation",
            BadCachePiece => "has a cache job with a piece that isn't of 2^17 to 2^24 octets",
            TooManyLentJobs => "has a memory server, and more than 31 other entries and cache jobs",
            CacheBeforeMemoryServer => "has a cache job, and comes before the memory server",
            PassiveByMain => "serves a passive endpoint on its main thread, which must guard it",
            PassiveTooHigh => "serves a passive endpoint no lower than its main thread runs",
            NoSpareShare { cores } => {
                return write!(
                    f,
                    "has no share left for a passive server's spare context, with {cores} cores"
                );
            }
            ShortLiveness => "has under 4 s to answer whether it still takes calls",
            LivenessNotAsked => {
                "is to answer whether it still takes calls, and has no session to be asked on"
            }
            NeedsUncritical => "is critical, and needs an entry that isn't",
            RestartWithClass => "starts again with a manager, and isn't of class restart",
            BadRestartBound => {
                "has a restart bound that isn't 1 to 8 restarts, 1 s or more, and 10 ms or more"
            }
            LongRestartWaits => "has a restart bound whose waits take more than half of its window",
            WatchdogNotCritical => "drives the watchdog, and isn't critical",
            ShortWatchdog => "has a watchdog that a slow manager could set off",
            SecondDiskKey => "is the second to get the page with the disk's key",
            DiskKeyNotStorage => "gets the page with the disk's key, and isn't the storage server",
            DiskKeyDebugged => "gets the page with the disk's key, and isn't marked never_debug",
            DiskKeyPhase => "gets the page with the disk's key, and doesn't stop with the storage",
            StorageWithoutDiskKey => {
                "is the storage server, and doesn't get the page with the disk's key"
            }
            RemoteNotNetwork => "has a grant for other nodes' calls, and isn't the network server",
            RemoteNotTaken => "has a grant for other nodes' calls to a server that takes none",
            RemoteLocal => "has a grant for other nodes' calls of an interface of this node alone",
            BadFewestCores => "needs a number of cores that isn't one of 1 to 8",
            NeedsLeftOut => "needs an entry that is left out of a node with as few cores",
            SecondSlotKey => "is the second to get the page with the slot's key",
            SlotKeyNotKeys => "gets the page with the slot's key, and isn't the key service",
            SlotKeyDebugged => "gets the page with the slot's key, and isn't marked never_debug",
            SlotKeyWithoutStore => {
                "gets the page with the slot's key, and has no grant on the storage server"
            }
            KeysWithoutSlotKey => {
                "is the key service, and doesn't get the page with the slot's key"
            }
            ReadsLog => "reads the log, which its program may do in a test build alone",
            TooManyLogReaders => "reads the log, and another entry has its place",
            LogReadTwice => "gets the log to read twice",
            LogReaderDebugged => "reads the log, and isn't marked never_debug",
            SecondStatus => "is the second to get a session that says how the entries do",
            NeverGivenUp => {
                "is never to be given up, and isn't an ordinary process manager without a bound of its own"
            }
            StartWithoutRestart => "has a grant that is both start_without and restart_with",
            ProgramsLimitUnderPages => "has a job for programs with a limit under its reservation",
            BadProgramsPiece => {
                "has a job for programs with a piece that isn't of 2^16 to 2^24 octets"
            }
            NotProcessManager => {
                "has a job for programs, which the process manager alone may have but in a test \
                 build"
            }
            SecondPrograms => "is the second to have a job for programs",
            ProgramsDebugged => "has a job for programs, and isn't marked never_debug",
            ProgramsCantRun => {
                "has a job for programs with no share of a core whose control it gets"
            }
            ProgramsWithoutPrefixes => {
                "has a job for programs, and no grant on the entropy service for their prefixes"
            }
            ProgramsOnTrustedCore => "has a job for programs with a share of the trusted core",
            OutlastsWatchdog => "may take a step of a shutdown for longer than the watchdog waits",
            NoData => "names data that the image doesn't have, or that is no data there",
            DataTwice => "names data of the image twice",
            ReadsImage => "reads the image's data, which its program may do in a test build alone",
            BadTrustedCore => "has a trusted core that isn't one of 1 to 7",
        })
    }
}

/// The refusal of the entry at `entry`.
fn at(entry: usize, reason: Reason) -> Refusal {
    Refusal {
        entry: Some(entry),
        reason,
    }
}

/// The refusal of the whole manifest.
const fn whole(reason: Reason) -> Refusal {
    Refusal {
        entry: None,
        reason,
    }
}

/// What the other entries' checks read of an entry, so that a lookup
/// doesn't decode every entry again.
#[derive(Clone)]
struct Row<'a> {
    name: Name<'a>,
    in_order: bool,
    once: bool,
    critical: bool,
    fewest_cores: u8,
    stops: StopPhase,
    serves: Seq<'a, Served<'a>>,
}

/// The entries' rows, by their place.
struct Rows<'a>([Option<Row<'a>>; ENTRIES]);

impl<'a> Rows<'a> {
    fn of(m: &Manifest<'a>) -> Result<Rows<'a>, Refusal> {
        let mut rows = [const { None }; ENTRIES];
        if m.entries.len() > ENTRIES {
            return Err(whole(Reason::TooManyEntries));
        }
        for (e, row) in m.entries.iter().zip(rows.iter_mut()) {
            *row = Some(Row {
                name: e.name,
                in_order: e.start == Start::InOrder,
                once: e.class == Class::Once,
                critical: e.critical,
                fewest_cores: e.fewest_cores,
                stops: e.stops,
                serves: e.serves,
            });
        }
        Ok(Rows(rows))
    }

    fn iter(&self) -> impl Iterator<Item = (usize, &Row<'a>)> {
        self.0
            .iter()
            .enumerate()
            .filter_map(|(i, r)| Some((i, r.as_ref()?)))
    }

    fn find(&self, name: &str) -> Option<(usize, &Row<'a>)> {
        self.iter().find(|(_, r)| *r.name == *name)
    }
}

/// Checks `m` against every rule (module docs), and returns what it takes.
/// The first refusal found is returned, in no promised order.
pub fn check(m: &Manifest<'_>, inputs: &Inputs<'_>) -> Result<Sums, Refusal> {
    let rows = Rows::of(m)?;
    if m.trusted_core
        .is_some_and(|c| c == 0 || usize::from(c) >= MAX_CORES)
    {
        return Err(whole(Reason::BadTrustedCore));
    }
    if m.watchdog.as_ref().is_some_and(|w| w.timeout_ms == 0) {
        return Err(whole(Reason::NoTime));
    }
    conditions(m, &rows)?;
    lent_jobs(m)?;
    let mut sums = Sums {
        bank: 0,
        pages: u64::from(m.store_headroom_pages),
    };
    if sums.pages > MAX_PAGES {
        return Err(whole(Reason::TooManyPages));
    }
    if sums.pages < MIN_HEADROOM_PAGES {
        return Err(whole(Reason::ShortHeadroom));
    }
    let mut given = 0;
    for (i, e) in m.entries.iter().enumerate() {
        let is = |r: Result<(), Reason>| r.map_err(|reason| at(i, reason));
        is(names(i, &e, &rows))?;
        if !(inputs.executable)(&e.executable) {
            return Err(at(i, Reason::NoExecutable));
        }
        is(priorities(&e))?;
        is(budgets(&e))?;
        if e.ready_within_ms == 0 || e.stop_within_ms == 0 || e.liveness_ms == Some(0) {
            return Err(at(i, Reason::NoTime));
        }
        is(jobs(&e, inputs, &mut sums))?;
        is(gives(&e, &mut given))?;
        is(image_data(&e, inputs))?;
        is(namespace(&e))?;
        is(restarts(&e))?;
        if e.class == Class::Reboot && !e.critical {
            return Err(at(i, Reason::RebootNotCritical));
        }
        if !(1..=MAX_CORES).contains(&e.fewest_cores.into()) {
            return Err(at(i, Reason::BadFewestCores));
        }
    }
    once(m)?;
    disk_key(m)?;
    slot_key(m)?;
    lookers(m, inputs.flavor)?;
    programs::check(m, inputs.flavor)?;
    order(m, &rows)?;
    managers(m, &rows)?;
    roots(m)?;
    memory_server(m)?;
    critical(m, &rows)?;
    stops(m, &rows, inputs.flavor)?;
    phases(m)?;
    steps(m)?;
    let counts = match inputs.cores {
        Cores::Any => 1..=MAX_CORES,
        Cores::Online(n) => {
            let n = n.clamp(1, MAX_CORES);
            n..=n
        }
    };
    for cores in counts {
        shares(m, cores, inputs.flavor)?;
    }
    Ok(sums)
}

/// Rules 1, 15 and 16, for the conditions, and that each is of an entry
/// there is.
fn conditions(m: &Manifest<'_>, rows: &Rows<'_>) -> Result<(), Refusal> {
    for (i, c) in m.conditions.iter().enumerate() {
        if !is_segment(&c.name) {
            return Err(whole(Reason::BadName));
        }
        if m.conditions.iter().take(i).any(|d| d.name == c.name) {
            return Err(whole(Reason::DuplicateCondition));
        }
        let (j, r) = rows.find(&c.entry).ok_or(whole(Reason::UnknownEntry))?;
        if r.once {
            return Err(at(j, Reason::ConditionOfOnce));
        }
        if c.within_ms == 0 {
            return Err(whole(Reason::NoTime));
        }
    }
    Ok(())
}

/// Whether `s` is one segment of a kernel argument's key
/// (`grammars/kernel-args.abnf`): a lowercase letter, then lowercase
/// letters, digits and `-`. So it has no dot, and `root.<entry>.<key>`
/// reads in only one way.
pub fn is_segment(s: &str) -> bool {
    let mut b = s.bytes();
    b.next().is_some_and(|c| c.is_ascii_lowercase())
        && b.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// The name of capability `n` of an entry: its endpoints', its grants',
/// its routes', the keep node's and memory's, its cache job's two, whether or
/// not there is a memory server, and its programs' job's five.
fn capabilities<'a>(e: &Entry<'a>) -> impl Iterator<Item = Name<'a>> {
    let keep = (e.jobs.keep_slots_bits > 0).then_some(Name::from(KEEP));
    let memory = (e.jobs.keep_pages > 0).then_some(Name::from(KEEP_MEMORY));
    let cache = [CACHE_MEMORY, CACHE_PAGER].map(Name::from);
    let cache = cache.into_iter().filter(|_| e.jobs.cache_pages > 0);
    e.serves
        .iter()
        .map(|s| s.name)
        .chain(e.grants.iter().map(|g| g.name))
        .chain(e.routes.iter().map(|r| r.name))
        .chain(keep)
        .chain(memory)
        .chain(cache)
        .chain(programs::names(e))
}

/// Rule 1, and rule 11's count of an entry's capabilities.
fn names(i: usize, e: &Entry<'_>, rows: &Rows<'_>) -> Result<(), Reason> {
    if !is_segment(&e.name) {
        return Err(Reason::BadName);
    }
    if rows.find(&e.name).is_some_and(|(j, _)| j != i) {
        return Err(Reason::DuplicateName);
    }
    if capabilities(e).count() > aspis_startup_block::MAX_CAPS {
        return Err(Reason::TooManyCapabilities);
    }
    for (n, name) in capabilities(e).enumerate() {
        if !aspis_startup_block::is_name(name.as_bytes()) {
            return Err(Reason::BadCapabilityName);
        }
        if capabilities(e).take(n).any(|o| o == name) {
            return Err(Reason::DuplicateCapabilityName);
        }
    }
    env::check_manifest(&e.environment).map_err(Reason::BadEnvironment)
}

/// Rule 4, for an entry on its own; and rules 10 and 30, for what it
/// serves.
fn priorities(e: &Entry<'_>) -> Result<(), Reason> {
    let t = &e.thread;
    if t.max_priority > MAX_PRIORITY || t.priority > t.max_priority || t.calls_at > t.max_priority {
        return Err(Reason::BadPriority);
    }
    if e.serves.len() > crate::manifest::consts::MAX_SERVES as usize {
        return Err(Reason::TooManyEndpoints);
    }
    for s in e.serves.iter() {
        let runs_at = if s.by_main {
            t.priority
        } else {
            t.max_priority
        };
        if runs_at < s.serves_at {
            return Err(Reason::ServesTooHigh);
        }
        if s.passive && s.by_main {
            return Err(Reason::PassiveByMain);
        }
        if s.passive && s.serves_at >= t.priority {
            return Err(Reason::PassiveTooHigh);
        }
    }
    Ok(())
}

/// Rule 6.
fn budgets(e: &Entry<'_>) -> Result<(), Reason> {
    let main = [(e.thread.budget_us, e.thread.period_us)];
    let of = |s: EntryShare| (s.budget_us, s.period_us);
    let all = main
        .into_iter()
        .chain(e.jobs.shares.iter().chain(programs::shares(e)).map(of));
    for (budget, period) in all {
        if budget < MIN_BUDGET_US {
            return Err(Reason::ShortBudget);
        }
        if period < budget || u64::from(period) > MAX_PERIOD_US {
            return Err(Reason::BadPeriod);
        }
    }
    Ok(())
}

/// Rule 29, for the manifest: the memory server lends to every entry but its
/// own, and to every cache job, whose entries come after it.
fn lent_jobs(m: &Manifest<'_>) -> Result<(), Refusal> {
    let Some(server) = m.entries.iter().position(|e| gets_pool(&e)) else {
        return Ok(());
    };
    let has_cache = |e: &Entry<'_>| e.jobs.cache_pages > 0;
    let caches = m.entries.iter().filter(has_cache);
    if m.entries.len() - 1 + caches.count() > MAX_LENT_JOBS {
        return Err(whole(Reason::TooManyLentJobs));
    }
    match m.entries.iter().take(server).position(|e| has_cache(&e)) {
        Some(i) => Err(at(i, Reason::CacheBeforeMemoryServer)),
        None => Ok(()),
    }
}

/// Rule 29, for an entry on its own.
fn cache(j: &Jobs<'_>) -> Result<(), Reason> {
    if j.cache_pages == 0 {
        return match (j.cache_limit_pages, j.cache_piece_bits) {
            (0, 0) => Ok(()),
            _ => Err(Reason::CacheWithoutPages),
        };
    }
    if j.cache_limit_pages < j.cache_pages {
        return Err(Reason::CacheLimitUnderPages);
    }
    if !(MIN_CACHE_PIECE_BITS..=BANK_BITS).contains(&j.cache_piece_bits) {
        return Err(Reason::BadCachePiece);
    }
    Ok(())
}

/// Rules 7, 8, 9, 29 and 48. Adds what the entry takes to `sums`.
fn jobs(e: &Entry<'_>, inputs: &Inputs<'_>, sums: &mut Sums) -> Result<(), Reason> {
    let j = &e.jobs;
    cache(j)?;
    programs::sizes(e)?;
    if !TABLE_BITS.contains(&j.table_bits) {
        return Err(Reason::BadTable);
    }
    if j.limit_pages < j.pages {
        return Err(Reason::LimitUnderPages);
    }
    sums.pages += reserved_pages(e);
    if sums.pages > MAX_PAGES {
        return Err(Reason::TooManyPages);
    }

    let sizes = MIN_BITS..=BANK_BITS;
    if !sizes.contains(&j.service_piece_bits)
        || !sizes.contains(&j.instance_piece_bits)
        || !(j.keep_slots_bits == 0
            || (MIN_RADIX..=BANK_BITS - SLOT_BITS).contains(&j.keep_slots_bits))
    {
        return Err(Reason::BadSize);
    }
    if service_parts(e) > 1 << j.service_piece_bits {
        return Err(Reason::ServicePieceTooSmall);
    }
    // The piece, and the service job's record, which comes from the bank
    // too: a job's record is made before the job is.
    sums.bank += (1 << j.service_piece_bits) + (1 << JOB_BITS);
    if sums.bank > 1 << BANK_BITS {
        return Err(Reason::BankFull);
    }

    if let Some(s) = inputs.spawn.and_then(|of| of(e)) {
        if u64::from(j.pages) < s.pages {
            return Err(Reason::TooFewPages { needed: s.pages });
        }
        // The table is made first, so a larger one moves the rest up.
        let table = |bits: u8| 1u64 << (bits + SLOT_BITS);
        let made = s.skeleton + table(j.table_bits) - table(*TABLE_BITS.start());
        if made > 1 << j.instance_piece_bits {
            return Err(Reason::InstancePieceTooSmall);
        }
    }
    Ok(())
}

/// The pages an entry's service job reserves: a run's, the cache job's, the
/// programs' job's, and the keep object's with those of its page index
/// ([`index_pages`]) and [`KEEP_OTHER_PAGES`] more.
pub fn reserved_pages(e: &Entry<'_>) -> u64 {
    u64::from(e.jobs.pages) + keep_pages(e) + u64::from(e.jobs.cache_pages) + programs::reserved(e)
}

/// What an entry's keep object takes, its page index and the rest included.
fn keep_pages(e: &Entry<'_>) -> u64 {
    match u64::from(e.jobs.keep_pages) {
        0 => 0,
        n => n + index_pages(n) + KEEP_OTHER_PAGES,
    }
}

/// The pages of a piece of 2^`bits` octets, which count against the limit of
/// the job that has it, as its other pages do.
pub(crate) fn piece_pages(bits: u8) -> u64 {
    1u64.checked_shl(bits.into()).unwrap_or(u64::MAX) / kmem::PAGE_SIZE
}

/// The limit of a run's instance job, in pages: the manifest's, and the
/// run's piece, which the manifest doesn't count.
pub fn instance_limit(e: &Entry<'_>) -> u64 {
    u64::from(e.jobs.limit_pages) + piece_pages(e.jobs.instance_piece_bits)
}

/// The same of the run's cache job.
pub fn cache_limit(e: &Entry<'_>) -> u64 {
    u64::from(e.jobs.cache_limit_pages) + piece_pages(e.jobs.cache_piece_bits)
}

/// The limit of an entry's service job, in pages: what a run may hold, what
/// its cache job and its programs' may, what is reserved beside them, and the
/// service job's piece, which has theirs in it. So each may borrow up to the
/// manifest's limit, and nothing else in the service job makes that less.
pub fn service_limit(e: &Entry<'_>) -> u64 {
    let j = &e.jobs;
    let jobs = u64::from(j.limit_pages) + u64::from(j.cache_limit_pages) + programs::most(e);
    jobs + keep_pages(e) + piece_pages(j.service_piece_bits)
}

/// The slab pages that the kernel's index of a memory object takes, when
/// the object holds all of its `pages` pages: a tree of nodes, each over
/// 64 pages or nodes, up to one root (`kvm::index`).
pub fn index_pages(pages: u64) -> u64 {
    let mut level = pages.div_ceil(kvm::index::FANOUT);
    let mut nodes = level;
    while level > 1 {
        level = level.div_ceil(kvm::index::FANOUT);
        nodes += level;
    }
    nodes.div_ceil(kvm::slab::capacity(kvm::job::Class::C512))
}

/// The octets an entry's service piece holds: the instance's piece, the
/// untyped memory for the instance job's record, the same two for the cache
/// job and for the programs', the keep node, the keep object's record and the
/// endpoints. Each is a power of two, so made largest first, none is padded.
pub fn service_parts(e: &Entry<'_>) -> u64 {
    let j = &e.jobs;
    let cache = match j.cache_pages {
        0 => 0,
        _ => (1 << j.cache_piece_bits) + (1 << MIN_BITS),
    };
    let keep_node = match j.keep_slots_bits {
        0 => 0,
        bits => 1 << (bits + SLOT_BITS),
    };
    let keep_record = u64::from(j.keep_pages > 0) << MEMORY_OBJECT_BITS;
    let endpoints = (e.serves.len() as u64) << ENDPOINT_BITS;
    let jobs = (1 << j.instance_piece_bits) + (1 << MIN_BITS) + cache + programs::parts(e);
    jobs + keep_node + keep_record + endpoints
}

/// Rule 10's sum of what the root server gives, rule 11's allowed
/// interfaces, rule 23, and that each route has what its resource needs.
/// `given` counts over the entries.
fn gives(e: &Entry<'_>, given: &mut usize) -> Result<(), Reason> {
    for r in e.routes.iter() {
        if r.core.is_some() != (r.resource == Resource::SchedControl)
            || r.offer.is_some() != (r.resource == Resource::Offered)
            || r.data.is_some() != (r.resource == Resource::ImageData)
            || r.data.is_some_and(|names| names.is_empty())
        {
            return Err(Reason::BadRoute);
        }
        // Whatever its number and its major.
        if r.offer.is_some_and(|o| o.interface == lifecycle::ID) {
            return Err(Reason::GivesLifecycle);
        }
    }
    *given += e.grants.len() + e.routes.iter().filter(|r| r.offer.is_some()).count();
    if *given > MAX_GIVEN {
        return Err(Reason::TooManyGiven);
    }
    for g in e.grants.iter() {
        for (n, a) in g.allows.iter().enumerate() {
            let mut before = g.allows.iter().take(n);
            if before.any(|b| b.interface == a.interface && b.major == a.major) {
                return Err(Reason::AllowedTwice);
            }
            if a.interface == lifecycle::ID {
                return Err(Reason::GivesLifecycle);
            }
        }
    }
    Ok(())
}

/// Rule 24. The spawn engine puts the prefixes in order, so they may come in
/// any.
fn namespace(e: &Entry<'_>) -> Result<(), Reason> {
    if e.namespace.len() > aspis_startup_block::MAX_PREFIXES {
        return Err(Reason::TooManyPrefixes);
    }
    for (i, p) in e.namespace.iter().enumerate() {
        if !aspis_startup_block::namespace::is_prefix(&p.path) {
            return Err(Reason::BadPrefix);
        }
        if e.namespace.iter().take(i).any(|o| o.path == p.path) {
            return Err(Reason::DuplicatePrefix);
        }
        if !e.grants.iter().any(|g| g.name == p.grant) {
            return Err(Reason::UnknownGrant);
        }
    }
    if e.systype.is_some() && e.namespace.is_empty() {
        return Err(Reason::SystypeAlone);
    }
    Ok(())
}

/// Rules 31, 33, 34, 43 and 45: how an entry is supervised.
fn restarts(e: &Entry<'_>) -> Result<(), Reason> {
    if let Some(ms) = e.liveness_ms {
        if ms < MIN_LIVENESS_MS {
            return Err(Reason::ShortLiveness);
        }
        if !e.lifecycle {
            return Err(Reason::LivenessNotAsked);
        }
    }
    if e.class != Class::Restart && e.grants.iter().any(|g| g.restart_with) {
        return Err(Reason::RestartWithClass);
    }
    if e.grants.iter().any(|g| g.start_without && g.restart_with) {
        return Err(Reason::StartWithoutRestart);
    }
    if e.never_given_up {
        let may_be = &*e.executable == programs::PROGRAMS_PROGRAM
            && e.class == Class::Restart
            && !e.critical
            && e.liveness_ms.is_some()
            && e.restart_bound.is_none()
            && e.grants.iter().all(|g| g.restart_with || g.start_without);
        return match may_be {
            true => Ok(()),
            false => Err(Reason::NeverGivenUp),
        };
    }
    let Some(b) = &e.restart_bound else {
        return Ok(());
    };
    if !(1..=MAX_RESTARTS).contains(&b.restarts)
        || b.window_ms < MIN_WINDOW_MS
        || !(MIN_BACKOFF_MS..=b.window_ms).contains(&b.backoff_ms)
    {
        return Err(Reason::BadRestartBound);
    }
    // The other half is for the starts themselves.
    if waits_ms(b) > u64::from(b.window_ms / 2) {
        return Err(Reason::LongRestartWaits);
    }
    Ok(())
}

/// Rules 32, 35 and 39, and rule 16 for managers. Every name is an entry's by now
/// ([`order`]), but for the watchdog's.
fn critical(m: &Manifest<'_>, rows: &Rows<'_>) -> Result<(), Refusal> {
    let watchdog = match &m.watchdog {
        None => None,
        Some(w) => {
            let (i, r) = rows.find(&w.by).ok_or(whole(Reason::UnknownEntry))?;
            if !r.critical {
                return Err(at(i, Reason::WatchdogNotCritical));
            }
            Some(w.timeout_ms)
        }
    };
    let mut managers = 0u32;
    for (i, e) in m.entries.iter().enumerate() {
        let grants = e.grants.iter().map(|g| (g.manager, g.start_without));
        let offers = e.routes.iter().filter_map(|r| Some((r.offer?.by, false)));
        for (used, starts_without) in grants.chain(offers) {
            let (j, r) = rows.find(&used).ok_or(at(i, Reason::UnknownEntry))?;
            managers |= bit(j);
            if r.once {
                return Err(at(j, Reason::ManagerOfOnce));
            }
            if starts_without {
                continue;
            }
            if e.critical && !r.critical {
                return Err(at(i, Reason::NeedsUncritical));
            }
            if e.fewest_cores < r.fewest_cores {
                return Err(at(i, Reason::NeedsLeftOut));
            }
        }
        for w in e.waits.iter() {
            let Wait::Condition(name) = w else { continue };
            let c = m.conditions.iter().find(|c| c.name == name);
            let c = c.ok_or(at(i, Reason::UnknownCondition))?;
            let maker = rows.find(&c.entry).ok_or(whole(Reason::UnknownEntry))?;
            if e.critical && !maker.1.critical {
                return Err(at(i, Reason::NeedsUncritical));
            }
            if e.fewest_cores < maker.1.fewest_cores {
                return Err(at(i, Reason::NeedsLeftOut));
            }
        }
    }
    let mut entries = m.entries.iter().enumerate();
    let slow =
        |timeout| entries.any(|(i, e)| managers & bit(i) != 0 && e.ready_within_ms > timeout);
    if watchdog.is_some_and(slow) {
        return Err(whole(Reason::ShortWatchdog));
    }
    Ok(())
}

/// Rule 12.
fn once(m: &Manifest<'_>) -> Result<(), Refusal> {
    let (mut seeds, mut pools, mut others, mut services) = (0, 0, 0, 0);
    let service = Some(well_known::ENTROPY_SERVICE);
    let is_there = m.entries.iter().any(|e| e.role == service);
    for (i, e) in m.entries.iter().enumerate() {
        for r in e.routes.iter() {
            let (count, reason) = match r.resource {
                Resource::Seed => (&mut seeds, Reason::SecondSeed),
                Resource::Pool => (&mut pools, Reason::SecondPool),
                Resource::RestoreSignal if !is_there => {
                    return Err(at(i, Reason::RestoreWithoutService));
                }
                Resource::RestoreSignal if e.role == service => {
                    (&mut services, Reason::SecondRestore)
                }
                Resource::RestoreSignal => (&mut others, Reason::SecondRestore),
                _ => continue,
            };
            *count += 1;
            if *count > 1 {
                return Err(at(i, reason));
            }
        }
        let Some(role) = e.role else { continue };
        if well_known::lookup(role).usage != Use::NodeService {
            return Err(at(i, Reason::UnknownRole));
        }
        if m.entries.iter().take(i).any(|o| o.role == Some(role)) {
            return Err(at(i, Reason::DuplicateRole));
        }
    }
    Ok(())
}

/// Rule 37.
fn disk_key(m: &Manifest<'_>) -> Result<(), Refusal> {
    let mut has = false;
    for (i, e) in m.entries.iter().enumerate() {
        let routes = e.routes.iter().filter(|r| r.resource == Resource::DiskKey);
        let routes = routes.count();
        let is_storage = *e.executable == *DISK_KEY_PROGRAM;
        if routes == 0 {
            if is_storage {
                return Err(at(i, Reason::StorageWithoutDiskKey));
            }
            continue;
        }
        if !is_storage {
            return Err(at(i, Reason::DiskKeyNotStorage));
        }
        if routes > 1 || core::mem::replace(&mut has, true) {
            return Err(at(i, Reason::SecondDiskKey));
        }
        if !e.never_debug {
            return Err(at(i, Reason::DiskKeyDebugged));
        }
        if e.stops != StopPhase::Storage {
            return Err(at(i, Reason::DiskKeyPhase));
        }
    }
    Ok(())
}

/// Rule 40.
fn slot_key(m: &Manifest<'_>) -> Result<(), Refusal> {
    let of = |e: &Entry<'_>, page| e.routes.iter().filter(|r| r.resource == page).count();
    let store = m.entries.iter().find(|e| of(e, Resource::DiskKey) > 0);
    let mut has = false;
    for (i, e) in m.entries.iter().enumerate() {
        let routes = of(&e, Resource::SlotKey);
        let is_keys = *e.executable == *SLOT_KEY_PROGRAM;
        if routes == 0 {
            if is_keys {
                return Err(at(i, Reason::KeysWithoutSlotKey));
            }
            continue;
        }
        if !is_keys {
            return Err(at(i, Reason::SlotKeyNotKeys));
        }
        if routes > 1 || core::mem::replace(&mut has, true) {
            return Err(at(i, Reason::SecondSlotKey));
        }
        if !e.never_debug {
            return Err(at(i, Reason::SlotKeyDebugged));
        }
        let on_store = |g: Grant<'_>| store.as_ref().is_some_and(|s| s.name == g.manager);
        if !e.grants.iter().any(on_store) {
            return Err(at(i, Reason::SlotKeyWithoutStore));
        }
    }
    Ok(())
}

/// Rules 41 and 42.
fn lookers(m: &Manifest<'_>, flavor: Flavor) -> Result<(), Refusal> {
    // Whether each of `LOG_READERS` reads the log, and, last, another program.
    let mut readers = [false; LOG_READERS.len() + 1];
    let mut status = 0;
    for (i, e) in m.entries.iter().enumerate() {
        let of = |r: Resource| e.routes.iter().filter(|x| x.resource == r).count();
        match of(Resource::LogRead) {
            0 => {}
            _ if !e.never_debug => return Err(at(i, Reason::LogReaderDebugged)),
            1 => {
                let place = LOG_READERS.iter().position(|p| **p == *e.executable);
                if place.is_none() && !matches!(flavor, Flavor::Test) {
                    return Err(at(i, Reason::ReadsLog));
                }
                let place = readers.get_mut(place.unwrap_or(LOG_READERS.len()));
                if place.is_none_or(|taken| core::mem::replace(taken, true)) {
                    return Err(at(i, Reason::TooManyLogReaders));
                }
            }
            _ => return Err(at(i, Reason::LogReadTwice)),
        }
        status += of(Resource::Status);
        if status > 1 {
            return Err(at(i, Reason::SecondStatus));
        }
    }
    Ok(())
}

/// Rule 47. Whether a route has names is `gives`'s to say.
fn image_data(e: &Entry<'_>, inputs: &Inputs<'_>) -> Result<(), Reason> {
    for names in e.routes.iter().filter_map(|r| r.data) {
        let may = IMAGE_READERS.iter().any(|p| **p == *e.executable);
        if !may && !matches!(inputs.flavor, Flavor::Test) {
            return Err(Reason::ReadsImage);
        }
        for (i, name) in names.iter().enumerate() {
            if !(inputs.data)(&name) {
                return Err(Reason::NoData);
            }
            if names.iter().take(i).any(|before| before == name) {
                return Err(Reason::DataTwice);
            }
        }
    }
    Ok(())
}

/// The bit of the entry at `i` in a set of entries. There are at most 32.
const fn bit(i: usize) -> u32 {
    1 << i
}

/// Rule 3. An entry that starts in its turn also needs the one before it
/// to have had its own turn, which closes a cycle that no wait shows.
fn order(m: &Manifest<'_>, rows: &Rows<'_>) -> Result<(), Refusal> {
    let mut needs = [0u32; ENTRIES];
    let mut last_in_order = None;
    for ((i, e), needs) in m.entries.iter().enumerate().zip(needs.iter_mut()) {
        let mut need = |name: &str| {
            let (j, r) = rows.find(name).ok_or(at(i, Reason::UnknownEntry))?;
            if r.in_order && j >= i {
                return Err(at(i, Reason::NotEarlier));
            }
            *needs |= bit(j);
            Ok(())
        };
        for w in e.waits.iter() {
            match w {
                Wait::Ready(name) => need(&name)?,
                Wait::Condition(name) => {
                    let c: Condition<'_> = m
                        .conditions
                        .iter()
                        .find(|c| c.name == name)
                        .ok_or(at(i, Reason::UnknownCondition))?;
                    need(&c.entry)?;
                }
            }
        }
        for g in e.grants.iter() {
            match g.start_without {
                false => need(&g.manager)?,
                true => {
                    rows.find(&g.manager).ok_or(at(i, Reason::UnknownEntry))?;
                }
            }
        }
        for o in e.routes.iter().filter_map(|r| r.offer) {
            need(&o.by)?;
        }
        if e.start == Start::InOrder
            && let Some(p) = last_in_order.replace(i)
        {
            *needs |= bit(p);
        }
    }
    // What each entry needs through others, one entry in the middle at a
    // time.
    for k in 0..ENTRIES {
        let through = needs.get(k).copied().unwrap_or(0);
        for n in needs.iter_mut() {
            if *n & bit(k) != 0 {
                *n |= through;
            }
        }
    }
    match needs.iter().enumerate().find(|(i, n)| **n & bit(*i) != 0) {
        Some((i, _)) => Err(at(i, Reason::Cycle)),
        None => Ok(()),
    }
}

/// Rule 4 between a client and its managers, and rules 10 and 11 for a
/// manager. Every name is an entry's by now ([`order`]).
fn managers(m: &Manifest<'_>, rows: &Rows<'_>) -> Result<(), Refusal> {
    // Whether the thread that serves at `serves_at` runs high enough for
    // the client `i`, and for the root server.
    let serves = |i: usize, client: &Entry<'_>, j: usize, serves_at: u8| {
        if serves_at < BOOT_PRIORITY {
            return Err(at(j, Reason::ServesRootTooLow));
        }
        if serves_at < client.thread.calls_at {
            return Err(at(i, Reason::ServedTooLow));
        }
        Ok(())
    };
    for (i, e) in m.entries.iter().enumerate() {
        for g in e.grants.iter() {
            let (j, r) = rows.find(&g.manager).ok_or(at(i, Reason::UnknownEntry))?;
            let s = r
                .serves
                .iter()
                .find(|s| s.name == g.endpoint)
                .ok_or(at(i, Reason::UnknownEndpoint))?;
            serves(i, &e, j, s.serves_at)?;
            remote(&e, &g, &s).map_err(|reason| at(i, reason))?;
        }
        for o in e.routes.iter().filter_map(|r| r.offer) {
            let (j, r) = rows.find(&o.by).ok_or(at(i, Reason::UnknownEntry))?;
            // The manifest doesn't say which endpoint an offered session
            // is served at, so the lowest must do.
            let lowest = r
                .serves
                .iter()
                .map(|s| s.serves_at)
                .min()
                .ok_or(at(i, Reason::UnknownEndpoint))?;
            serves(i, &e, j, lowest)?;
        }
    }
    for (i, e) in m.entries.iter().enumerate() {
        if e.serves.is_empty() && own_offers(m, &e.name).next().is_some() {
            return Err(at(i, Reason::UnknownEndpoint));
        }
    }
    for (j, r) in rows.iter() {
        let grants = m.entries.iter().flat_map(|e| {
            let mine = e.grants.iter().filter(|g| g.manager == r.name).count();
            core::iter::repeat_n((), mine)
        });
        // The root server is a client of the entropy service itself.
        let service = Some(well_known::ENTROPY_SERVICE);
        let own = m.entries.iter().nth(j).is_some_and(|e| e.role == service);
        if grants.count() + usize::from(own) > MAX_MANAGER_GRANTS {
            return Err(at(j, Reason::TooManyGrants));
        }
        offers(m, &r.name).map_err(|reason| at(j, reason))?;
    }
    Ok(())
}

/// Rule 36. The resolver takes the prefix off a path, and walks the rest from
/// what a bind with the grant leads to. So with a grant for `/` at `//`,
/// whoever may change `/` would say what a realm's name means.
fn roots(m: &Manifest<'_>) -> Result<(), Refusal> {
    let service = Some(well_known::NAME_SERVICE);
    // One entry at most has the role (rule 12).
    let Some(names) = m.entries.iter().find(|e| e.role == service) else {
        return Ok(());
    };
    for (i, e) in m.entries.iter().enumerate() {
        for p in e.namespace.iter() {
            let leads = |role: Option<u32>| match p.path.starts_with(b"//") {
                true => role == Some(NETWORK_ROLE),
                false => matches!(role, None | Some(TRUSTED_ROLE)),
            };
            // A grant that names an object leads to that directory, wherever
            // the prefix puts it.
            let wrong = |g: &Grant<'_>| {
                g.name == p.grant && g.manager == names.name && g.object.is_none() && !leads(g.role)
            };
            if e.grants.iter().any(|g| wrong(&g)) {
                return Err(at(i, Reason::WrongRoot));
            }
        }
    }
    Ok(())
}

/// Rule 38, for a grant of the entry's to the endpoint `s`.
fn remote(e: &Entry<'_>, g: &Grant<'_>, s: &Served<'_>) -> Result<(), Reason> {
    if !g.remote {
        return Ok(());
    }
    if *e.executable != *NETWORK_PROGRAM {
        return Err(Reason::RemoteNotNetwork);
    }
    if !s.remote {
        return Err(Reason::RemoteNotTaken);
    }
    if g.allows.iter().any(|a| LOCAL.contains(&a.interface)) {
        return Err(Reason::RemoteLocal);
    }
    Ok(())
}

/// Whether the entry gets the pool, and so is the memory server.
pub fn gets_pool(e: &Entry<'_>) -> bool {
    e.routes.iter().any(|r| r.resource == Resource::Pool)
}

/// The offers that the entry named `by` makes to the root server itself,
/// whatever the routes name: of `aspis.lifecycle`, if the manifest says that
/// it has one, of `aspis.memory.manage`, if it gets the pool, and of
/// `aspis.watchdog`, if it is the watchdog's. The last two have one number, so
/// no entry makes both (rule 10).
pub fn own_offers(m: &Manifest<'_>, by: &str) -> impl Iterator<Item = (u16, Id, u16)> + use<> {
    let own = m.entries.iter().find(|e| *e.name == *by);
    let asked = own.as_ref().is_some_and(|e| e.lifecycle);
    let lends = own.as_ref().is_some_and(gets_pool);
    let watches = m.watchdog.as_ref().is_some_and(|w| *w.by == *by);
    [
        asked.then_some(LIFECYCLE_OFFER),
        lends.then_some(MANAGE_OFFER),
        watches.then_some(WATCHDOG_OFFER),
    ]
    .into_iter()
    .flatten()
}

/// Rules 27 and 28. There is one such entry at most ([`once`]).
fn memory_server(m: &Manifest<'_>) -> Result<(), Refusal> {
    let mut entries = m.entries.iter().enumerate();
    let Some((j, server)) = entries.find(|(_, e)| gets_pool(e)) else {
        return Ok(());
    };
    if server.class != Class::Reboot {
        return Err(at(j, Reason::PoolNotReboot));
    }
    let lowest = server.serves.iter().map(|s| s.serves_at).min();
    let lowest = lowest.ok_or(at(j, Reason::UnknownEndpoint))?;
    if lowest < BOOT_PRIORITY {
        return Err(at(j, Reason::ServesRootTooLow));
    }
    // Every entry may call it, with no grant and no route.
    let mut others = m.entries.iter().enumerate().filter(|&(i, _)| i != j);
    if let Some((i, _)) = others.find(|(_, e)| lowest < e.thread.calls_at) {
        return Err(at(i, Reason::ServedTooLow));
    }
    if m.memory.low_watermark_pages < MIN_LOW_WATERMARK_PAGES {
        return Err(whole(Reason::LowWatermark));
    }
    if m.store_headroom_pages < m.memory.low_watermark_pages {
        return Err(whole(Reason::HeadroomUnderWatermark));
    }
    Ok(())
}

/// Rule 10 for the sessions the entry `by` offers: how many there are, and
/// that one number is one interface.
fn offers(m: &Manifest<'_>, by: &str) -> Result<(), Reason> {
    let mut seen = [const { None }; MAX_OFFERS];
    let mut offered = |this: (u16, Id, u16)| {
        let place = seen
            .iter_mut()
            .find(|s| s.is_none_or(|(n, _, _)| n == this.0))
            .ok_or(Reason::TooManyOffers)?;
        if *place.get_or_insert(this) != this {
            return Err(Reason::OfferMismatch);
        }
        Ok(())
    };
    own_offers(m, by).try_for_each(&mut offered)?;
    for e in m.entries.iter() {
        for o in e.routes.iter().filter_map(|r| r.offer) {
            if *o.by == *by {
                offered((o.number, o.interface, o.major))?;
            }
        }
    }
    Ok(())
}

/// Rules 17, 18, 21, 22, 25 and 26: what a shutdown stops, what it clears,
/// and who may say that the power key was pressed.
/// Every name is an entry's by now ([`order`]).
fn stops(m: &Manifest<'_>, rows: &Rows<'_>, flavor: Flavor) -> Result<(), Refusal> {
    let (mut holders, mut cleared) = (0, 0);
    for (i, e) in m.entries.iter().enumerate() {
        let needed = e.grants.iter().filter(|g| !g.start_without);
        let grants = needed.map(|g| g.manager);
        let offers = e.routes.iter().filter_map(|r| Some(r.offer?.by));
        for used in grants.chain(offers) {
            let (j, r) = rows.find(&used).ok_or(at(i, Reason::UnknownEntry))?;
            // Within a phase, the last of the manifest stops first.
            let first = e.stops < r.stops || (e.stops == r.stops && j < i);
            if e.stops != StopPhase::Last && !first {
                return Err(at(i, Reason::StopsAfter));
            }
        }
        let of = |r: Resource| e.routes.iter().filter(|x| x.resource == r).count();
        let keys = of(Resource::PowerKey);
        if keys > 0 && e.stops != StopPhase::Last {
            return Err(at(i, Reason::PowerKeyStops));
        }
        // The lower of the two: a thread that calls nobody may run higher.
        let calls_at = e.thread.priority.min(e.thread.calls_at);
        let others = m.entries.iter().enumerate().filter(|&(j, _)| j != i);
        let mut asking = others.filter(|(_, o)| {
            let mut routes = o.routes.iter();
            routes.any(|r| [Resource::RootInterface, Resource::Status].contains(&r.resource))
        });
        if keys > 0 && asking.any(|(_, o)| o.thread.max_priority >= calls_at) {
            return Err(at(i, Reason::PowerKeyWaits));
        }
        holders += of(Resource::RootInterface) + keys;
        if holders > MAX_ROOT_HOLDERS {
            return Err(at(i, Reason::TooManyRootHolders));
        }
        if e.stops == StopPhase::Secrets && !e.never_debug {
            return Err(at(i, Reason::SecretsNotCleared));
        }
        if e.stops == StopPhase::Last && e.never_debug {
            return Err(at(i, Reason::LastCleared));
        }
        if e.never_debug {
            // What its service job may hold, but for the job's piece.
            cleared += service_limit(&e) - piece_pages(e.jobs.service_piece_bits);
        }
        if cleared > flavor.max_cleared_pages() {
            return Err(at(i, Reason::TooMuchToClear));
        }
    }
    Ok(())
}

/// Rules 19 and 20: a shutdown's times.
fn phases(m: &Manifest<'_>) -> Result<(), Refusal> {
    let times = shutdown::times(m);
    let all = times.iter().copied().map(u64::from).sum::<u64>();
    if all + WORK_MS > LONGEST_MS {
        return Err(whole(Reason::LongPhase));
    }
    for phase in Phase::ALL {
        let mut left = phase.ms(&times);
        if phase.keeps_its_time() && left < MIN_KEPT_PHASE_MS.into() {
            return Err(whole(Reason::ShortPhase));
        }
        if !phase.asks() {
            continue;
        }
        for (i, e) in m.entries.iter().enumerate() {
            if e.lifecycle && Phase::of(e.stops) == Some(phase) {
                left = left
                    .checked_sub(e.stop_within_ms.into())
                    .ok_or(at(i, Reason::StopsTooLong))?;
            }
        }
    }
    Ok(())
}

/// Rule 44. The steps are [`crate::shutdown::Order`]'s.
fn steps(m: &Manifest<'_>) -> Result<(), Refusal> {
    let Some(w) = &m.watchdog else {
        return Ok(());
    };
    let most = guard::longest_step_ms(w.timeout_ms);
    for (i, e) in m.entries.iter().enumerate() {
        let is_asked = e.lifecycle && Phase::of(e.stops).is_some_and(Phase::asks);
        let asks = is_asked.then_some(e.stop_within_ms.into());
        let clears = e.never_debug.then(|| slow_clear_ms(&e));
        if asks.max(clears).is_some_and(|ms| ms > most) {
            return Err(at(i, Reason::OutlastsWatchdog));
        }
    }
    Ok(())
}

/// An entry's share of core `core`, of `cores` online, as its jobs get it:
/// a budget and a period in microseconds, or None for no share.
///
/// Core numbers are taken modulo the cores online, so several of an
/// entry's shares may fall on one core, and a job has one share of each.
/// The sum has the longest of the periods, and its budget is rounded up,
/// so nothing that fits its own share is refused in the sum.
pub fn share_on<'a>(shares: &Seq<'a, EntryShare>, core: usize, cores: usize) -> Option<(u64, u64)> {
    let here = || {
        shares
            .iter()
            .filter(|s| usize::from(s.core).checked_rem(cores) == Some(core))
            .map(|s| (u64::from(s.budget_us), u64::from(s.period_us)))
    };
    sum_of(here)
}

/// The sum of shares of one core, each a budget and a period ([`share_on`]).
pub(crate) fn sum_of<I: Iterator<Item = (u64, u64)>>(here: impl Fn() -> I) -> Option<(u64, u64)> {
    let period = here().map(|(_, p)| p).max().filter(|&p| p > 0)?;
    // Two 32-bit numbers' product fits.
    let budget = here().map(|(b, p)| (b * period).div_ceil(p.max(1))).sum();
    Some((budget, period))
}

/// Rule 5, and rule 30's room for a spare context, for `cores` cores online,
/// by the kernel's own arithmetic (`ksched::share`). An entry that isn't
/// started with so few cores takes nothing (rule 39).
fn shares(m: &Manifest<'_>, cores: usize, flavor: Flavor) -> Result<(), Refusal> {
    for core in 0..cores {
        let mut used = Used::EMPTY;
        let mut add = |budget, period| -> Result<(), Refused> {
            used = used.admit(Share::WHOLE, budget, period)?;
            Ok(())
        };
        let full = Reason::CoreFull { core, cores };
        if core == 0 {
            for (b, p) in flavor.root_shares() {
                add(b.into(), p.into()).map_err(|_| whole(full))?;
            }
        }
        let entries = m.entries.iter().enumerate();
        for (i, e) in entries.filter(|(_, e)| usize::from(e.fewest_cores) <= cores) {
            let share = share_on(&e.jobs.shares, core, cores);
            if let Some((b, p)) = programs::service_share_on(&e, core, cores) {
                add(b, p).map_err(|_| at(i, full))?;
            }
            if usize::from(e.thread.core).checked_rem(cores) == Some(core) {
                let past = at(i, Reason::PastShare { cores });
                let (b, p) = share.ok_or(past)?;
                let (budget, period) = (e.thread.budget_us, e.thread.period_us);
                let main = Used::EMPTY
                    .admit(Share::new(b, p), budget.into(), period.into())
                    .map_err(|_| past)?;
                if e.serves.iter().any(|s| s.passive) {
                    main.admit(Share::new(b, p), MIN_BUDGET_US.into(), p)
                        .map_err(|_| at(i, Reason::NoSpareShare { cores }))?;
                }
            }
        }
    }
    Ok(())
}
