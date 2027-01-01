// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The typed table: an [`Entry`] is made by [`Entry::server`], which fills
//! in every default, and changed by the methods on it. The record always
//! states what it means, so [`manifest`] writes the defaults out, the
//! default wait included.
//!
//! The types and their fields are the record's own
//! (`interfaces/aspis/boot/manifest/v1.idl`). A mistake in a table, such
//! as two environment variables of one name, is found by the checks or
//! panics here, and fails the build either way.

use aspis_boot::env;
use aspis_boot::manifest::{consts, types};
use idl_rt::view::{Array, Bytes, Seq, Str};
use idl_rt::wire::Id;

pub use types::{Allowed, Class, Resource, StopPhase, Systype, Wait};

use crate::entries::{authz, display_svg, fonts, node, pdp, provider};

/// The numbers of the node services, an entry's role (ADR 0070, rule 5).
pub mod role {
    use aspis_object_id::well_known as n;

    pub const CATALOG: u16 = n::CATALOG;
    pub const ENTROPY: u16 = n::ENTROPY_SERVICE;
    pub const MEMORY: u16 = n::MEMORY_SERVER;
    pub const KEYS: u16 = n::KEY_SERVICE;
    pub const NAMES: u16 = n::NAME_SERVICE;
}

/// How long an entry may take to be ready, in milliseconds.
pub const READY_WITHIN_MS: u32 = 5_000;
/// How long a wait for a condition may take, in milliseconds.
pub const CONDITION_WITHIN_MS: u32 = 30_000;
/// How long an entry may take to stop, in milliseconds.
pub const STOP_WITHIN_MS: u32 = 5_000;
/// The times of the phases of a shutdown.
pub type Phases = [u32; consts::PHASES as usize];
/// How long each phase of a shutdown may take, in milliseconds, in the order
/// of ADR 0081, rule 4: 95 s in all.
///
/// In QEMU on a laptop, on 1, 4 and 8 cores, the servers' phase took up to
/// 1,066 ms, the devices' 327, storage's 1,431 and the secrets' 318. A machine for
/// tests is 1.6 times slower, and each phase has over 3 times that. Storage's
/// 45 s are no measurement: its question may wait for its longest turn. Nobody
/// makes use of what is over, so it costs nothing.
///
/// The servers' phase has room for all that production's servers and the key
/// service may take together, 23 s, and for the 2 s that the network server is
/// to have once it says goodbye to its peers.
///
/// The servers of [`WITH_TIME_OF_THEIR_OWN`] aren't in it. A table that has them
/// has more ([`phases_of`]).
pub const PHASES_MS: Phases = [
    // Announce.
    500,    // Workloads.
    2_000,  // Servers: a usual turn of storage, for what they commit.
    25_000, // Storage: its longest turn, the seed, and the checkpoint.
    45_000, 5_000, 10_000, // Devices.
    5_000,  // Secrets.
    2_000,  // Power.
    500,
];

/// The servers and the driver that only test images have so far, and whose `stop`
/// their phase of [`PHASES_MS`] has no room for: those of a login, the display
/// server, and the driver of the disk that people load fonts from.
pub const WITH_TIME_OF_THEIR_OWN: [&str; 6] = [
    authz::AUTHZ,
    pdp::PDP,
    display_svg::DISPLAY_SVG,
    provider::PROVIDER,
    node::NODE,
    fonts::DISK,
];

/// The phases of a shutdown of a node with these entries: [`PHASES_MS`], and in
/// the phase of each entry of [`WITH_TIME_OF_THEIR_OWN`] as much more as that one
/// may take over its `stop`, by its own row. So whoever gives production one of
/// them has nothing to add up. The manifest's check 19 refuses a node whose
/// shutdown could then take longer than any may
/// ([`aspis_boot::shutdown::LONGEST_MS`]).
pub fn phases_of(entries: &[Entry]) -> Phases {
    let mut all = PHASES_MS;
    let is_one = |e: &&Entry| {
        let r = &e.record;
        r.lifecycle && WITH_TIME_OF_THEIR_OWN.contains(&&*r.name)
    };
    for e in entries.iter().filter(is_one) {
        all[e.record.stops as usize - 1] += e.record.stop_within_ms;
    }
    all
}

/// The node's memory: what the root server gives the kernel's store at the
/// boot, and what the memory server goes by (ADR 0074, rule 10).
#[derive(Clone, Debug)]
pub struct Memory {
    /// What the store gets beyond the reservations, in pages.
    pub headroom_pages: u32,
    pub server: types::Memory,
}

impl Default for Memory {
    /// The store gets 16 MiB, and the memory server gives it another original
    /// as soon as anybody borrowed of those. It lends at least 64 pages at
    /// once.
    ///
    /// ADR 0074, rule 10, has what was measured for each, on QEMU:
    ///
    /// - **The headroom and the low watermark.** An untouched original is in
    ///   the store in under 1 ms, a used one in 0.3 s as a rule, and in 0.73 s
    ///   at most. The 1,024 pages above the least low watermark last a job
    ///   that takes all it can get 0.4 s. So requests may have to wait for a
    ///   used one.
    /// - **Reclaim, 1 s, and a pager, 5 s.** With a pager that has a fortieth
    ///   of a core, the longest wait for a page was 0.4 to 3.7 s.
    /// - **The batch.** A job took 34,388 pages in 56 s with 16 pages at once,
    ///   in 18 s with 64, and in 15 s with 128 or 256.
    /// - **The wait after the pressure signal** isn't measured: no program
    ///   gives memory back on it yet.
    ///
    /// Nothing is measured on the Raspberry Pi 4 yet.
    fn default() -> Memory {
        Memory {
            headroom_pages: 4_096,
            server: types::Memory {
                low_watermark_pages: 4_096,
                reclaim_within_ms: 1_000,
                pressure_wait_ms: 100,
                pager_within_ms: 5_000,
                lending_batch_pages: 64,
            },
        }
    }
}

fn str(s: &str) -> Str<'static> {
    Str::Owned(s.to_owned())
}

fn seq<T>(v: Vec<T>) -> Seq<'static, T> {
    Seq::Owned(v)
}

/// An entry's main thread, on one core. Unless the methods say otherwise,
/// it runs at 127, and every thread of the entry may call servers at its
/// highest priority.
#[derive(Clone, Debug)]
pub struct Thread {
    core: u16,
    priority: u8,
    max_priority: Option<u8>,
    calls_at: Option<u8>,
    budget_us: u32,
    period_us: u32,
}

impl Thread {
    /// A main thread on `core`, taken modulo the number of cores online.
    /// It gets 1 ms in 20 ms.
    pub fn on(core: u16) -> Thread {
        Thread {
            core,
            priority: 127,
            max_priority: None,
            calls_at: None,
            budget_us: 1_000,
            period_us: 20_000,
        }
    }

    pub fn priority(mut self, p: u8) -> Thread {
        self.priority = p;
        self
    }

    /// The highest priority of any thread of the entry. By default, the
    /// main thread's.
    pub fn max_priority(mut self, p: u8) -> Thread {
        self.max_priority = Some(p);
        self
    }

    /// The highest priority of a thread that calls a server. By default,
    /// `max_priority`, the safe side.
    pub fn calls_at(mut self, p: u8) -> Thread {
        self.calls_at = Some(p);
        self
    }

    /// `budget` microseconds in every `period`.
    pub fn budget_us(mut self, budget: u32, period: u32) -> Thread {
        (self.budget_us, self.period_us) = (budget, period);
        self
    }

    fn build(&self) -> types::Thread {
        let max_priority = self.max_priority.unwrap_or(self.priority);
        types::Thread {
            core: self.core,
            priority: self.priority,
            max_priority,
            calls_at: self.calls_at.unwrap_or(max_priority),
            budget_us: self.budget_us,
            period_us: self.period_us,
        }
    }
}

/// One interface a grant allows: every group of it, or the ones named.
pub fn allows(interface: Id, major: u16, groups: Option<&[&str]>) -> Allowed<'static> {
    Allowed {
        interface,
        major,
        groups: groups.map(|g| seq(g.iter().map(|g| str(g)).collect())),
    }
}

/// A condition an entry makes: its name, the detail of the report, and how
/// long a wait for it may take.
#[derive(Clone, Debug)]
struct Condition {
    name: String,
    detail: u32,
    within_ms: u32,
}

/// One server the root server starts.
#[derive(Clone, Debug)]
pub struct Entry {
    /// The record's entry, less what the methods below keep apart until
    /// [`manifest`] knows the entries before it.
    record: types::Entry<'static>,
    thread: Thread,
    /// The waits the table gives, besides the default one.
    waits: Vec<Wait<'static>>,
    /// Whether it waits for the in-order entry before it.
    after_previous: bool,
    serves: Vec<types::Served<'static>>,
    grants: Vec<types::Grant<'static>>,
    routes: Vec<types::Route<'static>>,
    namespace: Vec<types::Prefix<'static>>,
    /// The shares, or none for the main thread's own budget.
    shares: Vec<types::Share>,
    /// Those of its programs' job.
    programs_shares: Vec<types::Share>,
    environment: Vec<(String, Vec<u8>)>,
    conditions: Vec<Condition>,
    /// The timeout of the watchdog that it drives.
    watches: Option<u32>,
    /// The core that it needs for itself.
    trusts: Option<u16>,
}

impl Entry {
    /// An entry that starts in its turn, once the in-order entry before it
    /// is ready, and that is started again when it ends. It gets 1 MiB
    /// reserved of at most 4 MiB, a piece of 256 KiB for each run in a
    /// service piece of 512 KiB, no keep node and no keep memory. A shutdown
    /// stops it with the servers, without asking it.
    pub fn server(name: &str, executable: &str) -> Entry {
        Entry {
            record: types::Entry {
                name: str(name),
                executable: str(executable),
                role: None,
                start: types::Start::InOrder,
                fewest_cores: 1,
                waits: Seq::default(),
                ready_within_ms: READY_WITHIN_MS,
                on_late: types::OnLate::Hold,
                jobs: types::Jobs {
                    service_piece_bits: 19,
                    instance_piece_bits: 18,
                    pages: 256,
                    limit_pages: 1_024,
                    keep_slots_bits: 0,
                    keep_pages: 0,
                    cache_pages: 0,
                    cache_limit_pages: 0,
                    cache_piece_bits: 0,
                    programs: None,
                    table_bits: *aspis_boot::check::TABLE_BITS.start(),
                    shares: Seq::default(),
                },
                thread: Thread::on(0).build(),
                serves: Seq::default(),
                grants: Seq::default(),
                routes: Seq::default(),
                namespace: Seq::default(),
                systype: None,
                environment: Bytes::default(),
                class: Class::Restart,
                critical: false,
                restart_bound: None,
                never_given_up: false,
                liveness_ms: None,
                stops: types::StopPhase::Server,
                lifecycle: false,
                stop_within_ms: STOP_WITHIN_MS,
                never_debug: false,
            },
            thread: Thread::on(0),
            waits: Vec::new(),
            after_previous: true,
            serves: Vec::new(),
            grants: Vec::new(),
            routes: Vec::new(),
            namespace: Vec::new(),
            shares: Vec::new(),
            programs_shares: Vec::new(),
            environment: Vec::new(),
            conditions: Vec::new(),
            watches: None,
            trusts: None,
        }
    }

    /// Runs another program than the one it was made with.
    pub fn executable(mut self, name: &str) -> Entry {
        self.record.executable = str(name);
        self
    }

    /// Its number among the node services ([`role`]).
    pub fn role(mut self, n: u16) -> Entry {
        self.record.role = Some(n);
        self
    }

    /// It starts when it is asked for, and has no default wait.
    pub fn on_request(mut self) -> Entry {
        self.record.start = types::Start::OnRequest;
        self.after_previous = false;
        self
    }

    /// A node with fewer than `n` cores leaves it out, and its log says so.
    /// For one that doesn't fit beside the others on fewer.
    pub fn fewest_cores(mut self, n: u8) -> Entry {
        self.record.fewest_cores = n;
        self
    }

    /// Waits for `w` too.
    pub fn waits_for(mut self, w: Wait<'static>) -> Entry {
        self.waits.push(w);
        self
    }

    /// Doesn't wait for the entry before it to be ready.
    pub fn without_previous(mut self) -> Entry {
        self.after_previous = false;
        self
    }

    pub fn ready_within_ms(mut self, ms: u32) -> Entry {
        self.record.ready_within_ms = ms;
        self
    }

    /// The boot goes on when it isn't ready in time.
    pub fn may_be_late(mut self) -> Entry {
        self.record.on_late = types::OnLate::GoOn;
        self
    }

    /// The boot waits for good when it isn't ready in time, as it does unless
    /// an entry says otherwise.
    pub fn must_be_ready(mut self) -> Entry {
        self.record.on_late = types::OnLate::Hold;
        self
    }

    /// The sizes of its service piece and of each run's, as powers of two.
    pub fn pieces(mut self, service_bits: u8, instance_bits: u8) -> Entry {
        self.record.jobs.service_piece_bits = service_bits;
        self.record.jobs.instance_piece_bits = instance_bits;
        self
    }

    /// The pages reserved for each run, and the most it may hold.
    pub fn pages(mut self, pages: u32, limit: u32) -> Entry {
        self.record.jobs.pages = pages;
        self.record.jobs.limit_pages = limit;
        self
    }

    /// A cache job for each run, beside its own job: `pages` reserved, of at
    /// most `limit`, and a piece of 2^`piece_bits` octets for the memory
    /// objects that the entry makes in it. The process gets the piece as
    /// `cache_memory`. The entry comes after the memory server, if there is
    /// one, so that it gets `cache_pager` too.
    pub fn cache(mut self, pages: u32, limit: u32, piece_bits: u8) -> Entry {
        self.record.jobs.cache_pages = pages;
        self.record.jobs.cache_limit_pages = limit;
        self.record.jobs.cache_piece_bits = piece_bits;
        self
    }

    /// A job for the programs that the entry starts, for each run, beside its
    /// own job: `pages` reserved, of at most `limit`, and a piece of
    /// 2^`piece_bits` octets for the programs' jobs (`aspis_boot::programs`).
    /// [`Entry::programs_share`] gives them their shares.
    pub fn programs(mut self, pages: u32, limit: u32, piece_bits: u8) -> Entry {
        self.record.jobs.programs = Some(types::ProgramsJob {
            pages,
            limit_pages: limit,
            piece_bits,
            shares: Seq::default(),
        });
        self
    }

    /// A share of `core` for the programs, beside the entry's own, and the
    /// control of that core as the route `control_<core>`.
    pub fn programs_share(mut self, core: u16, budget: u32, period: u32) -> Entry {
        self.programs_shares.push(share(core, budget, period));
        self.sched_control(&format!("control_{core}"), core)
    }

    /// A capability table of 2^`bits` slots for each run, from its piece. By
    /// default 2^8.
    pub fn table_bits(mut self, bits: u8) -> Entry {
        self.record.jobs.table_bits = bits;
        self
    }

    /// A keep node of 2^`slots_bits` slots.
    pub fn keep_slots(mut self, slots_bits: u8) -> Entry {
        self.record.jobs.keep_slots_bits = slots_bits;
        self
    }

    /// A keep memory object of `pages`.
    pub fn keep_pages(mut self, pages: u32) -> Entry {
        self.record.jobs.keep_pages = pages;
        self
    }

    /// A share of `core`: `budget` microseconds in every `period`. An
    /// entry that gives none gets its main thread's budget as its share.
    pub fn share(mut self, core: u16, budget: u32, period: u32) -> Entry {
        self.shares.push(share(core, budget, period));
        self
    }

    pub fn thread(mut self, t: Thread) -> Entry {
        self.thread = t;
        self
    }

    /// Serves `name` on its main thread, at priority `at`.
    pub fn serves(self, name: &str, at: u8) -> Entry {
        self.served(name, at, true, false)
    }

    /// Serves `name` on another thread, at priority `at`.
    pub fn serves_on_another_thread(self, name: &str, at: u8) -> Entry {
        self.served(name, at, false, false)
    }

    /// Serves `name` on a passive thread at priority `at`, on its callers'
    /// time (C18). The main thread is its guardian, so it runs higher, and
    /// the entry's share has room for the guardian's spare context.
    pub fn serves_passively(self, name: &str, at: u8) -> Entry {
        self.served(name, at, false, true)
    }

    fn served(mut self, name: &str, serves_at: u8, by_main: bool, passive: bool) -> Entry {
        self.serves.push(types::Served {
            name: str(name),
            serves_at,
            by_main,
            passive,
            remote: false,
        });
        self
    }

    /// The last endpoint takes grants marked `remote`: its server gives
    /// sessions to other nodes, through the network server.
    pub fn takes_remote(mut self) -> Entry {
        let name = &self.record.name;
        let last = self.serves.last_mut();
        last.unwrap_or_else(|| panic!("{}: no endpoint before takes_remote", &**name))
            .remote = true;
        self
    }

    /// The bind grant `name`, for the endpoint `endpoint` of `manager`,
    /// labeled with the entry's own name.
    pub fn grant(
        mut self,
        name: &str,
        manager: &str,
        endpoint: &str,
        role: Option<u32>,
        allows: Vec<Allowed<'static>>,
    ) -> Entry {
        self.grants.push(types::Grant {
            name: str(name),
            manager: str(manager),
            endpoint: str(endpoint),
            object: None,
            role,
            label: self.record.name.clone(),
            allows: seq(allows),
            restart_with: false,
            start_without: false,
            shows_credentials: false,
            remote: false,
        });
        self
    }

    /// What comes with the last grant comes from other nodes. For the
    /// network server alone.
    pub fn remote(mut self) -> Entry {
        let name = &self.record.name;
        let last = self.grants.last_mut();
        last.unwrap_or_else(|| panic!("{}: no grant before remote", &**name))
            .remote = true;
        self
    }

    /// When the run of the last grant's manager ends, its run ends too, and
    /// starts again once the manager is up.
    pub fn restart_with(mut self) -> Entry {
        let name = &self.record.name;
        let last = self.grants.last_mut();
        last.unwrap_or_else(|| panic!("{}: no grant before restart_with", &**name))
            .restart_with = true;
        self
    }

    /// Its start doesn't wait for the last grant's manager, which may come later
    /// in the table. The capability works once the manager is up.
    pub fn start_without(mut self) -> Entry {
        let name = &self.record.name;
        let last = self.grants.last_mut();
        last.unwrap_or_else(|| panic!("{}: no grant before start_without", &**name))
            .start_without = true;
        self
    }

    /// The same for a manager to which this entry shows who somebody is: a
    /// bind there may be longer than a message.
    pub fn shows_without(self) -> Entry {
        let mut e = self.start_without();
        if let Some(last) = e.grants.last_mut() {
            last.shows_credentials = true;
        }
        e
    }

    /// The capability `name` for `resource`, one that needs nothing more.
    pub fn route(self, name: &str, resource: Resource) -> Entry {
        self.routed(name, resource, None, None)
    }

    /// The initial image, for the entries `data` of it, which are data.
    pub fn image_data(mut self, name: &str, data: &[&str]) -> Entry {
        self = self.route(name, Resource::ImageData);
        if let Some(route) = self.routes.last_mut() {
            route.data = Some(seq(data.iter().map(|n| str(n)).collect()));
        }
        self
    }

    /// Scheduling control of `core`.
    pub fn sched_control(self, name: &str, core: u16) -> Entry {
        self.routed(name, Resource::SchedControl, Some(core), None)
    }

    /// The session number `number` that the entry `by` offers.
    pub fn offered(self, name: &str, by: &str, number: u16, interface: Id, major: u16) -> Entry {
        let offer = types::Offer {
            by: str(by),
            number,
            interface,
            major,
        };
        self.routed(name, Resource::Offered, None, Some(offer))
    }

    fn routed(
        mut self,
        name: &str,
        resource: Resource,
        core: Option<u16>,
        offer: Option<types::Offer<'static>>,
    ) -> Entry {
        self.routes.push(types::Route {
            name: str(name),
            resource,
            core,
            offer,
            data: None,
        });
        self
    }

    /// Whether this is the entry of that name.
    pub fn is(&self, name: &str) -> bool {
        *self.record.name == *name
    }

    /// Its process names what lies under `path` through the grant `grant`,
    /// one that [`Entry::grant`] gives it (ADR 0078, rule 10).
    pub fn namespace(mut self, path: &str, grant: &str) -> Entry {
        self.namespace.push(types::Prefix {
            path: Bytes::Owned(path.as_bytes().to_vec()),
            grant: str(grant),
        });
        self
    }

    /// The value of `SYSTYPE` in variant links. By default, none.
    pub fn systype(mut self, s: Systype) -> Entry {
        self.record.systype = Some(s);
        self
    }

    /// Sets a variable of its environment (`aspis_boot::env`).
    pub fn env(mut self, name: &str, value: impl AsRef<[u8]>) -> Entry {
        self.environment
            .push((name.to_owned(), value.as_ref().to_vec()));
        self
    }

    /// What its end means. An entry of class reboot is critical (ADR 0082,
    /// rule 1).
    pub fn class(mut self, c: Class) -> Entry {
        self.record.class = c;
        self.record.critical |= c == Class::Reboot;
        self
    }

    pub fn critical(mut self) -> Entry {
        self.record.critical = true;
        self
    }

    /// At most `restarts` within `window_ms`, the first after
    /// `backoff_ms`.
    pub fn restart_bound(mut self, restarts: u32, window_ms: u32, backoff_ms: u32) -> Entry {
        self.record.restart_bound = Some(types::RestartBound {
            restarts,
            window_ms,
            backoff_ms,
        });
        self
    }

    /// It is started again however often it ends, after waits that get longer
    /// (`aspis_boot::again`). The check lets the process manager alone be
    /// so.
    pub fn never_given_up(mut self) -> Entry {
        self.record.never_given_up = true;
        self
    }

    /// The longest that it may leave the question whether it still takes calls
    /// without an answer. It needs [`Entry::lifecycle`].
    pub fn liveness_ms(mut self, ms: u32) -> Entry {
        self.record.liveness_ms = Some(ms);
        self
    }

    /// When an orderly shutdown stops it. By default, with the servers.
    pub fn stops(mut self, phase: StopPhase) -> Entry {
        self.record.stops = phase;
        self
    }

    /// It offers a session of `aspis.lifecycle`, as its offer number 0.
    pub fn lifecycle(mut self) -> Entry {
        self.record.lifecycle = true;
        self
    }

    /// It drives the node's watchdog, which warns after `timeout_ms` without a
    /// pet, and offers a session of `aspis.watchdog` as its offer number 1. The
    /// variable `WATCHES` tells the driver.
    pub fn watches(mut self, timeout_ms: u32) -> Entry {
        self.watches = Some(timeout_ms);
        self.env("WATCHES", "1")
    }

    /// What it does on `core` nobody may time, so the manifest names that
    /// core as the trusted one: no untrusted program gets a share of it. A
    /// node with fewer cores has none.
    pub fn trusts(mut self, core: u16) -> Entry {
        self.trusts = Some(core);
        self
    }

    pub fn stop_within_ms(mut self, ms: u32) -> Entry {
        self.record.stop_within_ms = ms;
        self
    }

    /// Never dumped, and never debugged, which nothing honors yet (C49). A
    /// shutdown ends its jobs, so that the kernel clears their memory, so
    /// the checks refuse the mark for an entry with `last`. Of a panic, the
    /// root server says only the place.
    pub fn never_debug(mut self) -> Entry {
        self.record.never_debug = true;
        self
    }

    /// The condition `name` holds from its first report with `detail` to
    /// the end of that run.
    pub fn condition(mut self, name: &str, detail: u32) -> Entry {
        self.conditions.push(Condition {
            name: name.to_owned(),
            detail,
            within_ms: CONDITION_WITHIN_MS,
        });
        self
    }

    /// The record's entry, `previous` being the in-order entry before it.
    fn build(self, previous: Option<&Str<'static>>) -> types::Entry<'static> {
        let thread = self.thread.build();
        let mut r = self.record;
        let first = previous
            .filter(|_| self.after_previous)
            .map(|p| Wait::Ready(p.clone()));
        r.waits = seq(first.into_iter().chain(self.waits).collect());
        r.serves = seq(self.serves);
        r.grants = seq(self.grants);
        r.routes = seq(self.routes);
        r.namespace = seq(self.namespace);
        r.jobs.shares = seq(if self.shares.is_empty() {
            vec![share(thread.core, thread.budget_us, thread.period_us)]
        } else {
            self.shares
        });
        match &mut r.jobs.programs {
            Some(p) => p.shares = seq(self.programs_shares),
            None => assert!(self.programs_shares.is_empty(), "{}: no programs", &*r.name),
        }
        r.thread = thread;
        let mut page = [0; env::MAX];
        let mut w = env::Writer::new(&mut page);
        for (name, value) in self.environment {
            assert!(
                env::get(w.written(), &name).is_none(),
                "{}: {name} is set twice",
                &*r.name
            );
            w.set(&name, value.into_iter())
                .unwrap_or_else(|e| panic!("{}: {name}: {e:?}", &*r.name));
        }
        r.environment = Bytes::Owned(w.finish().to_vec());
        r
    }
}

/// Waits for the entry `name` to be ready.
pub fn ready(name: &str) -> Wait<'static> {
    Wait::Ready(str(name))
}

/// Waits for the condition `name`.
pub fn condition(name: &str) -> Wait<'static> {
    Wait::Condition(str(name))
}

fn share(core: u16, budget_us: u32, period_us: u32) -> types::Share {
    types::Share {
        core,
        budget_us,
        period_us,
    }
}

/// The manifest of `entries`, in start order, with the usual [`Memory`] and
/// the times of a shutdown that these entries need ([`phases_of`]).
pub fn manifest(entries: Vec<Entry>) -> types::Manifest<'static> {
    let phases_ms = phases_of(&entries);
    manifest_with(entries, Memory::default(), &phases_ms)
}

/// The same, with this memory, and with these times for the phases of a
/// shutdown, as [`PHASES_MS`] has them.
pub fn manifest_with(
    entries: Vec<Entry>,
    memory: Memory,
    phases_ms: &Phases,
) -> types::Manifest<'static> {
    let mut conditions = Vec::new();
    let mut previous = None;
    let mut records = Vec::new();
    let mut watchdog = None;
    let mut trusted_core = None;
    for e in entries {
        if let Some(core) = e.trusts {
            let other = trusted_core.replace(core);
            assert!(other.is_none_or(|c| c == core), "two trusted cores");
        }
        if let Some(timeout_ms) = e.watches {
            let by = e.record.name.clone();
            let other = watchdog.replace(types::Watchdog { by, timeout_ms });
            assert!(other.is_none(), "two entries drive the watchdog");
        }
        for c in &e.conditions {
            conditions.push(types::Condition {
                name: str(&c.name),
                entry: e.record.name.clone(),
                detail: c.detail,
                within_ms: c.within_ms,
            });
        }
        let r = e.build(previous.as_ref());
        if r.start == types::Start::InOrder {
            previous = Some(r.name.clone());
        }
        records.push(r);
    }
    types::Manifest {
        entries: seq(records),
        conditions: seq(conditions),
        store_headroom_pages: memory.headroom_pages,
        memory: memory.server,
        shutdown: types::Shutdown {
            phase_ms: Array(seq(phases_ms.to_vec())),
        },
        watchdog,
        trusted_core,
    }
}
