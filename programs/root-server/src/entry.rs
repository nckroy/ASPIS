// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The steps of an entry's start and end, as the boot's plan names them
//! (`aspis_boot::plan::Step`). B does them all.
//!
//! **A new process doesn't run before its spawn is over.** B stops the
//! instance job before the spawn, and resumes it after: a thread made in a
//! stopped job is stopped too. So until then only B can be short of the
//! job's pages, as it writes the process's memory, and K may lend it more
//! than it would lend the entry ([`crate::watch::starting`]). And what the
//! spawn took can be counted.

use core::cell::Cell;

use aspis_boot::badge::{Message, Run};
use aspis_boot::cells::{Offers, Work};
use aspis_boot::check::{CACHE_MEMORY, CACHE_PAGER, KEEP, KEEP_MEMORY};
use aspis_boot::last_words::LastWords;
use aspis_boot::manifest::consts::MAX_CONDITIONS;
use aspis_boot::manifest::types::{self as manifest, Entry, Manifest, Resource};
use aspis_boot::plan::{Outcome, Step};
use aspis_boot::{ENTRIES, env};
use aspis_rt::exit::{Ending, PANIC, START_FAILED, ending};
use aspis_rt::handoff::InPlace;
use aspis_rt::interfaces::address_space::v1 as address_space;
use aspis_rt::interfaces::job::v1 as job;
use aspis_rt::interfaces::thread::v1 as thread;
#[cfg(aspis_test_build)]
use aspis_rt::interfaces::thread::v1::types::FaultState;
use aspis_rt::kernel::{Endpoint, Job, Memory, Thread};
use aspis_rt::slots::CSlot;
use aspis_rt::time;
use aspis_rt::untyped::Piece;
use aspis_rt::window::Area;
use aspis_spawn::{
    Begin, Executable, Prefix, Process, Sched, SpawnError, Spawner, Start,
    pages::{self, Pages},
};
use aspis_startup_block::{MAX_CAPS, MAX_PREFIXES, Systype};
#[cfg(aspis_test_build)]
use idl_rt::error::CallError;
use idl_rt::kernel::Slot;
use idl_rt::view::{Bytes, Str};

use crate::ask::{self, Order};
use crate::cores::Cores;
use crate::lending::{self, Lender, Lent};
use crate::memory::{Rest, used_pages};
use crate::routes::{self, Answer, Boot};
use crate::slots::{Place, SPAWNS_IN_NODE, Slots, copy, delete};
use crate::{cells, devices, entropy, grants, jobs, manager, programs, watch};

/// What a step gets that a later chunk builds. The plan logs the number as
/// an error's.
const NOT_YET: Outcome = Outcome::Failed(u32::MAX);

/// Each entry's process, while there is one.
pub type Processes = [Option<Process>; ENTRIES];

/// It stays in its place: with it on B's stack, which has 256 KiB in all,
/// there was no room left for a start (measured in C22).
pub static PROCESSES: InPlace<Processes> = InPlace::new([const { None }; ENTRIES]);

/// What B starts entries with.
pub struct Starts<'b> {
    pub m: &'b Manifest<'static>,
    /// The initial image, and its memory object, from which the executables
    /// are mapped in place.
    pub image: initfs::Image<'static>,
    pub object: Memory,
    /// The kernel interface library's memory object.
    pub library: Memory,
    /// The kernel arguments.
    pub arguments: &'static [u8],
    pub root: Job,
    /// B's own thread, whose maximum controlled priority bounds every
    /// entry's.
    pub me: Thread,
    pub cores: &'b Cores,
    pub slots: Slots,
    /// What the boot gave that routes pass on.
    pub boot: Boot,
    /// The spawn engine, whose slots are swapped for each spawn and each
    /// teardown ([`Starts::with_spawner`]).
    pub spawner: Spawner<'b>,
    /// K's endpoint, unbadged, which the copies for the jobs and the
    /// processes are made from.
    pub kernel: u64,
    /// The boot's capability of the log ring.
    pub log_ring: u64,
    /// What the drivers' capabilities are made from.
    pub devices: devices::Devices,
    /// The pages that each entry's spawn writes, once its executable was
    /// checked.
    pub pages: [Option<Pages>; ENTRIES],
    pub processes: &'static mut Processes,
    /// The free pages of each service job between two runs, once it had one.
    pub kept: [Cell<Option<u64>>; ENTRIES],
    /// B's slots for each entry's cache job, once it had one.
    pub caches: &'static mut jobs::Caches,
    /// Those for the programs' job of the entry that has one.
    pub programs: Cell<Option<programs::Slots>>,
    /// The pages that are the root job's or lent, before any entry started.
    pub pool: Option<u64>,
    /// The memory server, and what it gets: the root job's job memory, whose
    /// slot is None in a boot without it, and the originals.
    pub lender: Lender,
    pub pool_memory: Option<CSlot>,
    pub rest: Rest<'b>,
    /// The addresses at which B writes the memory server's page, until it
    /// has.
    pub page: Cell<Option<Area>>,
    /// The request-ID prefixes to come.
    pub supply: entropy::Supply,
    /// An untyped original for the keep node of the boot test's entry.
    #[cfg(aspis_test_build)]
    pub original: Cell<Option<u64>>,
}

/// `Done`, or a failure that has no number.
fn done(ok: bool) -> Outcome {
    if ok {
        Outcome::Done
    } else {
        Outcome::Failed(0)
    }
}

/// Does `next` if `first` was done.
fn then(first: Outcome, next: impl FnOnce() -> Outcome) -> Outcome {
    if first == Outcome::Done {
        next()
    } else {
        first
    }
}

/// The text of a string of the manifest, for as long as the image lasts.
pub fn text(s: Str<'static>) -> &'static str {
    let Str::Borrowed(s) = s;
    s
}

/// The prefixes of an entry's namespace (ADR 0078, rule 10), and how many
/// there are. Each names a grant, so its capability is a bind grant.
fn prefixes(e: &Entry<'static>) -> ([Prefix<'static, 'static>; MAX_PREFIXES], usize) {
    let none = Prefix {
        path: &[],
        cap: "",
        grant: true,
    };
    let mut all = [none; MAX_PREFIXES];
    for (p, to) in e.namespace.iter().zip(&mut all) {
        let Bytes::Borrowed(path) = p.path;
        *to = Prefix {
            path,
            cap: text(p.grant),
            grant: true,
        };
    }
    // The manifest's checks take no more than fit.
    (all, e.namespace.len().min(MAX_PREFIXES))
}

/// The value of `SYSTYPE` in the entry's variant links.
fn systype(e: &Entry<'_>) -> Option<Systype> {
    e.systype.map(|s| match s {
        manifest::Systype::Native => Systype::Native,
        manifest::Systype::Posix => Systype::Posix,
    })
}

/// The entries' names, for the threads that have no manifest.
pub type Names = [&'static str; ENTRIES];

pub fn names(m: &Manifest<'static>) -> Names {
    let mut names = [""; ENTRIES];
    for (e, name) in m.entries.iter().zip(&mut names) {
        *name = text(e.name);
    }
    names
}

/// The conditions' names, each at its place.
pub fn conditions(m: &Manifest<'static>) -> [&'static str; MAX_CONDITIONS as usize] {
    let mut names = [""; MAX_CONDITIONS as usize];
    for (c, name) in m.conditions.iter().zip(&mut names) {
        *name = text(c.name);
    }
    names
}

impl<'b> Starts<'b> {
    /// The manifest's entry at `place`.
    pub fn entry(&self, place: usize) -> Entry<'static> {
        match self.m.entries.iter().nth(place) {
            Some(e) => e,
            // The plan has the same manifest.
            None => panic!("the plan names an entry {place}"),
        }
    }

    /// The session that another entry offered for a route: S's own.
    pub fn offered(&self, client: usize, route: usize) -> Option<CSlot> {
        let offer = self.entry(client).routes.iter().nth(route)?.offer?;
        let by = self.m.entries.iter().position(|e| e.name == offer.by)?;
        let offers = Offers::of(self.m, &offer.by);
        let n = offers.place(offer.number, &offer.interface, offer.major)?;
        Some(self.slots.rows.offer(by, n.into()))
    }

    /// Does one step.
    pub fn step(&mut self, step: Step) -> Outcome {
        match step {
            Step::Check { entry } => self.check(entry),
            Step::MakeJob { run, first } => {
                let e = self.entry(run.entry);
                let job = jobs::start(self, &e, run, first);
                if job != Outcome::Done {
                    return job;
                }
                let made = then(devices::give(self, &e, run), || {
                    jobs::cache_start(self, &e, run)
                });
                let made = then(made, || programs::start(self, &e, run));
                // A step that fails undoes its own part.
                if made != Outcome::Done {
                    jobs::undo_start(self, run, first);
                    devices::ended(self, run);
                }
                made
            }
            Step::Adopt(run) => done(cells::KERNEL.ask(Work::Adopt, run)),
            Step::Lend(run) => {
                let e = self.entry(run.entry);
                match self.pages.get(run.entry).copied().flatten() {
                    Some(p) => jobs::lend(self, &e, run, p.needed(env::MAX as u64)),
                    None => Outcome::Failed(0),
                }
            }
            Step::Issue(run) => done(cells::issue_sessions(&self.entry(run.entry), run)),
            Step::MintOwn {
                client,
                grant,
                manager,
                first,
            } => {
                let e = self.entry(manager);
                match first.then(|| jobs::make_first(self, &e, manager)) {
                    None | Some(Outcome::Done) => {}
                    Some(failed) => return failed,
                }
                let made = grants::mint_from(self, (client, grant), manager);
                if made != Outcome::Done && first {
                    jobs::undo_first(self, manager);
                }
                made
            }
            Step::Mint {
                client,
                grant,
                manager,
                at,
                within_ms,
            } => grants::mint(self, (client, grant), (manager, at), within_ms),
            Step::Allow {
                client,
                grant,
                allow,
                manager,
                at,
                within_ms,
            } => grants::allow(self, (client, grant, allow), (manager, at), within_ms),
            Step::Duplicate {
                client,
                route,
                within_ms,
                ..
            } => grants::duplicate(self, client, route, within_ms),
            Step::Spawn { run, spawn } => self.start(run, spawn),
            Step::DropGiven { entry } => {
                // The pool's originals were moved, and left nothing here.
                let e = self.entry(entry);
                if e.routes.iter().any(|r| r.resource == Resource::Seed) {
                    entropy::given(&self.boot);
                }
                Outcome::Done
            }

            Step::StopJob(run) => {
                self.lender.stops(run);
                if let Some(row) = cells::TABLE.row(run.entry) {
                    row.stops(run.run);
                }
                let stopped = jobs::stop(self, run);
                // However that went.
                then(programs::stop(self, run), || stopped)
            }
            Step::Release(run) => done(cells::KERNEL.ask(Work::Drop, run)),
            Step::ReadExit(run) => self.read_exit(run),
            Step::EndSessions(run) => done(cells::end_sessions(Some(&self.entry(run.entry)), run)),
            Step::CloseSession {
                client,
                route,
                within_ms,
                ..
            } => grants::close(self, client, route, within_ms),
            Step::EndSessionsAt {
                client,
                grant,
                manager,
                at,
                within_ms,
            } => grants::end_sessions(self, (client, grant), (manager, at), within_ms),
            Step::Teardown(run) => watch::teardown(self, run),
            Step::EndJob(run) => {
                let ended = watch::end_job(self, run);
                // The plan takes the jobs for gone whatever came of it.
                devices::ended(self, run);
                ended
            }
            Step::Alive { run, within_ms } => ask::alive(self, run, within_ms),
            Step::Arm {
                run,
                timeout_ms,
                within_ms,
            } => ask::watchdog(self, run, Order::Arm(timeout_ms), within_ms.into()),
            Step::Pet { run, within_ms } => ask::watchdog(self, run, Order::Pet, within_ms),
            Step::Disarm { run, within_ms } => ask::watchdog(self, run, Order::Disarm, within_ms),
            #[cfg(aspis_test_build)]
            Step::Fault(run) => self.make_fault(run),
            // Only the monitor asks for one.
            #[cfg(not(aspis_test_build))]
            Step::Fault(_) => Outcome::Failed(0),
        }
    }

    /// Checks that the entry can start: that there is what it is routed,
    /// and that its executable is the one the image was made with. Counts
    /// the pages that its spawn writes.
    fn check(&mut self, place: usize) -> Outcome {
        let e = self.entry(place);
        let name = &*e.name;
        for route in e.routes.iter() {
            let (what, resource) = (&*route.name, route.resource);
            // Each run gets one of its own, just before its spawn.
            if matches!(
                resource,
                Resource::Offered
                    | Resource::DeviceControl
                    | Resource::DeviceAuthority
                    | Resource::RootInterface
                    | Resource::Status
                    | Resource::PowerKey
            ) {
                continue;
            }
            // Every run is routed the same.
            let run = Run {
                entry: place,
                run: 1,
            };
            match routes::find(self, &route, run) {
                Answer::Given { .. } => {}
                Answer::Absent => log!(
                    NOTICE,
                    "{name} starts without {what}: this machine has no {resource:?}"
                ),
                Answer::NotYet => {
                    log!(
                        ERROR,
                        "{name} asks for {what}: {resource:?} isn't built yet"
                    );
                    return NOT_YET;
                }
            }
        }
        // The image doesn't change, so an executable that several entries
        // share is checked once.
        let same = |(e, p): (Entry<'_>, &Option<Pages>)| {
            p.filter(|_| *e.executable == *self.entry(place).executable)
        };
        let known = self.m.entries.iter().zip(&self.pages).find_map(same);
        let pages = match known {
            Some(p) => Ok(p),
            None => self.count(&e.executable),
        };
        match pages {
            Ok(p) => {
                if let Some(to) = self.pages.get_mut(place) {
                    *to = Some(p);
                }
                Outcome::Done
            }
            Err(why) => {
                log!(ERROR, "{name}'s executable, {}: {why}", &*e.executable);
                Outcome::Failed(0)
            }
        }
    }

    /// Checks an executable's digest (ADR 0037, rule 7), and counts what a
    /// spawn of it writes.
    fn count(&self, executable: &str) -> Result<Pages, &'static str> {
        let file = self.image.entry(executable).ok_or("there is none")?;
        let began = crate::boot::now();
        if !file.verify() {
            return Err("its digest doesn't match");
        }
        let took = time::to_nanos(crate::boot::now().saturating_sub(began));
        log!(
            INFO,
            "checked {executable}: {} KiB in {} ms",
            file.data.len() >> 10,
            took.unwrap_or(0) / 1_000_000
        );
        let plan = aspis_elf::plan(file.data).map_err(|_| "it can't be loaded")?;
        pages::count(&plan, file.data).map_err(|_| "it can't be spawned")
    }

    /// Calls `f` with the spawn engine, which holds the slots of the entry's
    /// group meanwhile.
    pub fn with_spawner<R>(&mut self, entry: usize, f: impl FnOnce(&mut Spawner<'b>) -> R) -> R {
        let Some(group) = self.slots.spawns.get_mut(entry / SPAWNS_IN_NODE) else {
            panic!("the entry {entry} has no slots for its spawns");
        };
        core::mem::swap(self.spawner.slots(), group);
        let r = f(&mut self.spawner);
        core::mem::swap(self.spawner.slots(), group);
        r
    }

    /// Spawns the run's process, this boot's `spawn`th.
    fn start(&mut self, run: Run, spawn: u64) -> Outcome {
        let e = self.entry(run.entry);
        let name = &*e.name;
        let Some(prefix) = entropy::prefix(self, spawn) else {
            log!(ERROR, "{name}: no request-ID prefix for spawn {spawn}");
            return Outcome::Failed(0);
        };
        let mut page = [0; env::MAX];
        let args = kargs::parse(self.arguments).map_while(Result::ok);
        let left_out = |key: &str, why| log!(WARNING, "left out the argument {key}: {why:?}");
        let environment =
            match env::compose(&mut page, name, run.run, &e.environment, args, left_out) {
                Ok(env) => env,
                Err(why) => {
                    log!(ERROR, "{name}'s environment: {why:?}");
                    return Outcome::Failed(0);
                }
            };
        // A start that fails from here on is undone with the job's end, which
        // unregisters it.
        let lent = match lending::register(self, run.entry) {
            Ok(r) => r,
            Err(n) => return Outcome::Failed(n),
        };
        // The copies for the routes, which the process gets copies of.
        let mut given = Given::default();
        let outcome = match self.name_all(&e, run, lent.as_ref(), &mut given) {
            Ok(()) => self.spawn(&e, run, prefix, environment, &given, lent.as_ref()),
            Err((what, error)) => {
                log!(ERROR, "{name}: no copy of {what}: error {error}");
                Outcome::Failed(error)
            }
        };
        for slot in given.copies.iter().chain(&given.of_programs).flatten() {
            delete(slot);
            self.slots.own.free(*slot);
        }
        if let Some(r) = lent {
            r.done(self);
        }
        outcome
    }

    /// Names what the process gets: its endpoints, its keep objects, what it
    /// has of its cache job and its programs' job, its grants, and a copy for
    /// each route.
    fn name_all(
        &self,
        e: &Entry<'static>,
        run: Run,
        lent: Option<&Lent>,
        to: &mut Given,
    ) -> Result<(), (&'static str, u32)> {
        let rows = &self.slots.rows;
        for (n, served) in e.serves.iter().enumerate() {
            to.name(text(served.name), rows.endpoint(run.entry, n).address)?;
        }
        if e.jobs.keep_slots_bits > 0 {
            to.name(KEEP, rows.slot(run.entry, Place::KeepNode).address)?;
        }
        if e.jobs.keep_pages > 0 {
            to.name(KEEP_MEMORY, rows.slot(run.entry, Place::KeepObject).address)?;
        }
        if let Some(address) = jobs::cache_memory(self, run.entry) {
            to.name(CACHE_MEMORY, address)?;
        }
        if let Some(address) = lent.and_then(Lent::pager) {
            to.name(CACHE_PAGER, address)?;
        }
        programs::name_all(self, run, to)?;
        for (name, address) in self.devices.named(run.entry) {
            to.name(name, address)?;
        }
        let held = |what, name| {
            let slot = self.slots.grants.get(what);
            slot.map(|s| s.address).ok_or((name, 0))
        };
        for (n, grant) in e.grants.iter().enumerate() {
            let name = text(grant.name);
            to.name(name, held(grants::grant(run.entry, n), name)?)?;
        }
        for (route, kept) in e.routes.iter().zip(0..) {
            if route.resource == Resource::Offered {
                let name = text(route.name);
                to.name(name, held(grants::behind(run.entry, kept), name)?)?;
                continue;
            }
            let answer = routes::find(self, &route, run);
            let Answer::Given {
                address,
                rights,
                badge,
            } = answer
            else {
                // `check` has said so, or refused the start. But it looks at
                // the first run alone, and every run is to get the same page
                // with a key: so a later one that gets none is named too.
                let is_key = matches!(route.resource, Resource::DiskKey | Resource::SlotKey);
                if is_key && run.run > 1 {
                    let (name, what, n) = (&*e.name, &*route.name, run.run);
                    log!(NOTICE, "{name} starts without {what} in run {n}");
                }
                continue;
            };
            let name = text(route.name);
            let slot = self.slots.own.alloc().ok_or((name, 0))?;
            // It is noted first, so that it is given back whatever comes.
            match to.copies.get_mut(kept) {
                Some(place) => *place = Some(slot),
                None => return Err((name, 0)),
            }
            copy(address, &slot, rights, badge).map_err(|error| (name, error))?;
            to.name(name, slot.address)?;
        }
        Ok(())
    }

    /// The spawn itself, with the job stopped (module docs).
    fn spawn(
        &mut self,
        e: &Entry<'static>,
        run: Run,
        request_prefix: [u8; 8],
        environment: &[u8],
        given: &Given,
        lent: Option<&Lent>,
    ) -> Outcome {
        let name = &*e.name;
        let own = jobs::instance(&self.slots.rows, run.entry);
        let Some(badge) = Message::Fault(run).badge() else {
            return Outcome::Failed(0);
        };
        let stopped = jobs::stop(self, run);
        if stopped != Outcome::Done {
            return stopped;
        }
        let piece = Piece {
            slot: self
                .slots
                .rows
                .slot(run.entry, Place::InstancePiece)
                .address,
            bits: e.jobs.instance_piece_bits,
        };
        let Some(executable) = self.image.entry(&e.executable) else {
            return Outcome::Failed(0);
        };
        let begin = Begin {
            executable: Executable {
                object: self.object,
                offset: executable.offset,
                len: executable.data.len() as u64,
            },
            job: own,
            memory: piece,
            caller_thread: self.me,
            memory_endpoint: lent.map(|r| Endpoint::from(Slot(r.runtime()))),
            manager_session: manager::session(run.entry).map(|a| Endpoint::from(Slot(a))),
            give_untyped: true,
            own_job: Some(own),
        };
        let t = &e.thread;
        let start = Start {
            priority: t.priority,
            mcp: t.max_priority,
            sc: Sched {
                core: usize::from(t.core) % self.cores.len(),
                budget: t.budget_us.into(),
                period: t.period_us.into(),
            },
            id: None,
            request_prefix,
        };
        let (prefixes, count) = prefixes(e);
        let before = used_pages(&own);
        watch::starting(run.entry, true);
        let spawned = self.with_spawner(run.entry, |spawner| -> Result<Process, SpawnError> {
            spawner.set_next_badge(badge);
            let mut s = spawner.begin(begin)?;
            s.set_table_bits(e.jobs.table_bits)?;
            s.add(given.named())?;
            // Its prefixes go by the names of what it was just given.
            s.namespace(systype(e), prefixes.get(..count).unwrap_or(&[]))?;
            s.environment(environment)?;
            s.start(start)
        });
        watch::starting(run.entry, false);
        let process = match spawned {
            Ok(p) => p,
            Err(why) => {
                log!(ERROR, "{name} can't be spawned: {why:?}");
                return Outcome::Failed(0);
            }
        };
        if let Some(to) = self.processes.get_mut(run.entry) {
            *to = Some(process);
        }
        self.compare(
            name,
            run,
            used_pages(&own).saturating_sub(before),
            environment,
        );
        // From here on nobody but the process asks for the job's memory.
        let switched = lent.map_or(Ok(()), |r| r.switch(self, run.entry));
        let resumed = switched
            .and_then(|()| job::Calls::resume(&own).map_err(|why| crate::memory::code(&why)));
        if let Err(n) = resumed {
            log!(ERROR, "{name} can't be let run: error {n}");
            // The step undoes its own part.
            let _ = watch::teardown(self, run);
            return Outcome::Failed(n);
        }
        Outcome::Done
    }

    /// Compares the pages that a spawn took with what was counted before. A
    /// spawn that takes more could fault B, which stops the node.
    fn compare(&self, name: &str, run: Run, took: u64, environment: &[u8]) {
        let Some(pages) = self.pages.get(run.entry).copied().flatten() else {
            return;
        };
        let counted = pages.needed(environment.len() as u64);
        if took > counted {
            log!(
                ERROR,
                "the spawn of {name} took {took} pages, more than the {counted} counted"
            );
        } else if cfg!(aspis_test_build) {
            log!(
                INFO,
                "the spawn of {name} took {took} of the {counted} pages counted"
            );
        }
    }

    /// Makes the main thread of the run's process fault: it goes on at
    /// address 0, where no process has anything. A thread that waits stops
    /// waiting first, since a suspended one still does.
    #[cfg(aspis_test_build)]
    fn make_fault(&mut self, run: Run) -> Outcome {
        let Some(p) = self.processes.get(run.entry).and_then(Option::as_ref) else {
            return Outcome::Failed(0);
        };
        let main = p.thread();
        let changed = || -> Result<(), CallError<'static, thread::errors::Error<'static>>> {
            thread::Calls::suspend(&main)?;
            let state = thread::Calls::read_state(&main)?;
            // It has ended by itself meanwhile. What its registers hold is
            // how, and K reads or has read it.
            if state.job_stopped || state.fault != FaultState::NONE {
                return Ok(());
            }
            // Refused for a thread that waits for nothing.
            let _ = thread::Calls::cancel(&main);
            let mut registers = thread::Calls::read_registers(&main)?;
            registers.pc = 0;
            thread::Calls::write_registers(&main, &registers)
        }();
        let resumed = thread::Calls::resume(&main);
        match changed.and(resumed) {
            Ok(()) => Outcome::Done,
            Err(e) => Outcome::Failed(e.app().map_or(0, |a| a.code().into())),
        }
    }

    /// Reads how the run's process ended, from its main thread. K has
    /// stopped it, and it stays stopped.
    fn read_exit(&mut self, run: Run) -> Outcome {
        let Some(p) = self.processes.get(run.entry).and_then(Option::as_ref) else {
            return Outcome::Exit(None);
        };
        let fault = cells::TABLE.row(run.entry).and_then(|r| r.ended(run.run));
        let Some(fault) = fault else {
            return Outcome::Exit(None);
        };
        let main = p.thread();
        let _ = thread::Calls::suspend(&main);
        let x = match thread::Calls::read_registers(&main) {
            Ok(r) => r,
            Err(why) => {
                log!(WARNING, "a process's registers can't be read: {why:?}");
                return Outcome::Exit(None);
            }
        };
        let [x0, x1, x2, ..] = x.x;
        let Ending::Exit { status, x1, x2 } = ending(fault.pc, fault.esr, x.pc, [x0, x1, x2])
        else {
            return Outcome::Exit(None);
        };
        let of = self.entry(run.entry);
        let name = of.name;
        match status {
            PANIC => {
                let len = x2.min(aspis_rt::exit::MESSAGE_LEN as u64) as u16;
                let said = address_space::Calls::read_memory(&p.address_space(), x1, len);
                let said = LastWords {
                    text: said
                        .as_ref()
                        .ok()
                        .and_then(|r| core::str::from_utf8(r.data.as_slice()).ok()),
                    secret: of.never_debug,
                };
                log!(WARNING, "{} panicked: {said}", &*name);
            }
            START_FAILED => log!(WARNING, "{}'s start failed with {x1:#x}", &*name),
            _ => {}
        }
        Outcome::Exit(Some(status))
    }
}

/// What a process is given by name.
pub struct Given {
    names: [(&'static str, u64); MAX_CAPS],
    len: usize,
    /// The copies made for it, one at most for each route.
    copies: [Option<CSlot>; aspis_boot::manifest::consts::MAX_ROUTES as usize],
    /// The three that come with a programs' job.
    pub of_programs: [Option<CSlot>; 3],
}

impl Default for Given {
    fn default() -> Given {
        Given {
            names: [("", 0); MAX_CAPS],
            len: 0,
            copies: Default::default(),
            of_programs: [None; 3],
        }
    }
}

impl Given {
    /// Names the capability at `address`.
    pub fn name(&mut self, name: &'static str, address: u64) -> Result<(), (&'static str, u32)> {
        let to = self.names.get_mut(self.len).ok_or((name, 0))?;
        *to = (name, address);
        self.len += 1;
        Ok(())
    }

    fn named(&self) -> &[(&'static str, u64)] {
        self.names.get(..self.len).unwrap_or(&[])
    }
}
