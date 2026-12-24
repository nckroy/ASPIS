// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! B's calls to the memory server (ADR 0074, rule 6; C83): each entry's run
//! is registered with it, so that it lends to the run's job from then on.
//!
//! B calls on the session of `aspis.memory.manage` that the server offered
//! (`aspis_boot::check::MANAGE_OFFER`), which S keeps in the server's row
//! until B says that its run has ended.
//!
//! **When.** A run is registered right before its spawn, and the kernel gets
//! its copy of the endpoint right before the process may run. Until then
//! only B is short of the job's memory, as it writes it, and K must answer
//! ([`crate::watch::starting`]). What runs before the server is ready is
//! registered then ([`look`]). A run is taken off the list between its job's
//! end and the end of the job's record, while the server can still see that
//! the job has ended.
//!
//! **The memory server is never blamed here.** It has failed when it ends, or
//! isn't ready in time. A slow or refused `register` is logged, and only the
//! entry isn't started.
//!
//! **A run may have a cache job too** ([`crate::jobs`]), which is registered
//! right after the run's, as a job inside none that the server knows. The
//! process gets the session of `aspis.memory.pager` for it, by which it
//! registers as the pager that the server asks for the job's pages. A process
//! that ran before the server came can't be given one any more. So an entry
//! with a cache job comes after the memory server in the manifest, which the
//! manifest's check requires. If one runs all the same, its cache job gets no
//! memory endpoint and stays at what it reserves ([`look`]).
//!
//! **A `register` can hold B for [`WITHIN_MS`],** times the scale, and a
//! start with a cache job makes two. Nobody else is started meanwhile.
//!
//! A boot without a memory server registers nothing, and K lends to every
//! job but the cache jobs.

use core::cell::Cell;

use aspis_boot::ENTRIES;
use aspis_boot::badge::Run;
use aspis_boot::cells::{Mark, Offers};
use aspis_boot::check::{MANAGE_OFFER, gets_pool};
use aspis_boot::manifest::types::Manifest;
use aspis_interfaces::aspis::memory::manage::v1::{self as manage, errors::Error, methods};
use aspis_rt::kernel::Job;
use aspis_rt::slots::CSlot;
use aspis_session::{Rt, Session};
use idl_rt::cap::CapArg;
use idl_rt::error::CallError;
use idl_rt::view::Unknown;

use crate::boot::{after_ms, now, since_us};
use crate::entry::Starts;
use crate::grants::{caller, kernel, opts};
use crate::memory::{self, set_job_endpoint};
use crate::slots::Place;
use crate::{cells, jobs};

/// How long B waits for an answer, before the scale of the deadlines.
const WITHIN_MS: u64 = 30_000;
/// How often B asks a server that is full, and how long it waits in between.
/// A row whose job has ended is free soon.
const TRIES: u32 = 5;
const AGAIN_MS: u64 = 1_000;

/// The memory server, and the jobs that it knows.
pub struct Lender {
    /// The memory server's place in the manifest, and that of its session
    /// among its offers.
    server: Option<(usize, u8)>,
    within_ms: u64,
    /// Its run, once it has the pool.
    run: Cell<u16>,
    /// Whether it serves, and knows what ran before.
    serves: Cell<bool>,
    /// The number of each entry's run with it, or 0, and that of the run's
    /// cache job.
    numbers: [[Cell<u32>; 2]; ENTRIES],
}

/// Which of a run's jobs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum Of {
    Run = 0,
    Cache = 1,
}

impl Of {
    /// What a line says after the entry's name.
    fn said(self) -> &'static str {
        match self {
            Of::Run => "",
            Of::Cache => "'s cache",
        }
    }

    /// The job, if there is one.
    fn job(self, on: &Starts<'_>, entry: usize) -> Option<Job> {
        match self {
            Of::Run => Some(jobs::instance(&on.slots.rows, entry)),
            Of::Cache => jobs::cache(on, entry),
        }
    }
}

/// What `register` brought for a job: the kernel's copy of the endpoint, and
/// the session for the process. That is `aspis.memory` for the run's own job,
/// and `aspis.memory.pager` for its cache job, in which nothing runs.
struct Registered {
    of: Of,
    kernel: CSlot,
    session: CSlot,
}

/// The same for all of a run's jobs, for its start.
pub struct Lent {
    run: Registered,
    cache: Option<Registered>,
}

impl Lender {
    pub fn of(m: &Manifest<'_>, scale: u32) -> Lender {
        let mut all = m.entries.iter().enumerate();
        let server = all.find(|(_, e)| gets_pool(e)).and_then(|(place, e)| {
            let (number, interface, major) = MANAGE_OFFER;
            let n = Offers::of(m, &e.name).place(number, &interface, major)?;
            Some((place, n))
        });
        Lender {
            server,
            within_ms: WITHIN_MS.saturating_mul(scale.into()),
            run: Cell::new(0),
            serves: Cell::new(false),
            numbers: [const { [const { Cell::new(0) }; 2] }; ENTRIES],
        }
    }

    /// The place of a job's number.
    fn number(&self, entry: usize, of: Of) -> Option<&Cell<u32>> {
        self.numbers.get(entry)?.get(of as usize)
    }

    /// Whether there is one in this boot.
    pub fn is_one(&self) -> bool {
        self.server.is_some()
    }

    /// Whether originals that the memory server took out of its keep node
    /// have `pages` pages in all.
    pub fn may_have_given(&self, on: &Starts<'_>, pages: u64) -> bool {
        self.server.is_some_and(|(place, _)| {
            let node = on.slots.rows.slot(place, Place::KeepNode);
            let radix = on.entry(place).jobs.keep_slots_bits;
            on.rest.may_have_given(pages, &node, radix)
        })
    }

    /// The free pages of the memory server's own job, while it serves.
    pub fn pages_left(&self, on: &Starts<'_>) -> Option<u64> {
        let (place, _) = self.session()?;
        Some(memory::free_pages(&jobs::instance(&on.slots.rows, place)))
    }

    /// The memory server got what it needs to start.
    pub fn starts(&self, run: Run) {
        self.run.set(run.run);
    }

    /// The root server ends this run, whose threads it stops now. If it is the memory server's,
    /// nobody asks it for anything from here on. K says nothing of such an
    /// end, and a call would wait for its whole time, since the endpoint lasts.
    pub fn stops(&self, run: Run) {
        if self.server.is_some_and(|(place, _)| place == run.entry) {
            self.run.set(0);
        }
    }

    /// The memory server's place and its session's, while it serves.
    fn session(&self) -> Option<(usize, u8)> {
        let (place, n) = self.server?;
        let row = cells::TABLE.row(place)?;
        let said = row.latched(self.run.get())?;
        let serves = said.has(Mark::Ready) && said.has(Mark::Offer(n));
        (serves && !row.has_ended(self.run.get())).then_some((place, n))
    }
}

type Client<'s> = manage::Client<Session<'s, Rt>>;

/// Calls the memory server with `f`, if it serves.
fn ask<R>(on: &Starts<'_>, f: impl FnOnce(&mut Client<'_>) -> R) -> Option<R> {
    let (place, n) = on.lender.session()?;
    let caller = caller(&on.slots.own, on.lender.within_ms);
    let cap = on.slots.rows.offer(place, n.into());
    Some(f(&mut manage::Client {
        // As with `aspis.manager`, no bind tells the server's minor.
        channel: Session::borrowed(&caller, cap, manage::MINOR),
    }))
}

/// Why a job isn't registered.
enum Refused {
    /// The server has no room now.
    Full,
    /// This error's number.
    With(u32),
}

/// Notes the memory server's number of a job of the entry's, for S, which
/// hears by it that the job was cut off, and has the run ended for either;
/// or, with 0, that it has none any more.
fn note(entry: usize, of: Of, number: u32) {
    if let Some(row) = cells::TABLE.row(entry) {
        match of {
            Of::Run => row.register(row.run(), number),
            Of::Cache => row.register_cache(row.run(), number),
        }
    }
}

/// Asks once, for the job `from`.
fn register_once(
    on: &Starts<'_>,
    entry: usize,
    of: Of,
    from: &Job,
) -> Option<Result<Registered, Refused>> {
    let space = &on.slots.own;
    let kernel = kernel();
    let discard = |s: Option<CSlot>| {
        if let Some(s) = s {
            space.discard(&kernel, s);
        }
    };
    ask(on, |server| {
        let Some(job) = space.alloc() else {
            return Err(Refused::With(0));
        };
        if let Err(n) = memory::derive(from, &job) {
            space.free(job);
            return Err(Refused::With(n));
        }
        let req = methods::register::Request {
            job: CapArg::Share(&job),
            // The entry's service job isn't registered, so nothing that is
            // has this one inside. A cache job isn't in the run's job, but
            // beside it.
            within: 0,
            unknown_: Unknown::default(),
        };
        let answer = server.register(&opts(on.lender.within_ms), req);
        let r = match answer {
            Ok(mut got) => {
                let r = got.reply;
                let [kernel, runtime, pagers] =
                    [r.kernel, r.runtime, r.pagers].map(|c| got.caps.take(c));
                // The process asks for the pagers', if it is ever one for
                // memory of its own.
                let (session, other) = match of {
                    Of::Run => (runtime, pagers),
                    Of::Cache => (pagers, runtime),
                };
                discard(other);
                match (kernel, session) {
                    (Some(kernel), Some(session)) => {
                        if let Some(n) = on.lender.number(entry, of) {
                            n.set(r.number);
                        }
                        // Before anything of the run can be cut off by that
                        // number: none of its requests goes there yet.
                        note(entry, of, r.number);
                        Ok(Registered {
                            of,
                            kernel,
                            session,
                        })
                    }
                    (a, b) => {
                        discard(a);
                        discard(b);
                        Err(Refused::With(0))
                    }
                }
            }
            Err(e) => Err(refused(&e)),
        };
        space.discard(&kernel, job);
        r
    })
}

fn refused(e: &CallError<'_, Error<'_>>) -> Refused {
    match (e.app(), e.rpc()) {
        (Some(Error::Full(_)), _) => Refused::Full,
        (Some(e), _) => Refused::With(e.code().into()),
        (_, Some(e)) => Refused::With(e.code().into()),
        _ => Refused::With(0),
    }
}

/// Registers the jobs of the entry's run, which exist. None if no memory
/// server serves, or for the memory server itself, which never borrows. An
/// error, the call's number, is logged.
pub fn register(on: &Starts<'_>, entry: usize) -> Result<Option<Lent>, u32> {
    if !on.lender.serves.get() || on.lender.server.is_some_and(|(s, _)| s == entry) {
        return Ok(None);
    }
    let run = register_job(on, entry, Of::Run)?.ok_or(0u32)?;
    match register_job(on, entry, Of::Cache) {
        Ok(cache) => Ok(Some(Lent { run, cache })),
        Err(n) => {
            run.done(on);
            Err(n)
        }
    }
}

/// Registers one job. None if there isn't one.
fn register_job(on: &Starts<'_>, entry: usize, of: Of) -> Result<Option<Registered>, u32> {
    let Some(job) = of.job(on, entry) else {
        return Ok(None);
    };
    let name = on.entry(entry).name;
    let said = of.said();
    let mut tries = 1;
    let began = now();
    loop {
        match register_once(on, entry, of, &job) {
            // It has ended, which stops the boot.
            None => return Err(0),
            Some(Ok(r)) => {
                if cfg!(aspis_test_build) {
                    let us = since_us(began);
                    log!(INFO, "{}{said} is registered after {us} us", &*name);
                }
                return Ok(Some(r));
            }
            Some(Err(Refused::Full)) if tries < TRIES => tries += 1,
            Some(Err(why)) => {
                let (why, n) = match why {
                    Refused::Full => ("the memory server is full", 0),
                    Refused::With(n) => ("the memory server doesn't register it", n),
                };
                log!(ERROR, "{}{said}: {why}: error {n}", &*name);
                return Err(n);
            }
        }
        let until = after_ms(AGAIN_MS);
        while now() < until {
            cells::wait(cells::seen(), Some(until));
        }
    }
}

impl Registered {
    /// Has the kernel send the job's memory requests to the memory server.
    /// One that waits for K's answer is sent again.
    fn switch(&self, on: &Starts<'_>, entry: usize) -> Result<(), u32> {
        let job = self.of.job(on, entry).ok_or(0u32)?;
        set_job_endpoint(&job, self.kernel.address)
    }

    /// Deletes B's copies. The session isn't closed: the process has it.
    fn done(self, on: &Starts<'_>) {
        let kernel = kernel();
        on.slots.own.discard(&kernel, self.kernel);
        on.slots.own.discard(&kernel, self.session);
    }
}

impl Lent {
    /// The session of `aspis.memory` for the process.
    pub fn runtime(&self) -> u64 {
        self.run.session.address
    }

    /// The session by which it registers as its cache job's pager.
    pub fn pager(&self) -> Option<u64> {
        self.cache.as_ref().map(|c| c.session.address)
    }

    /// From here on the memory server answers for both jobs.
    pub fn switch(&self, on: &Starts<'_>, entry: usize) -> Result<(), u32> {
        self.run.switch(on, entry)?;
        self.cache.as_ref().map_or(Ok(()), |c| c.switch(on, entry))
    }

    /// Deletes B's copies.
    pub fn done(self, on: &Starts<'_>) {
        self.run.done(on);
        if let Some(c) = self.cache {
            c.done(on);
        }
    }
}

/// Looks whether the memory server has come to serve, or has ended. When it
/// comes, what runs already is registered. Those processes have their startup
/// blocks, so they get no session of `aspis.memory`: only their faults go
/// there.
pub fn look(on: &Starts<'_>) {
    let serves = on.lender.session().is_some();
    if on.lender.serves.replace(serves) == serves {
        return;
    }
    memory::served(serves);
    if !serves {
        return;
    }
    let runs = on.processes.iter().enumerate();
    let mut lends = 0;
    for (entry, _) in runs.filter(|(_, p)| p.is_some()) {
        // `register` has logged why not. K goes on lending to that one.
        let Ok(Some(r)) = register(on, entry) else {
            continue;
        };
        // Not a cache job's: nobody could be asked for its pages.
        match r.run.switch(on, entry) {
            Ok(()) => lends += 1,
            Err(n) => {
                let name = on.entry(entry).name;
                log!(ERROR, "{}'s memory endpoint stays: error {n}", &*name);
            }
        }
        if r.pager().is_some() {
            let name = on.entry(entry).name;
            log!(
                ERROR,
                "{} started before the memory server, so its cache job borrows nothing",
                &*name
            );
        }
        r.done(on);
    }
    log!(
        INFO,
        "the memory server serves, and lends to {lends} entries that run already"
    );
}

/// Takes a job of the entry's run off the memory server's list. It has ended,
/// and its record is still there.
pub fn unregister(on: &Starts<'_>, entry: usize, of: Of) {
    let number = on.lender.number(entry, of).map_or(0, Cell::take);
    if number == 0 {
        return;
    }
    note(entry, of, 0);
    let req = methods::unregister::Request {
        number,
        unknown_: Unknown::default(),
    };
    let r = ask(on, |server| {
        let r = server.unregister(&opts(on.lender.within_ms), req);
        r.map(|_| ()).map_err(|e| match (e.app(), e.rpc()) {
            // The server has seen for itself that the job ended.
            (Some(Error::NoSuchJob(_)), _) => None,
            (Some(e), _) => Some(e.code().into()),
            (_, e) => Some(e.map_or(0, |e| e.code().into())),
        })
    });
    let name = on.entry(entry).name;
    let said = of.said();
    match r {
        Some(Err(Some(n))) => {
            let n: u32 = n;
            log!(
                ERROR,
                "{}{said} stays registered as {number}: error {n}",
                &*name
            );
        }
        Some(Ok(()) | Err(None)) if cfg!(aspis_test_build) => {
            log!(INFO, "{}{said} is off the memory server's list", &*name);
        }
        _ => {}
    }
}
