// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How the root server's threads talk: the statics behind
//! [`aspis_boot::cells`], which has the protocol and its tests.
//!
//! - **News for B** goes into [`TABLE`]. Who writes there then rings B's
//!   bell ([`news`]).
//! - **Work that B asks of another thread** goes into that thread's
//!   [`Desk`]. B asks one thing at a time, and waits for the answer.
//!
//! A **bell** is an eventcount: whoever has news for a thread advances it.
//! B waits on its own. A serving thread's is bound to the thread, so it gets
//! the advance ahead of every queued message.

use core::sync::atomic::{AtomicU64, Ordering::Acquire, Ordering::Release};

use aspis_boot::ENTRIES;
use aspis_boot::badge::Run;
use aspis_boot::cells::{Mailbox, Table, Work};
use aspis_boot::devices::routed;
use aspis_boot::manifest::types::{Entry, Resource};
use aspis_boot::plan::SLOW_ANSWER_MS;
use aspis_rt::interfaces::eventcount::v1 as eventcount;
use aspis_rt::kernel::Eventcount;
use idl_rt::error::RpcError;
use idl_rt::kernel::Slot;

use crate::shutdown;

/// The cells of every entry.
pub static TABLE: Table = Table::new();

/// An eventcount of the process's, by its address: 0 before B has made it.
pub struct Bell(AtomicU64);

/// B's bell.
static NEWS: Bell = Bell::new();

impl Bell {
    const fn new() -> Bell {
        Bell(AtomicU64::new(0))
    }

    /// Hangs the bell: `eventcount` is its capability's address, with every
    /// right.
    pub fn hang(&self, eventcount: u64) {
        self.0.store(eventcount, Release);
    }

    fn hangs(&self) -> bool {
        self.0.load(Acquire) != 0
    }

    fn eventcount(&self) -> Eventcount {
        Eventcount::from(Slot(self.0.load(Acquire)))
    }

    /// Rings it.
    fn ring(&self) {
        // A count of 64 bits doesn't overflow, and nobody takes the
        // capability away.
        if let Err(e) = eventcount::Calls::advance(&self.eventcount()) {
            panic!("a bell that doesn't ring: {e:?}");
        }
    }

    /// How often it has rung.
    fn count(&self) -> u64 {
        match eventcount::Calls::read(&self.eventcount()) {
            Ok(n) => n,
            Err(e) => panic!("a bell that can't be read: {e:?}"),
        }
    }

    /// Waits until it has rung more than `seen` times, or for the time
    /// `until`, a count of the clock.
    fn wait(&self, seen: u64, until: Option<u64>) {
        match eventcount::Calls::wait(&self.eventcount(), seen.saturating_add(1), until) {
            Ok(_) => {}
            Err(e) if matches!(e.rpc(), Some(RpcError::DeadlinePassed(_))) => {}
            Err(e) => panic!("a bell that can't be waited for: {e:?}"),
        }
    }
}

/// Hangs B's bell, before any other thread runs.
pub fn hang_news(eventcount: u64) {
    NEWS.hang(eventcount);
}

/// Tells B that a cell or an answer has changed.
pub fn news() {
    NEWS.ring();
}

/// B: how often [`news`] was called. B reads this, then the cells, and then
/// waits for the count to pass it, so no news falls between.
pub fn seen() -> u64 {
    NEWS.count()
}

/// B: waits for news after `seen`, or for the time `until`.
pub fn wait(seen: u64, until: Option<u64>) {
    NEWS.wait(seen, until);
}

/// Where B leaves work for a thread.
pub struct Desk {
    /// Who works there, for the log.
    who: &'static str,
    mailbox: Mailbox,
    bell: Bell,
    /// The longest B has waited here, in microseconds.
    #[cfg(aspis_test_build)]
    longest: AtomicU64,
}

/// S's desk.
pub static SERVE: Desk = Desk::new("the manager thread");
/// K's.
pub static KERNEL: Desk = Desk::new("the kernel's messages thread");
/// That of the thread that serves the device manager.
pub static DEVICES: Desk = Desk::new("the device manager's thread");
/// That of the thread that serves the machine's power, P.
pub static SHUTDOWN: Desk = Desk::new("the power's thread");

/// The threads that serve sessions, each with the resources whose routes
/// give a process a session with it. Every process has one with S. They are
/// in the order in which B asks them to end a run's: S first, so the run can
/// hand over nothing more.
static SERVING: [(&Desk, Option<&[Resource]>); 3] = [
    (&SERVE, None),
    (&DEVICES, Some(&[Resource::DeviceAuthority])),
    (&SHUTDOWN, Some(&shutdown::RESOURCES)),
];

/// The desks of the threads that a process with these routes has a session
/// with. B asks no other: each has a small share of the core, and B would
/// wait for it at every start and end.
fn serving<'e>(e: Option<&'e Entry<'_>>) -> impl Iterator<Item = &'static Desk> + 'e {
    let has = move |r: Option<&[Resource]>| match r {
        None => true,
        Some(r) => e.is_some_and(|e| r.iter().any(|&r| routed(e, r))),
    };
    let all = SERVING.iter().filter(move |(_, r)| has(*r));
    all.map(|(desk, _)| *desk).filter(|d| d.bell.hangs())
}

impl Desk {
    const fn new(who: &'static str) -> Desk {
        Desk {
            who,
            mailbox: Mailbox::new(),
            bell: Bell::new(),
            #[cfg(aspis_test_build)]
            longest: AtomicU64::new(0),
        }
    }

    /// B: opens the desk. From here B asks the thread, so it is about to
    /// run, and `eventcount` is bound to it.
    pub fn open(&self, eventcount: u64) {
        self.bell.hang(eventcount);
    }

    /// Any thread: wakes this one, to look at a word that was left for it.
    pub fn ring(&self) {
        self.bell.ring();
    }

    /// The thread: does the work that waits, if any, with `f`, and tells B
    /// how it went.
    pub fn work(&self, f: impl FnOnce(Work, Run) -> bool) {
        if let Some((work, run)) = self.mailbox.waiting() {
            self.mailbox.done(f(work, run));
            news();
        }
    }

    /// B: asks for `work` on a run, and waits until the thread says how it
    /// went. There is no limit: the thread waits for nobody, so it gets
    /// there, but what a child handed over can make a piece of work slow. So
    /// B only says that it still waits.
    pub fn ask(&self, work: Work, run: Run) -> bool {
        let asked = self.mailbox.ask(work, run);
        self.bell.ring();
        #[cfg(aspis_test_build)]
        let began = crate::boot::now();
        let mut waited = 0;
        loop {
            let seen = seen();
            if let Some(ok) = self.mailbox.answer(asked) {
                #[cfg(aspis_test_build)]
                self.took(work, run, began);
                return ok;
            }
            let until = crate::boot::after_ms(SLOW_ANSWER_MS);
            wait(seen, Some(until));
            if crate::boot::now() >= until {
                waited += SLOW_ANSWER_MS / 1_000;
                log!(WARNING, "{} hasn't done {work:?} for {waited} s", self.who);
            }
        }
    }
}

#[cfg(aspis_test_build)]
impl Desk {
    /// B: says how long an answer took, if none took longer before. It
    /// shows what the entries can do to the thread.
    fn took(&self, work: Work, run: Run, began: u64) {
        let took = crate::boot::now().saturating_sub(began);
        let us = aspis_rt::time::to_nanos(took).unwrap_or(0) / 1_000;
        if us > self.longest.load(Acquire) {
            self.longest.store(us, Release);
            log!(
                INFO,
                "{} took {us} us for {work:?} of the entry {}, the longest yet",
                self.who,
                run.entry
            );
        }
    }
}

/// B: has each serving thread that a run of this entry has a session with
/// make it. False if one of them couldn't: then the run has none.
pub fn issue_sessions(e: &Entry<'_>, run: Run) -> bool {
    let all = serving(Some(e)).all(|desk| desk.ask(Work::Issue, run));
    // Nothing comes of ending one that never was.
    if !all {
        let _ = end_sessions(Some(e), run);
    }
    all
}

/// B: has the same threads end the run's sessions. False if one of them
/// couldn't. Without an entry it is S alone.
pub fn end_sessions(e: Option<&Entry<'_>>, run: Run) -> bool {
    let mut all = true;
    for desk in serving(e) {
        all &= desk.ask(Work::End, run);
    }
    all
}

/// B: waits until S, D, P and K have each done a piece of work, on a run of no
/// entry, which changes nothing. So they don't hang.
///
/// B waits without a limit, as for all work ([`Desk::ask`]). The watchdog is
/// what ends that.
pub fn all_answer() {
    let nobody = Run {
        entry: ENTRIES,
        run: 0,
    };
    for (desk, _) in SERVING.iter().filter(|(desk, _)| desk.bell.hangs()) {
        let _ = desk.ask(Work::End, nobody);
    }
    let _ = KERNEL.ask(Work::Drop, nobody);
}
