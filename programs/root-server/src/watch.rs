// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! K: the kernel's messages about the entries, faults and memory requests,
//! each with the badge that says which run it is of
//! (`aspis_boot::badge::Message`). And the end of a run's memory, which B
//! brings about.
//!
//! They have an endpoint of their own. On S's, the call protocol would take
//! such a badge for a session's, and answer a fault as one that has ended.
//!
//! **A run's first fault ends it.** K stops the job, tells B, and answers
//! the fault. An answer leaves a thread of a stopped job where it is (kernel
//! specification, "Suspending a thread"), at the instruction the fault
//! names, so B can read an exit status from it. So K keeps no reply object
//! for anybody, however many threads fault, and never waits for B.
//!
//! **A memory request is answered at once.** K lends from the root job's
//! free pages, down to [`floor`], or refuses, and then the thread that asked
//! takes a memory fault. A process may handle that fault itself, and ask
//! again for as long as it likes. So K answers each request, and logs
//! [`LINES`] of them. In a boot with a memory server, K gets those of a job
//! that isn't registered there: one that starts, and the memory server's own
//! ([`crate::lending`]).
//!
//! **What is torn down first** ([`teardown`], then [`end_job`]): the spawn
//! engine has a window onto each process's startup block, and a write there
//! once the job's memory is gone would be a fault of B's. So nobody else
//! ends an instance job.

use core::sync::atomic::{AtomicU32, Ordering::Acquire, Ordering::Release};

use aspis_boot::ENTRIES;
use aspis_boot::badge::{Message, Run};
use aspis_boot::cells::{Fault, Handling, Keeper, Work};
use aspis_boot::check::ROOT_SHARES;
#[cfg(aspis_test_build)]
use aspis_boot::command::Part;
use aspis_boot::manifest::types::Manifest;
use aspis_boot::plan::Outcome;
use aspis_rt::handoff::Handoff;
use aspis_rt::interfaces::{
    cnode::v1::types::Rights,
    endpoint::v1 as endpoint,
    job::v1::{self as job, types::Answer},
    reply::v1 as reply,
};
use aspis_rt::kernel::{Endpoint, Job, Reply};
use idl_rt::error::RpcError;
use idl_rt::kernel::Slot;

use crate::boot::after_ms;
use crate::entry::{Names, Starts, names};
use crate::log::{Few, Level};
use crate::memory::{NotLent, STARTING_FLOOR_PAGES, code, floor, lend};
#[cfg(aspis_test_build)]
use crate::monitor;
use crate::slots::{Place, Rows, copy, delete};
use crate::threads::{HIGH, Seat, Spec};
use crate::{cells, jobs, shutdown};

/// What K starts with.
pub struct Watch {
    pub seat: Seat,
    pub rows: Rows,
    /// The root job, which K lends from.
    pub root: Job,
}

/// Where B leaves it.
pub static WATCH: Handoff<Watch> = Handoff::new();

static NAMES: Handoff<Names> = Handoff::new();

/// B: tells K the entries' names, for its lines, before K gets any work.
pub fn know(m: &Manifest<'static>) {
    if NAMES.put(names(m)).is_err() {
        panic!("K was told the manifest twice");
    }
}

/// K.
pub const SPEC: Spec = Spec {
    name: "watch",
    stack: 64 << 10,
    priority: HIGH,
    share: ROOT_SHARES[2],
    entry,
};

/// How soon K tries again to end a wait of the shutdown's.
const AGAIN_MS: u64 = 5;

/// The lines about one run's memory requests that K logs ([`Few`]).
const LINES: u8 = 8;

/// The entries whose processes B is making, a bit for each.
static STARTING: AtomicU32 = AtomicU32::new(0);
const _: () = assert!(ENTRIES <= u32::BITS as usize);

/// B: says whether it is making the entry's process. Until it is made, none
/// of the job's threads runs, so what asks for the job's memory is B itself,
/// which must not be refused ([`STARTING_FLOOR_PAGES`]).
pub fn starting(entry: usize, is: bool) {
    let bit = 1u32.checked_shl(entry as u32).unwrap_or(0);
    if is {
        STARTING.fetch_or(bit, Release);
    } else {
        STARTING.fetch_and(!bit, Release);
    }
}

fn is_starting(entry: usize) -> bool {
    let bits = STARTING.load(Acquire);
    bits.checked_shr(entry as u32).is_some_and(|b| b & 1 != 0)
}

/// B: ends the process of a run, before its job ([`end_job`]).
pub fn teardown(on: &mut Starts<'_>, run: Run) -> Outcome {
    let Some(p) = on.processes.get_mut(run.entry).and_then(Option::take) else {
        return Outcome::Done;
    };
    match on.with_spawner(run.entry, |s| s.teardown(p)) {
        Ok(()) => Outcome::Done,
        Err(e) => {
            // The engine has done the rest of it.
            log!(ERROR, "the teardown of the entry {}: {e:?}", run.entry);
            Outcome::Failed(0)
        }
    }
}

/// B: ends the jobs of a run whose process is gone, and says if a page of its
/// reservation didn't come back.
pub fn end_job(on: &mut Starts<'_>, run: Run) -> Outcome {
    if on.processes.get(run.entry).is_some_and(Option::is_some) {
        log!(ERROR, "the entry {} still has a process", run.entry);
        let _ = teardown(on, run);
    }
    jobs::end(on, run)
}

extern "C" fn entry(_: u64) -> ! {
    let Some(w) = WATCH.take() else {
        panic!("the kernel's messages thread starts with nothing");
    };
    let mut k = K {
        w,
        keeper: Keeper::default(),
        more: [0; ENTRIES],
        lines: [const { Few::new(LINES) }; ENTRIES],
        names: [""; ENTRIES],
        asked: None,
    };
    k.run()
}

struct K {
    w: Watch,
    keeper: Keeper,
    /// The messages of each entry's run that came after its first fault.
    more: [u32; ENTRIES],
    /// The lines left for each entry's run.
    lines: [Few; ENTRIES],
    names: Names,
    /// A run that ended just as the shutdown was about to ask it to finish.
    /// K looks again until it can end that wait ([`shutdown::ended`]). There
    /// is one question at a time, so there is one of these.
    asked: Option<Run>,
}

impl K {
    /// A run, as the lines name it.
    fn name(&self, run: Run) -> &'static str {
        self.names.get(run.entry).copied().unwrap_or("?")
    }

    fn run(&mut self) -> ! {
        let on = Endpoint::from(Slot(self.w.seat.endpoint.address));
        let reply = Slot(self.w.seat.reply.address);
        loop {
            let again = self.asked.map(|_| after_ms(AGAIN_MS));
            // It names no slots, so a message brings no capability.
            match endpoint::Calls::recv(&on, reply, &[], again) {
                // The bell of its desk.
                Ok(d) if d.advance => cells::KERNEL.work(|work, run| self.work(work, run)),
                Ok(d) => self.message(d.badge, d.data.as_slice()),
                Err(e) if matches!(e.rpc(), Some(RpcError::DeadlinePassed(_))) => {}
                Err(e) => panic!("the kernel's messages can't be received: {e:?}"),
            }
            self.asked = self.asked.filter(|&run| !shutdown::ended(run));
            #[cfg(aspis_test_build)]
            monitor::hang_here(Part::Kernel);
        }
    }

    /// Does what B asks. Whether it could.
    fn work(&mut self, work: Work, run: Run) -> bool {
        match work {
            Work::Adopt => {
                if let Some(names) = NAMES.take() {
                    self.names = names;
                }
                let Some(adoption) = self.keeper.adopt(run) else {
                    return false;
                };
                let rows = &self.w.rows;
                let from = rows.slot(run.entry, Place::InstanceJob).address;
                let to = rows.slot(run.entry, Place::JobCopy);
                let rights = Rights(Rights::READ.0 | Rights::WRITE.0);
                if copy(from, &to, rights, 0).is_err() {
                    return false;
                }
                adoption.copied();
                if let Some(n) = self.more.get_mut(run.entry) {
                    *n = 0;
                }
                if let Some(l) = self.lines.get_mut(run.entry) {
                    *l = Few::new(LINES);
                }
                true
            }
            Work::Drop => {
                if self.keeper.release(run) {
                    delete(&self.w.rows.slot(run.entry, Place::JobCopy));
                }
                let more = self.more.get(run.entry).copied().unwrap_or(0);
                // A thread that faults again shows that it went on.
                if more > 0 && cfg!(aspis_test_build) {
                    let name = self.name(run);
                    log!(
                        INFO,
                        "more messages of {name} run {} after its first fault: {more}",
                        run.run
                    );
                }
                true
            }
            // S's.
            Work::Issue | Work::End => false,
        }
    }

    /// Handles one message.
    fn message(&mut self, badge: u64, data: &[u8]) {
        match self.keeper.message(badge) {
            Handling::End(copy) => {
                let run = copy.run();
                let own = Job::from(Slot(self.w.rows.slot(run.entry, Place::JobCopy).address));
                // B stops it too, if this fails.
                if let Err(e) = job::Calls::stop(&own) {
                    log!(ERROR, "the job of {}: {e:?}", self.name(run));
                }
                // A process may call the endpoint itself, which ends it as a
                // fault does: of no kind there is.
                let fault =
                    kmsg::decode_fault(data).map_or(Fault::default(), |(site, fault)| Fault {
                        kind: fault.method() as u8,
                        pc: site.pc,
                        esr: site.esr,
                    });
                if let Some(row) = cells::TABLE.row(run.entry) {
                    row.end(run.run, fault);
                }
                cells::news();
                // One that is kept from before stays: while its question is
                // open, no other is.
                if !shutdown::ended(run) {
                    self.asked = Some(run);
                }
                self.reply();
            }
            Handling::Reply => {
                self.reply();
                if let Some(Message::Fault(run)) = Message::of(badge)
                    && let Some(n) = self.more.get_mut(run.entry)
                {
                    *n = n.saturating_add(1);
                }
            }
            Handling::Lend(copy) => {
                let run = copy.run();
                self.lend(run, data);
            }
            // The job's end ends the wait of a request that comes too late.
            Handling::Nothing if Message::of(badge).is_some() => {}
            Handling::Nothing => log!(WARNING, "a message with the badge {badge:#x}"),
        }
    }

    fn reply(&self) {
        let to = Reply::from(Slot(self.w.seat.reply.address));
        // A process may send with no wish for an answer: then there is
        // nobody to answer, and nothing to say.
        let _ = reply::Calls::reply(&to, &reply::plain::Message::default());
    }

    /// Logs a line about a memory request of the run's, if one is left.
    fn say(&mut self, run: Run, what: core::fmt::Arguments<'_>) {
        let name = self.name(run);
        if let Some(l) = self.lines.get_mut(run.entry) {
            l.line(
                Level::NOTICE,
                (name, run.run),
                "the kernel's messages thread's",
                format_args!("{name} run {}: {what}", run.run),
            );
        }
    }

    /// Answers a memory request.
    fn lend(&mut self, run: Run, data: &[u8]) {
        let Some(r) = kmsg::decode_memory_request(data) else {
            log!(ERROR, "a memory request that doesn't read");
            return;
        };
        let to = self.w.rows.slot(run.entry, Place::JobCopy).address;
        let is_starting = is_starting(run.entry);
        let floor = if is_starting {
            STARTING_FLOOR_PAGES
        } else {
            floor()
        };
        let lent = if r.limit_up == kmsg::NO_LIMIT {
            lend(&self.w.root, to, r.pages.into(), floor)
        } else {
            Err(NotLent::AtLimit)
        };
        let answer = match lent {
            Ok(_) => Answer::LENT,
            Err(why) => {
                self.say(run, format_args!("no more pages: {why:?}"));
                Answer::REFUSED
            }
        };
        if is_starting && cfg!(aspis_test_build) {
            log!(
                WARNING,
                "the count of pages was short: lent to {} as it starts",
                self.name(run)
            );
        }
        if let Err(e) = job::Calls::answer(&Job::from(Slot(to)), r.seq.into(), answer) {
            // The request's wait may have ended meanwhile.
            let e = code(&e);
            self.say(run, format_args!("a memory request's answer: error {e}"));
        }
    }
}
