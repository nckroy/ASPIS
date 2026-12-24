// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The time service: what the date is, and how sure the node is of it (ADR
//! 0088; C34a). It serves `aspis.time/1` and `aspis.time.control/1` on the
//! endpoint `time`. Its logic is `aspis-time`'s, tested on the host behind
//! the same server. Here is what only a process can do.
//!
//! **One thread owns everything and serves.** It calls nobody but the root
//! server, to say how the clock is: after an answer and before the next
//! wait, once in 5 s at most, and for 2 s at most ([`Teller`]). So nobody
//! who asks for the date waits for a disk or for another server.
//!
//! **With a grant on storage, a second thread keeps the record** ([`keeping`]),
//! and this one hands it jobs. Without one there is no such thread, and
//! nothing outlives the run ([`Unkept`]). No production image has that grant
//! yet: the record names the node's UUID, and no node has one (C25).
//!
//! **The root server asks it whether it still takes calls, and to finish** (ADR
//! 0082, rule 7; ADR 0081, rule 4), on a session of `aspis.lifecycle/1`. This
//! thread answers, and before the process is ended it has the keeper write the
//! record once more, which takes [`LAST`](aspis_time::service::LAST) at most.
//! That is its longest turn.
//!
//! **It is ready before there is a time.** Everything on a node starts
//! without one, and only what needs a date is refused.
//!
//! **The time hook** of test builds is behind the feature `hook`
//! (`aspis_time::hook`). A production service doesn't have it, and ignores
//! its arguments.
//!
//! **What a client can cause never ends it, and never writes to the log by
//! itself.** A line goes with a report, and is lost if the log is busy.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
// An error is returned by value: there is no allocator to box it in.
#![allow(clippy::result_large_err)]

#[cfg(all(feature = "hook", not(aspis_test_build)))]
compile_error!("the time hook is for test builds: xtask gives the feature with their cfg");

mod identity;
mod keeping;

use aspis_call::MAX_INLINE;
use aspis_driver::{Calls, Log, Process, say, server, with};
use aspis_rt::{slots::CSlot, start::Start, untyped::Object};
use aspis_session::{Kernel, Manager, Rt, Turn, Until};
use aspis_time::{
    Date,
    kept::{Kept, Unwritten},
    reports::{REPORT, Reports, Told},
    service::{ENDPOINT, Keeps, LIMITS, Outside, SERVED, Tables, TimeService, Whole, build_date},
    unkept::Unkept,
};
use idl_rt::cap::Rights;

/// When the image was built: no date is below it (ADR 0088, rule 5). A build
/// that doesn't know its date says 0, and has no time service.
const BUILD: Date = match build_date(env!("SOURCE_DATE_EPOCH")) {
    Some(date) => date,
    None => panic!("SOURCE_DATE_EPOCH isn't a date after 1970"),
};

/// The node's count, and the eventcount that waiters have a copy of.
struct Node {
    kernel: Rt,
    changed: CSlot,
}

impl Outside for Node {
    fn count(&self) -> u64 {
        self.kernel.now()
    }

    fn changed(&mut self) {
        let advanced = self.kernel.advance(self.changed);
        assert!(advanced, "the kernel refused the service its eventcount");
    }
}

/// Tells the root server and the log how the clock is ([`Reports`]).
struct Teller<'c> {
    manager: Manager<'c, Rt>,
    caller: &'c Calls<'c>,
    log: Log,
    reports: Reports,
}

impl Teller<'_> {
    /// Says what is due. It returns the count at which there is more to say,
    /// if the clock stays as it is.
    fn tell(&mut self, service: &TimeService<Node>) -> Option<u64> {
        let (status, clock) = service.shown();
        let is = Told::new(&status, &clock);
        if let Some(what) = self.reports.take(&is, service.moment()) {
            self.log.try_say(format_args!("{is}"));
            let taken = what.report && {
                let counts = self.caller.timing.counts(REPORT);
                let by = self.caller.kernel.now().saturating_add(counts);
                let (doing, detail, waits_for) = is.report();
                let sent = self.manager.report(doing, detail, waits_for, Until::At(by));
                sent.is_ok()
            };
            self.reports.said(&what, taken, service.moment());
        }
        self.reports.due(&is).map(|at| service.count_of(at))
    }
}

/// The service, with its eventcount, and with the hook's arguments in a test
/// build.
fn service(p: &mut Process<'_, '_>) -> TimeService<Node> {
    let kernel = p.caller.kernel;
    let changed = p.make(Object::Eventcount);
    let to_read = p.slot();
    if let Err(e) = kernel.copy(changed, to_read, Rights::READ) {
        panic!("no copy to read: {e:?}");
    }
    let node = Node { kernel, changed };
    #[allow(unused_mut)]
    let mut service = TimeService::new(BUILD, p.caller.timing, to_read, node);
    #[cfg(feature = "hook")]
    match aspis_time::hook::Hook::parse(|name| p.text(name)) {
        Ok(hook) => service.set_hook(hook),
        Err(name) => panic!("root.time.{name} has a bad value"),
    }
    service
}

/// Who keeps the record.
enum Keeper {
    /// Nobody: there is no grant on storage.
    Nobody(Unkept),
    /// The keeper's thread, and the eventcount that wakes it.
    Thread(Kept<'static>, CSlot),
}

impl Keeper {
    fn start(p: &mut Process<'_, '_>) -> Keeper {
        let grant = p.start.cap(keeping::STORE).and_then(|a| p.start.slot(a));
        match grant {
            Some(grant) => {
                let (kept, bell) = keeping::start(p, grant);
                Keeper::Thread(kept, bell)
            }
            None => Keeper::Nobody(Unkept::new()),
        }
    }

    /// Does what is due in the service, and exchanges jobs and reports. It
    /// returns the count at which it is due again, if nothing comes before.
    fn turn(&mut self, service: &mut TimeService<Node>) -> Option<u64> {
        match self {
            Keeper::Nobody(k) => k.turn(service),
            Keeper::Thread(kept, bell) => {
                let turned = kept.turn(service);
                if turned.job {
                    let advanced = service.out.kernel.advance(*bell);
                    assert!(advanced, "the kernel refused the keeper's eventcount");
                }
                turned.due
            }
        }
    }
}

impl Keeps<Node> for Keeper {
    /// Without a place for the record nothing is lost.
    fn last(&mut self, service: &mut TimeService<Node>, until: u64) -> Result<(), Unwritten> {
        let Keeper::Thread(kept, bell) = self else {
            return Ok(());
        };
        kept.last(service, until, |node, job, until| {
            if job {
                let advanced = node.kernel.advance(*bell);
                assert!(advanced, "the kernel refused the keeper's eventcount");
            }
            node.kernel.sleep_until(until);
        })
    }
}

fn run(p: &mut Process<'_, '_>) -> ! {
    let mut server: Tables<'_, Rt> = server::announced(p, ENDPOINT, &SERVED, LIMITS);
    let mut service = service(p);
    let mut keeper = Keeper::start(p);
    let mut due = keeper.turn(&mut service);
    server::offer_lifecycle(p, &mut server, &SERVED);
    p.ready();
    say!(p, "ready");
    let mut teller = Teller {
        manager: p.manager(),
        caller: p.caller,
        log: p.log(),
        reports: Reports::new(),
    };
    let mut buf = [0; MAX_INLINE];
    loop {
        let more = teller.tell(&service);
        let first = [due, more].into_iter().flatten().min();
        let mut whole = Whole {
            service: &mut service,
            keeps: &mut keeper,
        };
        match server.turn_until(&mut whole, &mut buf, first) {
            // Each turn looks at what is due, whatever ended the wait: a
            // message that waits comes before a deadline that has passed.
            Turn::Message | Turn::TimedOut | Turn::Advance(_) => {}
            Turn::Stop(why) => panic!("the server stopped: {why:?}"),
        }
        due = keeper.turn(&mut service);
    }
}

fn main(start: &mut Start<'_>) -> u64 {
    with(start, "time", |p| run(p))
}

aspis_rt::entry!(main);
