// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Memory requests (C16; ADR 0058, rules 6 and 7; ADR 0056, rule 4; kernel
//! specification, "Memory requests and reclaim", K51 and K54): one request
//! per paying job, coalesced; the memory server's answers, named by
//! sequence number; timeouts and cancels; the endpoint's loss; canceled
//! sends; the job's end; and every fault site's paying job and use.
//!
//! The world: kjob's jobs, J1 the paying job with no free page once its
//! object's first page is resident, J2 its child, and J3, unrelated, whose
//! threads and address spaces fault on J1's object and pay for their own
//! tables.

mod common;

use common::*;
use kcap::SlotRef;
use kvm::fault::{Access, Fault, Need, Outcome, Short};
use kvm::memreq::{self, Answer, Cause, Detached, End, RState};
use kvm::{Job, Obj, PAGE_SIZE, Status};

const VA: u64 = 0x40_0000;
/// The badge of J1's copy of its memory endpoint.
const BADGE: u64 = 0xbad1;

/// The world (module docs).
struct W {
    sys: Sys,
    /// J1's anonymous object and its capability.
    mo: SlotRef,
    o: Obj,
    /// Each thread's TCB and address space, J3's.
    threads: Vec<(u64, u64)>,
}

impl W {
    /// `nt` threads mapping all `pages` pages of J1's object, whose page 0
    /// is resident; J1 has `spare` free pages after it, J2 64, J3 512.
    fn new(nt: usize, pages: u64, spare: u64) -> W {
        // Page 0's frame and its index node's slab page.
        let sys = Sys::new(2 + spare, 64);
        sys.host(|h| h.add_job(J3, None, 512));
        sys.host(|h| h.back_with_kjob());
        let (mo, o) = sys.anonymous(pages, J1);
        let mut threads = vec![];
        for _ in 0..nt {
            let (sc, sp) = sys.space(J3);
            map(&sys, mo, sc, VA, 0, pages, RW).expect("map");
            threads.push((sys.thread(J3), sp));
        }
        let w = W {
            sys,
            mo,
            o,
            threads,
        };
        for i in 0..nt {
            assert_eq!(w.touch(i, 0), Fault::Retry, "page 0");
        }
        assert_eq!(w.sys.free(J1), spare);
        w
    }

    fn t(&self, i: usize) -> u64 {
        self.threads[i].0
    }

    /// Thread `i` writes page `page`, as its abort would.
    fn touch(&self, i: usize, page: u64) -> Fault {
        let (t, sp) = self.threads[i];
        self.sys.fault(
            t,
            sp,
            0x1000 + page * 4,
            VA + page * PAGE_SIZE,
            Access::Write,
        )
    }

    fn rec(&self) -> memreq::ReqRec {
        self.sys.request_of(J1)
    }

    fn mem_wait(&self, i: usize) -> Option<MemWait> {
        self.sys.mem_wait_of(self.t(i))
    }

    fn ends(&self) -> Vec<(usize, End)> {
        self.sys
            .take_mem_ends()
            .into_iter()
            .map(|(t, e)| (self.threads.iter().position(|x| x.0 == t).expect("ours"), e))
            .collect()
    }

    fn check(&self) {
        let spaces: Vec<u64> = self.threads.iter().map(|t| t.1).collect();
        self.sys.check(&spaces, &[self.o]);
        self.sys.check_requests();
    }
}

#[test]
fn a_job_with_no_memory_endpoint_takes_no_request_at_once() {
    let w = W::new(1, 4, 0);
    assert_eq!(w.touch(0, 1), Fault::Memory(Need::Frame, Cause::NoRequest));
    // A boot object's job, with no record, too.
    let sys = Sys::new(4, 4);
    let s = Short::one(Need::Frame, Job::NONE);
    let t = sys.thread(J1);
    assert_eq!(
        memreq::request(&mut sys.clone(), t, s, 0, 0, u64::MAX),
        memreq::Requested::Fault(Cause::NoRequest)
    );
    w.check();
}

#[test]
fn one_request_per_job_later_faults_join_it() {
    let w = W::new(3, 4, 0);
    w.sys.set_memory_endpoint(J1, BADGE);
    assert_eq!(w.touch(0, 1), Fault::Wait);
    assert_eq!(w.sys.mem_queued(), vec![w.t(0)], "thread 0 carries it");
    assert_eq!(w.touch(1, 2), Fault::Wait);
    assert_eq!(w.touch(2, 1), Fault::Wait);
    assert_eq!(w.sys.mem_queued(), vec![w.t(0)], "the others send nothing");
    let r = w.rec();
    assert_eq!(
        (r.state, r.waiters, r.seq, r.carrier),
        (RState::Queued, 3, 1, w.t(0))
    );
    w.check();
    // The memory server receives it: the job's badge, its sequence number,
    // a frame, and no limit binding.
    let got = w.sys.mem_receive().expect("a request");
    assert_eq!(
        got,
        memreq::Request {
            seq: 1,
            pages: 1,
            need: Need::Frame,
            limit_badge: 0,
            limit_up: memreq::NO_LIMIT,
            badge: BADGE,
        }
    );
    // It lends two pages and answers: each waiter repeats, one per unit.
    w.sys.host(|h| h.lend(J1, 2)).expect("lend");
    assert_eq!(
        memreq::answer(&mut w.sys.clone(), J1, 1, Answer::Lent),
        Ok(())
    );
    assert_eq!(w.rec().state, RState::Repeat);
    w.check();
    assert_eq!(w.sys.run_mem_work(), 3);
    let ends = w.ends();
    assert_eq!(ends.len(), 3);
    assert!(ends.iter().all(|e| e.1 == End::Repeat));
    assert_eq!(w.rec().state, RState::Idle);
    // Each repeats its access: two pages for three threads on two pages.
    assert_eq!(w.touch(0, 1), Fault::Retry);
    assert_eq!(w.touch(1, 2), Fault::Retry);
    assert_eq!(w.touch(2, 1), Fault::Retry);
    assert_eq!(w.sys.free(J1), 0);
    w.check();
}

#[test]
fn a_waiting_memory_server_gets_the_request_at_once() {
    let w = W::new(1, 4, 0);
    let es = w.sys.set_memory_endpoint(J1, BADGE);
    let ep = match w.sys.cap(es) {
        kcap::cap::Cap::Endpoint { ptr, .. } => ptr,
        c => panic!("{c:?}"),
    };
    w.sys.log(|l| l.receiving = Some(ep));
    assert_eq!(w.touch(0, 1), Fault::Wait);
    assert!(w.sys.mem_queued().is_empty());
    let got = w.sys.log(|l| l.mem_delivered.clone());
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].seq, 1);
    assert_eq!(w.rec().state, RState::Received);
    w.check();
}

#[test]
fn stale_answers_are_refused() {
    let w = W::new(2, 4, 0);
    w.sys.set_memory_endpoint(J1, BADGE);
    let ans = |seq, a| memreq::answer(&mut w.sys.clone(), J1, seq, a);
    assert_eq!(w.touch(0, 1), Fault::Wait);
    // Not received yet: the server can't know its number.
    assert_eq!(ans(1, Answer::Lent), Err(Status::InvalidArgument));
    let got = w.sys.mem_receive().expect("a request");
    assert_eq!(ans(got.seq + 1, Answer::Lent), Err(Status::InvalidArgument));
    assert_eq!(ans(0, Answer::Refused), Err(Status::InvalidArgument));
    assert_eq!(
        w.rec().state,
        RState::Received,
        "a stale answer changes nothing"
    );
    assert_eq!(ans(got.seq, Answer::Freed), Ok(()));
    assert_eq!(ans(got.seq, Answer::Freed), Err(Status::InvalidArgument));
    w.sys.run_mem_work();
    // The repeat finds no page: a new request, numbered 2, which the
    // first's late answer can't resolve.
    assert_eq!(w.touch(0, 1), Fault::Wait);
    let r = w.rec();
    assert_eq!((r.state, r.seq), (RState::Queued, 2));
    w.sys.mem_receive().expect("the second");
    assert_eq!(ans(1, Answer::Refused), Err(Status::InvalidArgument));
    assert_eq!(w.rec().state, RState::Received);
    w.check();
}

#[test]
fn refused_gives_each_waiter_a_memory_fault() {
    let w = W::new(2, 4, 0);
    w.sys.set_memory_endpoint(J1, BADGE);
    assert_eq!(w.touch(0, 1), Fault::Wait);
    assert_eq!(w.touch(1, 2), Fault::Wait);
    let got = w.sys.mem_receive().expect("a request");
    assert_eq!(
        memreq::answer(&mut w.sys.clone(), J1, got.seq, Answer::Refused),
        Ok(())
    );
    w.sys.run_mem_work();
    let ends = w.ends();
    assert_eq!(ends.len(), 2);
    assert!(ends.iter().all(|e| e.1 == End::Fault(Cause::Refused)));
    for i in 0..2 {
        let d = memreq::details(&w.sys, w.t(i));
        assert_eq!((d.need, d.cause), (Need::Frame, Some(Cause::Refused)));
        assert_eq!(d.far, VA + (i as u64 + 1) * PAGE_SIZE);
        assert_eq!(
            kvm::fault::attempt(&w.sys, w.t(i)).deadline,
            0,
            "the raised fault ends the attempt"
        );
        assert_eq!(
            w.mem_wait(i),
            Some(MemWait::Ended(End::Fault(Cause::Refused)))
        );
    }
    w.check();
}

#[test]
fn a_limit_that_binds_names_its_job() {
    // J2, J1's child, pays; J1's limit binds: the request names J1's memory
    // endpoint's badge, one generation up, and a refusal is "at limit"
    // (K54).
    let sys = Sys::new(256, 1);
    sys.host(|h| h.add_job(J3, None, 512));
    sys.host(|h| h.back_with_kjob());
    let (mo, o) = sys.anonymous(4, J2);
    let (sc, sp) = sys.space(J3);
    map(&sys, mo, sc, VA, 0, 4, RW).expect("map");
    let t = sys.thread(J3);
    let touch = |page: u64| {
        sys.fault(
            t,
            sp,
            0x1000 + page * 4,
            VA + page * PAGE_SIZE,
            Access::Read,
        )
    };
    // J2's one page goes to page 0's frame, its node needs a slab page.
    assert_eq!(touch(0), Fault::Memory(Need::Record, Cause::NoRequest));
    sys.set_memory_endpoint(J2, 0x22);
    sys.set_memory_endpoint(J1, 0x11);
    let sub2 = sys.host(|h| h.accounts(J2).subtree);
    sys.host(|h| h.set_limit(J2, sub2)).expect("J2's limit");
    let sub1 = sys.host(|h| h.accounts(J1).subtree);
    sys.host(|h| h.set_limit(J1, sub1)).expect("J1's limit");
    assert_eq!(touch(0), Fault::Wait);
    let got = sys.mem_receive().expect("a request");
    assert_eq!(
        (got.need, got.badge, got.limit_badge, got.limit_up),
        (Need::Record, 0x22, 0x22, 0),
        "J2's own limit binds first"
    );
    assert_eq!(
        memreq::answer(&mut sys.clone(), J2, got.seq, Answer::Refused),
        Ok(())
    );
    sys.run_mem_work();
    assert_eq!(sys.take_mem_ends(), vec![(t, End::Fault(Cause::AtLimit))]);
    // J2's limit lifted to J1's: J1's binds, one generation up.
    sys.host(|h| h.set_limit(J2, sub1)).expect("J2's limit");
    assert_eq!(touch(0), Fault::Wait);
    let got = sys.mem_receive().expect("a request");
    assert_eq!((got.limit_badge, got.limit_up), (0x11, 1));
    // No limit binds: the pool alone is short.
    sys.host(|h| h.set_limit(J1, u64::MAX)).expect("J1's limit");
    sys.host(|h| h.set_limit(J2, u64::MAX)).expect("J2's limit");
    assert_eq!(
        memreq::answer(&mut sys.clone(), J2, got.seq, Answer::Freed),
        Ok(())
    );
    sys.run_mem_work();
    assert_eq!(touch(0), Fault::Wait);
    let got = sys.mem_receive().expect("a request");
    assert_eq!((got.limit_badge, got.limit_up), (0, memreq::NO_LIMIT));
    assert_eq!(
        memreq::answer(&mut sys.clone(), J2, got.seq, Answer::Refused),
        Ok(())
    );
    sys.run_mem_work();
    assert_eq!(
        sys.take_mem_ends().last(),
        Some(&(t, End::Fault(Cause::Refused)))
    );
    sys.check(&[sp], &[o]);
    sys.check_requests();
}

#[test]
fn a_carriers_timeout_passes_the_request_on() {
    let w = W::new(2, 4, 0);
    w.sys.set_memory_endpoint(J1, BADGE);
    assert_eq!(w.touch(0, 1), Fault::Wait);
    assert_eq!(w.touch(1, 2), Fault::Wait);
    assert_eq!(
        memreq::end_wait(&mut w.sys.clone(), w.t(0), Cause::TimedOut),
        Detached::Deadline
    );
    assert_eq!(w.ends(), vec![(0, End::Fault(Cause::TimedOut))]);
    assert_eq!(memreq::details(&w.sys, w.t(0)).cause, Some(Cause::TimedOut));
    // Thread 1 carries the same request now, as a new arrival.
    assert_eq!(w.sys.mem_queued(), vec![w.t(1)]);
    let r = w.rec();
    assert_eq!(
        (r.state, r.carrier, r.waiters, r.seq),
        (RState::Queued, w.t(1), 1, 1)
    );
    w.check();
    // The last waiter's cancel withdraws it.
    assert_eq!(
        memreq::cancel(&mut w.sys.clone(), w.t(1)),
        Detached::Deadline
    );
    assert_eq!(w.ends(), vec![(1, End::Fault(Cause::Canceled))]);
    assert!(w.sys.mem_queued().is_empty());
    assert_eq!(w.rec().state, RState::Idle);
    assert_eq!(kvm::fault::attempt(&w.sys, w.t(1)).deadline, 0);
    w.check();
    // The next is a new request.
    assert_eq!(w.touch(0, 1), Fault::Wait);
    assert_eq!(w.rec().seq, 2);
    w.check();
}

#[test]
fn a_received_request_outlives_its_waiters() {
    let w = W::new(2, 4, 0);
    w.sys.set_memory_endpoint(J1, BADGE);
    assert_eq!(w.touch(0, 1), Fault::Wait);
    let got = w.sys.mem_receive().expect("a request");
    assert_eq!(
        memreq::end_wait(&mut w.sys.clone(), w.t(0), Cause::TimedOut),
        Detached::Deadline
    );
    let r = w.rec();
    assert_eq!((r.state, r.waiters), (RState::Received, 0));
    w.check();
    // A later fault joins it, and sends nothing; the answer resumes it.
    assert_eq!(w.touch(1, 2), Fault::Wait);
    assert!(w.sys.mem_queued().is_empty());
    w.sys.host(|h| h.lend(J1, 1)).expect("lend");
    assert_eq!(
        memreq::answer(&mut w.sys.clone(), J1, got.seq, Answer::Lent),
        Ok(())
    );
    w.sys.run_mem_work();
    assert_eq!(
        w.ends(),
        vec![(0, End::Fault(Cause::TimedOut)), (1, End::Repeat)]
    );
    assert_eq!(w.touch(1, 2), Fault::Retry);
    w.check();
}

#[test]
fn a_decision_comes_before_a_waiters_timeout() {
    // An answer decides every waiter at the call: one whose timeout comes
    // before its unit ends as the answer said.
    let w = W::new(2, 4, 0);
    w.sys.set_memory_endpoint(J1, BADGE);
    assert_eq!(w.touch(0, 1), Fault::Wait);
    assert_eq!(w.touch(1, 2), Fault::Wait);
    let got = w.sys.mem_receive().expect("a request");
    assert_eq!(
        memreq::answer(&mut w.sys.clone(), J1, got.seq, Answer::Refused),
        Ok(())
    );
    assert_eq!(
        memreq::end_wait(&mut w.sys.clone(), w.t(1), Cause::TimedOut),
        Detached::Fault(Cause::Refused)
    );
    w.check();
    w.sys.run_mem_work();
    let mut ends = w.ends();
    ends.sort_by_key(|e| e.0);
    assert_eq!(
        ends,
        vec![
            (0, End::Fault(Cause::Refused)),
            (1, End::Fault(Cause::Refused))
        ]
    );
    // Lent, then canceled before its unit: it repeats.
    assert_eq!(w.touch(0, 1), Fault::Wait);
    let got = w.sys.mem_receive().expect("a request");
    assert_eq!(
        memreq::answer(&mut w.sys.clone(), J1, got.seq, Answer::Lent),
        Ok(())
    );
    assert_eq!(memreq::cancel(&mut w.sys.clone(), w.t(0)), Detached::Repeat);
    assert_eq!(w.rec().state, RState::Idle, "its last waiter ended");
    assert!(w.sys.log(|l| l.mem_work.is_empty()));
    w.check();
}

#[test]
fn losing_the_endpoint_ends_the_request_and_its_waiters_repeat() {
    for received in [false, true] {
        let w = W::new(2, 4, 0);
        w.sys.set_memory_endpoint(J1, BADGE);
        assert_eq!(w.touch(0, 1), Fault::Wait);
        assert_eq!(w.touch(1, 2), Fault::Wait);
        let seq = if received {
            w.sys.mem_receive().expect("a request").seq
        } else {
            1
        };
        w.sys.unset_memory_endpoint(J1);
        assert!(w.sys.mem_queued().is_empty(), "the carrier left the queue");
        assert_eq!(w.rec().state, RState::Repeat);
        w.check();
        w.sys.run_mem_work();
        assert!(w.ends().iter().all(|e| e.1 == End::Repeat));
        // A late answer is stale, and the repeat finds no endpoint.
        assert_eq!(
            memreq::answer(&mut w.sys.clone(), J1, seq, Answer::Lent),
            Err(Status::InvalidArgument)
        );
        assert_eq!(w.touch(0, 1), Fault::Memory(Need::Frame, Cause::NoRequest));
        // A replacement memory server gets the next.
        w.sys.set_memory_endpoint(J1, BADGE + 1);
        assert_eq!(w.touch(0, 1), Fault::Wait);
        assert_eq!(w.sys.mem_receive().expect("a request").badge, BADGE + 1);
        // Replacing it again ends this one too.
        w.sys.set_memory_endpoint(J1, BADGE + 2);
        assert_eq!(w.rec().state, RState::Repeat);
        w.sys.run_mem_work();
        w.check();
    }
}

#[test]
fn canceling_the_badges_sends_withdraws_an_unreceived_request() {
    let w = W::new(2, 4, 0);
    w.sys.set_memory_endpoint(J1, BADGE);
    assert_eq!(w.touch(0, 1), Fault::Wait);
    assert_eq!(w.touch(1, 2), Fault::Wait);
    // `kipc::endpoint::cancel_badged` takes the carrier out of the queue.
    w.sys.log(|l| l.mem_requests.clear());
    memreq::drop_request(&mut w.sys.clone(), w.t(0));
    assert_eq!(w.rec().state, RState::Repeat);
    w.sys.run_mem_work();
    let ends = w.ends();
    assert_eq!(ends.len(), 2);
    assert!(ends.iter().all(|e| e.1 == End::Repeat));
    // Only a queued request's carrier counts.
    assert_eq!(w.touch(0, 1), Fault::Wait);
    w.sys.mem_receive().expect("a request");
    memreq::drop_request(&mut w.sys.clone(), w.t(0));
    assert_eq!(w.rec().state, RState::Received);
    w.check();
}

#[test]
fn a_new_fault_helps_a_decided_request_first() {
    let w = W::new(3, 4, 0);
    w.sys.set_memory_endpoint(J1, BADGE);
    assert_eq!(w.touch(0, 1), Fault::Wait);
    assert_eq!(w.touch(1, 2), Fault::Wait);
    let got = w.sys.mem_receive().expect("a request");
    // "Freed", but nothing came free: the record still drains.
    assert_eq!(
        memreq::answer(&mut w.sys.clone(), J1, got.seq, Answer::Freed),
        Ok(())
    );
    assert_eq!(w.touch(2, 3), Fault::Retry, "it helped one waiter");
    assert_eq!(w.ends().len(), 1);
    assert_eq!(w.touch(2, 3), Fault::Retry, "and the other");
    assert_eq!(w.ends().len(), 1);
    assert_eq!(w.rec().state, RState::Idle);
    assert!(w.sys.log(|l| l.mem_work.is_empty()));
    // The access again sends a new request.
    assert_eq!(w.touch(2, 3), Fault::Wait);
    assert_eq!(w.rec().seq, 2);
    w.check();
}

#[test]
fn the_deadline_bounds_the_wait_for_memory() {
    let w = W::new(1, 4, 0);
    w.sys.set_memory_endpoint(J1, BADGE);
    let (sc, sp) = w.sys.space(J3);
    map_t(&w.sys, w.mo, sc, VA, 0, 4, RW, 0).expect("map");
    let t = w.sys.thread(J3);
    // Page 0 is resident: tables only, which J3 has.
    assert_eq!(w.sys.fault(t, sp, 0x2000, VA, Access::Read), Fault::Retry);
    assert_eq!(
        w.sys.fault(t, sp, 0x2004, VA + PAGE_SIZE, Access::Read),
        Fault::Memory(Need::Frame, Cause::TimedOut),
        "a timeout of 0 sends nothing"
    );
    assert!(w.sys.mem_queued().is_empty());
    // A waiter's deadline is its attempt's.
    assert_eq!(w.touch(0, 1), Fault::Wait);
    let d = kvm::fault::attempt(&w.sys, w.t(0)).deadline;
    assert_eq!(w.mem_wait(0), Some(MemWait::Waiting(d)));
    w.check();
}

#[test]
fn a_dying_job_refuses_at_once_and_its_end_finishes_the_record() {
    for received in [false, true] {
        let w = W::new(3, 4, 0);
        w.sys.set_memory_endpoint(J1, BADGE);
        assert_eq!(w.touch(0, 1), Fault::Wait);
        assert_eq!(w.touch(1, 2), Fault::Wait);
        if received {
            w.sys.mem_receive().expect("a request");
        }
        w.sys.host(|h| h.dying.insert(J1));
        // A dying job sends nothing, and no fault joins.
        assert_eq!(w.touch(2, 3), Fault::Memory(Need::Frame, Cause::Refused));
        assert_eq!(w.rec().waiters, 2);
        // The end's step 3a: the request ends, then each waiter, of J3 here,
        // repeats, one per unit.
        let mut units = 0;
        while !memreq::finish_unit(&mut w.sys.clone(), J1) {
            units += 1;
            w.check();
            assert!(units < 10);
        }
        assert_eq!(
            units, 2,
            "the request, then one waiter; the last makes it idle"
        );
        let r = w.rec();
        assert_eq!((r.state, r.carrier, r.waiters), (RState::Idle, 0, 0));
        assert!(w.sys.mem_queued().is_empty());
        let ends = w.ends();
        assert_eq!(ends.len(), 2);
        assert!(ends.iter().all(|e| e.1 == End::Repeat));
        // Their repeat meets the dying job.
        assert_eq!(w.touch(0, 1), Fault::Memory(Need::Frame, Cause::Refused));
        // A child of a dying job is dying too.
        assert!(kvm::job::JobMem::dying(&w.sys, J2));
        w.check();
    }
}

#[test]
fn every_site_asks_its_paying_job() {
    // Tables: the address space's job, J2 here, for every level it needs.
    let sys = Sys::new(64, 1);
    sys.host(|h| h.back_with_kjob());
    sys.set_memory_endpoint(J2, 2);
    sys.set_memory_endpoint(J1, 1);
    let (mo, o) = sys.anonymous(1, J1);
    let (sc, sp) = sys.space(J2);
    map(&sys, mo, sc, VA, 0, 1, RW).expect("map");
    // J2's one page is the first table; two more are short.
    let t = sys.thread(J1);
    assert_eq!(sys.fault(t, sp, 0x1000, VA, Access::Read), Fault::Wait);
    let got = sys.mem_receive().expect("a request");
    assert_eq!((got.need, got.pages, got.badge), (Need::Table, 3, 2));
    sys.host(|h| h.lend(J2, 3)).expect("lend");
    assert_eq!(
        memreq::answer(&mut sys.clone(), J2, got.seq, Answer::Lent),
        Ok(())
    );
    sys.run_mem_work();
    assert_eq!(sys.fault(t, sp, 0x1000, VA, Access::Read), Fault::Retry);
    sys.check(&[sp], &[o]);
    sys.check_requests();

    // A pager-backed page: its frame and record, the object's job.
    let sys = Sys::new(0, 64);
    sys.host(|h| h.back_with_kjob());
    sys.set_memory_endpoint(J1, 1);
    let (pc, r, _) = sys.pager(2, J1, T, false, 9);
    let mo = sys.slot();
    kcap::ops::derive_memory_object(&mut sys.clone(), pc, mo, kcap::rights::Rights::ALL)
        .expect("derive");
    let (sc, sp) = sys.space(J2);
    map(&sys, mo, sc, VA, 0, 2, RW).expect("map");
    assert_eq!(sys.fault(t, sp, 0x1000, VA, Access::Read), Fault::Wait);
    let got = sys.mem_receive().expect("a memory request");
    assert_eq!((got.need, got.badge), (Need::Frame, 1));
    assert!(sys.queued().is_empty(), "no page request yet");
    sys.host(|h| h.lend(J1, 1)).expect("lend");
    assert_eq!(
        memreq::answer(&mut sys.clone(), J1, got.seq, Answer::Lent),
        Ok(())
    );
    sys.run_mem_work();
    // The frame now, then the pending-page record's slab page.
    assert_eq!(sys.fault(t, sp, 0x1000, VA, Access::Read), Fault::Wait);
    let got = sys.mem_receive().expect("a memory request");
    assert_eq!(got.need, Need::Record);
    sys.host(|h| h.lend(J1, 2)).expect("lend");
    assert_eq!(
        memreq::answer(&mut sys.clone(), J1, got.seq, Answer::Lent),
        Ok(())
    );
    sys.run_mem_work();
    assert_eq!(sys.fault(t, sp, 0x1000, VA, Access::Read), Fault::Wait);
    assert_eq!(sys.queued(), vec![t], "the page request is out");
    sys.check(&[sp], &[r]);
    sys.check_requests();
}

#[test]
fn a_copy_on_write_asks_the_writers_job() {
    // A snapshot clone of J2 of J1's written page: the write's copy is
    // paid by J2, the writer's object's job (ADR 0057, rule 4).
    let sys = Sys::new(64, 64);
    sys.host(|h| h.back_with_kjob());
    let (amo, a) = sys.anonymous(1, J1);
    let (asc, asp) = sys.space(J1);
    map(&sys, amo, asc, VA, 0, 1, RW).expect("map");
    assert_eq!(sys.write_word(asp, VA, 7), Outcome::Mapped);
    let (cs, c) = sys.clone_of(amo, J2, 0, 1).expect("a clone");
    let (csc, csp) = sys.space(J1);
    map(&sys, cs, csc, VA, 0, 1, RW).expect("map");
    assert_eq!(sys.read_word(csp, VA), 7);
    // J2's free pages all go.
    let free = sys.free(J2);
    let held = sys.charged(J2).frames;
    sys.host(|h| h.jobs.get_mut(&J2).expect("J2").frame_limit = Some(held));
    sys.set_memory_endpoint(J2, 2);
    let t = sys.thread(J1);
    assert_eq!(sys.fault(t, csp, 0x1000, VA, Access::Write), Fault::Wait);
    let got = sys.mem_receive().expect("a request");
    assert_eq!((got.need, got.badge), (Need::Frame, 2));
    assert!(free > 0, "frames were limited, not pages");
    sys.host(|h| h.jobs.get_mut(&J2).expect("J2").frame_limit = None);
    assert_eq!(
        memreq::answer(&mut sys.clone(), J2, got.seq, Answer::Freed),
        Ok(())
    );
    sys.run_mem_work();
    assert_eq!(sys.fault(t, csp, 0x1000, VA, Access::Write), Fault::Retry);
    sys.check_all(&[asp, csp], &[a, c]);
    sys.check_requests();
}

#[test]
fn a_space_pays_for_its_tables_whoever_faults() {
    // Two objects of J2 mapped in one space of J1, which has one page, for
    // the mapping records. Each fault's frame comes from J2, and each
    // needs the space's tables: threads of J1 and J2 both wait on J1's one
    // request, and J2's record stays idle (ADR 0058, rule 6: the paying
    // job is the space's for its tables, whoever faults).
    let sys = Sys::new(1, 64);
    sys.host(|h| h.back_with_kjob());
    sys.set_memory_endpoint(J1, 1);
    sys.set_memory_endpoint(J2, 2);
    let (m1, o1) = sys.anonymous(1, J2);
    let (m2, o2) = sys.anonymous(1, J2);
    let (sc, sp) = sys.space(J1);
    map(&sys, m1, sc, VA, 0, 1, RW).expect("map");
    map(&sys, m2, sc, VA + PAGE_SIZE, 0, 1, RW).expect("map");
    let t1 = sys.thread(J1);
    let t2 = sys.thread(J2);
    assert_eq!(sys.fault(t1, sp, 0x1000, VA, Access::Read), Fault::Wait);
    assert_eq!(
        sys.fault(t2, sp, 0x1004, VA + PAGE_SIZE, Access::Read),
        Fault::Wait
    );
    assert_eq!(sys.mem_queued(), vec![t1]);
    assert_eq!(sys.request_of(J1).waiters, 2);
    assert_eq!(sys.request_of(J2).state, RState::Idle);
    let got = sys.mem_receive().expect("a request");
    assert_eq!((got.need, got.pages, got.badge), (Need::Table, 3, 1));
    sys.check(&[sp], &[o1, o2]);
    sys.check_requests();
}
