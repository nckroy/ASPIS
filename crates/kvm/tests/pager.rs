// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The pager protocol (ADR 0057, rules 5 to 8; ADR 0056, rules 3 and 4;
//! kernel specification, "The pager protocol", "Waiting for a page", K17,
//! K43 to K45, K52, K74): requests and their carriers, joins, timeouts and
//! cancels, Supply, Fail and Read-ahead, the endpoint's unbind, the badge
//! cancel, and the object's destruction, over the host model.

mod common;

use common::world::{BADGE, SRC, TIMEOUT, VA, World};
use common::{FAULT_ID, J1, PageWait, every, needs};
use kcap::preempt::{Budget, Never};
use kvm::fault::{Access, Fault, Need};
use kvm::index::Entry;
use kvm::memreq::Cause as MemCause;
use kvm::pager::{self, Cause, Detached, Masks, PState, WaitEnd};
use kvm::{PAGE_SIZE, PhysWords, Status};

fn pending(w: &World, page: u64) -> pager::PendRec {
    match w.entry(page) {
        Entry::Pending(p) => pager::read(&w.sys, kvm::Pend(p)),
        e => panic!("page {page} is {e:?}, not pending"),
    }
}

#[test]
fn first_fault_sends_one_request() {
    let w = World::new(1, 4, None);
    assert_eq!(w.touch(0, 2, Access::Read), Fault::Wait);
    assert_eq!(w.queued(), [0]);
    let p = pending(&w, 2);
    assert_eq!(
        (p.state, p.carrier, p.waiters, p.badge),
        (PState::Queued, w.t(0).tcb, 1, BADGE)
    );
    // The frame, and the record, are the object's job's (ADR 0057,
    // rule 2): one frame taken.
    assert_eq!(w.frames(), 1);
    // The wait's deadline is the fault attempt's.
    assert_eq!(w.wait(0), Some(PageWait::Waiting(w.now() + TIMEOUT)));
    w.check();
}

#[test]
fn joining_threads_send_none() {
    let w = World::new(3, 4, None);
    assert_eq!(w.touch(0, 1, Access::Read), Fault::Wait);
    assert_eq!(w.touch(1, 1, Access::Write), Fault::Wait);
    assert_eq!(w.touch(2, 1, Access::Read), Fault::Wait);
    assert_eq!(w.queued(), [0], "one request for the page");
    assert_eq!(pending(&w, 1).waiters, 3);
    assert_eq!(w.frames(), 1);
    w.check();
}

#[test]
fn the_request_describes_the_fault() {
    let w = World::new(2, 70, None);
    assert_eq!(w.touch(0, 3, Access::Write), Fault::Wait);
    let r = w.sys.receive().expect("a request");
    // The offset in octets; the pages to the mapping's end, at most 64.
    assert_eq!(r.offset, 3 * PAGE_SIZE);
    assert_eq!(r.length, 64);
    assert_eq!(r.access, Access::Write);
    assert_eq!(r.badge, BADGE);
    // Near the end, the suggestion stops at the mapping's end.
    assert_eq!(w.touch(1, 68, Access::Read), Fault::Wait);
    assert_eq!(w.sys.receive().map(|r| r.length), Some(2));
    // Received, the record leaves the queued list; the carrier waits on.
    assert_eq!(pending(&w, 3).state, PState::Received);
    assert_eq!(pending(&w, 3).carrier, 0);
    assert!(w.waiting(0));
    w.check();
}

#[test]
fn a_waiting_pager_receives_at_once() {
    let w = World::new(1, 4, None);
    let ep = w.sys.endpoint_of(w.o);
    w.sys.log(|l| l.receiving = Some(ep));
    assert_eq!(w.touch(0, 0, Access::Read), Fault::Wait);
    assert!(w.queued().is_empty());
    assert_eq!(w.sys.log(|l| l.delivered.len()), 1);
    assert_eq!(pending(&w, 0).state, PState::Received);
    w.check();
}

#[test]
fn read_ahead_page_has_no_carrier() {
    let w = World::new(1, 4, None);
    assert_eq!(
        w.read_ahead(0, 4),
        Ok((
            Status::Ok,
            Masks {
                done: 0b1111,
                other: 0
            }
        ))
    );
    assert!(w.queued().is_empty(), "read-ahead sends no request");
    let p = pending(&w, 2);
    assert_eq!((p.state, p.carrier, p.waiters), (PState::ReadAhead, 0, 0));
    // A fault on it joins, and sends nothing.
    assert_eq!(w.touch(0, 2, Access::Read), Fault::Wait);
    assert!(w.queued().is_empty());
    assert_eq!(
        w.supply(2, 1),
        Ok((Status::Ok, Masks { done: 1, other: 0 }))
    );
    assert_eq!(w.sys.run_work(), 1);
    assert_eq!(w.wait(0), Some(PageWait::Ended(WaitEnd::Resume)));
    w.check();
}

#[test]
fn read_ahead_skips_pages_without_memory() {
    let w = World::new(1, 4, Some(2));
    let (_, m) = w.read_ahead(0, 4).expect("read-ahead");
    // ADR 0057, rule 7: no memory request; the pages J1 can't pay for
    // are skipped.
    assert_eq!(
        m,
        Masks {
            done: 0b11,
            other: 0b1100
        }
    );
    assert_eq!(w.entry(3), Entry::Absent);
    w.check();
}

#[test]
fn no_free_frame_is_a_memory_fault_and_takes_nothing() {
    let w = World::new(2, 4, Some(1));
    assert_eq!(w.touch(0, 0, Access::Read), Fault::Wait);
    let before = w.sys.charged(J1);
    assert_eq!(
        w.touch(1, 1, Access::Read),
        Fault::Memory(Need::Frame, MemCause::NoRequest)
    );
    assert_eq!(w.sys.charged(J1), before, "a memory fault takes nothing");
    assert_eq!(w.entry(1), Entry::Absent);
    w.check();
}

/// Takes every free page of `job` but `keep` away, so its next take past
/// them fails: what was taken, to give back with [`give_back`].
fn starve(w: &World, job: kvm::Job, keep: usize) -> Vec<u64> {
    w.sys.host(|h| {
        let st = h.jobs.get_mut(&job).expect("job");
        let taken = st.free.split_off(keep.min(st.free.len()));
        st.size -= taken.len() as u64;
        taken
    })
}

fn give_back(w: &World, job: kvm::Job, taken: Vec<u64>) {
    w.sys.host(|h| {
        let st = h.jobs.get_mut(&job).expect("job");
        st.size += taken.len() as u64;
        st.free.extend(taken);
    });
}

#[test]
fn a_frame_without_kernel_memory_is_a_memory_fault_and_takes_nothing() {
    // J1 has one free page: the frame takes it, then the pending-page
    // record's slab page can't be had, so the frame goes back and the
    // fault is a memory fault for kernel memory (ADR 0057, rule 2; K51).
    let w = World::new(1, 4, None);
    let before = w.sys.charged(J1);
    let taken = starve(&w, J1, 1);
    assert_eq!(
        w.touch(0, 0, Access::Read),
        Fault::Memory(Need::Record, MemCause::NoRequest)
    );
    assert_eq!(w.sys.charged(J1), before, "a memory fault takes nothing");
    assert_eq!(w.entry(0), Entry::Absent);
    assert!(w.queued().is_empty(), "no request was sent");
    give_back(&w, J1, taken);
    assert_eq!(w.touch(0, 0, Access::Read), Fault::Wait);
    w.check();
}

#[test]
fn a_page_request_says_how_many_pages_it_needs() {
    // The frame, the record, and the index's nodes.
    let w = World::new(1, 300, None);
    let mut seen = [0; 5];
    let site = pager::Site {
        esr: 0,
        far: VA,
        access: Access::Read,
        length: 1,
    };
    for i in 0..100 {
        let t = w.sys.thread(J1);
        let n = needs(&w.sys, J1, || {
            let mut s = w.sys.clone();
            let page = i * 3;
            match pager::request(&mut s, t, w.o, page, &site, u64::MAX, &FAULT_ID) {
                pager::Requested::Memory(s) => Some(s),
                pager::Requested::Wait => None,
                other => panic!("page {page}: {other:?}"),
            }
        });
        seen[n as usize] += 1;
    }
    assert!(seen[1] > 0 && seen[2] > 0, "{seen:?}");
}

#[test]
fn read_ahead_without_kernel_memory_skips_the_page() {
    // The same shortage under Read-ahead: the frame goes back, the page is
    // skipped, and no memory request is sent (ADR 0057, rule 7).
    let w = World::new(1, 4, None);
    let before = w.sys.charged(J1);
    let taken = starve(&w, J1, 1);
    let (_, m) = w.read_ahead(0, 1).expect("read-ahead");
    assert_eq!(m, Masks { done: 0, other: 1 });
    assert_eq!(w.sys.charged(J1), before, "the skip took nothing");
    assert_eq!(w.entry(0), Entry::Absent);
    give_back(&w, J1, taken);
    w.check();
}

#[test]
fn a_waiters_table_shortage_after_supply_is_its_own() {
    // Two waiters on one page, in spaces of different jobs. After Supply
    // the one whose space's job can't pay for its tables takes the memory
    // fault; the page stays resident, and the other maps it (ADR 0057,
    // rule 7: "a shortage there affects that thread alone").
    let w = World::new(1, 4, None);
    let (sc, sp) = w.sys.space(J1);
    let t1 = w.sys.thread(J1);
    let mo = w.sys.slot();
    kcap::ops::derive_memory_object(&mut w.sys.clone(), w.pc, mo, kcap::rights::Rights::ALL)
        .expect("derive");
    common::map_t(&w.sys, mo, sc, VA, 0, 4, common::RW, TIMEOUT).expect("map");
    let touch1 = || {
        w.sys.fault_with(
            t1,
            sp,
            World::pc(1),
            VA + PAGE_SIZE,
            Access::Read,
            &mut Budget::new(Never),
        )
    };
    assert_eq!(w.touch(0, 1, Access::Read), Fault::Wait);
    assert_eq!(touch1(), Fault::Wait);
    assert_eq!(
        w.supply(1, 1),
        Ok((Status::Ok, Masks { done: 1, other: 0 }))
    );
    assert_eq!(w.sys.run_work(), 2);
    let taken = starve(&w, common::J2, 0);
    assert_eq!(
        w.touch(0, 1, Access::Read),
        Fault::Memory(Need::Table, MemCause::NoRequest),
        "J2 can't pay for thread 0's tables"
    );
    assert!(matches!(w.entry(1), Entry::Resident { .. }));
    assert_eq!(touch1(), Fault::Retry, "J1's thread maps the page");
    assert!(common::leaf(&w.sys, sp, VA + PAGE_SIZE).is_some());
    give_back(&w, common::J2, taken);
    assert_eq!(w.touch(0, 1, Access::Read), Fault::Retry);
    w.check();
}

#[test]
fn carrier_timeout_passes_the_request() {
    let w = World::new(3, 4, None);
    let t0 = w.now();
    assert_eq!(w.touch(0, 1, Access::Read), Fault::Wait);
    w.sys.set_now(t0 + 10);
    assert_eq!(w.touch(1, 1, Access::Read), Fault::Wait);
    w.sys.set_now(t0 + 20);
    assert_eq!(w.touch(2, 1, Access::Read), Fault::Wait);
    // The carrier's timeout: its request passes to a waiter, which joins
    // the queue as a new arrival (K44).
    assert_eq!(w.tick_to(t0 + TIMEOUT), [(0, Detached::Deadline)]);
    assert_eq!(
        w.wait(0),
        Some(PageWait::Ended(WaitEnd::Deadline(Cause::TimedOut)))
    );
    let p = pending(&w, 1);
    assert_eq!(p.waiters, 2);
    assert_ne!(p.carrier, w.t(0).tcb);
    assert_eq!(w.queued().len(), 1);
    assert_eq!(w.sys.queued(), [p.carrier]);
    // Other waiters keep waiting (ADR 0056, rule 4).
    assert!(w.waiting(1) && w.waiting(2));
    assert_eq!(w.frames(), 1);
    w.check();
}

#[test]
fn last_waiter_timeout_drops_the_request_and_frees_the_frame() {
    let w = World::new(1, 4, None);
    let t0 = w.now();
    assert_eq!(w.touch(0, 0, Access::Read), Fault::Wait);
    assert_eq!(w.tick_to(t0 + TIMEOUT), [(0, Detached::Deadline)]);
    assert!(w.queued().is_empty());
    assert_eq!(w.entry(0), Entry::Absent);
    assert_eq!(w.frames(), 0);
    assert_eq!(w.records(), 0, "the record was freed");
    w.check();
}

#[test]
fn received_request_outlives_its_waiters() {
    let w = World::new(1, 4, None);
    let t0 = w.now();
    assert_eq!(w.touch(0, 0, Access::Read), Fault::Wait);
    w.sys.receive().expect("received");
    w.tick_to(t0 + TIMEOUT);
    // The pager has the request: the record stays for its Supply.
    let p = pending(&w, 0);
    assert_eq!((p.state, p.waiters), (PState::Received, 0));
    assert_eq!(w.supply(0, 1).map(|r| r.1.done), Ok(1));
    assert!(matches!(w.entry(0), Entry::Resident { .. }));
    w.check();
}

#[test]
fn cancel_gives_page_deadline_canceled() {
    let w = World::new(2, 4, None);
    assert_eq!(w.touch(0, 0, Access::Read), Fault::Wait);
    assert_eq!(w.touch(1, 0, Access::Read), Fault::Wait);
    assert_eq!(w.cancel(1), Detached::Deadline);
    assert_eq!(
        w.wait(1),
        Some(PageWait::Ended(WaitEnd::Deadline(Cause::Canceled)))
    );
    let d = pager::details(&w.sys, w.t(1).tcb);
    assert_eq!((d.cause, d.badge, d.far), (2, BADGE, VA));
    assert!(w.waiting(0), "only the canceled wait ends");
    w.check();
}

#[test]
fn zero_timeout_fails_at_once_unless_resident() {
    let w = World::with_timeout(1, 4, None, 0);
    assert_eq!(w.touch(0, 0, Access::Read), Fault::PageDeadline);
    assert_eq!(pager::details(&w.sys, w.t(0).tcb).cause, 1);
    assert!(w.queued().is_empty());
    assert_eq!(w.frames(), 0, "nothing taken");
    // Resident, it maps.
    w.read_ahead(0, 1).expect("read-ahead");
    w.supply(0, 1).expect("supply");
    assert_eq!(w.touch(0, 0, Access::Read), Fault::Retry);
    assert!(w.leaf(0, 0).is_some());
    w.check();
}

#[test]
fn a_fault_whose_deadline_passed_takes_page_deadline() {
    // ADR 0056, rule 4: the timeout bounds the whole wait, across retries.
    let w = World::new(1, 4, None);
    let t0 = w.now();
    let t = w.t(0);
    kvm::fault::arm(&mut w.sys.clone(), t.tcb, World::pc(0), VA, t0, TIMEOUT);
    w.sys.set_now(t0 + TIMEOUT);
    assert_eq!(w.touch(0, 0, Access::Read), Fault::PageDeadline);
    assert_eq!(kvm::fault::attempt(&w.sys, t.tcb).deadline, 0);
    w.check();
}

#[test]
fn supply_resumes_waiters_through_the_work_list() {
    let w = World::new(3, 4, None);
    for i in 0..3 {
        assert_eq!(w.touch(i, 1, Access::Read), Fault::Wait);
    }
    assert_eq!(
        w.supply(1, 1),
        Ok((Status::Ok, Masks { done: 1, other: 0 }))
    );
    assert!(
        w.queued().is_empty(),
        "the queued request left the endpoint"
    );
    // Decided: the waiters still wait, until their units.
    assert!((0..3).all(|i| w.waiting(i)));
    assert_eq!(w.sys.run_work(), 3);
    for i in 0..3 {
        assert_eq!(w.wait(i), Some(PageWait::Ended(WaitEnd::Resume)));
        // Each repeats its access, which maps the page from its own space's
        // job (ADR 0057, rule 7).
        assert_eq!(w.touch(i, 1, Access::Read), Fault::Retry);
    }
    let f = common::frame(&w.sys, w.o, 1).expect("resident");
    assert_eq!(PhysWords::read(&w.sys, f + 8), 2, "the source's pattern");
    assert_eq!(w.records(), 0, "the record was freed");
    w.check();
}

#[test]
fn supply_maps_nothing() {
    let w = World::new(2, 4, None);
    assert_eq!(w.touch(0, 0, Access::Read), Fault::Wait);
    w.sys.take_effects();
    w.supply(0, 1).expect("supply");
    for i in 0..2 {
        assert!(w.leaf(i, 0).is_none());
    }
    assert!(
        w.sys
            .take_effects()
            .iter()
            .all(|e| matches!(e, common::Effect::Copy { .. })),
        "Supply copies, and writes no entry"
    );
    w.check();
}

#[test]
fn supply_reports_pages_not_pending() {
    let w = World::new(2, 8, None);
    assert_eq!(w.touch(0, 2, Access::Read), Fault::Wait);
    assert_eq!(w.touch(1, 4, Access::Read), Fault::Wait);
    let (s, m) = w.supply(1, 5).expect("supply");
    assert_eq!(s, Status::Ok);
    assert_eq!(
        m,
        Masks {
            done: 0b01010,
            other: 0b10101
        }
    );
    // A Supply of pages no longer pending is a no-op, reported (K45).
    let (_, m) = w.supply(1, 5).expect("supply");
    assert_eq!(
        m,
        Masks {
            done: 0,
            other: 0b11111
        }
    );
    w.check();
}

#[test]
fn supply_stops_at_a_source_not_resident() {
    let w = World::new(1, 4, None);
    for p in 0..4 {
        w.read_ahead(p, 1).expect("read-ahead");
    }
    // The pager's source for page 2 is evicted from its object: it isn't
    // resident there any more.
    let f = common::frame(&w.sys, w.src, 2).expect("a source");
    let mut r = kvm::object::read(&w.sys, w.src).expect("src");
    kvm::index::set(&mut w.sys.clone(), J1, &mut r.index, 2, Entry::Absent).expect("clear");
    r.resident -= 1;
    kvm::object::write(&mut w.sys.clone(), w.src, &r);
    // Its entry in the pager's space goes too, as an eviction's would.
    let ps = w.pager_space;
    let t = kmem::table::Tables::new(&w.sys, ps, kmem::desc::Half::User);
    let _ = t.unmap(SRC + 2 * PAGE_SIZE, PAGE_SIZE, &mut |_, _| {});
    kvm::store::VmStore::invalidate(&mut w.sys.clone(), ps, SRC + 2 * PAGE_SIZE);
    kvm::job::give_frame(&mut w.sys.clone(), J1, f);
    let (s, m) = w.supply(0, 4).expect("supply");
    assert_eq!(s, Status::NotResident);
    assert_eq!(m.done, 0b11, "the pages from there on stay pending");
    assert!(matches!(w.entry(2), Entry::Pending(_)));
    w.check();
}

#[test]
fn supply_source_found_through_mapping_records_before_any_touch() {
    // The source object's page is resident, though the pager's space never
    // touched it: mapping records, not page tables, find it.
    let w = World::new(1, 4, None);
    let (psc, ps) = w.sys.space(common::J2);
    let (smo, so) = w.sys.anonymous(1, J1);
    common::map(&w.sys, smo, psc, SRC, 0, 1, common::RW).expect("map");
    let f = common::page_of(&w.sys, so, 0);
    PhysWords::write(&mut w.sys.clone(), f, 0x5a);
    assert!(common::leaf(&w.sys, ps, SRC).is_none());
    w.read_ahead(0, 1).expect("read-ahead");
    let r = pager::supply(
        &mut w.sys.clone(),
        &w.pcap(),
        ps,
        0,
        1,
        SRC,
        &mut Budget::new(Never),
    )
    .expect("no preemption");
    assert_eq!(r.map(|r| r.1.done), Ok(1));
    let g = common::frame(&w.sys, w.o, 0).expect("supplied");
    assert_eq!(PhysWords::read(&w.sys, g), 0x5a);
    // An address with no mapping record is "not mapped".
    w.read_ahead(1, 1).expect("read-ahead");
    let r = pager::supply(
        &mut w.sys.clone(),
        &w.pcap(),
        ps,
        1,
        1,
        SRC + PAGE_SIZE,
        &mut Budget::new(Never),
    )
    .expect("no preemption");
    assert_eq!(r.map(|r| r.0), Ok(Status::NotMapped));
    w.check();
}

#[test]
fn supply_fills_an_immutable_object() {
    let sys = common::Sys::new(256, 256);
    let (pc, o, _) = sys.pager(2, J1, 500, true, 0);
    // An immutable object's pager capability has no write right, and its
    // pager still supplies it.
    let (psc, ps) = sys.space(common::J2);
    let (smo, so) = sys.anonymous(1, J1);
    common::map(&sys, smo, psc, SRC, 0, 1, common::RW).expect("map");
    common::page_of(&sys, so, 0);
    let cap = sys.cap(pc);
    pager::read_ahead(&mut sys.clone(), &cap, 0, 1, &mut Budget::new(Never))
        .expect("np")
        .expect("read-ahead");
    let r = pager::supply(
        &mut sys.clone(),
        &cap,
        ps,
        0,
        1,
        SRC,
        &mut Budget::new(Never),
    );
    assert_eq!(r.expect("np").map(|r| r.1.done), Ok(1));
    assert!(common::frame(&sys, o, 0).is_some());
}

#[test]
fn pager_calls_need_the_pager_capability() {
    let w = World::new(1, 4, None);
    let mo = w.sys.slot();
    kcap::ops::derive_memory_object(&mut w.sys.clone(), w.pc, mo, kcap::rights::Rights::ALL)
        .expect("derive");
    let cap = w.sys.cap(mo);
    let r = pager::fail(
        &mut w.sys.clone(),
        &cap,
        0,
        1,
        &World::key(1),
        &mut Budget::new(Never),
    );
    assert_eq!(r.expect("np"), Err(Status::WrongKind));
    // Past the object, and past 64 pages, refused.
    assert!(matches!(
        pager::read_ahead(&mut w.sys.clone(), &w.pcap(), 3, 2, &mut Budget::new(Never)),
        Ok(Err(Status::InvalidArgument))
    ));
    let w = World::new(1, 100, None);
    assert!(matches!(
        pager::read_ahead(
            &mut w.sys.clone(),
            &w.pcap(),
            0,
            65,
            &mut Budget::new(Never)
        ),
        Ok(Err(Status::InvalidArgument))
    ));
}

#[test]
fn fail_gives_each_waiter_the_key() {
    let w = World::new(3, 4, None);
    for i in 0..3 {
        assert_eq!(w.touch(i, 2, Access::Read), Fault::Wait);
    }
    assert_eq!(w.fail(2, 1, 7).map(|r| r.1.done), Ok(1));
    assert_eq!(w.sys.run_work(), 3);
    for i in 0..3 {
        assert_eq!(w.wait(i), Some(PageWait::Ended(WaitEnd::Unavailable)));
        let d = pager::details(&w.sys, w.t(i).tcb);
        assert_eq!(d.key, World::key(7));
        assert_eq!(d.badge, BADGE);
    }
    w.check();
}

#[test]
fn fail_frees_each_frame_once() {
    let w = World::new(2, 4, None);
    assert_eq!(w.touch(0, 0, Access::Read), Fault::Wait);
    assert_eq!(w.touch(1, 1, Access::Read), Fault::Wait);
    assert_eq!(w.frames(), 2);
    assert_eq!(w.fail(0, 2, 3).map(|r| r.1.done), Ok(0b11));
    assert_eq!(w.frames(), 0, "each frame back to the object's job");
    // Again: no longer pending, a no-op, reported.
    assert_eq!(
        w.fail(0, 2, 3).map(|r| r.1),
        Ok(Masks {
            done: 0,
            other: 0b11
        })
    );
    assert_eq!(w.frames(), 0);
    w.sys.run_work();
    w.check();
}

#[test]
fn fail_record_is_freed_after_its_last_waiter() {
    let w = World::new(2, 4, None);
    assert_eq!(w.touch(0, 0, Access::Read), Fault::Wait);
    assert_eq!(w.touch(1, 0, Access::Read), Fault::Wait);
    w.fail(0, 1, 9).expect("fail");
    // The record stays on its object's held list, with the key, until its
    // last waiter is faulted (K74).
    let held = kvm::object::read(&w.sys, w.o).expect("o").held;
    assert_eq!(held.count, 1);
    w.check();
    let p = kvm::Pend(held.head);
    assert!(!pager::work_unit(&mut w.sys.clone(), p));
    assert!(pager::work_unit(&mut w.sys.clone(), p));
    assert_eq!(w.records(), 0);
    w.check();
}

#[test]
fn timeout_racing_fails_unit_gets_the_key() {
    let w = World::new(2, 4, None);
    let t0 = w.now();
    assert_eq!(w.touch(0, 0, Access::Read), Fault::Wait);
    assert_eq!(w.touch(1, 0, Access::Read), Fault::Wait);
    w.fail(0, 1, 4).expect("fail");
    // Both time out before the work list's units: the outcome was decided
    // at the Fail, so each gets the key, not a page-deadline fault.
    let ended = w.tick_to(t0 + TIMEOUT);
    assert_eq!(
        ended,
        [(0, Detached::Unavailable), (1, Detached::Unavailable)]
    );
    for i in 0..2 {
        assert_eq!(w.wait(i), Some(PageWait::Ended(WaitEnd::Unavailable)));
        assert_eq!(pager::details(&w.sys, w.t(i).tcb).key, World::key(4));
    }
    assert!(w.sys.log(|l| l.work.is_empty()), "the record left the list");
    assert_eq!(w.records(), 0);
    w.check();
}

#[test]
fn timeout_racing_supplys_unit_resumes() {
    let w = World::new(1, 4, None);
    let t0 = w.now();
    assert_eq!(w.touch(0, 0, Access::Read), Fault::Wait);
    w.supply(0, 1).expect("supply");
    assert_eq!(w.tick_to(t0 + TIMEOUT), [(0, Detached::Resume)]);
    assert_eq!(w.wait(0), Some(PageWait::Ended(WaitEnd::Resume)));
    w.check();
}

#[test]
fn cancel_racing_fails_unit_gets_the_key() {
    let w = World::new(1, 4, None);
    assert_eq!(w.touch(0, 0, Access::Read), Fault::Wait);
    w.fail(0, 1, 5).expect("fail");
    assert_eq!(w.cancel(0), Detached::Unavailable);
    assert_eq!(pager::details(&w.sys, w.t(0).tcb).key, World::key(5));
    w.check();
}

#[test]
fn endpoint_unbind_drops_unreceived_requests() {
    let w = World::new(3, 4, None);
    assert_eq!(w.touch(0, 0, Access::Read), Fault::Wait);
    assert_eq!(w.touch(1, 0, Access::Read), Fault::Wait);
    assert_eq!(w.touch(2, 1, Access::Read), Fault::Wait);
    w.sys.receive().expect("page 0's");
    // Deleting the endpoint's capability unsets the object's pager
    // endpoint: its copy's unbind drops the request not yet received.
    w.sys.revoke(w.ep);
    assert!(w.queued().is_empty());
    assert_eq!(w.entry(1), Entry::Absent);
    w.sys.run_work();
    assert_eq!(w.wait(2), Some(PageWait::Ended(WaitEnd::Resume)));
    // Page 0's request, received, stays for the pager's Supply.
    assert_eq!(pending(&w, 0).state, PState::Received);
    // The repeated access finds no pager: page-unavailable, `no_pager`.
    assert_eq!(w.touch(2, 1, Access::Read), Fault::PageUnavailable);
    let d = pager::details(&w.sys, w.t(2).tcb);
    assert_eq!(
        d.key,
        pager::kernel_key(&common::FAULT_ID, pager::NO_PAGER_CODE)
    );
    w.check();
}

#[test]
fn endpoint_unbind_with_many_pending_is_preemptible() {
    let w = World::new(8, 8, None);
    for i in 0..8 {
        assert_eq!(w.touch(i, i as u64, Access::Read), Fault::Wait);
    }
    let n = w.sys.revoke_with(w.ep, &mut every());
    assert!(n >= 8, "a step a request: {n}");
    assert!(w.queued().is_empty());
    w.sys.run_work();
    assert!((0..8).all(|i| w.wait(i) == Some(PageWait::Ended(WaitEnd::Resume))));
    assert_eq!(w.frames(), 0);
    w.check();
}

#[test]
fn badge_cancel_drops_page_requests_and_waiters_repeat() {
    let w = World::new(2, 4, None);
    assert_eq!(w.touch(0, 0, Access::Read), Fault::Wait);
    assert_eq!(w.touch(1, 0, Access::Read), Fault::Wait);
    // kipc's badge cancel takes the carrier out of the queue, then tells
    // the pager protocol.
    let c = w.sys.queued()[0];
    w.sys.log(|l| l.requests.clear());
    pager::drop_request(&mut w.sys.clone(), c);
    assert_eq!(w.entry(0), Entry::Absent);
    assert_eq!(w.frames(), 0);
    w.sys.run_work();
    for i in 0..2 {
        assert_eq!(w.wait(i), Some(PageWait::Ended(WaitEnd::Resume)));
    }
    // A repeated access sends a new request.
    assert_eq!(w.touch(0, 0, Access::Read), Fault::Wait);
    assert_eq!(w.queued(), [0]);
    w.check();
}

#[test]
fn pager_never_answering_delays_only_its_waiters() {
    // ADR 0047, rule 6: the kernel never waits outside itself. A silent
    // pager holds only the threads that touched its pages, each until its
    // own timeout; other objects' faults go on.
    let w = World::new(2, 4, None);
    let t0 = w.now();
    assert_eq!(w.touch(0, 0, Access::Read), Fault::Wait);
    let (sp, base) = w.sys.space(common::J2);
    let (mo, _) = w.sys.anonymous(1, J1);
    common::map(&w.sys, mo, sp, VA, 0, 1, common::RW).expect("map");
    let t = w.sys.thread(common::J2);
    assert_eq!(w.sys.fault(t, base, 0x10, VA, Access::Write), Fault::Retry);
    assert_eq!(w.tick_to(t0 + TIMEOUT), [(0, Detached::Deadline)]);
    w.check();
}

#[test]
fn destruction_drops_pending_requests() {
    let w = World::new(2, 4, None);
    assert_eq!(w.touch(0, 0, Access::Read), Fault::Wait);
    assert_eq!(w.touch(1, 1, Access::Read), Fault::Wait);
    w.sys.receive().expect("one received");
    w.read_ahead(2, 1).expect("read-ahead");
    // Revoke and delete the pager capability: the mappings' copies go with
    // the capabilities derived from it, and R's drain finishes its records,
    // whose waiters repeat their access.
    w.sys.revoke(w.pc);
    w.sys.delete(w.pc);
    w.sys.run_work();
    assert!(w.queued().is_empty());
    for i in 0..2 {
        assert_eq!(w.wait(i), Some(PageWait::Ended(WaitEnd::Resume)));
        // The repeated access is an unmapped fault: the mapping is gone.
        assert_eq!(w.touch(i, 0, Access::Read), Fault::Unmapped);
    }
    assert_eq!(w.frames(), 0);
    // Only the pager's own mapping of its sources is left in J2.
    assert_eq!(w.sys.charged(common::J2).slab_pages, 1);
}

#[test]
fn destruction_finishes_failed_and_supplied_records() {
    let w = World::new(2, 4, None);
    assert_eq!(w.touch(0, 0, Access::Read), Fault::Wait);
    assert_eq!(w.touch(1, 1, Access::Read), Fault::Wait);
    w.fail(0, 1, 2).expect("fail");
    w.supply(1, 1).expect("supply");
    // Destroyed before the work list ran: the drain finishes them, as
    // their units would.
    w.sys.revoke(w.pc);
    w.sys.delete(w.pc);
    assert_eq!(w.wait(0), Some(PageWait::Ended(WaitEnd::Unavailable)));
    assert_eq!(w.wait(1), Some(PageWait::Ended(WaitEnd::Resume)));
    assert!(w.sys.log(|l| l.work.is_empty()));
    assert_eq!(w.frames(), 0);
}

#[test]
fn every_page_wait_ends() {
    // ADR 0057, rule 6, with no pager at all: each wait ends at its
    // timeout, and the frames go back.
    let w = World::new(4, 2, None);
    let t0 = w.now();
    for i in 0..4 {
        w.sys.set_now(t0 + i as u64);
        assert_eq!(w.touch(i, (i % 2) as u64, Access::Read), Fault::Wait);
    }
    w.tick_to(t0 + 3 + TIMEOUT);
    assert!((0..4).all(|i| !w.waiting(i)));
    assert_eq!(w.frames(), 0);
    assert!(w.queued().is_empty());
    w.check();
}

#[test]
fn an_at_once_page_deadline_carries_the_objects_badge() {
    // The badge is the object's whether the fault waited or not: a timeout
    // of 0, and a deadline passed before the request.
    let w = World::with_timeout(1, 4, None, 0);
    assert_eq!(w.touch(0, 0, Access::Read), Fault::PageDeadline);
    let d = pager::details(&w.sys, w.t(0).tcb);
    assert_eq!((d.cause, d.badge), (1, BADGE));
    let w = World::new(1, 4, None);
    let t = w.t(0);
    kvm::fault::arm(
        &mut w.sys.clone(),
        t.tcb,
        World::pc(1),
        VA + PAGE_SIZE,
        1,
        1,
    );
    assert_eq!(w.touch(0, 1, Access::Read), Fault::PageDeadline);
    assert_eq!(pager::details(&w.sys, t.tcb).badge, BADGE);
    w.check();
}

#[test]
fn a_supplied_resume_ends_the_attempt() {
    // Threads A and B of one space join one request. Supply resumes both;
    // A maps the page, so B's retry finds it mapped and never faults. B's
    // attempt ended at its resume, so its later fault at the same PC and
    // address, after its old deadline and an Evict, sends a new request
    // and takes no page-deadline fault.
    let w = World::new(2, 4, None);
    let (a, b) = (w.t(0), w.t(1));
    let fault_b = || {
        w.sys.fault_with(
            b.tcb,
            a.space,
            World::pc(0),
            VA,
            Access::Read,
            &mut Budget::new(Never),
        )
    };
    assert_eq!(w.touch(0, 0, Access::Read), Fault::Wait);
    assert_eq!(fault_b(), Fault::Wait);
    assert_eq!(w.supply(0, 1).map(|r| r.1.done), Ok(1));
    assert_eq!(w.sys.run_work(), 2);
    assert_eq!(kvm::fault::attempt(&w.sys, a.tcb).deadline, 0);
    assert_eq!(kvm::fault::attempt(&w.sys, b.tcb).deadline, 0);
    assert_eq!(w.touch(0, 0, Access::Read), Fault::Retry);
    assert!(w.leaf(0, 0).is_some(), "B's retry would find it mapped");
    w.sys.set_now(w.now() + TIMEOUT + 1);
    kvm::range::evict(&mut w.sys.clone(), w.o, 0, 1, &mut Budget::new(Never)).expect("evict");
    assert_eq!(fault_b(), Fault::Wait, "a new request, not a page deadline");
    assert_eq!(w.queued(), [1]);
    w.check();
}

#[test]
fn an_evicted_pending_pages_resume_keeps_the_attempt() {
    // K45: a page dropped from under its waiters isn't a fetch done: the
    // attempt stays, so a pager that evicts its pending pages can't keep a
    // fault from timing out.
    let w = World::new(1, 4, None);
    assert_eq!(w.touch(0, 0, Access::Read), Fault::Wait);
    let d = kvm::fault::attempt(&w.sys, w.t(0).tcb).deadline;
    kvm::range::evict(&mut w.sys.clone(), w.o, 0, 1, &mut Budget::new(Never)).expect("evict");
    w.sys.run_work();
    assert_eq!(w.wait(0), Some(PageWait::Ended(WaitEnd::Resume)));
    assert_eq!(kvm::fault::attempt(&w.sys, w.t(0).tcb).deadline, d);
    w.sys.set_now(d);
    assert_eq!(w.touch(0, 0, Access::Read), Fault::PageDeadline);
    w.check();
}

#[test]
fn a_wait_repeated_after_an_evict_keeps_its_deadline() {
    // K45, ADR 0056, rule 4: a waiter resumed by an Evict of its pending
    // page faults again before its deadline and waits again, with the
    // deadline its first attempt armed, never a fresh fetch timeout.
    let w = World::new(1, 4, None);
    assert_eq!(w.touch(0, 0, Access::Read), Fault::Wait);
    let d = kvm::fault::attempt(&w.sys, w.t(0).tcb).deadline;
    assert_eq!(w.wait(0), Some(PageWait::Waiting(d)));
    kvm::range::evict(&mut w.sys.clone(), w.o, 0, 1, &mut Budget::new(Never)).expect("evict");
    w.sys.run_work();
    assert_eq!(w.wait(0), Some(PageWait::Ended(WaitEnd::Resume)));
    w.sys.set_now(d - 1);
    assert_eq!(w.touch(0, 0, Access::Read), Fault::Wait);
    assert_eq!(w.wait(0), Some(PageWait::Waiting(d)));
    assert_eq!(w.tick_to(d).len(), 1, "the original deadline ends it");
    w.check();
}

#[test]
fn zero_timeout_helps_a_resident_pages_op_first() {
    // K52: 0 fails at once only where the fault would wait for a pager. A
    // resident page under a Clean is helped, then mapped.
    let w = World::with_timeout(1, 4, None, 0);
    w.read_ahead(0, 4).expect("read-ahead");
    w.supply(0, 4).expect("supply");
    for p in 0..4 {
        assert_eq!(w.touch(0, p, Access::Write), Fault::Retry);
    }
    let _ = kvm::range::clean(&mut w.sys.clone(), w.o, 0, 4, &mut every());
    assert!(
        kvm::range::covers(&w.sys, w.o, 2),
        "the Clean is in progress"
    );
    assert_eq!(
        w.touch(0, 2, Access::Write),
        Fault::Retry,
        "helped, not failed"
    );
    assert!(!kvm::range::busy(&w.sys, w.o));
    assert_eq!(w.touch(0, 2, Access::Write), Fault::Retry);
    assert!(w.leaf(0, 2).is_some_and(|l| l.el0_write));
    w.check();
}

#[test]
fn a_rights_violation_under_an_op_is_unmapped() {
    // ADR 0056, rule 3: an access the mapping doesn't allow is an unmapped
    // fault, whatever op covers the page and whatever its deadline.
    let w = World::with_timeout(1, 4, None, 0);
    w.read_ahead(0, 4).expect("read-ahead");
    w.supply(0, 4).expect("supply");
    for p in 0..4 {
        assert_eq!(w.touch(0, p, Access::Read), Fault::Retry);
    }
    let _ = kvm::range::clean(&mut w.sys.clone(), w.o, 0, 4, &mut every());
    assert!(kvm::range::covers(&w.sys, w.o, 1));
    // The mapping is RW and not executable.
    assert_eq!(w.touch(0, 1, Access::Exec), Fault::Unmapped);
    assert_eq!(kvm::fault::attempt(&w.sys, w.t(0).tcb).deadline, 0);
    w.check();
}

#[test]
fn supply_from_a_destroyed_objects_mapping_copies_nothing() {
    // A source mapping whose object is destroyed is no live mapping: Supply
    // stops with "not mapped", and the page stays pending.
    let w = World::new(1, 2, None);
    assert_eq!(w.touch(0, 0, Access::Read), Fault::Wait);
    let mut r = kvm::object::read(&w.sys, w.src).expect("the sources");
    r.flags.destroyed = true;
    kvm::object::write(&mut w.sys.clone(), w.src, &r);
    w.sys.take_effects();
    assert_eq!(w.supply(0, 1), Ok((Status::NotMapped, Masks::default())));
    assert!(
        !w.sys
            .take_effects()
            .iter()
            .any(|e| matches!(e, common::Effect::Copy { .. })),
        "nothing copied"
    );
    assert!(matches!(w.entry(0), Entry::Pending(_)));
}

#[test]
fn supply_from_device_or_uncached_memory_is_not_ram() {
    // Kernel specification, "Filling the frame": the kernel copies only RAM
    // that the direct map covers cacheable. A source in a device memory
    // object, or in a boot object outside the direct map (the seed's) or
    // non-cacheable (the framebuffer's), is "not RAM", with nothing copied
    // and the page still pending.
    let w = World::new(1, 2, None);
    let (psc, ps) = w.sys.space(common::J2);
    let dev = w.sys.device(0x0900_0000, 12);
    common::map(&w.sys, dev, psc, SRC, 0, 1, common::RW).expect("map");
    let mut sources = vec![SRC];
    for (i, f) in [
        kvm::object::Flags {
            outside_direct_map: true,
            ..kvm::object::Flags::of(kvm::object::Kind::Contiguous)
        },
        kvm::object::Flags {
            non_cacheable: true,
            ..kvm::object::Flags::of(kvm::object::Kind::Contiguous)
        },
    ]
    .into_iter()
    .enumerate()
    {
        let base = w.sys.alloc(PAGE_SIZE, PAGE_SIZE);
        let (b, _) = w.sys.boot(base, 1, f);
        let va = SRC + (i as u64 + 1) * 0x10_0000;
        common::map(&w.sys, b, psc, va, 0, 1, common::RW).expect("map");
        sources.push(va);
    }
    w.read_ahead(0, 1).expect("read-ahead");
    for va in sources {
        let r = pager::supply(
            &mut w.sys.clone(),
            &w.pcap(),
            ps,
            0,
            1,
            va,
            &mut Budget::new(Never),
        )
        .expect("no preemption");
        assert_eq!(r, Ok((Status::NotRam, Masks::default())), "{va:#x}");
        assert!(matches!(w.entry(0), Entry::Pending(_)));
    }
    w.check();
}
