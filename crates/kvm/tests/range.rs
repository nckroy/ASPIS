// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Long operations on a range of a pager-backed object, Evict, Clean and
//! Query with clearing, and helping them first (ADR 0057, rule 8; ADR 0052,
//! rule 2; kernel specification K23, K45, K48), over the host model.

mod common;

use common::world::{VA, World};
use common::{Lcg, PageWait, every, runs};
use kcap::preempt::{Budget, Never, Pending};
use kvm::fault::{Access, Fault};
use kvm::index::Entry;
use kvm::pager::WaitEnd;
use kvm::range::{self, Kind, Phase};
use kvm::{PAGE_SIZE, Status};

/// A preemption check that finds an interrupt pending at random.
struct Chance(Lcg, u64);

impl Pending for Chance {
    fn pending(&mut self) -> bool {
        self.0.below(100) < self.1
    }
}

/// Resident pages `0..n` of R, each mapped by every thread.
fn resident(w: &World, n: u64) {
    w.read_ahead(0, n).expect("read-ahead");
    w.supply(0, n).expect("supply");
    for i in 0..w.threads.len() {
        for p in 0..n {
            assert_eq!(w.touch(i, p, Access::Read), Fault::Retry);
        }
    }
}

fn evict<P: Pending>(w: &World, first: u64, end: u64, b: &mut Budget<P>) -> u32 {
    let mut calls = 1;
    while range::evict(&mut w.sys.clone(), w.o, first, end, b).is_err() {
        calls += 1;
    }
    calls
}

#[test]
fn evict_unmaps_then_frees() {
    let w = World::new(2, 4, None);
    resident(&w, 4);
    assert_eq!(w.frames(), 4);
    evict(&w, 1, 3, &mut Budget::new(Never));
    for i in 0..2 {
        assert!(w.leaf(i, 0).is_some() && w.leaf(i, 3).is_some());
        assert!(w.leaf(i, 1).is_none() && w.leaf(i, 2).is_none());
    }
    assert_eq!(w.entry(1), Entry::Absent);
    assert_eq!(w.frames(), 2, "frames back to the object's job");
    assert_eq!(kvm::object::op(&w.sys, w.o), kvm::object::Op::default());
    w.check();
}

#[test]
fn evict_of_a_pending_page_resumes_waiters_who_send_a_new_request() {
    // K45: the pending frame is freed, the mark cleared, and the waiters
    // repeat their access, which sends a new request.
    let w = World::new(2, 4, None);
    assert_eq!(w.touch(0, 1, Access::Read), Fault::Wait);
    assert_eq!(w.touch(1, 1, Access::Read), Fault::Wait);
    evict(&w, 0, 4, &mut Budget::new(Never));
    assert_eq!(w.entry(1), Entry::Absent);
    assert!(w.queued().is_empty());
    assert_eq!(w.frames(), 0);
    w.sys.run_work();
    assert_eq!(w.wait(0), Some(PageWait::Ended(WaitEnd::Resume)));
    assert_eq!(w.touch(0, 1, Access::Read), Fault::Wait);
    assert_eq!(w.queued(), [0]);
    // A later Supply of the evicted record's page finds the new one.
    assert_eq!(w.supply(1, 1).map(|r| r.1.done), Ok(1));
    w.check();
}

#[test]
fn evict_skips_pinned_pages() {
    let w = World::new(1, 2, None);
    resident(&w, 2);
    let root = kvm::object::index_root(&w.sys, w.o);
    kvm::index::pin(&mut w.sys.clone(), &root, 0, true).expect("pin");
    let mut r = kvm::object::read(&w.sys, w.o).expect("R");
    r.pinned += 1;
    kvm::object::write(&mut w.sys.clone(), w.o, &r);
    evict(&w, 0, 2, &mut Budget::new(Never));
    assert!(matches!(w.entry(0), Entry::Resident { pins: 1, .. }));
    // The pin keeps the frame, not its entries: the next access maps it
    // again.
    assert!(w.leaf(0, 0).is_none(), "a pinned page's entry goes too");
    assert_eq!(w.entry(1), Entry::Absent);
    w.check();
    assert_eq!(w.touch(0, 0, Access::Read), Fault::Retry);
    assert!(w.leaf(0, 0).is_some());
    w.check();
}

/// Pins or unpins page `p` of R as a registration's attach or detach does.
fn pin(w: &World, p: u64, up: bool) {
    let root = kvm::object::index_root(&w.sys, w.o);
    kvm::index::pin(&mut w.sys.clone(), &root, p, up).expect("pin");
    let mut r = kvm::object::read(&w.sys, w.o).expect("R");
    r.pinned = if up { r.pinned + 1 } else { r.pinned - 1 };
    kvm::object::write(&mut w.sys.clone(), w.o, &r);
}

#[test]
fn unpinning_between_evicts_phases_frees_no_mapped_frame() {
    // A pinned page's entries go in the first phase, so a buffer
    // unregistered before the second, which then frees the page, leaves no
    // entry mapping the freed frame.
    let w = World::new(2, 2, None);
    resident(&w, 2);
    pin(&w, 0, true);
    let mut calls = 0;
    while range::evict(&mut w.sys.clone(), w.o, 0, 2, &mut every()).is_err() {
        calls += 1;
        w.check();
        if range::decode(&kvm::object::op(&w.sys, w.o)) == Some((Kind::Evict, Phase::Pages)) {
            break;
        }
    }
    assert!(calls > 0);
    assert_eq!(
        range::decode(&kvm::object::op(&w.sys, w.o)),
        Some((Kind::Evict, Phase::Pages)),
        "stopped between the phases"
    );
    pin(&w, 0, false);
    evict(&w, 0, 2, &mut every());
    assert_eq!(w.entry(0), Entry::Absent, "unpinned, so freed");
    for i in 0..2 {
        assert!(w.leaf(i, 0).is_none());
    }
    w.check();
}

#[test]
fn evict_of_2_36_pages_with_3_resident_takes_few_units() {
    let sys = common::Sys::new(512, 512);
    let (pc, o, _) = sys.pager(kvm::MAX_PAGES, common::J1, 500, false, 0);
    let cap = sys.cap(pc);
    for &p in &[0, 1 << 20, kvm::MAX_PAGES - 1] {
        kvm::pager::read_ahead(&mut sys.clone(), &cap, p, 1, &mut Budget::new(Never))
            .expect("np")
            .expect("read-ahead");
    }
    let mut calls = 0;
    while range::evict(&mut sys.clone(), o, 0, kvm::MAX_PAGES, &mut every()).is_err() {
        calls += 1;
        assert!(calls < 400, "the walk follows the nodes present");
    }
    for &p in &[0, 1 << 20, kvm::MAX_PAGES - 1] {
        assert_eq!(
            kvm::index::lookup(&sys, &kvm::object::index_root(&sys, o), p),
            Entry::Absent
        );
    }
    sys.check(&[], &[o]);
}

#[test]
fn clean_write_protects_and_clears_dirty() {
    let w = World::new(1, 2, None);
    resident(&w, 2);
    assert_eq!(w.touch(0, 0, Access::Write), Fault::Retry);
    assert!(w.leaf(0, 0).expect("mapped").el0_write);
    assert!(matches!(w.entry(0), Entry::Resident { dirty: true, .. }));
    while range::clean(&mut w.sys.clone(), w.o, 0, 2, &mut Budget::new(Never)).is_err() {}
    assert!(!w.leaf(0, 0).expect("mapped").el0_write);
    assert!(matches!(w.entry(0), Entry::Resident { dirty: false, .. }));
    w.check();
}

#[test]
fn write_after_clean_marks_dirty_again() {
    let w = World::new(1, 1, None);
    resident(&w, 1);
    assert_eq!(w.touch(0, 0, Access::Write), Fault::Retry);
    while range::clean(&mut w.sys.clone(), w.o, 0, 1, &mut Budget::new(Never)).is_err() {}
    assert_eq!(w.query(0, 1, false).dirty, 0);
    assert_eq!(w.touch(0, 0, Access::Write), Fault::Retry);
    assert_eq!(w.query(0, 1, false).dirty, 1);
    assert!(w.leaf(0, 0).expect("mapped").el0_write);
    w.check();
}

#[test]
fn query_reports_and_clears_accessed() {
    let w = World::new(1, 3, None);
    resident(&w, 2);
    let q = w.query(0, 3, false);
    assert_eq!((q.resident, q.accessed, q.dirty), (0b011, 0b011, 0));
    let q = w.query(0, 3, true);
    assert_eq!(q.accessed, 0b011, "the masks before the clear");
    assert!(!w.leaf(0, 0).expect("mapped").access_flag);
    assert_eq!(w.query(0, 3, false).accessed, 0);
    // The next access takes an access-flag fault, which sets both again.
    assert_eq!(w.touch(0, 1, Access::Read), Fault::Retry);
    assert!(w.leaf(0, 1).expect("mapped").access_flag);
    assert_eq!(w.query(0, 3, false).accessed, 0b010);
    w.check();
}

#[test]
fn query_with_clearing_restarted_returns_its_first_masks() {
    let w = World::new(2, 4, None);
    resident(&w, 4);
    let mut calls = 0;
    let q = loop {
        calls += 1;
        match kvm::pager::query(&mut w.sys.clone(), &w.pcap(), 0, 4, true, &mut every()) {
            Ok(r) => break r.expect("query"),
            Err(_) => assert!(calls < 1000),
        }
    };
    assert!(calls > 1, "it was preempted");
    // As a run without preemption would have reported.
    assert_eq!((q.resident, q.accessed), (0b1111, 0b1111));
    assert!(w.leaf(1, 3).is_some_and(|l| !l.access_flag));
    assert_eq!(kvm::object::op(&w.sys, w.o), kvm::object::Op::default());
    w.check();
}

#[test]
fn a_fault_in_the_range_helps_first() {
    let w = World::new(2, 4, None);
    resident(&w, 4);
    // An Evict, stopped after its first units.
    let _ = range::evict(&mut w.sys.clone(), w.o, 0, 4, &mut every());
    assert!(range::covers(&w.sys, w.o, 2));
    // A fault in its range runs it to its end first, then is retried.
    assert_eq!(w.touch(0, 2, Access::Read), Fault::Retry);
    assert!(!range::covers(&w.sys, w.o, 2));
    assert_eq!(w.entry(2), Entry::Absent);
    assert_eq!(w.touch(0, 2, Access::Read), Fault::Wait);
    w.check();
}

#[test]
fn fault_helping_a_repeated_op_times_out() {
    // A stream of Evicts over the range keeps the reader helping; its
    // first attempt's deadline still ends it with page-deadline, timed out.
    let w = World::with_timeout(1, 2, None, 50);
    let t0 = w.now();
    let mut ended = None;
    for k in 0..200u64 {
        w.sys.set_now(t0 + k);
        if !range::covers(&w.sys, w.o, 0) {
            let _ = range::evict(&mut w.sys.clone(), w.o, 0, 2, &mut every());
        }
        let f = w.touch_with(0, 0, Access::Read, &mut every());
        if f != Fault::Retry {
            ended = Some((k, f));
            break;
        }
    }
    // An op covers the page at every access, so the fault never gets
    // through to a request: only its deadline ends it (specs/Pager.tla,
    // HelpBounded).
    let (k, f) = ended.expect("the fault ended");
    assert_eq!(f, Fault::PageDeadline, "after {k} accesses");
    assert!(k >= 50, "{k}");
    assert_eq!(kvm::pager::details(&w.sys, w.t(0).tcb).cause, 1);
    w.check();
}

#[test]
fn removing_the_cursors_mapping_moves_the_cursor() {
    let w = World::new(3, 2, None);
    resident(&w, 2);
    let _ = range::evict(&mut w.sys.clone(), w.o, 0, 2, &mut every());
    let op = kvm::object::op(&w.sys, w.o);
    assert_eq!(range::decode(&op), Some((Kind::Evict, Phase::Mappings)));
    let cur = op.cursor_map;
    let i = w
        .threads
        .iter()
        .position(|t| t.map.0 == cur)
        .expect("a mapping");
    common::unmap(&w.sys, w.t(i).space_cap, VA, 2).expect("unmap");
    assert_ne!(kvm::object::op(&w.sys, w.o).cursor_map, cur);
    evict(&w, 0, 2, &mut Budget::new(Never));
    for j in 0..3 {
        assert!(w.leaf(j, 0).is_none());
    }
    w.check();
}

#[test]
fn supply_restarted_during_help_changes_nothing_twice() {
    let w = World::new(2, 4, None);
    assert_eq!(w.touch(0, 1, Access::Read), Fault::Wait);
    assert_eq!(w.touch(1, 3, Access::Read), Fault::Wait);
    resident_page(&w, 0);
    // An Evict of page 0 is in progress when the Supply comes.
    let _ = range::evict(&mut w.sys.clone(), w.o, 0, 1, &mut every());
    let mut calls = 0;
    let (s, m) = loop {
        calls += 1;
        match kvm::pager::supply(
            &mut w.sys.clone(),
            &w.pcap(),
            w.pager_space,
            0,
            4,
            common::world::SRC,
            &mut every(),
        ) {
            Ok(r) => break r.expect("supply"),
            Err(_) => {
                assert!(calls < 1000);
                // Nothing of its own yet.
                assert!(matches!(w.entry(1), Entry::Pending(_)));
            }
        }
    };
    assert!(calls > 1);
    assert_eq!(s, Status::Ok);
    assert_eq!(m.done, 0b1010, "each page supplied once");
    assert_eq!(m.other, 0b0101);
    w.check();
}

/// Makes page `p` of R resident through Read-ahead and Supply.
fn resident_page(w: &World, p: u64) {
    w.read_ahead(p, 1).expect("read-ahead");
    w.supply(p, 1).expect("supply");
}

#[test]
fn one_op_per_object() {
    let w = World::new(1, 4, None);
    resident(&w, 4);
    let _ = range::evict(&mut w.sys.clone(), w.o, 0, 2, &mut every());
    // A Clean of another range finishes the Evict first.
    while range::clean(&mut w.sys.clone(), w.o, 2, 4, &mut Budget::new(Never)).is_err() {}
    assert_eq!(w.entry(0), Entry::Absent);
    assert_eq!(w.entry(1), Entry::Absent);
    assert!(matches!(w.entry(2), Entry::Resident { .. }));
    w.check();
}

#[test]
fn word_waits_dont_help() {
    // Nothing but a change to pages or mappings helps: reading the index
    // leaves an op where it was.
    let w = World::new(1, 2, None);
    resident(&w, 2);
    let _ = range::evict(&mut w.sys.clone(), w.o, 0, 2, &mut every());
    let op = kvm::object::op(&w.sys, w.o);
    let _ = kvm::object::resident_frame(&w.sys, &kvm::object::read(&w.sys, w.o).expect("R"), 1);
    assert_eq!(kvm::object::op(&w.sys, w.o), op);
}

#[test]
fn preempted_ops_end_as_unpreempted() {
    // Random preemption, as kcap's tests do: each op ends as it would
    // without, and the invariants hold after every unit.
    for seed in 0..runs(20) {
        for kind in 0..3 {
            let a = World::new(2, 6, None);
            let b = World::new(2, 6, None);
            for w in [&a, &b] {
                resident(w, 6);
                assert_eq!(w.touch(0, 2, Access::Write), Fault::Retry);
            }
            let mut rng = Budget::with_threshold(Chance(Lcg(seed * 3 + kind), 30), 1);
            let mut n = 0;
            loop {
                let r = match kind {
                    0 => range::evict(&mut a.sys.clone(), a.o, 1, 5, &mut rng),
                    1 => range::clean(&mut a.sys.clone(), a.o, 1, 5, &mut rng),
                    _ => kvm::pager::query(&mut a.sys.clone(), &a.pcap(), 1, 4, true, &mut rng)
                        .map(|_| ()),
                };
                a.check();
                n += 1;
                assert!(n < 10_000);
                if r.is_ok() {
                    break;
                }
            }
            let mut never = Budget::new(Never);
            let _ = match kind {
                0 => range::evict(&mut b.sys.clone(), b.o, 1, 5, &mut never),
                1 => range::clean(&mut b.sys.clone(), b.o, 1, 5, &mut never),
                _ => kvm::pager::query(&mut b.sys.clone(), &b.pcap(), 1, 4, true, &mut never)
                    .map(|_| ()),
            };
            for p in 0..6 {
                assert_eq!(a.entry(p).is_absent(), b.entry(p).is_absent(), "page {p}");
                for i in 0..2 {
                    assert_eq!(a.leaf(i, p), b.leaf(i, p), "thread {i} page {p}");
                }
            }
            assert_eq!(a.query(0, 6, false), b.query(0, 6, false));
            let _ = PAGE_SIZE;
        }
    }
}

#[test]
fn evict_keeps_a_page_written_after_the_clean() {
    // K45, K48: the pager Cleans and writes back, then a write lands before
    // its Evict. Evict frees the clean pages only: the written one stays
    // resident, mapped nowhere, so the write isn't lost, and the next
    // access maps it again.
    let w = World::new(1, 3, None);
    resident(&w, 3);
    for p in 0..3 {
        assert_eq!(w.touch(0, p, Access::Write), Fault::Retry);
    }
    while range::clean(&mut w.sys.clone(), w.o, 0, 3, &mut Budget::new(Never)).is_err() {}
    assert_eq!(w.query(0, 3, false).dirty, 0);
    assert_eq!(w.touch(0, 1, Access::Write), Fault::Retry);
    evict(&w, 0, 3, &mut Budget::new(Never));
    assert_eq!(w.entry(0), Entry::Absent);
    assert_eq!(w.entry(2), Entry::Absent);
    assert!(matches!(w.entry(1), Entry::Resident { dirty: true, .. }));
    assert!(w.leaf(0, 1).is_none(), "its entries go all the same");
    assert_eq!(w.frames(), 1);
    assert_eq!(w.query(0, 3, false).resident, 0b010);
    w.check();
    assert_eq!(w.touch(0, 1, Access::Read), Fault::Retry);
    assert!(w.leaf(0, 1).is_some());
    // Cleaned, it goes.
    while range::clean(&mut w.sys.clone(), w.o, 0, 3, &mut Budget::new(Never)).is_err() {}
    evict(&w, 0, 3, &mut Budget::new(Never));
    assert_eq!(w.entry(1), Entry::Absent);
    assert_eq!(w.frames(), 0);
    w.check();
}

#[test]
fn a_held_query_result_collected_by_another_caller_is_fresh() {
    // K48: a Query with clearing whose caller never came back leaves its
    // accessed mask held; another caller of the same range collects it,
    // with dirty and resident masks read as it returns, not as they were.
    let w = World::new(1, 3, None);
    resident(&w, 2);
    // The first caller's first unit runs; a fault in the range helps the
    // op to its end, and the caller never comes back.
    assert!(
        kvm::pager::query(&mut w.sys.clone(), &w.pcap(), 0, 3, true, &mut every()).is_err(),
        "preempted after its first unit"
    );
    assert_eq!(w.touch(0, 0, Access::Read), Fault::Retry);
    assert!(matches!(
        range::decode(&kvm::object::op(&w.sys, w.o)),
        Some((Kind::QueryClear, Phase::Held))
    ));
    // Since: page 1 written, page 2 supplied.
    assert_eq!(w.touch(0, 1, Access::Write), Fault::Retry);
    w.read_ahead(2, 1).expect("read-ahead");
    w.supply(2, 1).expect("supply");
    let q = w.query(0, 3, true);
    assert_eq!(q.accessed, 0b011, "the held mask, from before the clear");
    assert_eq!(q.dirty, 0b010, "page 1 was written since");
    assert_eq!(q.resident, 0b111, "page 2 was supplied since");
    assert_eq!(kvm::object::op(&w.sys, w.o), kvm::object::Op::default());
    w.check();
}
