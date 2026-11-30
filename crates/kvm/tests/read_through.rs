// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A read-through clone's copy of its root's capability (ADR 0049, rule 4;
//! ADR 0057, rule 4; kernel specification K46, K78): Clone keeps a
//! read-only copy of the capability presented in the clone's slot 1, and
//! revoking or deleting it cuts the read-through in units, the mark, the
//! walk of the clone's mappings and leaving the root's readers, with
//! preemption points between them. The clone keeps the pages it wrote and
//! faults `original_destroyed` on the rest; the copy keeps the root alive
//! while the clone holds it; and every frame and record goes back once. A
//! clone of a clone keeps its copy beside the cloned clone's, so chains of
//! clones have no length limit.

mod common;

use common::pager_actions::never;
use common::world::World;
use common::*;
use kcap::SlotRef;
use kcap::cap::{Binding, Cap};
use kcap::preempt::{Always, Budget, Pending};
use kcap::rights::Rights;
use kvm::clone::CopyFrom;
use kvm::fault::{Access, Fault, Outcome};
use kvm::index::Entry;
use kvm::pager::{self, Cause, WaitEnd};
use kvm::{Map, Obj, PAGE_SIZE, Status, mapping, object, reader};

const VA: u64 = 0x40_0000;
const VB: u64 = 0x80_0000;

fn entry(sys: &Sys, o: Obj, page: u64) -> Entry {
    kvm::index::lookup(sys, &object::index_root(sys, o), page)
}

fn rec(sys: &Sys, o: Obj) -> object::ObjRec {
    object::read(sys, o).expect("a record")
}

/// A pager-backed root R of J1, `pages` pages, with `resident` pages
/// supplied (page i holds i + 1): its pager capability, R, a manager's
/// capability `m` derived from the pager capability, and a client's
/// read-only copy `ro` of `m`.
fn root(sys: &Sys, pages: u64, resident: &[u64]) -> (SlotRef, Obj, SlotRef, SlotRef) {
    let (pc, r, _ep) = sys.pager(pages, J1, 500, false, 7);
    for &i in resident {
        sys.put_page(r, i, i + 1);
    }
    let m = sys.slot();
    kcap::ops::derive_memory_object(&mut sys.clone(), pc, m, Rights::ALL).expect("derive");
    let ro = sys.mint(m, Rights::READ);
    (pc, r, m, ro)
}

/// Maps the object in `mo` read-write at `va` of a new space of `job`.
fn mapped(sys: &Sys, mo: SlotRef, pages: u64, job: kvm::Job, va: u64) -> (SlotRef, u64) {
    let (sp, b) = sys.space(job);
    map(sys, mo, sp, va, 0, pages, RW).expect("map");
    (sp, b)
}

/// Whether the fault `t` took last was a page-unavailable fault with the
/// kernel's key `original_destroyed` (K46).
fn original_destroyed(sys: &Sys, t: u64) -> bool {
    pager::details(sys, t).key == pager::kernel_key(&FAULT_ID, pager::ORIGINAL_DESTROYED_CODE)
}

/// Revokes `slot` one unit a call, under a threshold of `th` units,
/// running `between` after each call: the calls made.
fn revoke_stepped(sys: &Sys, slot: SlotRef, th: u32, mut between: impl FnMut()) -> u32 {
    let mut n = 0;
    loop {
        let r = kcap::delete::revoke(
            &mut sys.clone(),
            &mut sys.clone(),
            slot,
            &mut Budget::with_threshold(Always, th),
        );
        kvm::hooks::after_delete(&mut sys.clone());
        n += 1;
        between();
        if r.is_ok() {
            return n;
        }
        assert!(n < 100_000, "the revoke never ended");
    }
}

#[test]
fn revoking_the_presented_capability_cuts_the_clone() {
    let sys = Sys::new(64, 64);
    let (pc, r, m, ro) = root(&sys, 3, &[0, 1]);
    let (cs, c) = sys.clone_of(ro, J2, 0, 3).expect("clone");
    // The clone's slot 1 holds a read-only child of `ro`.
    let copy = sys.cap(reader::slot_of(c));
    assert_eq!(copy.binding(), Some(Binding::ReadThrough));
    assert_eq!(copy.rights(), Rights::READ);
    assert_eq!(kcap::mdb::first_child(&sys, ro), Some(reader::slot_of(c)));
    assert_eq!(rec(&sys, r).readers.count, 1);
    let (_s1, b1) = mapped(&sys, cs, 3, J2, VB);
    let (_s2, b2) = mapped(&sys, cs, 3, J2, VB);
    sys.write_word(b1, VB, 40);
    assert_eq!(sys.read_word(b1, VB + PAGE_SIZE), 2);
    assert_eq!(sys.read_word(b2, VB + PAGE_SIZE), 2);
    let j1 = sys.charged(J1);
    let frames = (frame(&sys, r, 0), frame(&sys, r, 1));
    sys.revoke(m);
    assert!(sys.cap(ro).is_null());
    assert!(sys.cap(reader::slot_of(c)).is_null());
    let cr = rec(&sys, c);
    assert!(cr.flags.root_destroyed && !cr.flags.cutting && cr.root == 0);
    let rr = rec(&sys, r);
    assert!(!rr.flags.destroyed);
    assert_eq!(rr.readers.count, 0);
    assert_eq!((frame(&sys, r, 0), frame(&sys, r, 1)), frames);
    // The entries of R's frame are gone in both spaces; the written page
    // stays.
    assert!(leaf(&sys, b1, VB + PAGE_SIZE).is_none());
    assert!(leaf(&sys, b2, VB + PAGE_SIZE).is_none());
    sys.check_tlb();
    assert_eq!(sys.read_word(b1, VB), 40);
    assert_eq!(sys.read_word(b2, VB), 40);
    for page in [1, 2] {
        let t = sys.thread(J2);
        assert_eq!(
            sys.fault(t, b1, 0x1000, VB + page * PAGE_SIZE, Access::Read),
            Fault::PageUnavailable,
            "page {page}"
        );
        assert!(original_destroyed(&sys, t));
    }
    // No request reached R's pager, and R's job paid for nothing.
    assert!(sys.queued().is_empty());
    assert!(entry(&sys, r, 2).is_absent());
    assert_eq!(sys.charged(J1), j1);
    sys.check_all(&[b1, b2], &[r, c]);
    // R's own clients go on: its mapping reads, and a missing page asks
    // its pager.
    let (s3, b3) = sys.space(J1);
    map(&sys, m, s3, VA, 0, 3, R).expect("map R");
    assert_eq!(sys.read_word(b3, VA), 1);
    let t = sys.thread(J1);
    assert_eq!(
        sys.fault(t, b3, 0x2000, VA + 2 * PAGE_SIZE, Access::Read),
        Fault::Wait
    );
    assert_eq!(sys.queued(), [t]);
    let _ = pc;
}

/// The world of the preempted-cut tests: R of 1024 pages, four resident,
/// its clone C mapped whole in two spaces of J2, which have read R's
/// pages 0, 600 and 1000, and C's own page 1, written in the first.
struct Cut {
    sys: Sys,
    pc: SlotRef,
    r: Obj,
    m: SlotRef,
    c: Obj,
    spaces: [(SlotRef, u64); 2],
    threads: [u64; 2],
}

const PAGES: u64 = 1024;
const READ: [u64; 3] = [0, 600, 1000];

fn cut_world() -> Cut {
    let sys = Sys::new(256, 256);
    let (pc, r, m, ro) = root(&sys, PAGES, &[0, 1, 600, 1000]);
    let (cs, c) = sys.clone_of(ro, J2, 0, PAGES).expect("clone");
    let spaces = [
        mapped(&sys, cs, PAGES, J2, VB),
        mapped(&sys, cs, PAGES, J2, VB),
    ];
    sys.write_word(spaces[0].1, VB + PAGE_SIZE, 50);
    for &(_, b) in &spaces {
        for p in READ {
            assert_eq!(sys.read_word(b, VB + p * PAGE_SIZE), p + 1);
        }
        assert_eq!(sys.read_word(b, VB + PAGE_SIZE), 50);
    }
    let threads = [sys.thread(J2), sys.thread(J2)];
    Cut {
        sys,
        pc,
        r,
        m,
        c,
        spaces,
        threads,
    }
}

impl Cut {
    fn bases(&self) -> Vec<u64> {
        self.spaces.iter().map(|s| s.1).collect()
    }

    fn check(&self) {
        self.sys.check_all(&self.bases(), &[self.r, self.c]);
    }

    /// Every thread faults on every page it has touched: none maps a frame
    /// of R's once the cut has marked C (K46).
    fn fault_all(&self) {
        let marked = rec(&self.sys, self.c).flags.root_destroyed;
        for (i, &(_, b)) in self.spaces.iter().enumerate() {
            for p in [0, 1, 600, 1000] {
                let va = VB + p * PAGE_SIZE;
                let before = leaf(&self.sys, b, va).map(|l| l.pa);
                let f = self
                    .sys
                    .fault(self.threads[i], b, 0x1000 + p, va, Access::Read);
                let after = leaf(&self.sys, b, va).map(|l| l.pa);
                if marked && p != 1 {
                    assert!(
                        matches!(f, Fault::Retry | Fault::PageUnavailable),
                        "page {p}: {f:?}"
                    );
                    assert!(
                        before == after || after.is_none(),
                        "page {p}: a fault after the mark mapped {after:x?}"
                    );
                } else {
                    assert_eq!(f, Fault::Retry, "page {p}");
                }
            }
        }
    }

    /// What the cut leaves: every leaf of both spaces, C's record, and the
    /// charges.
    fn state(
        &self,
    ) -> (
        Vec<Option<u64>>,
        object::ObjRec,
        kvm::job::Charges,
        kvm::job::Charges,
    ) {
        let mut leaves = vec![];
        for &(_, b) in &self.spaces {
            for p in [0, 1, 2, 600, 1000] {
                leaves.push(leaf(&self.sys, b, VB + p * PAGE_SIZE).map(|l| l.pa));
            }
        }
        (
            leaves,
            rec(&self.sys, self.c),
            self.sys.charged(J1),
            self.sys.charged(J2),
        )
    }

    fn assert_cut(&self) {
        let cr = rec(&self.sys, self.c);
        assert!(cr.flags.root_destroyed && !cr.flags.cutting && cr.root == 0);
        assert!(self.sys.cap(reader::slot_of(self.c)).is_null());
        assert_eq!(rec(&self.sys, self.r).readers.count, 0);
        for &(_, b) in &self.spaces {
            for p in READ {
                assert!(leaf(&self.sys, b, VB + p * PAGE_SIZE).is_none());
            }
        }
        assert_eq!(self.sys.read_word(self.spaces[0].1, VB + PAGE_SIZE), 50);
    }
}

#[test]
fn the_cut_preempted_at_every_unit_ends_as_without() {
    let plain = cut_world();
    plain.sys.revoke(plain.m);
    plain.assert_cut();
    plain.check();
    let want = plain.state();
    // Preempted after every unit, with every thread faulting between.
    let w = cut_world();
    let calls = revoke_stepped(&w.sys, w.m, 1, || {
        w.fault_all();
        w.check();
    });
    // Six entries of R's frames to clear, over two tables a space: the
    // walk really was cut into units.
    assert!(calls > 6 + 4, "{calls} calls");
    w.assert_cut();
    assert_eq!(w.state(), want);
    // At random thresholds too.
    for seed in 0..runs(8) {
        let mut rng = Lcg(0xc07 + seed);
        let w = cut_world();
        revoke_stepped(&w.sys, w.m, 1 + rng.below(6) as u32, || {
            if rng.below(2) == 0 {
                w.fault_all();
            }
            w.check();
        });
        w.assert_cut();
        assert_eq!(w.state(), want, "seed {seed}");
    }
}

#[test]
fn a_mapping_unmapped_mid_cut_moves_the_cursor_first() {
    let w = cut_world();
    let mut first = 0;
    let mut unmapped = None;
    revoke_stepped(&w.sys, w.m, 1, || {
        let cr = rec(&w.sys, w.c);
        if !cr.flags.cutting || unmapped.is_some() {
            return;
        }
        if first == 0 {
            first = cr.cut_map;
        } else if cr.cut_map != first && cr.cut_map != 0 {
            // The cut is at the second mapping: unmap it.
            let space = mapping::read(&w.sys, Map(cr.cut_map)).space;
            let i = w.spaces.iter().position(|s| s.1 == space).expect("ours");
            assert_eq!(unmap(&w.sys, w.spaces[i].0, VB, PAGES), Ok(()));
            assert_ne!(rec(&w.sys, w.c).cut_map, cr.cut_map, "the cursor moved");
            unmapped = Some(i);
        }
        w.check();
    });
    assert!(unmapped.is_some(), "the cut never reached a second mapping");
    let cr = rec(&w.sys, w.c);
    assert!(cr.flags.root_destroyed && cr.root == 0);
    for &(_, b) in &w.spaces {
        for p in READ {
            assert!(leaf(&w.sys, b, VB + p * PAGE_SIZE).is_none());
        }
    }
    w.check();
}

#[test]
fn an_evict_of_the_root_mid_cut_and_the_cut_both_end() {
    let w = cut_world();
    let pcap = w.sys.cap(w.pc);
    let mut evicting = false;
    revoke_stepped(&w.sys, w.m, 1, || {
        if !evicting && rec(&w.sys, w.c).flags.cutting {
            // R's Evict begins, and stops after its first unit: its walk
            // reaches C's mappings as a reader's while the cut goes on.
            let r = pager::evict(&mut w.sys.clone(), &pcap, 0, PAGES, &mut every());
            assert!(r.is_err(), "preempted");
            evicting = true;
        }
        w.check();
    });
    assert!(evicting);
    // C has left: R's op no longer walks it.
    assert_ne!(object::op(&w.sys, w.r).cursor_obj, w.c.0);
    pager::evict(&mut w.sys.clone(), &pcap, 0, PAGES, &mut never())
        .expect("not preempted")
        .expect("evicted");
    w.assert_cut();
    w.check();
}

#[test]
fn clone_of_a_clone_keeps_its_copy_beside_the_cloned_clones() {
    let sys = Sys::new(64, 64);
    let (_pc, r, m, ro) = root(&sys, 2, &[0, 1]);
    let (c1s, c1) = sys.clone_of(ro, J2, 0, 2).expect("clone");
    let (_s1, b1) = mapped(&sys, c1s, 2, J2, VB);
    sys.write_word(b1, VB, 40);
    let (c2s, c2) = sys.clone_of(c1s, J2, 0, 2).expect("clone of the clone");
    let (k1, k2) = (reader::slot_of(c1), reader::slot_of(c2));
    // Beside C1's copy: at its depth, with `ro` the parent of both.
    let depth = |s| kcap::slot::read(&sys, s).depth;
    assert_eq!(depth(k2), depth(k1));
    assert_eq!(kcap::mdb::first_child(&sys, k1), None);
    assert_eq!(kcap::mdb::first_child(&sys, ro), Some(k1));
    assert_eq!(kcap::slot::read(&sys, k1).next, Some(k2));
    let ros = kcap::slot::read(&sys, ro);
    assert!(kcap::mdb::derives_from(&ros, &kcap::slot::read(&sys, k2)));
    assert_eq!(rec(&sys, c2).root, r.0);
    assert_eq!(rec(&sys, r).readers.count, 2);
    let (_s2, b2) = mapped(&sys, c2s, 2, J2, VB);
    assert_eq!(sys.read_word(b2, VB), 40, "shared with the cloned clone");
    assert_eq!(sys.read_word(b2, VB + PAGE_SIZE), 2, "read through");
    sys.write_word(b2, VB + PAGE_SIZE, 60);
    sys.revoke(m);
    for c in [c1, c2] {
        let cr = rec(&sys, c);
        assert!(cr.flags.root_destroyed && cr.root == 0, "{c:x?}");
        assert!(sys.cap(reader::slot_of(c)).is_null());
    }
    assert_eq!(rec(&sys, r).readers.count, 0);
    assert_eq!(sys.read_word(b1, VB), 40);
    assert_eq!(sys.read_word(b2, VB), 40);
    assert_eq!(sys.read_word(b2, VB + PAGE_SIZE), 60);
    assert_eq!(
        touch(&sys, b1, VB + PAGE_SIZE, Access::Read),
        Outcome::OriginalDestroyed
    );
    sys.check_all(&[b1, b2], &[r, c1, c2]);
    // A clone of the cut clone has no copy, and its root is destroyed.
    let (_c3s, c3) = sys.clone_of(c1s, J2, 0, 2).expect("clone");
    let cr = rec(&sys, c3);
    assert!(cr.flags.root_destroyed && cr.root == 0);
    assert!(sys.cap(reader::slot_of(c3)).is_null());
    sys.check_all(&[b1, b2], &[r, c1, c2, c3]);
}

#[test]
fn a_clone_still_being_made_is_cut_too() {
    let sys = Sys::new(64, 64);
    let (_pc, r, m, ro) = root(&sys, 8, &[0, 1, 2, 3, 4, 5, 6, 7]);
    let (c1s, c1) = sys.clone_of(ro, J2, 0, 8).expect("clone");
    let (_s1, b1) = mapped(&sys, c1s, 8, J2, VB);
    for p in 0..8 {
        sys.write_word(b1, VB + p * PAGE_SIZE, 70 + p);
    }
    // A snapshot of C1, stopped partway through its copy.
    let plan = kvm::clone::check(&sys, c1s, J2, 0, 8).expect("checked");
    assert_eq!(plan.copy, Some(CopyFrom::Beside(reader::slot_of(c1))));
    let x = Obj(sys.alloc(512, 512));
    let xs = sys.root_cap(Cap::MemoryObject {
        ptr: x.0,
        rights: Rights::ALL,
        binding: None,
        page: 0,
    });
    assert!(kvm::clone::start(&mut sys.clone(), x, &plan, J2, 0, 8, &mut every()).is_err());
    assert!(rec(&sys, x).flags.being_made);
    assert!(!sys.cap(reader::slot_of(x)).is_null());
    sys.revoke(m);
    let xr = rec(&sys, x);
    assert!(xr.flags.root_destroyed && xr.root == 0 && xr.flags.being_made);
    // The Clone made again finishes the copy.
    let mut b = Budget::new(kcap::preempt::Never);
    assert_eq!(
        kvm::clone::continue_clone(&mut sys.clone(), c1, x, 0, 8, &mut b),
        Ok(Status::Ok)
    );
    let (s2, b2) = sys.space(J2);
    map(&sys, xs, s2, VB, 0, 8, R).expect("map");
    for p in 0..8 {
        assert_eq!(sys.read_word(b2, VB + p * PAGE_SIZE), 70 + p);
    }
    sys.check_all(&[b1, b2], &[r, c1, x]);
}

#[test]
fn deleting_the_roots_last_other_capability_keeps_it_for_its_readers() {
    let sys = Sys::new(64, 64);
    let (pc, r, m, ro) = root(&sys, 2, &[0]);
    let (cs, c) = sys.clone_of(ro, J2, 0, 2).expect("clone");
    let (sp, b) = mapped(&sys, cs, 2, J2, VB);
    assert_eq!(sys.read_word(b, VB), 1);
    // Deleted, not revoked: the copy stays, under the pager capability's
    // place, and keeps R alive.
    sys.delete(ro);
    sys.delete(m);
    sys.delete(pc);
    let rr = rec(&sys, r);
    assert!(!rr.flags.destroyed && rr.readers.count == 1);
    assert!(kcap::mdb::is_final(&sys, reader::slot_of(c)));
    assert_eq!(sys.read_word(b, VB), 1);
    // A missing page still asks R's pager, through its endpoint's copy;
    // with nobody to Supply, it ends at its fetch timeout.
    let t = sys.thread(J2);
    assert_eq!(
        sys.fault(t, b, 0x1000, VB + PAGE_SIZE, Access::Read),
        Fault::Wait
    );
    assert_eq!(sys.queued(), [t]);
    sys.set_now(sys.log(|l| l.now) + 10 * T);
    pager::end_wait(&mut sys.clone(), t, Cause::TimedOut);
    assert!(matches!(
        sys.wait_of(t),
        Some(PageWait::Ended(WaitEnd::Deadline(_)))
    ));
    assert!(sys.queued().is_empty());
    sys.check_all(&[b], &[r, c]);
    // C's end takes R with it: C's teardown deletes its copy, R's last
    // capability, and R's zombie drains in C's slot 1, with no reader.
    sys.revoke(cs);
    sys.delete_with(cs, &mut every());
    assert!(object::flags(&sys, r).expect("R").destroyed);
    let finished = sys.log(|l| l.finished.clone());
    for o in [r, c] {
        let n = finished
            .iter()
            .filter(|f| matches!(f, Cap::Zombie { ptr, .. } if *ptr == o.0))
            .count();
        assert_eq!(n, 1, "{o:x?} finished once");
    }
    assert_eq!(sys.charged(J1).total(), 0, "{:?}", sys.charged(J1));
    sys.delete(sp);
    assert_eq!(sys.charged(J2).total(), 0, "{:?}", sys.charged(J2));
    sys.check_all(&[], &[]);
}

#[test]
fn a_reader_inside_a_spaces_drain_takes_its_root_with_it() {
    // space -> C -> R: C's last capability is a mapping's copy, and its
    // copy of R's is R's last.
    for th in [1u32, 2, 3, 5, 100] {
        let sys = Sys::new(64, 64);
        let (pc, r, m, ro) = root(&sys, 2, &[0, 1]);
        let (cs, c) = sys.clone_of(ro, J2, 0, 2).expect("clone");
        let (sp, b) = mapped(&sys, cs, 2, J2, VB);
        sys.write_word(b, VB, 40);
        assert_eq!(sys.read_word(b, VB + PAGE_SIZE), 2);
        for s in [ro, m, pc, cs] {
            sys.delete(s);
        }
        let mut n = 0;
        while kcap::delete::delete(
            &mut sys.clone(),
            &mut sys.clone(),
            sp,
            &mut Budget::with_threshold(Always, th),
        )
        .is_err()
        {
            kvm::hooks::after_delete(&mut sys.clone());
            sys.check_all(&[], &[r, c]);
            n += 1;
            assert!(n < 10_000);
        }
        kvm::hooks::after_delete(&mut sys.clone());
        assert!(object::flags(&sys, r).expect("R").destroyed);
        assert!(object::flags(&sys, c).expect("C").destroyed);
        assert_eq!(sys.charged(J1).total(), 0, "th {th}: {:?}", sys.charged(J1));
        assert_eq!(sys.charged(J2).total(), 0, "th {th}: {:?}", sys.charged(J2));
        sys.check_all(&[], &[r, c]);
    }
}

#[test]
fn revoking_the_pager_capability_cuts_every_reader_then_destroys() {
    let sys = Sys::new(128, 128);
    sys.host(|h| h.add_job(J3, None, 64));
    let (pc, r, _m, ro) = root(&sys, 3, &[0, 1, 2]);
    let (a, ao) = sys.clone_of(ro, J2, 0, 3).expect("clone");
    let (bs, bo) = sys.clone_of(ro, J3, 0, 3).expect("clone");
    let (_sa, ab) = mapped(&sys, a, 3, J2, VB);
    let (_sb, bb) = mapped(&sys, bs, 3, J3, VB);
    sys.write_word(ab, VB, 41);
    sys.write_word(bb, VB + PAGE_SIZE, 42);
    let (cs2, co) = sys.clone_of(a, J2, 0, 3).expect("clone of a clone");
    let (_sc, cb) = mapped(&sys, cs2, 3, J2, VB);
    sys.write_word(cb, VB + 2 * PAGE_SIZE, 43);
    for (b, p) in [(ab, 1), (bb, 2), (cb, 1)] {
        assert_eq!(sys.read_word(b, VB + p * PAGE_SIZE), p + 1);
    }
    let spaces = [ab, bb, cb];
    let objs = [r, ao, bo, co];
    let t = sys.thread(J2);
    // Every reader is cut within the revoke, before R's teardown can
    // begin; the checker's reader invariant holds after every unit.
    let between = || {
        for (i, &b) in spaces.iter().enumerate() {
            for p in 0..3 {
                let f = sys.fault(
                    t,
                    b,
                    0x1000 + i as u64 * 8 + p,
                    VB + p * PAGE_SIZE,
                    Access::Read,
                );
                assert!(
                    matches!(f, Fault::Retry | Fault::PageUnavailable),
                    "space {i}, page {p}: {f:?}"
                );
            }
        }
        sys.check_all(&spaces, &objs);
    };
    revoke_stepped(&sys, pc, 1, between);
    assert_eq!(rec(&sys, r).readers.count, 0);
    assert!(!rec(&sys, r).flags.destroyed);
    let mut n = 0;
    while kcap::delete::delete(&mut sys.clone(), &mut sys.clone(), pc, &mut every()).is_err() {
        kvm::hooks::after_delete(&mut sys.clone());
        between();
        n += 1;
        assert!(n < 1000);
    }
    assert!(rec(&sys, r).flags.destroyed);
    assert_eq!(sys.read_word(ab, VB), 41);
    assert_eq!(sys.read_word(bb, VB + PAGE_SIZE), 42);
    assert_eq!(sys.read_word(cb, VB + 2 * PAGE_SIZE), 43);
    assert_eq!(sys.read_word(cb, VB), 41, "shared from its cloned clone");
    assert_eq!(sys.charged(J1).frames, 0);
    sys.check_all(&spaces, &objs);
}

#[test]
fn a_killed_clone_drops_its_copy_before_its_last_mapping_copy() {
    for roots_last in [false, true] {
        let sys = Sys::new(64, 64);
        let (pc, r, m, ro) = root(&sys, 2, &[0, 1]);
        let (c1s, c1) = sys.clone_of(ro, J2, 0, 2).expect("clone");
        let (c2s, c2) = sys.clone_of(c1s, J2, 0, 2).expect("clone of a clone");
        let (sp2, b2) = mapped(&sys, c2s, 2, J2, VB);
        sys.write_word(b2, VB, 40);
        // C2's last capability is its mapping's copy.
        sys.delete(c2s);
        if roots_last {
            // R's other capabilities go, deleted: C2's copy outlives C1's,
            // so it is R's last.
            for s in [ro, m, pc] {
                sys.delete(s);
            }
        }
        // C1's last capability inside a space's drain: C1's teardown kills
        // C2, whose copy goes before the killer deletes its mapping copy.
        let (sp1, _b1) = mapped(&sys, c1s, 2, J2, VA);
        sys.delete(c1s);
        sys.log(|l| l.max_hook_depth = 0);
        let mut n = 0;
        while kcap::delete::delete(&mut sys.clone(), &mut sys.clone(), sp1, &mut every()).is_err() {
            kvm::hooks::after_delete(&mut sys.clone());
            sys.check_all(&[b2], &[r, c1, c2]);
            n += 1;
            assert!(n < 10_000);
        }
        kvm::hooks::after_delete(&mut sys.clone());
        assert!(object::flags(&sys, c1).expect("C1").destroyed);
        assert!(object::flags(&sys, c2).expect("C2").destroyed);
        assert!(
            kvm::space::find(&sys, b2, VB).is_none(),
            "the killed clone's mapping is gone, its record freed"
        );
        assert!(leaf(&sys, b2, VB).is_none());
        assert_eq!(rec(&sys, r).readers.count, 0);
        assert_eq!(
            rec(&sys, r).flags.destroyed,
            roots_last,
            "R goes with its last copy"
        );
        // The space's drain, the clone's and the root's: three hook calls,
        // one inside another, at the deepest. In the kernel
        // specification's count of levels below the space's, the killer's
        // walk and the killed clone's phase-4 unit come between, and call
        // no hook (kernel specification, "Zombies that drain first").
        let depth = sys.log(|l| l.max_hook_depth);
        assert_eq!(depth, 3, "nested hook calls");
        if roots_last {
            assert_eq!(sys.charged(J1).total(), 0, "{:?}", sys.charged(J1));
        }
        sys.delete(sp2);
        assert_eq!(sys.charged(J2).frames, 0);
        sys.check_all(&[], &[r, c1, c2]);
    }
}

#[test]
fn a_reader_that_wrote_pages_keeps_them() {
    let sys = Sys::new(64, 64);
    let (_pc, r, m, ro) = root(&sys, 3, &[0, 1, 2]);
    let (cs, c) = sys.clone_of(ro, J2, 0, 3).expect("clone");
    let (_s, b) = mapped(&sys, cs, 3, J2, VB);
    sys.write_word(b, VB, 40);
    // Page 0 shared with a snapshot child; page 2 its IPC buffer, pinned.
    let (c2s, c2) = sys.clone_of(cs, J2, 0, 3).expect("snapshot");
    let (_s2, b2) = mapped(&sys, c2s, 3, J2, VB);
    assert!(matches!(entry(&sys, c, 0), Entry::Shared(_)));
    let t = sys.thread(J2);
    register_buffer(&sys, b, t, VB + 2 * PAGE_SIZE, cs).expect("register");
    assert_eq!(rec(&sys, c).pinned, 1);
    sys.revoke(m);
    for o in [c, c2] {
        assert!(rec(&sys, o).flags.root_destroyed && rec(&sys, o).root == 0);
    }
    assert_eq!(sys.read_word(b, VB), 40);
    assert_eq!(sys.read_word(b2, VB), 40);
    assert_eq!(sys.read_word(b, VB + 2 * PAGE_SIZE), 3, "the buffer's page");
    assert_eq!(rec(&sys, c).pinned, 1, "the buffer stays registered");
    assert_eq!(
        touch(&sys, b, VB + PAGE_SIZE, Access::Read),
        Outcome::OriginalDestroyed
    );
    sys.check_all(&[b, b2], &[r, c, c2]);
}

#[test]
fn a_waiter_from_the_clone_across_the_cut() {
    // Supplied, failed, or timed out: the waiter's wait ends as any page
    // wait does, the request it sent before the cut stays R's, and its
    // next access takes `original_destroyed`, with no request.
    for end in ["supply", "fail", "timeout"] {
        let w = World::with_clone(2, 3, None, world::TIMEOUT, 1, None);
        assert_eq!(w.touch(1, 2, Access::Read), Fault::Wait);
        assert_eq!(w.queued(), [1]);
        w.sys.revoke(w.clone_src.expect("a source"));
        let (_, c) = w.clone.expect("a clone");
        assert!(rec(&w.sys, c).flags.root_destroyed);
        w.check();
        match end {
            "supply" => {
                let q = w.sys.receive().expect("the request stays R's");
                assert_eq!(q.offset, 2 * PAGE_SIZE);
                assert!(w.supply(2, 1).is_ok());
                w.sys.run_work();
                assert_eq!(w.wait(1), Some(PageWait::Ended(WaitEnd::Resume)));
                assert!(matches!(w.entry(2), Entry::Resident { .. }));
            }
            "fail" => {
                w.sys.receive().expect("the request stays R's");
                assert!(w.fail(2, 1, 7).is_ok());
                w.sys.run_work();
                assert_eq!(w.wait(1), Some(PageWait::Ended(WaitEnd::Unavailable)));
            }
            _ => {
                w.tick_to(w.now() + 10 * world::TIMEOUT);
                assert!(matches!(
                    w.wait(1),
                    Some(PageWait::Ended(WaitEnd::Deadline(_)))
                ));
            }
        }
        assert_eq!(w.records(), 0, "{end}: the record is freed once");
        assert_eq!(w.touch(1, 2, Access::Read), Fault::PageUnavailable);
        assert!(original_destroyed(&w.sys, w.t(1).tcb), "{end}");
        assert!(w.sys.queued().is_empty(), "{end}: no second request");
        w.check();
    }
}

#[test]
fn unmapping_the_mapping_a_listing_yielded_it_from_cuts_the_clone() {
    let sys = Sys::new(64, 64);
    let (_pc, r, m, _ro) = root(&sys, 2, &[0, 1]);
    let (sp, _b) = sys.space(J1);
    let mm = map(&sys, m, sp, VA, 0, 2, RW).expect("map R");
    let listed = sys.slot();
    mapping::yield_cap(&mut sys.clone(), mm, listed).expect("yield");
    let (cs, c) = sys.clone_of(listed, J2, 0, 2).expect("clone");
    let (_s2, cb) = mapped(&sys, cs, 2, J2, VB);
    assert_eq!(sys.read_word(cb, VB), 1);
    assert_eq!(unmap(&sys, sp, VA, 2), Ok(()));
    assert!(sys.cap(listed).is_null());
    let cr = rec(&sys, c);
    assert!(cr.flags.root_destroyed && cr.root == 0);
    assert_eq!(
        touch(&sys, cb, VB, Access::Read),
        Outcome::OriginalDestroyed
    );
    sys.check_all(&[cb], &[r, c]);
}

#[test]
fn a_boot_objects_readers_are_cut() {
    let sys = Sys::new(64, 64);
    let base = sys.alloc(2 * PAGE_SIZE, PAGE_SIZE);
    kvm::PhysWords::write(&mut sys.clone(), base, 31);
    let mut f = object::Flags::of(object::Kind::Contiguous);
    f.immutable = true;
    let (bs, bo) = sys.boot(base, 2, f);
    let ro = sys.mint(bs, Rights::READ);
    let (cs, c) = sys.clone_of(ro, J2, 0, 2).expect("clone");
    let (_s, cb) = mapped(&sys, cs, 2, J2, VB);
    assert_eq!(sys.read_word(cb, VB), 31);
    assert_eq!(rec(&sys, bo).readers.count, 1);
    sys.check_all(&[cb], &[bo, c]);
    // The checker walks a boot object's readers as any root's: a count
    // that doesn't match the list is found.
    let good = rec(&sys, bo);
    let mut bad = good;
    bad.readers.count += 1;
    object::write(&mut sys.clone(), bo, &bad);
    assert_eq!(
        kvm::check::object(&sys, bo),
        Err(kvm::check::Broken::Reader { obj: bo.0 })
    );
    object::write(&mut sys.clone(), bo, &good);
    sys.revoke(bs);
    assert!(sys.cap(ro).is_null());
    assert_eq!(
        touch(&sys, cb, VB, Access::Read),
        Outcome::OriginalDestroyed
    );
    let br = rec(&sys, bo);
    assert!(!br.flags.destroyed && br.readers.count == 0);
    assert_eq!(kvm::PhysWords::read(&sys, base), 31, "untouched");
    assert!(!sys.cap(bs).is_null());
    sys.check_all(&[cb], &[bo, c]);
}

#[test]
fn clone_refuses_a_presented_capability_at_the_deepest_level() {
    let sys = Sys::new(64, 64);
    let (_pc, r, _m, ro) = root(&sys, 2, &[0]);
    let mut s = kcap::slot::read(&sys, ro);
    s.depth = kcap::slot::MAX_DEPTH;
    kcap::slot::write(&mut sys.clone(), ro, &s);
    let before = rec(&sys, r);
    let (st, made, _) = sys.clone_with(ro, J2, 0, 2, &mut Budget::new(kcap::preempt::Never));
    assert_eq!(st, Status::InvalidArgument);
    assert!(made.is_none());
    assert_eq!(rec(&sys, r), before);
    assert!(kcap::mdb::first_child(&sys, ro).is_none());
}

/// The slots in the run of descendants of the capability in `s`, in list
/// order.
fn run_of(sys: &Sys, s: SlotRef) -> Vec<SlotRef> {
    let a = kcap::slot::read(sys, s);
    let mut out = Vec::new();
    let mut at = a.next;
    while let Some(x) = at {
        let b = kcap::slot::read(sys, x);
        if !kcap::mdb::derives_from(&a, &b) {
            break;
        }
        out.push(x);
        at = b.next;
    }
    out
}

/// The depth of the clone `c`'s copy of its root's capability.
fn copy_depth(sys: &Sys, c: Obj) -> u16 {
    kcap::slot::read(sys, reader::slot_of(c)).depth
}

/// A chain of `n` clones of 2 pages of J2, the first a read-through clone
/// of `ro`, each later one a clone of the one before: their capabilities
/// and records.
fn chain(sys: &Sys, ro: SlotRef, n: usize) -> Vec<(SlotRef, Obj)> {
    let mut out: Vec<(SlotRef, Obj)> = Vec::with_capacity(n);
    for i in 0..n {
        let src = out.last().map_or(ro, |c| c.0);
        out.push(
            sys.clone_of(src, J2, 0, 2)
                .unwrap_or_else(|e| panic!("generation {}: {e:?}", i + 1)),
        );
    }
    out
}

#[test]
fn chains_of_clones_have_no_depth_bound() {
    // The presented capability one level above the deepest: the first
    // clone's copy sits at the deepest level, and every later one's beside
    // it, so no clone of a clone is refused for depth.
    const CHAIN: usize = 1_500;
    let sys = Sys::new(64, 1024);
    let (_pc, r, _m, ro) = root(&sys, 2, &[0, 1]);
    let mut s = kcap::slot::read(&sys, ro);
    s.depth = kcap::slot::MAX_DEPTH - 1;
    kcap::slot::write(&mut sys.clone(), ro, &s);
    let mut gens = vec![sys.clone_of(ro, J2, 0, 2).expect("clone")];
    let mut again = 0;
    for i in 1..CHAIN {
        let (src, prev) = gens[i - 1];
        let plan = kvm::clone::check(&sys, src, J2, 0, 2).expect("checked");
        assert_eq!(plan.copy, Some(CopyFrom::Beside(reader::slot_of(prev))));
        let c = if i.is_multiple_of(10) {
            // Made again after preemption: the checks give the same plan.
            let (st, made, calls) = sys.clone_with(src, J2, 0, 2, &mut every());
            assert_eq!(st, Status::Ok, "generation {}", i + 1);
            if calls > 1 {
                again += 1;
            }
            made.expect("a clone")
        } else {
            sys.clone_of(src, J2, 0, 2)
                .unwrap_or_else(|e| panic!("generation {}: {e:?}", i + 1))
        };
        gens.push(c);
    }
    assert!(again > 0, "no Clone was made again");
    for &(_, c) in &gens {
        assert_eq!(copy_depth(&sys, c), kcap::slot::MAX_DEPTH);
        assert_eq!(rec(&sys, c).root, r.0);
    }
    assert_eq!(rec(&sys, r).readers.count, CHAIN as u64);
    let (last_s, last) = gens[CHAIN - 1];
    let (_sp, b) = mapped(&sys, last_s, 2, J2, VB);
    assert_eq!(sys.read_word(b, VB), 1);
    assert_eq!(sys.read_word(b, VB + PAGE_SIZE), 2);
    sys.check_all(&[b], &[r, gens[0].1, gens[1].1, gens[CHAIN / 2].1, last]);
}

#[test]
fn revoking_the_session_cuts_every_generation_of_a_long_chain() {
    const CHAIN: usize = 2_000;
    let sys = Sys::new(64, 1024);
    let (_pc, r, _m, ro) = root(&sys, 2, &[0, 1]);
    let j1_root = sys.charged(J1);
    let gens = chain(&sys, ro, CHAIN);
    // Every 100th generation mapped, and its page 0 written.
    let mut mapped_at: Vec<(usize, SlotRef, u64)> = vec![];
    for i in (99..CHAIN).step_by(100) {
        let (sp, b) = mapped(&sys, gens[i].0, 2, J2, VB);
        sys.write_word(b, VB, 1000 + i as u64);
        mapped_at.push((i, sp, b));
    }
    let depth = copy_depth(&sys, gens[0].1);
    for &(_, c) in &gens {
        assert_eq!(copy_depth(&sys, c), depth);
    }
    assert_eq!(rec(&sys, r).readers.count, CHAIN as u64);
    let (j1, j2) = (sys.charged(J1), sys.charged(J2));
    let bases: Vec<u64> = mapped_at.iter().map(|m| m.2).collect();
    let sample = [
        r,
        gens[0].1,
        gens[1].1,
        gens[CHAIN / 2].1,
        gens[CHAIN - 1].1,
    ];
    let mut step = 0u32;
    let calls = revoke_stepped(&sys, ro, 1, || {
        step += 1;
        if step.is_multiple_of(16) {
            sys.check_all(&bases, &sample);
        }
        // A mapped clone reads its root's page until its mark, and never
        // after it.
        for &(i, _, b) in &mapped_at {
            let marked = rec(&sys, gens[i].1).flags.root_destroyed;
            let out = touch(&sys, b, VB + PAGE_SIZE, Access::Read);
            if marked {
                assert!(
                    matches!(out, Outcome::OriginalDestroyed | Outcome::Spurious),
                    "generation {}: {out:?}",
                    i + 1
                );
            } else {
                assert!(
                    matches!(out, Outcome::Mapped | Outcome::Spurious),
                    "generation {}: {out:?}",
                    i + 1
                );
            }
        }
    });
    // Three units a copy at least: the mark, the walk's end and leaving.
    assert!(calls >= 3 * CHAIN as u32, "{calls} calls");
    for &(_, c) in &gens {
        let cr = rec(&sys, c);
        assert!(cr.flags.root_destroyed && cr.root == 0, "{c:x?}");
        assert!(sys.cap(reader::slot_of(c)).is_null());
    }
    assert_eq!(rec(&sys, r).readers.count, 0);
    for &(i, _, b) in &mapped_at {
        assert_eq!(sys.read_word(b, VB), 1000 + i as u64);
        assert_eq!(
            touch(&sys, b, VB + PAGE_SIZE, Access::Read),
            Outcome::OriginalDestroyed
        );
    }
    // The cut frees nothing, and R lives on.
    assert_eq!((sys.charged(J1), sys.charged(J2)), (j1, j2));
    assert!(!rec(&sys, r).flags.destroyed);
    sys.check_all(&bases, &sample);
    // The first clone's end kills every later one, depth first.
    sys.delete_with(gens[0].0, &mut every());
    for &(_, c) in &gens {
        assert!(object::flags(&sys, c).expect("a record").destroyed);
    }
    for &(_, sp, _) in &mapped_at {
        sys.delete(sp);
    }
    for &(cs, _) in &gens[1..] {
        sys.delete_with(cs, &mut every());
    }
    assert_eq!(sys.charged(J2).total(), 0, "{:?}", sys.charged(J2));
    assert_eq!(sys.charged(J1), j1_root);
    sys.check_all(&[], &sample);
}

#[test]
fn an_orphaned_copy_takes_siblings_its_ancestors_still_revoke() {
    let sys = Sys::new(64, 64);
    let (_pc, r, m, ro) = root(&sys, 2, &[0, 1]);
    let (c1s, c1) = sys.clone_of(ro, J2, 0, 2).expect("clone");
    // Deleted, not revoked: C1's copy stays under `m`, behind a barrier.
    sys.delete(ro);
    let (c2s, c2) = sys.clone_of(c1s, J2, 0, 2).expect("clone of C1");
    let (c3s, c3) = sys.clone_of(c2s, J2, 0, 2).expect("clone of C2");
    let gens = [c1, c2, c3];
    let copies = gens.map(reader::slot_of);
    for &c in &gens[1..] {
        assert_eq!(copy_depth(&sys, c), copy_depth(&sys, c1));
    }
    let run = run_of(&sys, m);
    assert!(copies.iter().all(|k| run.contains(k)), "{run:x?}");
    // Another client's session, with its own clone D: revoking it cuts D
    // alone.
    let ro2 = sys.mint(m, Rights::READ);
    let (ds, d) = sys.clone_of(ro2, J2, 0, 2).expect("D");
    assert_eq!(run_of(&sys, ro2), [reader::slot_of(d)]);
    let (_s3, b3) = mapped(&sys, c3s, 2, J2, VB);
    let (_sd, bd) = mapped(&sys, ds, 2, J2, VB);
    assert_eq!(sys.read_word(b3, VB + PAGE_SIZE), 2);
    assert_eq!(sys.read_word(bd, VB + PAGE_SIZE), 2);
    sys.revoke(ro2);
    let dr = rec(&sys, d);
    assert!(dr.flags.root_destroyed && dr.root == 0);
    for &c in &gens {
        let cr = rec(&sys, c);
        assert!(!cr.flags.root_destroyed && cr.root == r.0, "{c:x?}");
    }
    assert_eq!(rec(&sys, r).readers.count, 3);
    assert_eq!(sys.read_word(b3, VB + PAGE_SIZE), 2);
    assert_eq!(
        touch(&sys, bd, VB + PAGE_SIZE, Access::Read),
        Outcome::OriginalDestroyed
    );
    sys.check_all(&[b3, bd], &[r, c1, c2, c3, d]);
    // Revoking the manager's capability reaches all three.
    sys.revoke(m);
    for &c in &gens {
        let cr = rec(&sys, c);
        assert!(cr.flags.root_destroyed && cr.root == 0, "{c:x?}");
        assert!(sys.cap(reader::slot_of(c)).is_null());
    }
    assert_eq!(rec(&sys, r).readers.count, 0);
    assert_eq!(
        touch(&sys, b3, VB + PAGE_SIZE, Access::Read),
        Outcome::OriginalDestroyed
    );
    sys.check_all(&[b3, bd], &[r, c1, c2, c3, d]);
}

#[test]
fn a_middle_generations_teardown_leaves_later_copies_until_its_kill() {
    let sys = Sys::new(64, 256);
    let (pc, r, m, ro) = root(&sys, 2, &[0, 1]);
    let j1_root = sys.charged(J1);
    let gens = chain(&sys, ro, 5);
    let mut spaces = vec![];
    for (i, &(cs, _)) in gens.iter().enumerate() {
        let (sp, b) = mapped(&sys, cs, 2, J2, VB);
        sys.write_word(b, VB, 50 + i as u64);
        spaces.push((sp, b));
    }
    let bases: Vec<u64> = spaces.iter().map(|s| s.1).collect();
    let objs: Vec<Obj> = [r].into_iter().chain(gens.iter().map(|g| g.1)).collect();
    let depth = copy_depth(&sys, gens[0].1);
    let (c3s, c3) = gens[2];
    let c4 = gens[3].1;
    // C3's mapping's copy first, so its capability is its last.
    sys.revoke(c3s);
    let mut window = 0;
    let mut n = 0;
    loop {
        let done = kcap::delete::delete(&mut sys.clone(), &mut sys.clone(), c3s, &mut every());
        kvm::hooks::after_delete(&mut sys.clone());
        let c4_live = !object::flags(&sys, c4).expect("C4").destroyed;
        if sys.cap(reader::slot_of(c3)).is_null() && c4_live {
            // C3's copy is gone and its kill hasn't reached C4: the later
            // copies are where they were, and C4 still reads through.
            window += 1;
            let run = run_of(&sys, ro);
            for &(_, o) in &gens[3..] {
                let k = reader::slot_of(o);
                assert_eq!(copy_depth(&sys, o), depth);
                assert!(run.contains(&k), "{o:x?}");
                assert_eq!(rec(&sys, o).root, r.0);
            }
            assert_eq!(sys.read_word(spaces[3].1, VB + PAGE_SIZE), 2);
        }
        sys.check_all(&bases, &objs);
        if done.is_ok() {
            break;
        }
        n += 1;
        assert!(n < 100_000, "the delete never ended");
    }
    assert!(window > 0, "no unit fell between C3's copy and C4's kill");
    for &(_, o) in &gens[2..] {
        assert!(object::flags(&sys, o).expect("a record").destroyed);
        assert!(sys.cap(reader::slot_of(o)).is_null(), "{o:x?}");
    }
    for &(_, o) in &gens[..2] {
        assert_eq!(rec(&sys, o).root, r.0);
    }
    assert_eq!(rec(&sys, r).readers.count, 2);
    assert_eq!(sys.read_word(spaces[1].1, VB + PAGE_SIZE), 2);
    assert_eq!(sys.read_word(spaces[1].1, VB), 51);
    // Revoking the session still cuts the two left.
    sys.revoke(ro);
    for &(_, o) in &gens[..2] {
        let cr = rec(&sys, o);
        assert!(cr.flags.root_destroyed && cr.root == 0);
    }
    assert_eq!(rec(&sys, r).readers.count, 0);
    sys.check_all(&bases, &objs);
    // Every frame and record goes back once.
    for &(sp, _) in &spaces {
        sys.delete(sp);
    }
    for &(cs, _) in &gens {
        if !sys.cap(cs).is_null() {
            sys.delete_with(cs, &mut every());
        }
    }
    assert_eq!(sys.charged(J2).total(), 0, "{:?}", sys.charged(J2));
    assert_eq!(sys.charged(J1), j1_root);
    let _ = (pc, m);
    sys.check_all(&[], &objs);
}

#[test]
fn clones_made_while_the_session_is_revoked_are_cut_too() {
    // Revoke keeps no cursor: each unit takes the session's first
    // descendant afresh. So a clone of a clone made between its units,
    // whose copy goes beside a copy the revoke hasn't reached yet, is in
    // the session's run still and is cut; a clone of one already marked
    // gets no copy.
    const CHAIN: usize = 40;
    const MORE: usize = 200;
    let sys = Sys::new(256, 4096);
    let (_pc, r, m, ro) = root(&sys, 2, &[0, 1]);
    let j1_root = sys.charged(J1);
    let gens = chain(&sys, ro, CHAIN);
    let depth = copy_depth(&sys, gens[0].1);
    // Another client's session, with its own clone D, which the revoke
    // never reaches.
    let ro2 = sys.mint(m, Rights::READ);
    let (ds, d) = sys.clone_of(ro2, J2, 0, 2).expect("D");
    let (dsp, db) = mapped(&sys, ds, 2, J2, VB);
    // The newest clone, so later picks clone the clones made here too.
    let mut newest = gens[CHAIN - 1];
    let mut made: Vec<(SlotRef, Obj)> = vec![];
    let mut with_copy = 0;
    let mut without = 0;
    let mut spaces: Vec<(SlotRef, u64)> = vec![];
    let mut step = 0u32;
    revoke_stepped(&sys, ro, 1, || {
        step += 1;
        if made.len() >= MORE {
            return;
        }
        for src in [newest, gens[CHAIN / 2]] {
            let marked = rec(&sys, src.1).flags.root_destroyed;
            let c = sys
                .clone_of(src.0, J2, 0, 2)
                .unwrap_or_else(|e| panic!("clone {}: {e:?}", made.len() + 1));
            let cr = rec(&sys, c.1);
            if marked {
                // A source being cut, or cut: no copy, and the clone
                // faults `original_destroyed` from the start.
                without += 1;
                assert!(cr.flags.root_destroyed && cr.root == 0);
                assert!(sys.cap(reader::slot_of(c.1)).is_null());
            } else {
                with_copy += 1;
                assert_eq!(cr.root, r.0);
                assert_eq!(copy_depth(&sys, c.1), depth);
                assert!(run_of(&sys, ro).contains(&reader::slot_of(c.1)));
                if spaces.len() < 8 {
                    // It reads its root's page through its copy.
                    let (sp, b) = mapped(&sys, c.0, 2, J2, VB);
                    assert_eq!(sys.read_word(b, VB + PAGE_SIZE), 2);
                    spaces.push((sp, b));
                }
            }
            made.push(c);
        }
        newest = *made.last().expect("a clone");
        if step.is_multiple_of(8) {
            let bases: Vec<u64> = spaces.iter().map(|s| s.1).collect();
            sys.check_all(&bases, &[r, gens[0].1, newest.1, d]);
        }
    });
    assert!(with_copy > 0, "no clone got a copy mid-revoke");
    assert!(without > 0, "no clone was made from a marked source");
    for &(_, c) in gens.iter().chain(&made) {
        let cr = rec(&sys, c);
        assert!(
            cr.flags.root_destroyed && cr.root == 0,
            "{c:x?} still reads"
        );
        assert!(sys.cap(reader::slot_of(c)).is_null());
    }
    for &(_, b) in &spaces {
        assert_eq!(
            touch(&sys, b, VB + PAGE_SIZE, Access::Read),
            Outcome::OriginalDestroyed
        );
    }
    // D alone still reads.
    assert_eq!(rec(&sys, r).readers.count, 1);
    let dr = rec(&sys, d);
    assert!(!dr.flags.root_destroyed && dr.root == r.0);
    assert_eq!(sys.read_word(db, VB + PAGE_SIZE), 2);
    let mut bases: Vec<u64> = spaces.iter().map(|s| s.1).collect();
    bases.push(db);
    sys.check_all(&bases, &[r, gens[0].1, newest.1, d]);
    // Every frame and record goes back once: the first clone's end kills
    // every later one, the clones made mid-revoke among them.
    sys.delete_with(gens[0].0, &mut every());
    for &(_, c) in gens.iter().chain(&made) {
        assert!(object::flags(&sys, c).expect("a record").destroyed);
    }
    for &(sp, _) in spaces.iter().chain([(dsp, db)].iter()) {
        sys.delete(sp);
    }
    for &(cs, _) in gens[1..].iter().chain(&made).chain([(ds, d)].iter()) {
        sys.delete_with(cs, &mut every());
    }
    assert_eq!(sys.charged(J2).total(), 0, "{:?}", sys.charged(J2));
    assert_eq!(sys.charged(J1), j1_root);
    sys.check_all(&[], &[r]);
}

/// A random step of [`random_cuts_under_preemption_keep_the_invariants`]
/// under a random threshold, restarted until it ends.
fn stepped<P: Pending>(sys: &Sys, f: impl Fn(&mut Budget<P>) -> bool, mut b: Budget<P>) {
    let mut n = 0;
    while !f(&mut b) {
        kvm::hooks::after_delete(&mut sys.clone());
        n += 1;
        assert!(n < 100_000);
    }
    kvm::hooks::after_delete(&mut sys.clone());
}

#[test]
fn random_cuts_under_preemption_keep_the_invariants() {
    for seed in 0..runs(12) {
        let mut rng = Lcg(0x7ead + seed);
        let sys = Sys::new(1024, 1024);
        let pages = 2 + rng.below(3);
        let (pc, r, m, _ro) = root(&sys, pages, &[]);
        for p in 0..pages {
            if rng.below(2) == 0 {
                sys.put_page(r, p, p + 1);
            }
        }
        let mut presented = vec![m];
        let mut clones: Vec<(SlotRef, Obj)> = vec![];
        let mut spaces: Vec<(SlotRef, u64)> = vec![];
        let mut objs = vec![r];
        let mut bases = vec![];
        for _ in 0..30 {
            match rng.below(8) {
                0 => {
                    let p = presented[rng.below(presented.len() as u64) as usize];
                    if !sys.cap(p).is_null() {
                        presented.push(sys.mint(p, Rights::READ));
                    }
                }
                1 | 2 => {
                    // A read-through clone, or a snapshot of a clone.
                    let src = if rng.below(2) == 0 || clones.is_empty() {
                        presented[rng.below(presented.len() as u64) as usize]
                    } else {
                        clones[rng.below(clones.len() as u64) as usize].0
                    };
                    if sys.cap(src).is_null() {
                        continue;
                    }
                    if let Ok((cs, c)) = sys.clone_of(src, J2, 0, pages) {
                        let s = mapped(&sys, cs, pages, J2, VB);
                        clones.push((cs, c));
                        objs.push(c);
                        bases.push(s.1);
                        spaces.push(s);
                    }
                }
                3 | 4 if !bases.is_empty() => {
                    let b = bases[rng.below(bases.len() as u64) as usize];
                    let access = if rng.below(2) == 0 {
                        Access::Read
                    } else {
                        Access::Write
                    };
                    let _ = touch(&sys, b, VB + rng.below(pages) * PAGE_SIZE, access);
                }
                5 => {
                    let p = presented[rng.below(presented.len() as u64) as usize];
                    let th = 1 + rng.below(5) as u32;
                    revoke_stepped(&sys, p, th, || sys.check_all(&bases, &objs));
                }
                6 if !clones.is_empty() => {
                    let (cs, _) = clones[rng.below(clones.len() as u64) as usize];
                    sys.revoke(cs);
                    let th = 1 + rng.below(5) as u32;
                    stepped(
                        &sys,
                        |b| {
                            let r = kcap::delete::delete(&mut sys.clone(), &mut sys.clone(), cs, b);
                            sys.check_all(&bases, &objs);
                            r.is_ok()
                        },
                        Budget::with_threshold(Always, th),
                    );
                }
                7 => {
                    let pcap = sys.cap(pc);
                    stepped(
                        &sys,
                        |b| pager::evict(&mut sys.clone(), &pcap, 0, pages, b).is_ok(),
                        Budget::with_threshold(Always, 1 + rng.below(4) as u32),
                    );
                }
                _ => {}
            }
            sys.check_all(&bases, &objs);
        }
        // Everything goes, and every frame and record goes back once.
        for &(sp, _) in &spaces {
            sys.delete_with(sp, &mut every());
        }
        for &(cs, _) in &clones {
            sys.revoke(cs);
            sys.delete_with(cs, &mut every());
        }
        sys.revoke(pc);
        sys.delete_with(pc, &mut every());
        sys.check_all(&[], &objs);
        assert!(object::flags(&sys, r).expect("R").destroyed, "seed {seed}");
        assert_eq!(
            sys.charged(J1).total(),
            0,
            "seed {seed}: {:?}",
            sys.charged(J1)
        );
        assert_eq!(
            sys.charged(J2).total(),
            0,
            "seed {seed}: {:?}",
            sys.charged(J2)
        );
    }
}
