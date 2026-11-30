// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Decommit (ADR 0057, rule 8; kernel specification, "Decommit", K45,
//! K47): an anonymous object's pages, a clone's included, dropped and
//! unmapped, frames back to their job, shares dropped, pinned pages
//! skipped, and a clone's root never touched.

mod common;

use common::*;
use kcap::rights::Rights;
use kvm::fault::Access;
use kvm::index::{self, Entry};
use kvm::{Obj, PAGE_SIZE, Status, object, range};

const VA: u64 = 0x40_0000;
const VB: u64 = 0x80_0000;

fn entry(sys: &Sys, o: Obj, page: u64) -> Entry {
    index::lookup(sys, &object::index_root(sys, o), page)
}

#[test]
fn decommitted_anonymous_page_reads_zero() {
    let sys = Sys::new(64, 64);
    let (sp, b) = sys.space(J1);
    let (mo, o) = sys.anonymous(3, J1);
    map(&sys, mo, sp, VA, 0, 3, RW).expect("map");
    for i in 0..3 {
        sys.write_word(b, VA + i * PAGE_SIZE, 7 + i);
    }
    let frames = sys.charged(J1).frames;
    sys.decommit(mo, 1, 2).expect("decommit");
    assert_eq!(sys.charged(J1).frames, frames - 2, "frames back to the job");
    assert!(leaf(&sys, b, VA + PAGE_SIZE).is_none(), "unmapped");
    assert_eq!(sys.read_word(b, VA), 7);
    assert_eq!(sys.read_word(b, VA + PAGE_SIZE), 0);
    assert_eq!(sys.read_word(b, VA + 2 * PAGE_SIZE), 0);
    sys.check_all(&[b], &[o]);
}

#[test]
fn decommit_needs_write_on_anonymous() {
    let sys = Sys::new(64, 64);
    let (mo, _o) = sys.anonymous(2, J1);
    let ro = sys.mint(mo, Rights::READ);
    assert_eq!(sys.decommit(ro, 0, 1).err(), Some(Status::MissingRight));
    assert_eq!(sys.decommit(mo, 1, 2).err(), Some(Status::InvalidArgument));
    assert_eq!(sys.decommit(mo, 0, 0).err(), Some(Status::InvalidArgument));
    let (pc, _r, _) = sys.pager(2, J1, 100, false, 1);
    let d = sys.slot();
    kcap::ops::derive_memory_object(&mut sys.clone(), pc, d, Rights::ALL).expect("derive");
    assert_eq!(sys.decommit(d, 0, 1).err(), Some(Status::WrongKind));
    assert_eq!(sys.decommit(pc, 0, 1).err(), Some(Status::WrongKind));
}

#[test]
fn decommitted_clone_page_reads_through_again() {
    let sys = Sys::new(64, 64);
    let (pc, r, _) = sys.pager(2, J1, 500, false, 1);
    sys.put_page(r, 0, 11);
    let rmo = sys.slot();
    kcap::ops::derive_memory_object(&mut sys.clone(), pc, rmo, Rights::ALL).expect("derive");
    let (cs, c) = sys.clone_of(rmo, J2, 0, 2).expect("clone");
    let (sp, b) = sys.space(J2);
    map(&sys, cs, sp, VB, 0, 2, RW).expect("map");
    sys.write_word(b, VB, 12);
    assert_eq!(sys.read_word(b, VB), 12);
    sys.decommit(cs, 0, 1).expect("decommit");
    assert_eq!(sys.charged(J2).frames, 0);
    assert_eq!(sys.read_word(b, VB), 11, "the root's page again");
    sys.check_all(&[b], &[r, c]);
}

#[test]
fn decommitting_a_clone_leaves_the_roots_pending_request_and_frame() {
    let sys = Sys::new(64, 64);
    let (pc, r, _) = sys.pager(2, J1, 500, false, 1);
    let rmo = sys.slot();
    kcap::ops::derive_memory_object(&mut sys.clone(), pc, rmo, Rights::ALL).expect("derive");
    let (cs, c) = sys.clone_of(rmo, J2, 0, 2).expect("clone");
    let (sp, b) = sys.space(J2);
    map(&sys, cs, sp, VB, 0, 2, RW).expect("map");
    // A clone's thread faults on page 1: a request to the root's pager,
    // charged to the root's job.
    let t = sys.thread(J2);
    assert_eq!(
        sys.fault(t, b, 0x1000, VB + PAGE_SIZE, Access::Read),
        kvm::fault::Fault::Wait
    );
    assert!(matches!(entry(&sys, r, 1), Entry::Pending(_)));
    let j1 = sys.charged(J1).frames;
    sys.decommit(cs, 0, 2).expect("decommit");
    assert!(matches!(entry(&sys, r, 1), Entry::Pending(_)), "untouched");
    assert_eq!(sys.charged(J1).frames, j1);
    assert!(matches!(sys.wait_of(t), Some(PageWait::Waiting(_))));
    sys.check_all(&[b], &[r, c]);
}

#[test]
fn decommit_drops_only_this_objects_share() {
    let sys = Sys::new(64, 64);
    let (sp, b) = sys.space(J1);
    let (mo, a) = sys.anonymous(1, J1);
    map(&sys, mo, sp, VA, 0, 1, RW).expect("map");
    sys.write_word(b, VA, 5);
    let (c1s, c1) = sys.clone_of(mo, J2, 0, 1).expect("clone");
    let (_c2s, c2) = sys.clone_of(mo, J2, 0, 1).expect("clone");
    let Entry::Shared(sh) = entry(&sys, a, 0) else {
        panic!("not shared")
    };
    assert_eq!(kvm::share::read(&sys, kvm::Share(sh)).count, 3);
    sys.decommit(c1s, 0, 1).expect("decommit");
    assert_eq!(kvm::share::read(&sys, kvm::Share(sh)).count, 2);
    assert!(entry(&sys, c1, 0).is_absent());
    assert_eq!(sys.read_word(b, VA), 5);
    sys.check_all(&[b], &[a, c1, c2]);
}

#[test]
fn decommit_of_a_count_one_share_frees_frame_and_record() {
    let sys = Sys::new(64, 64);
    let (sp, b) = sys.space(J1);
    let (mo, a) = sys.anonymous(1, J1);
    map(&sys, mo, sp, VA, 0, 1, RW).expect("map");
    sys.write_word(b, VA, 5);
    let before = sys.charged(J1);
    let (cs, c) = sys.clone_of(mo, J2, 0, 1).expect("clone");
    sys.decommit(mo, 0, 1).expect("decommit");
    // The clone's entry is the record's last.
    sys.decommit(cs, 0, 1).expect("decommit");
    let after = sys.charged(J1);
    assert_eq!(after.frames, before.frames - 1, "the frame went back");
    assert!(after.slab_pages <= before.slab_pages + 1);
    sys.check_all(&[b], &[a, c]);
}

#[test]
fn decommit_skips_pinned_pages() {
    let sys = Sys::new(64, 64);
    let (sp, b) = sys.space(J1);
    let (mo, o) = sys.anonymous(2, J1);
    map(&sys, mo, sp, VA, 0, 2, RW).expect("map");
    sys.write_word(b, VA, 1);
    sys.write_word(b, VA + PAGE_SIZE, 2);
    let t = sys.thread(J1);
    register_buffer(&sys, b, t, VA, mo).expect("register");
    sys.decommit(mo, 0, 2).expect("decommit");
    assert!(matches!(entry(&sys, o, 0), Entry::Resident { pins: 1, .. }));
    assert!(entry(&sys, o, 1).is_absent());
    // The pin keeps the page, not its entry: the next access maps it again.
    assert!(leaf(&sys, b, VA).is_none());
    assert_eq!(sys.read_word(b, VA), 1, "the pinned page stays");
    sys.check_all(&[b], &[o]);
}

#[test]
fn unregistering_between_decommits_phases_frees_no_mapped_frame() {
    // The buffer's copy is deleted while the Decommit is stopped between
    // its phases: the page, unpinned, is freed, and no entry maps it.
    let sys = Sys::new(64, 64);
    let (sp, b) = sys.space(J1);
    let (mo, o) = sys.anonymous(2, J1);
    map(&sys, mo, sp, VA, 0, 2, RW).expect("map");
    sys.write_word(b, VA, 1);
    sys.write_word(b, VA + PAGE_SIZE, 2);
    let t = sys.thread(J1);
    register_buffer(&sys, b, t, VA, mo).expect("register");
    let cap = sys.cap(mo);
    loop {
        let r = kvm::clone::decommit(&mut sys.clone(), &cap, 0, 2, &mut every());
        assert!(r.is_err(), "stopped before its second phase");
        sys.check_all(&[b], &[o]);
        if range::decode(&object::op(&sys, o)) == Some((range::Kind::Decommit, range::Phase::Pages))
        {
            break;
        }
    }
    sys.delete(slot7(t));
    assert!(matches!(entry(&sys, o, 0), Entry::Resident { pins: 0, .. }));
    sys.decommit(mo, 0, 2).expect("decommit");
    assert!(entry(&sys, o, 0).is_absent(), "unpinned, so freed");
    assert!(leaf(&sys, b, VA).is_none());
    sys.check_all(&[b], &[o]);
    assert_eq!(sys.read_word(b, VA), 0, "a fresh zero page");
}

#[test]
fn decommit_of_2_36_pages_with_3_resident_takes_few_units() {
    let sys = Sys::new(256, 64);
    let (sp, b) = sys.space(J1);
    let (mo, o) = sys.anonymous(kvm::MAX_PAGES, J1);
    let va = 0;
    map(&sys, mo, sp, va, 0, kvm::MAX_PAGES - 1, RW).expect("map");
    for p in [3, 1 << 20, (1 << 35) + 7] {
        sys.write_word(b, va + p * PAGE_SIZE, p);
    }
    let (r, calls) = sys.decommit_with(mo, 0, kvm::MAX_PAGES, &mut every());
    assert_eq!(r, Ok(()));
    assert!(calls < 400, "{calls} calls");
    assert_eq!(object::read(&sys, o).expect("o").resident, 0);
    assert!(!range::busy(&sys, o));
    sys.check_all(&[b], &[o]);
}

#[test]
fn decommit_under_preemption_ends_as_without() {
    for seed in 0..runs(8) {
        let mut rng = Lcg(0xdec0 + seed);
        let pages = 1 + rng.below(16);
        let first = rng.below(pages);
        let count = 1 + rng.below(pages - first);
        let run = |th: Option<u32>| {
            let sys = Sys::new(256, 256);
            let (sp, b) = sys.space(J1);
            let (mo, o) = sys.anonymous(pages, J1);
            map(&sys, mo, sp, VA, 0, pages, RW).expect("map");
            for i in 0..pages {
                sys.write_word(b, VA + i * PAGE_SIZE, i + 1);
            }
            let (_cs, c) = sys.clone_of(mo, J2, 0, pages).expect("clone");
            let r = match th {
                Some(t) => {
                    sys.decommit_with(
                        mo,
                        first,
                        count,
                        &mut kcap::preempt::Budget::with_threshold(kcap::preempt::Always, t),
                    )
                    .0
                }
                None => sys.decommit(mo, first, count),
            };
            assert_eq!(r, Ok(()));
            sys.check_all(&[b], &[o, c]);
            (0..pages)
                .map(|i| sys.read_word(b, VA + i * PAGE_SIZE))
                .collect::<Vec<_>>()
        };
        let th = 1 + rng.below(4) as u32;
        assert_eq!(run(None), run(Some(th)), "seed {seed}");
    }
}
