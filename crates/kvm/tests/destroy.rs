// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Destroying memory objects (ADR 0057, rules 4 and 8; kernel
//! specification, "Copy-on-write clones", "Ending a job", K29, K42, K46):
//! an anonymous original's snapshot clones killed, depth first, their IPC
//! buffers unregistered before any page is freed, their mappings and the
//! capabilities listing yielded deleted; a pager-backed original's
//! read-through clones, cut before it, keeping the pages they wrote,
//! faulting on the rest with `original_destroyed`, and never mapping a
//! frame its drain frees (K78);
//! and every charge returned to its job.

mod common;

use common::*;
use kcap::SlotRef;
use kcap::cap::Cap;
use kcap::preempt::{Always, Budget};
use kcap::rights::Rights;
use kvm::fault::{Access, Fault, Outcome};
use kvm::index::{self, Entry};
use kvm::{Obj, PAGE_SIZE, Status, mapping, object};

const VA: u64 = 0x40_0000;
const VB: u64 = 0x80_0000;

fn entry(sys: &Sys, o: Obj, page: u64) -> Entry {
    index::lookup(sys, &object::index_root(sys, o), page)
}

/// An anonymous original of `pages` pages of J1, mapped and written (page
/// i holds i + 1), its capability, record and space.
fn original(sys: &Sys, pages: u64) -> (SlotRef, Obj, SlotRef, u64) {
    let (sp, b) = sys.space(J1);
    let (mo, o) = sys.anonymous(pages, J1);
    map(sys, mo, sp, VA, 0, pages, RW).expect("map");
    for i in 0..pages {
        sys.write_word(b, VA + i * PAGE_SIZE, i + 1);
    }
    (mo, o, sp, b)
}

/// Maps the object in `mo` at [`VB`] of a new space of J2, read-write.
fn mapped(sys: &Sys, mo: SlotRef, pages: u64) -> (SlotRef, u64, kvm::Map) {
    let (sp, b) = sys.space(J2);
    let m = map(sys, mo, sp, VB, 0, pages, RW).expect("map");
    (sp, b, m)
}

/// Destroys the original whose capability is `mo`: its mappings go, then
/// its last capability, under `budget`.
fn destroy_with<P: kcap::preempt::Pending>(sys: &Sys, mo: SlotRef, budget: &mut Budget<P>) {
    sys.revoke_with(mo, budget);
    sys.delete_with(mo, budget);
}

#[test]
fn destroying_an_anonymous_original_kills_its_snapshot_clones() {
    let sys = Sys::new(64, 64);
    let (mo, a, _sp, ab) = original(&sys, 2);
    let (cs, c) = sys.clone_of(mo, J2, 0, 2).expect("clone");
    let (_csp, cb, _m) = mapped(&sys, cs, 2);
    sys.write_word(cb, VB, 50);
    assert_eq!(sys.read_word(cb, VB + PAGE_SIZE), 2);
    destroy_with(&sys, mo, &mut Budget::new(kcap::preempt::Never));
    let f = object::flags(&sys, c).expect("c");
    assert!(f.destroyed && f.killed);
    // Its mapping is gone, and its pages are back with their jobs.
    assert!(kvm::space::first(&sys, cb).is_none());
    assert!(leaf(&sys, cb, VB).is_none());
    assert_eq!(sys.charged(J1).frames, 0);
    assert_eq!(sys.charged(J2).frames, 0);
    // A fault there is an unmapped fault.
    assert_eq!(touch(&sys, cb, VB, Access::Read), Outcome::Unmapped);
    // Its capability is left, to an object destroyed.
    assert!(matches!(sys.cap(cs), Cap::MemoryObject { .. }));
    sys.check_all(&[ab, cb], &[c]);
    sys.delete(cs);
    sys.check_all(&[ab, cb], &[]);
    let _ = a;
}

#[test]
fn killed_clones_mappings_are_deleted_and_their_listed_caps_revoked() {
    let sys = Sys::new(64, 64);
    let (mo, _a, _sp, _ab) = original(&sys, 1);
    let (cs, c) = sys.clone_of(mo, J2, 0, 1).expect("clone");
    let (_csp, cb, m) = mapped(&sys, cs, 1);
    let listed = sys.slot();
    mapping::yield_cap(&mut sys.clone(), m, listed).expect("listed");
    // A mapping made from the listed capability, too.
    let (sp2, b2) = sys.space(J2);
    map(&sys, listed, sp2, VB, 0, 1, RW).expect("map from the listed");
    assert_eq!(sys.read_word(b2, VB), 1);
    destroy_with(&sys, mo, &mut Budget::new(kcap::preempt::Never));
    assert!(sys.cap(listed).is_null(), "the listed capability went");
    assert!(kvm::space::first(&sys, cb).is_none());
    assert!(kvm::space::first(&sys, b2).is_none());
    sys.check_all(&[cb, b2], &[c]);
}

#[test]
fn map_over_a_killed_clones_range_succeeds() {
    let sys = Sys::new(64, 64);
    let (mo, _a, _sp, _ab) = original(&sys, 1);
    let (cs, _c) = sys.clone_of(mo, J2, 0, 1).expect("clone");
    let (csp, cb, _m) = mapped(&sys, cs, 1);
    destroy_with(&sys, mo, &mut Budget::new(kcap::preempt::Never));
    let (other, _o) = sys.anonymous(1, J2);
    map(&sys, other, csp, VB, 0, 1, RW).expect("the range is free");
    assert_eq!(sys.read_word(cb, VB), 0);
}

#[test]
fn killed_clone_unregisters_ipc_buffers_before_freeing() {
    let sys = Sys::new(64, 64);
    let (mo, _a, _sp, _ab) = original(&sys, 1);
    let (cs, c) = sys.clone_of(mo, J2, 0, 1).expect("clone");
    let (_csp, cb, _m) = mapped(&sys, cs, 1);
    let t = sys.thread(J2);
    register_buffer(&sys, cb, t, VB, cs).expect("register");
    destroy_with(&sys, mo, &mut Budget::new(kcap::preempt::Never));
    assert_eq!(sys.log(|l| l.unregistered.clone()), vec![t]);
    let r = object::read(&sys, c).expect("c");
    assert_eq!((r.buffers.count, r.pinned, r.resident), (0, 0, 0));
    assert_eq!(sys.charged(J2).frames, 0, "the buffer's frame went back");
    // The thread's copy is left; deleting it later undoes nothing twice.
    assert!(!sys.cap(slot7(t)).is_null());
    sys.delete(slot7(t));
    sys.delete(cs);
    sys.check_all(&[cb], &[]);
}

#[test]
fn every_operation_on_a_destroyed_object_fails_object_destroyed() {
    let sys = Sys::new(64, 64);
    let (mo, _a, _sp, _ab) = original(&sys, 1);
    let (cs, _c) = sys.clone_of(mo, J2, 0, 1).expect("clone");
    destroy_with(&sys, mo, &mut Budget::new(kcap::preempt::Never));
    let (sp, b) = sys.space(J2);
    assert_eq!(
        map(&sys, cs, sp, VB, 0, 1, R).err(),
        Some(Status::ObjectDestroyed)
    );
    assert_eq!(
        sys.clone_of(cs, J2, 0, 1).err(),
        Some(Status::ObjectDestroyed)
    );
    assert_eq!(sys.decommit(cs, 0, 1).err(), Some(Status::ObjectDestroyed));
    let _ = b;
}

#[test]
fn clones_of_clones_are_killed_depth_first() {
    let sys = Sys::new(256, 256);
    let (mo, a, _sp, ab) = original(&sys, 2);
    let (s1, c1) = sys.clone_of(mo, J2, 0, 2).expect("clone");
    let (s2, c2) = sys.clone_of(s1, J2, 0, 2).expect("clone");
    let (s3, c3) = sys.clone_of(s1, J2, 1, 1).expect("clone");
    let (s4, c4) = sys.clone_of(s2, J2, 0, 1).expect("clone");
    let spaces: Vec<u64> = [s1, s2, s3, s4]
        .into_iter()
        .map(|s| {
            let pages = object::read(&sys, Obj(sys.cap(s).object().expect("o").0))
                .expect("o")
                .size;
            let (_sp, b, _m) = mapped(&sys, s, pages);
            sys.write_word(b, VB, 9);
            b
        })
        .collect();
    destroy_with(&sys, mo, &mut every());
    for c in [c1, c2, c3, c4] {
        let f = object::flags(&sys, c).expect("c");
        assert!(f.destroyed && f.killed, "{c:?}");
        assert_eq!(object::read(&sys, c).expect("c").clones.count, 0);
    }
    assert_eq!(sys.charged(J2).frames, 0);
    assert_eq!(sys.charged(J1).frames, 0);
    let mut all = spaces.clone();
    all.push(ab);
    sys.check_all(&all, &[c1, c2, c3, c4]);
    for s in [s4, s3, s2, s1] {
        sys.delete(s);
    }
    let _ = a;
}

#[test]
fn killed_clone_deleted_mid_kill_helps_its_killer() {
    let sys = Sys::new(256, 256);
    let (mo, _a, _sp, ab) = original(&sys, 4);
    let (cs, c) = sys.clone_of(mo, J2, 0, 4).expect("clone");
    let (csp, cb, _m) = mapped(&sys, cs, 4);
    for i in 0..4 {
        sys.write_word(cb, VB + i * PAGE_SIZE, 70 + i);
    }
    // The original's deletion, stopped a few units into its drain.
    sys.revoke(mo);
    let mut b = Budget::with_threshold(Always, 3);
    let r = kcap::delete::delete(&mut sys.clone(), &mut sys.clone(), mo, &mut b);
    assert!(r.is_err(), "preempted");
    // Meanwhile the clone's every capability goes: its space, then it.
    sys.delete(csp);
    sys.delete_with(cs, &mut every());
    // The original's deletion, made again, ends.
    sys.delete(mo);
    assert!(sys.cap(cs).is_null());
    assert_eq!(sys.charged(J2).total(), 0);
    assert_eq!(sys.charged(J1).frames, 0);
    sys.check_all(&[ab], &[]);
    let _ = (c, cb);
}

/// A pager-backed original of J1 with `pages` resident pages (page i
/// holds i + 1), its pager capability, a memory-object capability, and
/// its record.
fn backed(sys: &Sys, pages: u64) -> (SlotRef, SlotRef, Obj, SlotRef) {
    let (pc, r, ep) = sys.pager(pages, J1, 500, false, 7);
    for i in 0..pages {
        sys.put_page(r, i, i + 1);
    }
    let mo = sys.slot();
    kcap::ops::derive_memory_object(&mut sys.clone(), pc, mo, Rights::ALL).expect("derive");
    (pc, mo, r, ep)
}

/// Destroys a pager-backed original: every capability derived from its
/// pager capability, then that, under `budget`.
fn destroy_pager_with<P: kcap::preempt::Pending>(sys: &Sys, pc: SlotRef, budget: &mut Budget<P>) {
    sys.revoke_with(pc, budget);
    sys.delete_with(pc, budget);
}

#[test]
fn destroying_a_pager_object_leaves_clones_their_written_pages() {
    let sys = Sys::new(64, 64);
    let (pc, rmo, r, _ep) = backed(&sys, 2);
    let (cs, c) = sys.clone_of(rmo, J2, 0, 2).expect("clone");
    let (_csp, cb, _m) = mapped(&sys, cs, 2);
    sys.write_word(cb, VB, 40);
    assert_eq!(sys.read_word(cb, VB + PAGE_SIZE), 2);
    destroy_pager_with(&sys, pc, &mut Budget::new(kcap::preempt::Never));
    let f = object::flags(&sys, c).expect("c");
    assert!(f.root_destroyed && !f.destroyed);
    assert_eq!(object::read(&sys, c).expect("c").root, 0);
    // Its written page stays; the one it read through goes.
    assert_eq!(sys.read_word(cb, VB), 40);
    assert!(leaf(&sys, cb, VB + PAGE_SIZE).is_none());
    let t = sys.thread(J2);
    assert_eq!(
        sys.fault(t, cb, 0x1000, VB + PAGE_SIZE, Access::Read),
        Fault::PageUnavailable
    );
    let d = kvm::pager::details(&sys, t);
    assert_eq!(
        d.key,
        kvm::pager::kernel_key(&FAULT_ID, kvm::pager::ORIGINAL_DESTROYED_CODE)
    );
    assert_eq!(sys.charged(J1).frames, 0, "the original's frames went back");
    sys.check_all(&[cb], &[c]);
    let _ = r;
}

#[test]
fn clone_faults_between_root_drain_units_map_no_freed_frame() {
    let sys = Sys::new(64, 64);
    let (pc, rmo, _r, _ep) = backed(&sys, 3);
    let (cs, c) = sys.clone_of(rmo, J2, 0, 3).expect("clone");
    let (_csp, cb, _m) = mapped(&sys, cs, 3);
    for i in 0..3 {
        assert_eq!(sys.read_word(cb, VB + i * PAGE_SIZE), i + 1);
    }
    let t = sys.thread(J2);
    // The revoke reaches the clone's copy of R's capability first, and
    // cuts its read-through in units (K78): its faults between them map
    // nothing of R's once it is marked.
    let mut cut = 0;
    loop {
        let r = kcap::delete::revoke(&mut sys.clone(), &mut sys.clone(), pc, &mut every());
        kvm::hooks::after_delete(&mut sys.clone());
        let marked = object::flags(&sys, c).expect("c").root_destroyed;
        for i in 0..3 {
            let va = VB + i * PAGE_SIZE;
            let before = leaf(&sys, cb, va).map(|l| l.pa);
            let f = sys.fault(t, cb, 0x1000 + i, va, Access::Read);
            if marked {
                assert!(
                    matches!(f, Fault::Retry | Fault::PageUnavailable),
                    "page {i}: {f:?}"
                );
                let after = leaf(&sys, cb, va).map(|l| l.pa);
                assert!(
                    after.is_none() || after == before,
                    "page {i} mapped after the mark"
                );
            }
        }
        sys.check_all(&[cb], &[c]);
        cut += 1;
        if r.is_ok() {
            break;
        }
        assert!(cut < 200);
    }
    assert!(cut > 3);
    assert_eq!(object::read(&sys, c).expect("c").root, 0);
    let mut steps = 0;
    loop {
        let r = kcap::delete::delete(&mut sys.clone(), &mut sys.clone(), pc, &mut every());
        kvm::hooks::after_delete(&mut sys.clone());
        // A clone's thread faults on each page between the drain's units.
        for i in 0..3 {
            let f = sys.fault(t, cb, 0x1000 + i, VB + i * PAGE_SIZE, Access::Read);
            assert!(
                matches!(f, Fault::Retry | Fault::PageUnavailable),
                "page {i}: {f:?}"
            );
        }
        sys.check_all(&[cb], &[c]);
        steps += 1;
        if r.is_ok() {
            break;
        }
        assert!(steps < 200);
    }
    assert!(steps > 3);
}

#[test]
fn clone_of_a_destroyed_original_faults_original_destroyed() {
    let sys = Sys::new(64, 64);
    let (pc, rmo, _r, _ep) = backed(&sys, 1);
    let (c1s, _c1) = sys.clone_of(rmo, J2, 0, 1).expect("clone");
    destroy_pager_with(&sys, pc, &mut Budget::new(kcap::preempt::Never));
    // A clone of the clone inherits the destroyed root.
    let (c2s, c2) = sys.clone_of(c1s, J2, 0, 1).expect("clone");
    assert!(object::flags(&sys, c2).expect("c2").root_destroyed);
    let (_sp, b, _m) = mapped(&sys, c2s, 1);
    assert_eq!(touch(&sys, b, VB, Access::Read), Outcome::OriginalDestroyed);
    // No pager-backed root: Map needs a timeout.
    let (sp2, _) = sys.space(J2);
    assert_eq!(
        map_t(&sys, c2s, sp2, VB, 0, 1, R, u64::MAX).err(),
        Some(Status::InvalidArgument)
    );
}

#[test]
fn evict_unmaps_read_through_clones() {
    let sys = Sys::new(64, 64);
    let (pc, rmo, r, _ep) = backed(&sys, 2);
    let (cs, c) = sys.clone_of(rmo, J2, 0, 2).expect("clone");
    let (_csp, cb, _m) = mapped(&sys, cs, 2);
    assert_eq!(sys.read_word(cb, VB + PAGE_SIZE), 2);
    sys.write_word(cb, VB, 30);
    let pcap = sys.cap(pc);
    let mut b = Budget::new(kcap::preempt::Never);
    kvm::pager::evict(&mut sys.clone(), &pcap, 0, 2, &mut b)
        .expect("not preempted")
        .expect("evicted");
    assert!(
        leaf(&sys, cb, VB + PAGE_SIZE).is_none(),
        "read through: gone"
    );
    assert!(leaf(&sys, cb, VB).is_some(), "its own page stays");
    assert!(entry(&sys, r, 1).is_absent());
    assert_eq!(sys.read_word(cb, VB), 30);
    sys.check_all(&[cb], &[r, c]);
}

#[test]
fn readers_access_shows_in_the_roots_query() {
    let sys = Sys::new(64, 64);
    let (pc, rmo, r, _ep) = backed(&sys, 1);
    let (cs, c) = sys.clone_of(rmo, J2, 0, 1).expect("clone");
    let (_csp, cb, _m) = mapped(&sys, cs, 1);
    let pcap = sys.cap(pc);
    let mut b = Budget::new(kcap::preempt::Never);
    let q = kvm::pager::query(&mut sys.clone(), &pcap, 0, 1, true, &mut b)
        .expect("not preempted")
        .expect("query");
    assert_eq!(q.accessed, 0);
    assert_eq!(sys.read_word(cb, VB), 1);
    let q = kvm::pager::query(&mut sys.clone(), &pcap, 0, 1, true, &mut b)
        .expect("not preempted")
        .expect("query");
    assert_eq!(q.accessed, 1, "the clone's read shows in the root");
    // Clearing reaches the reader's entry too.
    assert!(!leaf(&sys, cb, VB).expect("mapped").access_flag);
    sys.check_all(&[cb], &[r, c]);
}

#[test]
fn destruction_returns_every_charge() {
    let sys = Sys::new(256, 256);
    let (mo, a, sp, ab) = original(&sys, 4);
    let (pc, rmo, r, ep) = backed(&sys, 2);
    let (c1, _) = sys.clone_of(mo, J2, 0, 4).expect("clone");
    let (c2, _) = sys.clone_of(rmo, J2, 0, 2).expect("clone");
    let (c3, _) = sys.clone_of(c2, J2, 0, 2).expect("clone");
    let (s1, b1, _) = mapped(&sys, c1, 4);
    let (s2, b2, _) = mapped(&sys, c3, 2);
    sys.write_word(b1, VB, 1);
    sys.write_word(b2, VB + PAGE_SIZE, 1);
    assert_eq!(sys.read_word(b2, VB), 1);
    for s in [s1, s2, sp] {
        sys.delete(s);
    }
    destroy_with(&sys, mo, &mut every());
    destroy_pager_with(&sys, pc, &mut every());
    for s in [c3, c2, c1, ep] {
        sys.revoke(s);
        sys.delete(s);
    }
    assert_eq!(sys.charged(J1).total(), 0, "J1: {:?}", sys.charged(J1));
    assert_eq!(sys.charged(J2).total(), 0, "J2: {:?}", sys.charged(J2));
    sys.check_all(&[], &[]);
    let _ = (a, r, ab, b1, b2);
}

#[test]
fn random_kills_under_preemption_keep_the_invariants() {
    for seed in 0..runs(10) {
        let mut rng = Lcg(0xde57 + seed);
        let sys = Sys::new(1024, 1024);
        let pages = 1 + rng.below(4);
        let (mo, a, sp, ab) = original(&sys, pages);
        // A random tree of snapshot clones, each mapped and written.
        let mut caps = vec![(mo, a)];
        let mut spaces = vec![ab];
        for _ in 0..1 + rng.below(6) {
            let (ps, _) = caps[rng.below(caps.len() as u64) as usize];
            let (cs, c) = sys.clone_of(ps, J2, 0, pages).expect("clone");
            let (_s, b, _m) = mapped(&sys, cs, pages);
            sys.write_word(b, VB + rng.below(pages) * PAGE_SIZE, seed);
            if rng.below(2) == 0 {
                let t = sys.thread(J2);
                register_buffer(&sys, b, t, VB, cs).expect("register");
            }
            caps.push((cs, c));
            spaces.push(b);
        }
        let objs: Vec<Obj> = caps.iter().map(|&(_, o)| o).collect();
        sys.delete(sp);
        sys.revoke(mo);
        let th = 1 + rng.below(4) as u32;
        let mut n = 0;
        loop {
            let r = kcap::delete::delete(
                &mut sys.clone(),
                &mut sys.clone(),
                mo,
                &mut Budget::with_threshold(Always, th),
            );
            kvm::hooks::after_delete(&mut sys.clone());
            sys.check_all(&spaces, &objs);
            // Now and then, a clone's capability goes meanwhile.
            if rng.below(4) == 0 {
                let (cs, _) = caps[1 + rng.below(caps.len() as u64 - 1) as usize];
                sys.revoke(cs);
                sys.delete_with(cs, &mut every());
                sys.check_all(&spaces, &objs);
            }
            n += 1;
            if r.is_ok() {
                break;
            }
            assert!(n < 10_000, "seed {seed}: the kill never ended");
        }
        for &(cs, _) in &caps[1..] {
            sys.revoke(cs);
            sys.delete(cs);
        }
        assert_eq!(sys.charged(J1).frames, 0, "seed {seed}");
        assert_eq!(sys.charged(J2).frames, 0, "seed {seed}");
    }
}

/// Steps the deletion of the capability in `cs`, one unit a call, until
/// the clone `x`'s teardown reaches `ph`.
fn step_until(sys: &Sys, cs: SlotRef, x: Obj, ph: kvm::destroy::Phase) {
    for _ in 0..10_000 {
        if kvm::destroy::phase(&object::op(sys, x)) == Some(ph) {
            return;
        }
        let r = kcap::delete::delete(
            &mut sys.clone(),
            &mut sys.clone(),
            cs,
            &mut Budget::with_threshold(Always, 1),
        );
        kvm::hooks::after_delete(&mut sys.clone());
        assert!(r.is_err(), "the deletion ended before {ph:?}");
    }
    panic!("never reached {ph:?}");
}

/// Deletes `mo` one unit a call, checking every object after each, until
/// the deletion ends: the calls.
fn delete_checked(sys: &Sys, mo: SlotRef, spaces: &[u64], objs: &[Obj]) -> u32 {
    let mut n = 0;
    loop {
        n += 1;
        assert!(n < 20_000, "the deletion never ended");
        let r = kcap::delete::delete(
            &mut sys.clone(),
            &mut sys.clone(),
            mo,
            &mut Budget::with_threshold(Always, 1),
        );
        kvm::hooks::after_delete(&mut sys.clone());
        sys.check_all(spaces, objs);
        if r.is_ok() {
            return n;
        }
    }
}

#[test]
fn a_clone_whose_own_teardown_is_part_way_leaves_its_originals_walk() {
    // Two snapshot clones, each destroyed on its own, their deletions
    // stopped at Unlink: the original's walk takes each off its list
    // without helping it, so its deletion ends, and each clone's own
    // deletion then finishes it.
    let sys = Sys::new(256, 256);
    let charged = (sys.charged(J1).total(), sys.charged(J2).total());
    let (mo, a, sp, _ab) = original(&sys, 2);
    let (cs, x) = sys.clone_of(mo, J2, 0, 2).expect("clone");
    let (cs2, x2) = sys.clone_of(mo, J2, 0, 2).expect("clone");
    sys.check_all(&[], &[a, x, x2]);
    step_until(&sys, cs, x, kvm::destroy::Phase::Unlink);
    step_until(&sys, cs2, x2, kvm::destroy::Phase::Unlink);
    sys.delete(sp);
    sys.revoke(mo);
    delete_checked(&sys, mo, &[], &[a, x, x2]);
    for c in [x, x2] {
        assert_eq!(
            kvm::destroy::phase(&object::op(&sys, c)),
            Some(kvm::destroy::Phase::Unlink),
            "the walk took a unit of a clone's own teardown"
        );
        let r = object::read(&sys, c).expect("c");
        assert!(!r.flags.snapshot && r.source == 0, "still on the list");
    }
    sys.delete(cs);
    sys.delete(cs2);
    assert_eq!((sys.charged(J1).total(), sys.charged(J2).total()), charged);
    sys.check_all(&[], &[]);
}

#[test]
fn a_clone_preempted_mid_teardown_then_its_original_destroyed() {
    // The clone's own deletion stopped a few units in, then the original
    // destroyed under preemption at every unit.
    let sys = Sys::new(256, 256);
    let charged = (sys.charged(J1).total(), sys.charged(J2).total());
    let (mo, a, sp, _ab) = original(&sys, 3);
    let (cs, x) = sys.clone_of(mo, J2, 0, 3).expect("clone");
    step_until(&sys, cs, x, kvm::destroy::Phase::Pages);
    sys.delete(sp);
    sys.revoke(mo);
    delete_checked(&sys, mo, &[], &[a, x]);
    assert_eq!(
        kvm::destroy::phase(&object::op(&sys, x)),
        Some(kvm::destroy::Phase::Pages)
    );
    sys.check_all(&[], &[x]);
    sys.delete(cs);
    assert_eq!((sys.charged(J1).total(), sys.charged(J2).total()), charged);
    sys.check_all(&[], &[]);
}

/// One unit of a deletion of the capability in `cs`.
fn one_unit(sys: &Sys, cs: SlotRef) -> bool {
    let r = kcap::delete::delete(
        &mut sys.clone(),
        &mut sys.clone(),
        cs,
        &mut Budget::with_threshold(Always, 1),
    );
    kvm::hooks::after_delete(&mut sys.clone());
    r.is_ok()
}

/// A chain of `n` snapshot clones of one page, A <- C1 <- ... <- Cn, each
/// tearing itself down: Cn's deletion stopped at Pages, every other's at
/// Clones, its walk at the clone below. Then A's deletion, one unit a
/// call, on a thread whose stack only a bounded unit fits.
fn chain_run(n: usize) {
    let sys = Sys::new(64, 8192);
    let charged = (sys.charged(J1).total(), sys.charged(J2).total());
    let (mo, a) = sys.anonymous(1, J1);
    let mut chain = vec![(mo, a)];
    for _ in 0..n {
        let (src, _) = *chain.last().expect("chain");
        chain.push(sys.clone_of(src, J2, 0, 1).expect("clone"));
    }
    let (ls, lo) = chain[n];
    step_until(&sys, ls, lo, kvm::destroy::Phase::Pages);
    for &(cs, c) in chain[1..n].iter().rev() {
        step_until(&sys, cs, c, kvm::destroy::Phase::Clones);
    }
    let phases: Vec<_> = chain[1..]
        .iter()
        .map(|&(_, c)| kvm::destroy::phase(&object::op(&sys, c)))
        .collect();
    let mut calls = 0;
    while !one_unit(&sys, mo) {
        calls += 1;
        assert!(calls < 100, "A's deletion never ended");
    }
    // A's units took none of its clones' own: C1 only left A's list.
    for (i, &(_, c)) in chain[1..].iter().enumerate() {
        assert_eq!(
            kvm::destroy::phase(&object::op(&sys, c)),
            phases[i],
            "C{}",
            i + 1
        );
        let r = object::read(&sys, c).expect("c");
        assert_eq!(r.source == 0, i == 0, "C{}'s source", i + 1);
    }
    for &(cs, _) in &chain[1..] {
        sys.delete(cs);
    }
    assert_eq!((sys.charged(J1).total(), sys.charged(J2).total()), charged);
    sys.check_all(&[], &[]);
}

#[test]
fn a_chain_of_clones_tearing_themselves_down_nests_nothing() {
    // Unbounded help would nest one drain step per level of the chain, and
    // overflow this stack (kernel specification, "Zombies that drain
    // first"). 256 KiB fits a bounded unit in a debug build with room.
    std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(|| chain_run(300))
        .expect("spawn")
        .join()
        .expect("the chain's units stayed bounded");
}

#[test]
fn a_clone_that_failed_no_memory_is_killed_by_its_originals_walk() {
    // A Clone that failed "no memory" leaves a destroyed clone its caller
    // still holds, its teardown not begun: destroying the original kills
    // it, and every charge comes back once the caller deletes it.
    let sys = Sys::new(64, 64);
    let charged = (sys.charged(J1).total(), sys.charged(J2).total());
    let (mo, a, sp, ab) = original(&sys, 1);
    let free = sys.free(J1);
    let kept = sys.host(|h| {
        let st = h.jobs.get_mut(&J1).expect("J1");
        let keep = st.free.split_off(0);
        st.size -= keep.len() as u64;
        keep
    });
    assert_eq!(sys.free(J1), 0, "{free} pages taken away");
    let (st, made, _) = sys.clone_with(mo, J2, 0, 1, &mut Budget::new(kcap::preempt::Never));
    assert_eq!(st, Status::NoMemory);
    let (cs, c) = made.expect("the clone was retyped");
    assert!(object::flags(&sys, c).expect("c").destroyed);
    sys.host(|h| {
        let st = h.jobs.get_mut(&J1).expect("J1");
        st.size += kept.len() as u64;
        st.free = kept;
    });
    sys.check_all(&[ab], &[a, c]);
    sys.delete(sp);
    sys.revoke(mo);
    delete_checked(&sys, mo, &[], &[a, c]);
    assert!(object::flags(&sys, c).expect("c").killed, "not killed");
    sys.delete(cs);
    assert_eq!((sys.charged(J1).total(), sys.charged(J2).total()), charged);
    sys.check_all(&[], &[]);
}

/// One run of [`space_destruction_nests_its_objects_teardown`]: an
/// anonymous original A of J1, its snapshot X and X's own snapshot Y, of
/// J2, all three mapped in one space of J2, whose mapping copies are their
/// last capabilities; A's mapping first or last in the space; X mapped in a
/// second space too if `elsewhere`; the space's deletion run whole (mode
/// 0), preempted after every unit (1), or at random thresholds (seed 2 on).
fn nested_run(a_first: bool, mode: u32, elsewhere: bool) {
    const LO: u64 = 0x40_0000;
    const HI: u64 = 0x80_0000;
    const YV: u64 = 0xc0_0000;
    let sys = Sys::new(256, 256);
    let start = (sys.charged(J1).total(), sys.charged(J2).total());
    let (sp, b) = sys.space(J2);
    let (mo, a) = sys.anonymous(3, J1);
    let (va_a, va_x) = if a_first { (LO, HI) } else { (HI, LO) };
    map(&sys, mo, sp, va_a, 0, 3, RW).expect("map A");
    for i in 0..3 {
        sys.write_word(b, va_a + i * PAGE_SIZE, 10 + i);
    }
    let (xs, x) = sys.clone_of(mo, J2, 0, 3).expect("X");
    map(&sys, xs, sp, va_x, 0, 3, RW).expect("map X");
    sys.write_word(b, va_x, 99);
    assert_eq!(sys.read_word(b, va_x + PAGE_SIZE), 11);
    let (ys, y) = sys.clone_of(xs, J2, 0, 3).expect("Y");
    map(&sys, ys, sp, YV, 0, 3, RW).expect("map Y");
    sys.write_word(b, YV + PAGE_SIZE, 7);
    let other = elsewhere.then(|| {
        let (sp2, b2) = sys.space(J2);
        map(&sys, xs, sp2, LO, 0, 3, RW).expect("map X elsewhere");
        sys.write_word(b2, LO + 2 * PAGE_SIZE, 5);
        (sp2, b2)
    });
    // Each mapping copy is now its object's last capability.
    for c in [mo, xs, ys] {
        sys.delete(c);
    }
    sys.check_all(&[b], &[a, x, y]);
    match mode {
        0 => {
            sys.delete_with(sp, &mut Budget::new(kcap::preempt::Never));
        }
        _ => {
            let mut rng = Lcg(u64::from(mode));
            let mut n = 0;
            loop {
                let th = if mode == 1 {
                    1
                } else {
                    1 + rng.below(5) as u32
                };
                let r = kcap::delete::delete(
                    &mut sys.clone(),
                    &mut sys.clone(),
                    sp,
                    &mut Budget::with_threshold(Always, th),
                );
                kvm::hooks::after_delete(&mut sys.clone());
                if mode == 1 {
                    sys.check_all(&[], &[]);
                }
                n += 1;
                assert!(n < 100_000, "the space's deletion doesn't end");
                if r.is_ok() {
                    break;
                }
            }
        }
    }
    // Each object was destroyed in its record's slot, inside the space's
    // drain; with A's record first, its teardown killed its clones.
    for o in [a, x, y] {
        let f = object::flags(&sys, o).expect("its record");
        assert!(f.destroyed, "{o:?} survived");
        if o != a && a_first {
            assert!(f.killed, "{o:?} wasn't killed");
        }
    }
    if let Some((sp2, b2)) = other {
        assert!(
            kvm::space::first(&sys, b2).is_none(),
            "X's other mapping survived"
        );
        sys.check_all(&[b2], &[]);
        sys.delete(sp2);
    }
    assert!(sys.cap(sp).is_null());
    assert_eq!(
        (sys.charged(J1).total(), sys.charged(J2).total()),
        start,
        "A first: {a_first}, mode {mode}: J1 {:?}, J2 {:?}",
        sys.charged(J1),
        sys.charged(J2)
    );
    sys.check_all(&[], &[]);
}

#[test]
fn space_destruction_nests_its_objects_teardown() {
    // Kernel specification, "Zombies that drain first": an address space's
    // drain deletes each mapping copy, which may be its object's last
    // capability; that object's teardown then runs in the record's slot,
    // nested in the space's drain, and an original's kills its clones,
    // whose mappings in the same space leave the tree being drained. Every
    // way of running it ends the same, with every charge back.
    for a_first in [true, false] {
        for elsewhere in [false, true] {
            for mode in 0..12 {
                nested_run(a_first, mode, elsewhere);
            }
        }
    }
}
