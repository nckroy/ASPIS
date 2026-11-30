// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Word waits (ADR 0053, rule 6; ADR 0048, rule 5; kernel specification,
//! "Word waits", K25, K30, K34): keys of memory object and offset found
//! through mapping records, never page tables; the errors a wait returns
//! at once; wakes in arrival order, partial at a preemption point; and
//! the waiters of a destroyed object woken "object destroyed".

mod common;

use common::world::{SRC, VA as WVA, World};
use common::*;
use kcap::SlotRef;
use kcap::preempt::{Budget, Never};
use kipc::Outcome;
use kvm::fault::{Access, Fault};
use kvm::wordwait::{self, WordEnd};
use kvm::{Obj, PAGE_SIZE, PhysWords, Status};

const VA: u64 = 0x40_0000;
const VB: u64 = 0x80_0000;

fn wait(sys: &Sys, t: u64, space: u64, va: u64, size: u64, v: u64) -> Result<Outcome, Status> {
    wordwait::wait(&mut sys.clone(), t, space, va, size, v)
}

fn wake(sys: &Sys, space: u64, va: u64, count: u64) -> Result<u64, Status> {
    wordwait::wake(&mut sys.clone(), space, va, count, &mut Budget::new(Never))
}

/// An anonymous object of `pages` pages of J1, mapped read-write at
/// [`VA`] of a new space, its first page written with `v` at offset 0.
fn anon(sys: &Sys, pages: u64, v: u64) -> (SlotRef, Obj, SlotRef, u64) {
    let (sp, b) = sys.space(J1);
    let (mo, o) = sys.anonymous(pages, J1);
    map(sys, mo, sp, VA, 0, pages, RW).expect("map");
    sys.write_word(b, VA, v);
    (mo, o, sp, b)
}

#[test]
fn wait_returns_value_changed_at_once() {
    let sys = Sys::new(64, 64);
    let (_mo, _o, _sp, b) = anon(&sys, 1, 7);
    let t = sys.thread(J1);
    assert_eq!(wait(&sys, t, b, VA, 8, 8), Err(Status::ValueChanged));
    assert!(!wordwait::is_waiting(&sys, t));
    assert_eq!(wait(&sys, t, b, VA, 8, 7), Ok(Outcome::Blocked));
    assert!(wordwait::is_waiting(&sys, t));
    sys.check_words();
}

#[test]
fn four_octet_words_are_either_half() {
    let sys = Sys::new(64, 64);
    let (_mo, _o, _sp, b) = anon(&sys, 1, 0x0000_0005_0000_0009);
    let (t1, t2) = (sys.thread(J1), sys.thread(J1));
    assert_eq!(wait(&sys, t1, b, VA, 4, 9), Ok(Outcome::Blocked));
    assert_eq!(wait(&sys, t2, b, VA + 4, 4, 5), Ok(Outcome::Blocked));
    assert_eq!(wait(&sys, t2, b, VA + 4, 4, 9), Err(Status::ValueChanged));
    // A 4-octet wait's value must fit in 32 bits.
    assert_eq!(
        wait(&sys, sys.thread(J1), b, VA, 4, 1 << 32),
        Err(Status::InvalidArgument)
    );
    // The two halves are two words: a wake of one leaves the other.
    assert_eq!(wake(&sys, b, VA + 4, 9), Ok(1));
    assert_eq!(sys.take_word_ends(), [(t2, WordEnd::Woken)]);
    assert!(wordwait::is_waiting(&sys, t1));
    sys.check_words();
}

#[test]
fn wait_not_resident() {
    let sys = Sys::new(64, 64);
    let (sp, b) = sys.space(J1);
    let (mo, _o) = sys.anonymous(2, J1);
    map(&sys, mo, sp, VA, 0, 2, RW).expect("map");
    // Mapped, but no page there yet: the wait reads nothing and waits for
    // nothing.
    assert_eq!(
        wait(&sys, sys.thread(J1), b, VA + PAGE_SIZE, 8, 0),
        Err(Status::NotResident)
    );
    sys.check_words();
}

#[test]
fn wait_on_a_page_resident_but_never_touched_here_waits() {
    let sys = Sys::new(64, 64);
    let (mo, _o, _sp, _b) = anon(&sys, 1, 42);
    // Another space maps the same object, and never touches it: no entry
    // there, but the page is resident in the object.
    let (sp2, b2) = sys.space(J1);
    map(&sys, mo, sp2, VB, 0, 1, R).expect("map");
    assert!(leaf(&sys, b2, VB).is_none());
    let t = sys.thread(J1);
    assert_eq!(wait(&sys, t, b2, VB, 8, 42), Ok(Outcome::Blocked));
    assert!(leaf(&sys, b2, VB).is_none(), "the wait maps nothing");
    sys.check_words();
}

#[test]
fn wake_before_any_touch_wakes() {
    let sys = Sys::new(64, 64);
    let (mo, _o, _sp, b) = anon(&sys, 1, 1);
    let t = sys.thread(J1);
    assert_eq!(wait(&sys, t, b, VA, 8, 1), Ok(Outcome::Blocked));
    // A space that maps the object but never touched it wakes the waiter:
    // a wake needs only the mapping.
    let (sp2, b2) = sys.space(J1);
    map(&sys, mo, sp2, VB, 0, 1, R).expect("map");
    assert_eq!(wake(&sys, b2, VB, 1), Ok(1));
    assert_eq!(sys.take_word_ends(), [(t, WordEnd::Woken)]);
    assert!(leaf(&sys, b2, VB).is_none());
    sys.check_words();
}

#[test]
fn word_in_a_shared_object_is_shared() {
    let sys = Sys::new(64, 64);
    let (mo, _o, _sp, b) = anon(&sys, 2, 3);
    let (sp2, b2) = sys.space(J2);
    // At another address, and another offset of the mapping: the key is
    // the object's offset.
    map(&sys, mo, sp2, VB, 0, 2, RW).expect("map");
    let t = sys.thread(J2);
    assert_eq!(wait(&sys, t, b2, VB, 8, 3), Ok(Outcome::Blocked));
    assert_eq!(wordwait::waits_on(&sys, t).map(|k| k.1), Some(0));
    // A wake of another word of the object wakes nobody.
    assert_eq!(wake(&sys, b, VA + 8, 1), Ok(0));
    assert_eq!(wake(&sys, b, VA, 1), Ok(1));
    sys.check_words();
}

#[test]
fn word_in_a_clone_is_private() {
    let sys = Sys::new(64, 64);
    let (mo, _o, _sp, b) = anon(&sys, 1, 5);
    let (cs, _c) = sys.clone_of(mo, J2, 0, 1).expect("clone");
    let (csp, cb) = sys.space(J2);
    map(&sys, cs, csp, VB, 0, 1, RW).expect("map");
    // The clone shares the page, and its word is its own.
    let t = sys.thread(J2);
    assert_eq!(wait(&sys, t, cb, VB, 8, 5), Ok(Outcome::Blocked));
    assert_eq!(
        wake(&sys, b, VA, 1),
        Ok(0),
        "the original's word is another"
    );
    assert_eq!(wake(&sys, cb, VB, 1), Ok(1));
    sys.check_words();
}

#[test]
fn key_survives_evict_supply_cow_and_decommit() {
    // Copy-on-write and decommit, on an anonymous object.
    let sys = Sys::new(64, 64);
    let (mo, o, sp, b) = anon(&sys, 1, 9);
    let t = sys.thread(J1);
    assert_eq!(wait(&sys, t, b, VA, 8, 9), Ok(Outcome::Blocked));
    let key = wordwait::waits_on(&sys, t);
    // A snapshot write-protects the original; a write then breaks
    // copy-on-write, which changes the frame, not the key.
    let (_cs, _c) = sys.clone_of(mo, J2, 0, 1).expect("clone");
    sys.write_word(b, VA + 8, 1);
    assert_eq!(wordwait::waits_on(&sys, t), key);
    sys.decommit(mo, 0, 1).expect("decommit");
    assert_eq!(wordwait::waits_on(&sys, t), key);
    assert_eq!(wake(&sys, b, VA, 1), Ok(1));
    let _ = (o, sp);
    sys.check_words();

    // Evict and Supply, on a pager-backed object.
    let w = World::new(2, 2, None);
    w.read_ahead(0, 1).expect("read-ahead");
    w.supply(0, 1).expect("supply");
    let t0 = w.t(0);
    let t = w.sys.thread(J2);
    // Page 0 holds the pattern 1 in every word.
    assert_eq!(wait(&w.sys, t, t0.space, WVA, 8, 1), Ok(Outcome::Blocked));
    let key = wordwait::waits_on(&w.sys, t);
    let mut b = Budget::new(Never);
    while kvm::range::evict(&mut w.sys.clone(), w.o, 0, 1, &mut b).is_err() {}
    assert_eq!(wordwait::waits_on(&w.sys, t), key);
    // A wait on the evicted page is not resident; the waiter still waits.
    assert_eq!(
        wait(&w.sys, w.sys.thread(J2), t0.space, WVA, 8, 1),
        Err(Status::NotResident)
    );
    // Supplied again, through another thread's space, the wake reaches it.
    w.read_ahead(0, 1).expect("read-ahead");
    w.supply(0, 1).expect("supply");
    assert_eq!(wake(&w.sys, w.t(1).space, WVA, 1), Ok(1));
    w.sys.check_words();
    let _ = SRC;
}

#[test]
fn word_wait_after_query_clear_waits() {
    let w = World::new(1, 1, None);
    w.read_ahead(0, 1).expect("read-ahead");
    w.supply(0, 1).expect("supply");
    let t0 = w.t(0);
    assert_eq!(w.touch(0, 0, Access::Read), Fault::Retry);
    // Clearing the accessed bits clears the access flag of the entry: the
    // page stays resident, and the wait, which reads through the mapping
    // record and the object, waits.
    w.query(0, 1, true);
    assert!(w.leaf(0, 0).is_none_or(|l| !l.access_flag));
    let t = w.sys.thread(J2);
    assert_eq!(wait(&w.sys, t, t0.space, WVA, 8, 1), Ok(Outcome::Blocked));
    w.sys.check_words();
}

#[test]
fn wait_on_a_read_only_mapping_waits() {
    // Every user mapping is readable, so the wait's read right is any
    // mapping's.
    let sys = Sys::new(64, 64);
    let (mo, _o, _sp, _b) = anon(&sys, 1, 4);
    let (sp2, b2) = sys.space(J1);
    map(&sys, mo, sp2, VB, 0, 1, R).expect("map");
    assert_eq!(
        wait(&sys, sys.thread(J1), b2, VB, 8, 4),
        Ok(Outcome::Blocked)
    );
    sys.check_words();
}

#[test]
fn wait_misaligned() {
    let sys = Sys::new(64, 64);
    let (_mo, _o, _sp, b) = anon(&sys, 1, 0);
    let t = sys.thread(J1);
    assert_eq!(wait(&sys, t, b, VA + 4, 8, 0), Err(Status::Misaligned));
    assert_eq!(wait(&sys, t, b, VA + 2, 4, 0), Err(Status::Misaligned));
    assert_eq!(wake(&sys, b, VA + 2, 1), Err(Status::Misaligned));
    assert_eq!(wait(&sys, t, b, VA, 2, 0), Err(Status::InvalidArgument));
    assert!(!wordwait::is_waiting(&sys, t));
}

#[test]
fn wait_on_device_is_not_ram() {
    let sys = Sys::new(64, 64);
    let (sp, b) = sys.space(J1);
    let dev = sys.device(0x900_0000, 12);
    map(&sys, dev, sp, VA, 0, 1, RW).expect("map");
    assert_eq!(wait(&sys, sys.thread(J1), b, VA, 8, 0), Err(Status::NotRam));
    assert_eq!(wake(&sys, b, VA, 1), Err(Status::NotRam));
}

#[test]
fn wait_on_the_seed_object_is_not_ram() {
    let sys = Sys::new(64, 64);
    let (sp, b) = sys.space(J1);
    let base = sys.alloc(PAGE_SIZE, PAGE_SIZE);
    let flags = kvm::object::Flags {
        outside_direct_map: true,
        ..kvm::object::Flags::of(kvm::object::Kind::Contiguous)
    };
    let (seed, _o) = sys.boot(base, 1, flags);
    map(&sys, seed, sp, VA, 0, 1, RW).expect("map");
    assert_eq!(wait(&sys, sys.thread(J1), b, VA, 8, 0), Err(Status::NotRam));
    // The framebuffer's, non-cacheable only, the same.
    let fb = kvm::object::Flags {
        non_cacheable: true,
        ..kvm::object::Flags::of(kvm::object::Kind::Contiguous)
    };
    let (fbo, _) = sys.boot(sys.alloc(PAGE_SIZE, PAGE_SIZE), 1, fb);
    map(&sys, fbo, sp, VA + PAGE_SIZE, 0, 1, RW).expect("map");
    assert_eq!(
        wait(&sys, sys.thread(J1), b, VA + PAGE_SIZE, 8, 0),
        Err(Status::NotRam)
    );
    assert_eq!(wake(&sys, b, VA + PAGE_SIZE, 1), Err(Status::NotRam));
}

#[test]
fn wait_on_a_boot_object_reads_it() {
    let sys = Sys::new(64, 64);
    let (sp, b) = sys.space(J1);
    let base = sys.alloc(PAGE_SIZE, PAGE_SIZE);
    PhysWords::write(&mut sys.clone(), base + 16, 77);
    let flags = kvm::object::Flags {
        immutable: true,
        ..kvm::object::Flags::of(kvm::object::Kind::Contiguous)
    };
    let (img, _o) = sys.boot(base, 1, flags);
    map(&sys, img, sp, VA, 0, 1, R).expect("map");
    assert_eq!(
        wait(&sys, sys.thread(J1), b, VA + 16, 8, 77),
        Ok(Outcome::Blocked)
    );
    sys.check_words();
}

#[test]
fn wait_on_no_mapping_is_not_mapped() {
    let sys = Sys::new(64, 64);
    let (_mo, _o, _sp, b) = anon(&sys, 1, 0);
    let t = sys.thread(J1);
    assert_eq!(wait(&sys, t, b, VB, 8, 0), Err(Status::NotMapped));
    assert_eq!(wake(&sys, b, VB, 1), Err(Status::NotMapped));
    // Past the mapping's end, too.
    assert_eq!(
        wait(&sys, t, b, VA + PAGE_SIZE, 8, 0),
        Err(Status::NotMapped)
    );
}

#[test]
fn wake_wakes_up_to_count_in_arrival_order() {
    let sys = Sys::new(64, 64);
    let (_mo, _o, _sp, b) = anon(&sys, 1, 0);
    let ts: Vec<u64> = (0..5).map(|_| sys.thread(J1)).collect();
    for &t in &ts {
        assert_eq!(wait(&sys, t, b, VA, 8, 0), Ok(Outcome::Blocked));
    }
    assert_eq!(wake(&sys, b, VA, 2), Ok(2));
    assert_eq!(
        sys.take_word_ends(),
        [(ts[0], WordEnd::Woken), (ts[1], WordEnd::Woken)]
    );
    assert_eq!(wake(&sys, b, VA, 0), Ok(0));
    assert_eq!(wake(&sys, b, VA, u64::MAX), Ok(3));
    let woken: Vec<u64> = sys.take_word_ends().iter().map(|e| e.0).collect();
    assert_eq!(woken, ts[2..]);
    assert_eq!(wake(&sys, b, VA, 1), Ok(0));
    sys.check_words();
}

#[test]
fn preempted_wake_returns_how_many_it_woke() {
    let sys = Sys::new(64, 64);
    let (_mo, _o, _sp, b) = anon(&sys, 1, 0);
    let ts: Vec<u64> = (0..4).map(|_| sys.thread(J1)).collect();
    for &t in &ts {
        assert_eq!(wait(&sys, t, b, VA, 8, 0), Ok(Outcome::Blocked));
    }
    // A preemption point after every wake: each call wakes one, and isn't
    // made again.
    let mut total = 0;
    for _ in 0..4 {
        let n = wordwait::wake(&mut sys.clone(), b, VA, 10, &mut every()).expect("wake");
        assert_eq!(n, 1);
        total += n;
        sys.check_words();
    }
    assert_eq!(total, 4);
    let woken: Vec<u64> = sys.take_word_ends().iter().map(|e| e.0).collect();
    assert_eq!(woken, ts);
}

#[test]
fn deadline_and_cancel_end_a_word_wait() {
    let sys = Sys::new(64, 64);
    let (_mo, _o, _sp, b) = anon(&sys, 1, 0);
    let (t1, t2, t3) = (sys.thread(J1), sys.thread(J1), sys.thread(J1));
    for t in [t1, t2, t3] {
        assert_eq!(wait(&sys, t, b, VA, 8, 0), Ok(Outcome::Blocked));
    }
    // t1's deadline, then t2's cancel: donation ends each, and its
    // `cancel_other` takes the thread out of its tree.
    sys.end_word_wait_by_donation(t1);
    sys.end_word_wait_by_donation(t2);
    assert!(!wordwait::is_waiting(&sys, t1) && !wordwait::is_waiting(&sys, t2));
    sys.check_words();
    // A cancel of a thread that waits on nothing changes nothing.
    wordwait::cancel(&mut sys.clone(), t1);
    assert_eq!(wake(&sys, b, VA, 10), Ok(1));
    assert_eq!(sys.take_word_ends(), [(t3, WordEnd::Woken)]);
    sys.check_words();
}

#[test]
fn one_objects_waiters_share_a_bucket() {
    let sys = Sys::new(64, 64);
    let (_mo, o, _sp, b) = anon(&sys, 4, 0);
    let mut ts = vec![];
    for p in 0..4 {
        let t = sys.thread(J1);
        let va = VA + p * PAGE_SIZE;
        if p > 0 {
            sys.write_word(b, va, 0);
        }
        assert_eq!(wait(&sys, t, b, va, 8, 0), Ok(Outcome::Blocked));
        ts.push(t);
    }
    let root = sys.log(|l| l.words) + 8 * wordwait::bucket_of(o);
    for &t in &ts {
        assert_eq!(sys.read(t + wordwait::T_BUCKET), root);
    }
    // In key order: by offset.
    let mut out = [0; 8];
    let n = wordwait::waiters_of(&sys, root, o, &mut out);
    assert_eq!(out[..n], ts[..]);
    sys.check_words();
}

#[test]
fn destruction_wakes_word_waiters_object_destroyed() {
    let sys = Sys::new(64, 64);
    let (mo, o, sp, b) = anon(&sys, 1, 0);
    let ts: Vec<u64> = (0..3).map(|_| sys.thread(J1)).collect();
    for &t in &ts {
        assert_eq!(wait(&sys, t, b, VA, 8, 0), Ok(Outcome::Blocked));
    }
    // Unmapped, the waiters still wait: no wake can reach them now.
    unmap(&sys, sp, VA, 1).expect("unmap");
    assert_eq!(sys.take_word_ends(), []);
    // The object's last capability goes, under a preemption after every
    // unit: one waiter a unit.
    sys.delete_with(mo, &mut every());
    let ends = sys.take_word_ends();
    assert_eq!(ends.len(), 3);
    assert!(ends.iter().all(|&(_, e)| e == WordEnd::Destroyed));
    sys.check_words();
    sys.check(&[b], &[]);
    let _ = o;
}

#[test]
fn killed_clones_word_waiters_get_object_destroyed() {
    let sys = Sys::new(64, 64);
    let (mo, _o, sp, ab) = anon(&sys, 1, 2);
    let (cs, c) = sys.clone_of(mo, J2, 0, 1).expect("clone");
    let (csp, cb) = sys.space(J2);
    map(&sys, cs, csp, VB, 0, 1, RW).expect("map");
    let t = sys.thread(J2);
    assert_eq!(wait(&sys, t, cb, VB, 8, 2), Ok(Outcome::Blocked));
    // Destroying the original kills the clone, whose capability is left.
    sys.revoke(mo);
    sys.delete(mo);
    assert_eq!(sys.take_word_ends(), [(t, WordEnd::Destroyed)]);
    assert!(kvm::object::flags(&sys, c).expect("c").killed);
    // Every operation on a destroyed object fails "object destroyed"; the
    // clone's mapping is gone too.
    assert_eq!(wait(&sys, t, cb, VB, 8, 2), Err(Status::NotMapped));
    sys.check_words();
    let _ = (sp, ab);
}

#[test]
fn being_made_and_destroyed_objects_refuse_waits() {
    let sys = Sys::new(64, 64);
    let (_mo, o, _sp, b) = anon(&sys, 1, 0);
    let mut f = kvm::object::flags(&sys, o).expect("o");
    f.being_made = true;
    kvm::object::set_flags(&mut sys.clone(), o, &f);
    assert_eq!(wait(&sys, sys.thread(J1), b, VA, 8, 0), Err(Status::Busy));
    f.being_made = false;
    f.destroyed = true;
    kvm::object::set_flags(&mut sys.clone(), o, &f);
    assert_eq!(
        wait(&sys, sys.thread(J1), b, VA, 8, 0),
        Err(Status::ObjectDestroyed)
    );
    assert_eq!(wake(&sys, b, VA, 1), Err(Status::ObjectDestroyed));
    // Put back, so the model's teardown runs as usual.
    f.destroyed = false;
    kvm::object::set_flags(&mut sys.clone(), o, &f);
}

#[test]
fn random_waits_wakes_and_destruction_keep_the_table() {
    let runs = runs(20);
    for seed in 0..runs {
        let mut rng = Lcg(seed * 7919 + 1);
        let sys = Sys::new(64, 64);
        let (mo, _o, sp, b) = anon(&sys, 2, 0);
        sys.write_word(b, VA + PAGE_SIZE, 0);
        let ts: Vec<u64> = (0..8).map(|_| sys.thread(J1)).collect();
        for _ in 0..40 {
            let t = ts[rng.below(ts.len() as u64) as usize];
            let va = VA + rng.below(2) * PAGE_SIZE + 8 * rng.below(2);
            match rng.below(3) {
                0 if !wordwait::is_waiting(&sys, t) => {
                    assert_eq!(wait(&sys, t, b, va, 8, 0), Ok(Outcome::Blocked));
                }
                1 => {
                    wordwait::wake(&mut sys.clone(), b, va, rng.below(3), &mut every())
                        .expect("wake");
                }
                2 if wordwait::is_waiting(&sys, t) => sys.end_word_wait_by_donation(t),
                _ => {}
            }
            sys.check_words();
        }
        unmap(&sys, sp, VA, 2).expect("unmap");
        sys.delete_with(mo, &mut every());
        assert!(ts.iter().all(|&t| !wordwait::is_waiting(&sys, t)));
        sys.check_words();
        sys.check(&[b], &[]);
    }
}
