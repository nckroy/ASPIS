// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! C16's capabilities (ADR 0058; kernel specification K41 and K53): jobs
//! and their job-memory capabilities, made only by the kernel's make-child
//! retype; the job an untyped capability names, which retype and copy
//! keep; a job's deletion through its zombie; a job's pieces, bindings made
//! from a giver's untyped capability, and the order a revocation deletes
//! them in; and a thread's and a job's anchors, with the listed thread and
//! child-job capabilities a job's listing inserts before them.

mod common;

use std::collections::BTreeMap;

use common::{Mode, World, budget, dev, key, ram, sl};
use kcap::SlotRef;
use kcap::cap::{
    Binding, Cap, JOB_MEMORY_ENDPOINT_SLOT, JOB_PIECE_SLOT, Piece, SlotArray, ZombieKind,
};
use kcap::delete;
use kcap::mdb;
use kcap::ops::{self, Error, MintData};
use kcap::preempt::Preempted;
use kcap::rights::Rights;
use kcap::slot::{self, MAX_DEPTH};
use kmem::untyped::{ObjectType, RetypeError};

/// A root untyped piece outside the boot RAM piece, recorded as live.
fn root_piece(w: &mut World, i: u64, base: u64, bits: u8, job: u64) -> SlotRef {
    let s = sl(i);
    let cap = Cap::Untyped {
        base,
        bits,
        device: false,
        watermark: 0,
        job,
        piece: None,
    };
    mdb::insert_root(&mut w.mem, s, cap);
    w.log.live.insert(key(&cap));
    s
}

/// Makes a job from `ut` into root slot `i`, as the make-child operation
/// does, and records it as live.
fn make_job(w: &mut World, ut: SlotRef, i: u64) -> SlotRef {
    let s = sl(i);
    let cap = ops::retype_job(&mut w.mem, ut, s, &mut budget(Mode::Never))
        .unwrap_or_else(|e| panic!("job into {i}: {e:?}"));
    w.log.live.insert(key(&cap));
    s
}

fn thread_ptr(w: &World, s: SlotRef) -> u64 {
    match w.cap(s) {
        Cap::Thread { ptr, .. } => ptr,
        c => panic!("not a thread: {c:x?}"),
    }
}

/// Every full slot's descendants, in list order.
fn runs(w: &World) -> BTreeMap<SlotRef, Vec<SlotRef>> {
    w.mem
        .full()
        .into_iter()
        .map(|s| (s, w.descendants(s)))
        .collect()
}

/// Lists the thread whose anchor is `anchor` into the empty slot `l`, and
/// checks the listed capability lies in exactly the runs the anchor lay
/// in, right before it, with none of its own, and that no other run
/// changed (`kcap::mdb`, "Siblings before").
fn list_and_check(w: &mut World, anchor: SlotRef, l: SlotRef) {
    let t = thread_ptr(w, anchor);
    assert_eq!(mdb::anchor(&w.mem, t), Some(anchor));
    let before = runs(w);
    let a = slot::read(&w.mem, anchor);
    ops::list_thread(&mut w.mem, t, l, Rights::ALL).expect("list");
    let new = slot::read(&w.mem, l);
    assert_eq!((new.depth, new.barrier), (a.depth, a.barrier));
    assert_eq!(new.prev, a.prev);
    assert_eq!(new.next, Some(anchor));
    assert_eq!(slot::read(&w.mem, anchor).barrier, None);
    assert_eq!(mdb::anchor(&w.mem, t), Some(l), "the listed copy is first");
    assert!(
        w.descendants(l).is_empty(),
        "the listed copy has no children"
    );
    for (x, mut d) in before {
        if let Some(i) = d.iter().position(|&y| y == anchor) {
            d.insert(i, l);
        }
        assert_eq!(w.descendants(x), d, "the run of {:#x}", x.0);
    }
    w.check();
}

#[test]
fn only_the_make_child_retype_makes_a_job() {
    let mut w = World::new();
    // A plain retype to a job is refused (ADR 0058, rule 1).
    assert_eq!(w.retype(ram(), ObjectType::Job, 40, 1), Err(Error::BadType));
    let j = make_job(&mut w, ram(), 40);
    let Cap::Job { ptr, rights } = w.cap(j) else {
        panic!("{:x?}", w.cap(j))
    };
    assert_eq!(rights, Rights::ALL);
    assert_eq!(ptr % 2048, 0, "a job is aligned to its 2 KiB");
    assert_eq!(mdb::first_child(&w.mem, ram()), Some(j));
    // Device memory never holds a record.
    let d = sl(41);
    assert_eq!(
        ops::retype_job(&mut w.mem, dev(), d, &mut budget(Mode::Never)),
        Err(Error::Retype(RetypeError::DeviceMemory))
    );
    assert!(w.empty(d));
    w.check();
}

#[test]
fn job_memory_is_a_child_of_a_write_job_capability() {
    let mut w = World::new();
    let j = make_job(&mut w, ram(), 40);
    let m = sl(41);
    let jm = ops::derive_job_memory(&mut w.mem, j, m).expect("job memory");
    assert!(matches!(jm, Cap::JobMemory { .. }));
    assert!(jm.same_object(&w.cap(j)));
    assert_eq!(mdb::first_child(&w.mem, j), Some(m));
    // A read-only job capability makes none, nor does anything but a job.
    let ro = sl(42);
    ops::mint(&mut w.mem, j, ro, Rights::READ, MintData::None).unwrap();
    assert_eq!(
        ops::derive_job_memory(&mut w.mem, ro, sl(43)),
        Err(Error::MissingRight)
    );
    assert_eq!(
        ops::derive_job_memory(&mut w.mem, m, sl(43)),
        Err(Error::WrongKind)
    );
    assert_eq!(
        ops::derive_job_memory(&mut w.mem, sl(44), sl(43)),
        Err(Error::Empty)
    );
    assert_eq!(
        ops::derive_job_memory(&mut w.mem, j, m),
        Err(Error::DestNotEmpty)
    );
    // A copy of the job-memory capability is one too.
    ops::copy(&mut w.mem, m, sl(45)).unwrap();
    assert_eq!(w.cap(sl(45)), jm);
    // Revoking the manager's capability revokes it, and the job lives on.
    w.revoke(j);
    assert!(w.empty(m) && w.empty(sl(45)) && w.empty(ro));
    assert!(w.log.finished.is_empty());
    w.check();
}

#[test]
fn a_jobs_last_capability_drains_then_clears_its_slots() {
    for mode in common::MODES {
        let mut w = World::new();
        let j = make_job(&mut w, ram(), 40);
        let Cap::Job { ptr, .. } = w.cap(j) else {
            panic!()
        };
        let slots = SlotArray::of_job(ptr);
        // The job's memory endpoint, in its slot 1.
        let ep = w.make(ObjectType::Endpoint, 41);
        ops::mint(&mut w.mem, ep, sl(42), Rights::ALL, MintData::Badge(5)).unwrap();
        let mep = slots.slot(JOB_MEMORY_ENDPOINT_SLOT);
        ops::bind_copy(&mut w.mem, sl(42), mep, Binding::MemoryEndpoint).unwrap();
        // An object piece in its slot 2, made from a giver the parent
        // holds, and its process's copy, which retypes.
        let giver = w.make(ObjectType::Untyped(16), 60);
        let (base, _) = w.cap(giver).object().unwrap();
        let ps = slots.slot(JOB_PIECE_SLOT);
        assert_eq!(
            ops::bind_piece(&mut w.mem, giver, ps, ptr, Piece::Reserved),
            Ok(0)
        );
        let copy = sl(70);
        ops::copy(&mut w.mem, ps, copy).unwrap();
        assert_eq!(
            w.cap(copy),
            Cap::Untyped {
                base,
                bits: 16,
                device: false,
                watermark: 1 << 16,
                job: ptr,
                piece: None,
            },
            "the copy keeps the job and drops the role"
        );
        // A piece's copy starts full, as its binding is; its reset makes
        // its objects, which are the job's.
        let mut b = budget(Mode::Never);
        ops::reset(&mut w.mem, copy, &mut b).unwrap();
        w.retype(copy, ObjectType::Untyped(12), 71, 1).unwrap();
        assert_eq!(w.cap(sl(71)).untyped_job(), Some(ptr));
        // The drain is the job's end: two items, then its ten slots.
        w.log.waiters.insert(ptr, 2);
        w.check();
        w.delete_mode(j, mode);
        assert!(w.empty(j), "{mode:?}");
        assert_eq!(w.log.drained_first.get(&ptr), Some(&2), "{mode:?}");
        assert!(w.log.zombified.iter().any(|c| matches!(c, Cap::Job { .. })));
        assert!(w.log.finished.iter().any(|c| matches!(
            c,
            Cap::Zombie {
                kind: ZombieKind::Job,
                ..
            }
        )));
        assert!(w.log.unbound.iter().any(|&(s, _)| s == mep), "{mode:?}");
        // The piece's binding unbinds too: every role is a binding.
        assert!(w.log.unbound.iter().any(|&(s, _)| s == ps), "{mode:?}");
        assert!((0..slots.count).all(|i| w.empty(slots.slot(i))));
        // The process's copy stays under the giver, which reaches it.
        assert!(!w.empty(copy));
        w.check();
        w.revoke(giver);
        assert!(w.empty(copy) && w.empty(sl(71)));
        w.check();
    }
}

#[test]
fn untyped_memory_keeps_its_job_through_copy_and_retype() {
    let mut w = World::new();
    let job = 0x7000_0800;
    let u = root_piece(&mut w, 60, 0x5000_0000, 20, job);
    let c = sl(61);
    ops::copy(&mut w.mem, u, c).unwrap();
    // The copy marked its source full, keeping its job.
    assert!(matches!(
        w.cap(u),
        Cap::Untyped {
            watermark: 0x10_0000,
            job: 0x7000_0800,
            ..
        }
    ));
    assert_eq!(w.cap(c).untyped_job(), Some(job));
    w.retype(c, ObjectType::Untyped(12), 62, 2).unwrap();
    w.retype(c, ObjectType::Endpoint, 64, 1).unwrap();
    for i in [62, 63] {
        assert!(matches!(
            w.cap(sl(i)),
            Cap::Untyped {
                job: 0x7000_0800,
                piece: None,
                ..
            }
        ));
    }
    // The watermark the retype stored kept the job.
    assert!(matches!(
        w.cap(c),
        Cap::Untyped {
            watermark: 0x2040,
            job: 0x7000_0800,
            ..
        }
    ));
    // The boot RAM piece is the root job's, and so is what it makes.
    let r = w.make(ObjectType::Untyped(16), 65);
    assert_eq!(w.cap(r).untyped_job(), Some(0));
    w.check();
}

#[test]
fn the_anchor_follows_the_threads_first_capability() {
    let mut w = World::new();
    let t = w.make(ObjectType::Thread, 40);
    let ptr = thread_ptr(&w, t);
    assert_eq!(mdb::anchor(&w.mem, ptr), Some(t));
    // A copy goes after its source.
    ops::copy(&mut w.mem, t, sl(41)).unwrap();
    assert_eq!(mdb::anchor(&w.mem, ptr), Some(t));
    // A move takes the anchor with it; a swap too.
    ops::move_cap(&mut w.mem, t, sl(45)).unwrap();
    assert_eq!(mdb::anchor(&w.mem, ptr), Some(sl(45)));
    w.check();
    mdb::swap_slots(&mut w.mem, sl(45), sl(41));
    assert_eq!(mdb::anchor(&w.mem, ptr), Some(sl(41)));
    w.check();
    // Deleting the first passes the anchor to the next.
    w.delete(sl(41));
    assert_eq!(mdb::anchor(&w.mem, ptr), Some(sl(45)));
    w.check();
    // Deleting the last clears it, once its zombie is finished.
    w.delete(sl(45));
    assert_eq!(mdb::anchor(&w.mem, ptr), None);
    assert!(w.mem.words.is_empty());
    w.check();
}

#[test]
fn a_listed_capability_survives_its_process_and_the_end_reaches_it() {
    let mut w = World::new();
    let t = w.make(ObjectType::Thread, 40);
    let ptr = thread_ptr(&w, t);
    // The process's capabilities: the original and a chain of copies.
    ops::copy(&mut w.mem, t, sl(41)).unwrap();
    ops::copy(&mut w.mem, sl(41), sl(42)).unwrap();
    // Three listings, each before the anchor, so each becomes it.
    let ls = [sl(50), sl(51), sl(52)];
    let mut anchor = t;
    for &l in &ls {
        list_and_check(&mut w, anchor, l);
        assert_eq!(w.depth(l), w.depth(t));
        anchor = l;
    }
    // The process revokes and deletes each of its own capabilities in
    // turn; the listed ones stay, and the thread lives.
    for i in [42, 41, 40] {
        let s = sl(i);
        w.revoke(s);
        w.check();
        w.delete(s);
        w.check();
    }
    assert!(ls.iter().all(|&l| matches!(w.cap(l), Cap::Thread { .. })));
    assert!(w.log.zombified.is_empty() && w.log.finished.is_empty());
    assert_eq!(mdb::anchor(&w.mem, ptr), Some(ls[2]));
    // Revoking what the thread came from reaches every listed copy (the
    // job's end revokes its pieces).
    w.revoke(ram());
    assert!(ls.iter().all(|&l| w.empty(l)));
    assert!(w.log.finished.iter().any(|c| matches!(
        c,
        Cap::Zombie {
            kind: ZombieKind::Thread,
            ..
        }
    )));
    assert_eq!(mdb::anchor(&w.mem, ptr), None);
    w.check();
}

#[test]
fn a_listing_keeps_the_runs_of_an_anchor_with_a_barrier() {
    // Thread T and endpoint A from one untyped; T's
    // original deleted, so its copy is the anchor, with a barrier; T
    // listed; then A revoked. The listed capability survives.
    let mut w = World::new();
    let u = w.make(ObjectType::Untyped(16), 39);
    w.retype(u, ObjectType::Thread, 40, 1).unwrap();
    w.retype(u, ObjectType::Endpoint, 41, 1).unwrap();
    let t = sl(40);
    let ptr = thread_ptr(&w, t);
    ops::copy(&mut w.mem, t, sl(42)).unwrap();
    w.delete(t);
    let anchor = sl(42);
    assert_eq!(slot::read(&w.mem, anchor).barrier, Some(2));
    let l = sl(50);
    list_and_check(&mut w, anchor, l);
    assert_eq!(slot::read(&w.mem, l).barrier, Some(2));
    w.revoke(sl(41));
    w.delete(sl(41));
    assert!(matches!(w.cap(l), Cap::Thread { .. }));
    assert!(matches!(w.cap(anchor), Cap::Thread { .. }));
    w.check();
    // Revoking the untyped reaches both.
    w.revoke(u);
    assert!(w.empty(l) && w.empty(anchor));
    assert_eq!(mdb::anchor(&w.mem, ptr), None);
    w.check();

    // A barrier the listed copy must carry: the thread's untyped copy,
    // which it came from, deleted, so only the piece above it reaches it.
    let mut w = World::new();
    let v = w.make(ObjectType::Untyped(16), 39);
    let vc = sl(38);
    ops::copy(&mut w.mem, v, vc).unwrap();
    w.retype(vc, ObjectType::Thread, 40, 1).unwrap();
    let t = sl(40);
    ops::copy(&mut w.mem, t, sl(42)).unwrap();
    w.delete(t);
    w.delete(vc);
    let anchor = sl(42);
    assert_eq!(slot::read(&w.mem, anchor).barrier, Some(2));
    list_and_check(&mut w, anchor, sl(50));
    w.revoke(v);
    assert!(w.empty(sl(50)) && w.empty(anchor));
    w.check();
}

#[test]
fn a_listing_at_the_deepest_depth_is_never_refused() {
    let mut w = World::new();
    let p = root_piece(&mut w, 60, 0x5000_0000, 16, 0);
    let mut ps = slot::read(&w.mem, p);
    ps.depth = MAX_DEPTH - 1;
    slot::write(&mut w.mem, p, &ps);
    w.retype(p, ObjectType::Thread, 61, 1).unwrap();
    let t = sl(61);
    assert_eq!(w.depth(t), MAX_DEPTH);
    assert_eq!(ops::copy(&mut w.mem, t, sl(63)), Err(Error::TooDeep));
    list_and_check(&mut w, t, sl(62));
    assert_eq!(w.depth(sl(62)), MAX_DEPTH);
    w.revoke(p);
    assert!(w.empty(t) && w.empty(sl(62)));
    w.check();
}

#[test]
fn listing_refuses_a_thread_being_destroyed() {
    let mut w = World::new();
    let t = w.make(ObjectType::Thread, 40);
    let ptr = thread_ptr(&w, t);
    // The rights are the caller's: the job's authority, not the anchor's.
    ops::mint(&mut w.mem, t, sl(41), Rights::READ, MintData::None).unwrap();
    w.delete(t);
    let l = ops::list_thread(&mut w.mem, ptr, sl(50), Rights::ALL).unwrap();
    assert_eq!(
        l,
        Cap::Thread {
            ptr,
            rights: Rights::ALL
        }
    );
    assert_eq!(
        ops::list_thread(&mut w.mem, ptr, sl(41), Rights::ALL),
        Err(Error::DestNotEmpty)
    );
    w.delete(sl(41));
    // The last capability's zombie is the anchor while it clears the
    // thread's slots: no listing then.
    let mut b = budget(Mode::Every);
    assert_eq!(
        delete::delete(&mut w.mem, &mut w.log, sl(50), &mut b),
        Err(Preempted)
    );
    assert!(w.cap(sl(50)).is_zombie());
    assert_eq!(mdb::anchor(&w.mem, ptr), Some(sl(50)));
    assert_eq!(
        ops::list_thread(&mut w.mem, ptr, sl(51), Rights::ALL),
        Err(Error::Empty)
    );
    w.check();
    w.delete(sl(50));
    assert_eq!(
        ops::list_thread(&mut w.mem, ptr, sl(51), Rights::ALL),
        Err(Error::Empty)
    );
    assert!(w.empty(sl(51)));
    w.check();
}

#[test]
fn a_sibling_before_must_name_the_same_live_object() {
    let mut w = World::new();
    let t = w.make(ObjectType::Thread, 40);
    let e = w.make(ObjectType::Endpoint, 41);
    let ep = w.cap(e);
    assert_eq!(
        mdb::insert_sibling_before(&mut w.mem, t, sl(50), ep),
        Err(mdb::InsertError::Unrelated)
    );
    // An endpoint's sibling carries its badge.
    ops::mint(&mut w.mem, e, sl(42), Rights::ALL, MintData::Badge(3)).unwrap();
    assert_eq!(
        mdb::insert_sibling_before(&mut w.mem, sl(42), sl(50), ep),
        Err(mdb::InsertError::Unrelated)
    );
    assert!(w.empty(sl(50)));
    w.check();
}

fn job_ptr(w: &World, s: SlotRef) -> u64 {
    match w.cap(s) {
        Cap::Job { ptr, .. } | Cap::JobMemory { ptr } => ptr,
        c => panic!("not a job: {c:x?}"),
    }
}

/// The job at `ptr`'s piece slot `k`, 0 to 7.
fn piece_slot(ptr: u64, k: u64) -> SlotRef {
    SlotArray::of_job(ptr).slot(JOB_PIECE_SLOT + k)
}

/// Makes the giver in `giver` the job at `ptr`'s piece in its piece slot
/// `k`, in role `role`, and returns the binding's slot.
fn bind(w: &mut World, giver: SlotRef, ptr: u64, k: u64, role: Piece) -> SlotRef {
    let node = piece_slot(ptr, k);
    ops::bind_piece(&mut w.mem, giver, node, ptr, role)
        .unwrap_or_else(|e| panic!("bind {:#x}: {e:?}", giver.0));
    node
}

/// Moves the device untyped capability in `from` into the job at `ptr`'s
/// piece slot `k` as its device piece, keeping its place in the tree, as
/// `kjob::piece::give_device` does, and returns the binding's slot.
fn bind_device(w: &mut World, from: SlotRef, ptr: u64, k: u64) -> SlotRef {
    let node = piece_slot(ptr, k);
    let Cap::Untyped { base, bits, .. } = w.cap(from) else {
        panic!("not untyped: {:x?}", w.cap(from))
    };
    mdb::move_slot(&mut w.mem, from, node);
    slot::set_cap(
        &mut w.mem,
        node,
        Cap::piece(base, bits, ptr, Piece::Device).unwrap(),
    );
    node
}

/// The slots of the piece bindings unbound so far, in order.
fn unbound_pieces(w: &World) -> Vec<SlotRef> {
    w.log
        .unbound
        .iter()
        .filter(|(_, c)| c.piece_role().is_some())
        .map(|&(s, _)| s)
        .collect()
}

#[test]
fn every_piece_role_is_a_binding_and_unbinds() {
    let mut w = World::new();
    let j = make_job(&mut w, ram(), 40);
    let ptr = job_ptr(&w, j);
    let g1 = w.make(ObjectType::Untyped(16), 41);
    let g2 = w.make(ObjectType::Untyped(16), 42);
    w.retype(dev(), ObjectType::Untyped(16), 43, 1).unwrap();
    let b1 = bind(&mut w, g1, ptr, 0, Piece::Reserved);
    let b2 = bind(&mut w, g2, ptr, 1, Piece::Borrowed);
    let b3 = bind_device(&mut w, sl(43), ptr, 2);
    w.check();
    for b in [b1, b2, b3] {
        assert!(w.cap(b).is_binding());
        // A binding never moves.
        assert_eq!(
            ops::move_cap(&mut w.mem, b, sl(50)),
            Err(Error::NotDerivable)
        );
        assert!(w.empty(sl(50)));
        w.delete(b);
        assert!(w.empty(b));
        assert_eq!(unbound_pieces(&w).last(), Some(&b), "{:#x}", b.0);
        w.check();
    }
    // The givers stay, full, with nothing derived from them.
    for g in [g1, g2] {
        assert!(!mdb::has_children(&w.mem, g));
        assert!(matches!(
            w.cap(g),
            Cap::Untyped {
                watermark: 0x1_0000,
                ..
            }
        ));
    }
}

#[test]
fn a_bound_giver_refuses_copy_and_retype_and_resets_after_its_binding_goes() {
    let mut w = World::new();
    let j = make_job(&mut w, ram(), 40);
    let ptr = job_ptr(&w, j);
    let g = w.make(ObjectType::Untyped(16), 41);
    // Something was made from the giver and deleted: a dirty watermark,
    // no children.
    w.retype(g, ObjectType::Endpoint, 42, 1).unwrap();
    w.delete(sl(42));
    let Cap::Untyped {
        base,
        watermark: wm,
        ..
    } = w.cap(g)
    else {
        panic!()
    };
    assert!(wm > 0 && !mdb::has_children(&w.mem, g));
    let node = piece_slot(ptr, 0);
    assert_eq!(
        ops::bind_piece(&mut w.mem, g, node, ptr, Piece::Borrowed),
        Ok(wm),
        "the giver's old watermark"
    );
    // The binding is the giver's only child; both are full.
    assert_eq!(w.descendants(g), vec![node]);
    assert_eq!(w.depth(node), w.depth(g) + 1);
    assert_eq!(
        w.cap(node),
        Cap::piece(base, 16, ptr, Piece::Borrowed).unwrap()
    );
    assert!(matches!(
        w.cap(g),
        Cap::Untyped {
            watermark: 0x1_0000,
            ..
        }
    ));
    // seL4's rules lock the giver: no copy, mint or second piece, as it
    // has a child, and no retype, as it is full.
    assert_eq!(ops::copy(&mut w.mem, g, sl(43)), Err(Error::NotDerivable));
    assert_eq!(
        ops::mint(&mut w.mem, g, sl(43), Rights::ALL, MintData::None),
        Err(Error::NotDerivable)
    );
    assert_eq!(
        ops::bind_piece(&mut w.mem, g, piece_slot(ptr, 1), ptr, Piece::Reserved),
        Err(Error::NotDerivable)
    );
    assert_eq!(
        w.retype(g, ObjectType::Endpoint, 43, 1),
        Err(Error::Retype(RetypeError::NoRoom))
    );
    assert!(w.empty(sl(43)) && w.empty(piece_slot(ptr, 1)));
    // A move is allowed, as in seL4, and the binding stays its child.
    ops::move_cap(&mut w.mem, g, sl(44)).unwrap();
    let g = sl(44);
    assert_eq!(w.descendants(g), vec![node]);
    w.check();
    // The process's copy, as kjob makes it, carries the giver's old
    // watermark, so its first retype resets what lies below it.
    let c = sl(45);
    let copy = Cap::Untyped {
        base,
        bits: 16,
        device: false,
        watermark: wm,
        job: ptr,
        piece: None,
    };
    mdb::insert_child(&mut w.mem, node, c, copy).unwrap();
    let before = w.mem.cleared.len();
    w.retype(c, ObjectType::Endpoint, 46, 1).unwrap();
    assert_eq!(w.mem.cleared[before..], [(base, wm)]);
    w.check();
    // Revoking the giver deletes the binding last, and its unbind runs.
    w.revoke(g);
    assert!(w.empty(node) && w.empty(c) && w.empty(sl(46)));
    assert_eq!(unbound_pieces(&w), vec![node]);
    // A second piece may be given from it at once, and comes full.
    assert_eq!(
        ops::bind_piece(&mut w.mem, g, node, ptr, Piece::Reserved),
        Ok(0x1_0000)
    );
    w.check();
    w.delete(node);
    // Once the binding is gone, the giver's next retype resets it whole.
    let before = w.mem.cleared.len();
    w.retype(g, ObjectType::Endpoint, 47, 1).unwrap();
    assert_eq!(w.mem.cleared[before..], [(base, 0x1_0000)]);
    assert!(matches!(w.cap(g), Cap::Untyped { watermark, .. } if watermark < 0x1_0000));
    w.check();
}

#[test]
fn bind_piece_refuses_a_giver_with_children_a_device_giver_a_binding_and_one_too_deep() {
    let mut w = World::new();
    let j = make_job(&mut w, ram(), 40);
    let ptr = job_ptr(&w, j);
    let node = piece_slot(ptr, 0);
    let bind_err = |w: &mut World, g: SlotRef, node: SlotRef, job: u64, role: Piece| -> Error {
        let before = w.mem.snapshot();
        let e = ops::bind_piece(&mut w.mem, g, node, job, role).unwrap_err();
        assert!(w.mem.snapshot() == before, "a refusal changed nothing");
        e
    };
    // An empty giver.
    assert_eq!(
        bind_err(&mut w, sl(41), node, ptr, Piece::Reserved),
        Error::Empty
    );
    // A giver with children, as seL4's `ensureNoChildren`.
    let g = w.make(ObjectType::Untyped(16), 41);
    w.retype(g, ObjectType::Endpoint, 42, 1).unwrap();
    assert_eq!(
        bind_err(&mut w, g, node, ptr, Piece::Reserved),
        Error::NotDerivable
    );
    // Device memory, and anything but untyped memory.
    w.retype(dev(), ObjectType::Untyped(16), 43, 1).unwrap();
    assert_eq!(
        bind_err(&mut w, sl(43), node, ptr, Piece::Reserved),
        Error::WrongKind
    );
    assert_eq!(
        bind_err(&mut w, j, node, ptr, Piece::Reserved),
        Error::WrongKind
    );
    // A binding, as a giver.
    let g2 = w.make(ObjectType::Untyped(16), 44);
    let b = bind(&mut w, g2, ptr, 1, Piece::Reserved);
    assert_eq!(
        bind_err(&mut w, b, node, ptr, Piece::Reserved),
        Error::WrongKind
    );
    // A device role, and a job no piece can name.
    let g3 = w.make(ObjectType::Untyped(16), 45);
    assert_eq!(
        bind_err(&mut w, g3, node, ptr, Piece::Device),
        Error::InvalidData
    );
    assert_eq!(
        bind_err(&mut w, g3, node, 0, Piece::Reserved),
        Error::InvalidData
    );
    assert_eq!(
        bind_err(&mut w, g3, node, 0x400, Piece::Reserved),
        Error::InvalidData
    );
    // A size past 2^26 bytes; untyped memory is never under a page.
    let big = root_piece(&mut w, 47, 0x8000_0000, 27, 0);
    assert_eq!(
        bind_err(&mut w, big, node, ptr, Piece::Reserved),
        Error::BadRegion
    );
    // A full slot, or the giver's own.
    assert_eq!(
        bind_err(&mut w, g3, b, ptr, Piece::Reserved),
        Error::DestNotEmpty
    );
    assert_eq!(
        bind_err(&mut w, g3, g3, ptr, Piece::Reserved),
        Error::SameSlot
    );
    w.check();
    // Depth: the giver at most MAX_DEPTH - 3, so the process's copy can
    // still retype.
    assert_eq!(ops::MAX_GIVER_DEPTH, MAX_DEPTH - 3);
    let deep = root_piece(&mut w, 60, 0x5000_0000, 16, 0);
    let set_depth = |w: &mut World, s: SlotRef, d: u16| {
        let mut x = slot::read(&w.mem, s);
        x.depth = d;
        slot::write(&mut w.mem, s, &x);
    };
    set_depth(&mut w, deep, MAX_DEPTH - 2);
    assert_eq!(
        bind_err(&mut w, deep, node, ptr, Piece::Reserved),
        Error::TooDeep
    );
    set_depth(&mut w, deep, MAX_DEPTH - 3);
    assert_eq!(
        ops::bind_piece(&mut w.mem, deep, node, ptr, Piece::Reserved),
        Ok(0)
    );
    let c = sl(61);
    ops::copy(&mut w.mem, node, c).unwrap();
    assert_eq!(w.depth(c), MAX_DEPTH - 1);
    w.retype(c, ObjectType::Endpoint, 62, 1).unwrap();
    assert_eq!(w.depth(sl(62)), MAX_DEPTH);
    w.check();
    w.revoke(deep);
    assert!(w.empty(node) && w.empty(c) && w.empty(sl(62)));
    w.check();
}

/// Three jobs, each with a reserved piece inside the last's: J1's from a
/// giver of the boot RAM, J2's from J1's whole process copy, J3's from an
/// untyped capability retyped from J2's copy, with objects made from each
/// copy. Returns the world, the top giver and the three bindings.
fn nested() -> (World, SlotRef, [SlotRef; 3]) {
    let mut w = World::new();
    let jobs: Vec<u64> = (40..43)
        .map(|i| {
            let j = make_job(&mut w, ram(), i);
            job_ptr(&w, j)
        })
        .collect();
    let g1 = w.make(ObjectType::Untyped(16), 43);
    let b1 = bind(&mut w, g1, jobs[0], 0, Piece::Reserved);
    let c1 = sl(44);
    ops::copy(&mut w.mem, b1, c1).unwrap();
    let b2 = bind(&mut w, c1, jobs[1], 0, Piece::Reserved);
    let c2 = sl(46);
    ops::copy(&mut w.mem, b2, c2).unwrap();
    w.retype(c2, ObjectType::Untyped(14), 47, 1).unwrap();
    w.retype(c2, ObjectType::Endpoint, 48, 1).unwrap();
    let b3 = bind(&mut w, sl(47), jobs[2], 0, Piece::Reserved);
    let c3 = sl(49);
    ops::copy(&mut w.mem, b3, c3).unwrap();
    w.retype(c3, ObjectType::Endpoint, 50, 1).unwrap();
    w.retype(c3, ObjectType::Thread, 51, 1).unwrap();
    w.check();
    (w, g1, [b1, b2, b3])
}

#[test]
fn revoke_deletes_a_piece_binding_after_its_descendants_nested_three_deep() {
    let (w0, g1, [b1, b2, b3]) = nested();
    // Unit by unit: each binding is deleted only once nothing derives
    // from it, and the tree holds after every unit.
    let mut w = w0.clone();
    while let Some(d) = mdb::first_deletable_child(&w.mem, g1) {
        if w.cap(d).is_object_piece() {
            assert!(!mdb::has_children(&w.mem, d), "{:#x} has children", d.0);
        }
        delete::delete_unit(&mut w.mem, &mut w.log, d);
        w.check();
    }
    assert_eq!(unbound_pieces(&w), vec![b3, b2, b1], "innermost first");
    // The same through revoke, however it is preempted.
    for mode in common::MODES {
        let mut w = w0.clone();
        w.revoke_mode(g1, mode);
        assert_eq!(unbound_pieces(&w), vec![b3, b2, b1], "{mode:?}");
        assert!(w.descendants(g1).is_empty(), "{mode:?}");
        assert!(w.log.finished.iter().any(|c| matches!(
            c,
            Cap::Zombie {
                kind: ZombieKind::Thread,
                ..
            }
        )));
        w.check();
    }
    // Revoking a nested piece's giver reaches only its own subtree.
    let mut w = w0.clone();
    w.revoke(sl(47));
    assert_eq!(unbound_pieces(&w), vec![b3]);
    assert!(!w.empty(b2) && !w.empty(b1));
    w.check();
}

#[test]
fn revoke_deletes_a_device_binding_after_its_descendants() {
    let mut w = World::new();
    let ptrs: Vec<u64> = (40..42)
        .map(|i| {
            let j = make_job(&mut w, ram(), i);
            job_ptr(&w, j)
        })
        .collect();
    w.retype(dev(), ObjectType::Untyped(16), 43, 1).unwrap();
    let d1 = bind_device(&mut w, sl(43), ptrs[0], 0);
    ops::copy(&mut w.mem, d1, sl(44)).unwrap();
    // A job's device copy given on as another job's device piece.
    let d2 = bind_device(&mut w, sl(44), ptrs[1], 0);
    ops::copy(&mut w.mem, d2, sl(45)).unwrap();
    w.check();
    // A device binding is stepped into as an object piece's is: its unbind
    // takes the piece out of its job's tree, which the job's end walks, so
    // it goes only after the copy below it. The first deletion is the
    // inner copy, below both bindings.
    assert_eq!(mdb::first_deletable_child(&w.mem, dev()), Some(sl(45)));
    let w0 = w.clone();
    while let Some(d) = mdb::first_deletable_child(&w.mem, dev()) {
        if w.cap(d).piece_role().is_some() {
            assert!(!mdb::has_children(&w.mem, d), "{:#x} has children", d.0);
        }
        delete::delete_unit(&mut w.mem, &mut w.log, d);
        w.check();
    }
    assert_eq!(unbound_pieces(&w), vec![d2, d1], "innermost first");
    for mode in common::MODES {
        let mut w = w0.clone();
        w.revoke_mode(dev(), mode);
        assert_eq!(unbound_pieces(&w), vec![d2, d1], "{mode:?}");
        assert!(w.empty(sl(45)) && w.empty(sl(44)), "{mode:?}");
        w.check();
    }
}

#[test]
#[should_panic(expected = "corrupt slot")]
fn a_binding_whose_only_children_are_its_tables_is_corrupt() {
    // Built directly: `its_setup` takes only the root job's memory, so no
    // ITS table lies below a binding.
    let mut w = World::new();
    let j = make_job(&mut w, ram(), 40);
    let ptr = job_ptr(&w, j);
    let g = w.make(ObjectType::Untyped(16), 41);
    let b = bind(&mut w, g, ptr, 0, Piece::Reserved);
    ops::copy(&mut w.mem, b, sl(42)).unwrap();
    ops::retype_its_table(
        &mut w.mem,
        sl(42),
        kcap::cap::ItsRole::CommandQueue,
        12,
        common::its_slot(0),
        &mut budget(Mode::Never),
    )
    .unwrap();
    // The copy goes first; then only the table is left below the binding.
    w.revoke(g);
}

/// A chain of `n` reserved pieces, each given from the last one's whole
/// copy, in root slots from 100, below a one-page giver in root slot 60.
/// The bindings sit in the root CNode, which the tree's order ignores.
fn chain(n: u64) -> (World, SlotRef, Vec<SlotRef>) {
    let mut w = World::new();
    let job = 0x7000_0800;
    let g = w.make(ObjectType::Untyped(12), 60);
    let mut giver = g;
    let mut bs = Vec::new();
    for k in 0..n {
        let b = sl(100 + 2 * k);
        ops::bind_piece(&mut w.mem, giver, b, job, Piece::Reserved).unwrap();
        giver = sl(101 + 2 * k);
        ops::copy(&mut w.mem, b, giver).unwrap();
        bs.push(b);
    }
    (w, g, bs)
}

#[test]
fn a_nest_of_32_piece_bindings_revokes_innermost_first() {
    assert_eq!(mdb::MAX_PIECE_NESTING, 32);
    let (mut w, g, mut bs) = chain(32);
    w.revoke(g);
    bs.reverse();
    assert_eq!(unbound_pieces(&w), bs);
    assert!(w.descendants(g).is_empty());
}

#[test]
#[should_panic(expected = "corrupt slot")]
fn a_nest_of_33_piece_bindings_is_corrupt() {
    let (mut w, g, _) = chain(33);
    w.revoke(g);
}

#[test]
fn the_job_anchor_follows_the_first_job_or_job_memory_capability() {
    let mut w = World::new();
    let j = make_job(&mut w, ram(), 40);
    let ptr = job_ptr(&w, j);
    assert_eq!(mdb::job_anchor(&w.mem, ptr), Some(j));
    // The job-memory capability and a copy go after it: one run.
    ops::derive_job_memory(&mut w.mem, j, sl(41)).unwrap();
    ops::copy(&mut w.mem, j, sl(42)).unwrap();
    assert_eq!(mdb::job_anchor(&w.mem, ptr), Some(j));
    // A move and a swap take it with them.
    ops::move_cap(&mut w.mem, j, sl(45)).unwrap();
    assert_eq!(mdb::job_anchor(&w.mem, ptr), Some(sl(45)));
    mdb::swap_slots(&mut w.mem, sl(45), sl(42));
    assert_eq!(mdb::job_anchor(&w.mem, ptr), Some(sl(42)));
    w.check();
    // Deleting the first passes it on: to the copy, then to the job-memory
    // capability.
    w.delete(sl(42));
    assert_eq!(mdb::job_anchor(&w.mem, ptr), Some(sl(45)));
    w.delete(sl(45));
    assert_eq!(mdb::job_anchor(&w.mem, ptr), Some(sl(41)));
    w.check();
    // The last capability's zombie keeps it, in its slot and once parked.
    w.log.waiters.insert(ptr, 2);
    let mut b = budget(Mode::Every);
    assert_eq!(
        delete::delete(&mut w.mem, &mut w.log, sl(41), &mut b),
        Err(Preempted)
    );
    assert!(w.cap(sl(41)).is_zombie());
    assert_eq!(mdb::job_anchor(&w.mem, ptr), Some(sl(41)));
    let park = SlotArray::of_job(ptr).park();
    mdb::move_slot(&mut w.mem, sl(41), park);
    assert_eq!(mdb::job_anchor(&w.mem, ptr), Some(park));
    w.check();
    // Finished, it has none, and no word is left.
    w.delete(park);
    assert_eq!(mdb::job_anchor(&w.mem, ptr), None);
    assert!(w.mem.words.is_empty());
    w.check();
}

/// Lists the job whose anchor is `anchor` into the empty slot `l` with
/// `rights`, and checks the listed capability lies in exactly the runs the
/// anchor lay in, right before it, with none of its own, carrying `rights`
/// masked by the anchor's, and that no other run changed.
fn list_job_and_check(w: &mut World, anchor: SlotRef, l: SlotRef, rights: Rights) -> Cap {
    let ptr = job_ptr(w, anchor);
    assert_eq!(mdb::job_anchor(&w.mem, ptr), Some(anchor));
    let before = runs(w);
    let a = slot::read(&w.mem, anchor);
    let cap = ops::list_job(&mut w.mem, ptr, l, rights).expect("list");
    assert_eq!(
        cap,
        Cap::Job {
            ptr,
            rights: rights & a.cap.rights()
        }
    );
    let new = slot::read(&w.mem, l);
    assert_eq!(new.cap, cap);
    assert_eq!((new.depth, new.barrier), (a.depth, a.barrier));
    assert_eq!(new.prev, a.prev);
    assert_eq!(new.next, Some(anchor));
    assert_eq!(slot::read(&w.mem, anchor).barrier, None);
    assert_eq!(
        mdb::job_anchor(&w.mem, ptr),
        Some(l),
        "the listed copy is first"
    );
    assert!(
        w.descendants(l).is_empty(),
        "the listed copy has no children"
    );
    for (x, mut d) in before {
        if let Some(i) = d.iter().position(|&y| y == anchor) {
            d.insert(i, l);
        }
        assert_eq!(w.descendants(x), d, "the run of {:#x}", x.0);
    }
    w.check();
    cap
}

#[test]
fn a_listed_job_capability_sits_before_the_anchor_with_masked_rights() {
    let mut w = World::new();
    let j = make_job(&mut w, ram(), 40);
    // The manager's capability reads and writes only.
    let rw = Rights::READ.union(Rights::WRITE);
    ops::mint(&mut w.mem, j, sl(41), rw, MintData::None).unwrap();
    w.delete(j);
    let l1 = list_job_and_check(&mut w, sl(41), sl(50), Rights::ALL);
    assert_eq!(l1.rights(), rw, "masked by the anchor's");
    let l2 = list_job_and_check(&mut w, sl(50), sl(51), Rights::READ);
    assert_eq!(l2.rights(), Rights::READ, "masked by the listing's");
    let l3 = list_job_and_check(&mut w, sl(51), sl(52), Rights::ALL);
    assert_eq!(l3.rights(), Rights::READ, "the new anchor masks the next");
    let ptr = job_ptr(&w, sl(41));
    assert_eq!(
        ops::list_job(&mut w.mem, ptr, sl(41), Rights::ALL),
        Err(Error::DestNotEmpty)
    );
}

#[test]
fn listing_a_job_whose_anchor_is_job_memory_or_a_zombie_yields_none() {
    let mut w = World::new();
    let j = make_job(&mut w, ram(), 40);
    let ptr = job_ptr(&w, j);
    ops::derive_job_memory(&mut w.mem, j, sl(41)).unwrap();
    w.delete(j);
    // A job capability before a job-memory anchor would widen the run.
    assert_eq!(
        ops::list_job(&mut w.mem, ptr, sl(50), Rights::ALL),
        Err(Error::WrongKind)
    );
    assert!(w.empty(sl(50)));
    // The zombie's.
    w.log.waiters.insert(ptr, 2);
    let mut b = budget(Mode::Every);
    assert_eq!(
        delete::delete(&mut w.mem, &mut w.log, sl(41), &mut b),
        Err(Preempted)
    );
    assert_eq!(
        ops::list_job(&mut w.mem, ptr, sl(50), Rights::ALL),
        Err(Error::Empty)
    );
    w.delete(sl(41));
    // None at all.
    assert_eq!(
        ops::list_job(&mut w.mem, ptr, sl(50), Rights::ALL),
        Err(Error::Empty)
    );
    assert!(w.empty(sl(50)));
    w.check();
}

/// A parent job, and a child job retyped from the parent's untyped memory,
/// with the manager's copy of its capability: (world, parent, the untyped,
/// the child's anchor, the manager's copy).
fn parent_and_child() -> (World, SlotRef, SlotRef, SlotRef, SlotRef) {
    let mut w = World::new();
    let p = make_job(&mut w, ram(), 40);
    let u = w.make(ObjectType::Untyped(16), 41);
    let c = make_job(&mut w, u, 42);
    ops::copy(&mut w.mem, c, sl(43)).unwrap();
    (w, p, u, c, sl(43))
}

#[test]
fn a_listed_job_capability_survives_revoking_the_listing_capability() {
    let (mut w, p, _, c, copy) = parent_and_child();
    let ptr = job_ptr(&w, c);
    let l = sl(50);
    list_job_and_check(&mut w, c, l, Rights::ALL);
    // The parent's capability, which listed it, and the manager's own.
    for s in [p, c, copy] {
        w.revoke(s);
        w.check();
        w.delete(s);
        w.check();
    }
    // Only the parent is finished; the child lives on, named by its
    // listed capability alone.
    assert!(matches!(w.cap(l), Cap::Job { .. }));
    assert!(
        !w.log
            .finished
            .iter()
            .any(|f| f.is_zombie() && f.object() == w.cap(l).object())
    );
    assert_eq!(mdb::job_anchor(&w.mem, ptr), Some(l));
}

#[test]
fn revoking_the_untyped_the_childs_record_came_from_deletes_a_listed_job_capability() {
    let (mut w, _, u, c, _) = parent_and_child();
    let ptr = job_ptr(&w, c);
    list_job_and_check(&mut w, c, sl(50), Rights::ALL);
    list_job_and_check(&mut w, sl(50), sl(51), Rights::READ);
    w.revoke(u);
    assert!(w.empty(sl(50)) && w.empty(sl(51)) && w.empty(c));
    assert!(w.log.finished.iter().any(|f| matches!(
        f,
        Cap::Zombie {
            kind: ZombieKind::Job,
            ..
        }
    )));
    assert_eq!(mdb::job_anchor(&w.mem, ptr), None);
    w.check();
}

#[test]
fn a_job_listing_at_the_deepest_depth_is_never_refused() {
    let mut w = World::new();
    let p = root_piece(&mut w, 60, 0x5000_0000, 16, 0);
    let mut ps = slot::read(&w.mem, p);
    ps.depth = MAX_DEPTH - 1;
    slot::write(&mut w.mem, p, &ps);
    let j = make_job(&mut w, p, 61);
    assert_eq!(w.depth(j), MAX_DEPTH);
    assert_eq!(ops::copy(&mut w.mem, j, sl(63)), Err(Error::TooDeep));
    list_job_and_check(&mut w, j, sl(62), Rights::ALL);
    assert_eq!(w.depth(sl(62)), MAX_DEPTH);
    w.revoke(p);
    assert!(w.empty(j) && w.empty(sl(62)));
    w.check();
}
