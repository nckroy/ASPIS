// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Object pieces and device pieces (kernel specification, "Job memory";
//! ADR 0047, rule 3; ADR 0058, rules 3 and 4; K04, K06): each object piece
//! made from its giver's untyped memory, as seL4 copies untyped memory,
//! and bound as the giver's only child; nested along the job tree; taken
//! back only when empty; revoked from above by a holder of an ancestor,
//! deepest first; and every binding's deletion, by any path, moving the
//! piece's pages back to its giver's job.

mod common;

use common::{ROOT, World};
use kcap::SlotRef;
use kcap::cap::{Cap, Piece};
use kcap::mdb;
use kcap::preempt::{Budget, Never};
use kcap::slot::{self, Mem};
use kjob::accounts::accounts as acc;
use kjob::op::Want;
use kjob::piece::{self, Source};
use kjob::{Error, accounts, object, tree};
use kmem::untyped::ObjectType;

/// The base of the untyped memory in `s`.
fn base_of(w: &World, s: SlotRef) -> u64 {
    slot::cap(w, s).object().expect("untyped memory").0
}

fn watermark(w: &World, s: SlotRef) -> u64 {
    match slot::cap(w, s) {
        Cap::Untyped { watermark, .. } => watermark,
        c => panic!("{c:?} isn't untyped"),
    }
}

#[test]
fn a_piece_binding_is_the_givers_only_child_and_its_copy_retypes_after_a_reset() {
    let mut w = World::new();
    let a = w.root_child(1000);
    let g = w.giver(14);
    let base = base_of(&w, g);
    // The giver was used and emptied: its memory below its watermark isn't
    // zero, and nothing derives from it.
    let f = w.retype(g, ObjectType::Frame4K).expect("a frame");
    w.delete(f);
    w.write_word(base + 3000, 0xdead);
    let old = watermark(&w, g);
    assert_eq!(old, 4096);
    let ut = w.give(a, Source::Lend, g).expect("a piece");
    // The process's copy is the job's, with the giver's old watermark.
    let Cap::Untyped {
        watermark: cw,
        job,
        piece: None,
        ..
    } = slot::cap(&w, ut)
    else {
        panic!("the process's copy: {:?}", slot::cap(&w, ut));
    };
    assert_eq!((cw, job), (old, a.0));
    // The binding is the giver's only child, and the copy the binding's.
    let node = piece::containing(&w, a, base).expect("the binding");
    assert!(piece::is_inline(a, node.0));
    assert_eq!(mdb::first_child(&w, g), Some(node));
    assert_eq!(mdb::first_child(&w, node), Some(ut));
    assert_eq!(slot::read(&w, node).depth, slot::read(&w, g).depth + 1);
    assert!(matches!(
        slot::cap(&w, node),
        Cap::Untyped {
            piece: Some(Piece::Borrowed),
            ..
        }
    ));
    // seL4's rules lock the giver: full, with a child.
    assert_eq!(watermark(&w, g), 1 << 14);
    let d = w.slot();
    assert!(kcap::ops::copy(&mut w.clone(), g, d).is_err());
    assert!(w.retype(g, ObjectType::Endpoint).is_err());
    assert_eq!(acc(&w, a).piece_borrowed, 4);
    assert_eq!(acc(&w, a).borrowed, 4);
    assert_eq!(acc(&w, ROOT).bound_borrowed, 4);
    w.check();
    // The copy's first retype resets it, so the giver's leftovers go.
    let t = w.thread(a, ut).expect("a thread");
    assert_eq!(kjob::object::thread_job(&w, t), a);
    assert!(watermark(&w, ut) < old);
    assert_eq!(
        w.read_word(base + 3000),
        0,
        "the reset left the giver's data"
    );
    w.check();
}

#[test]
fn a_carve_needs_a_giver_of_the_parent_inside_a_reserved_piece() {
    let w = World::new();
    let a = w.root_child(1000);
    let server = SlotRef(w.0.borrow().server);
    let b = w.child_from(a, server, 100).expect("B");
    let k = w.root_child(1000);
    let ar = w.piece(a, Source::Carve, 14).expect("A's reserved piece");
    // Root-job memory makes no grandchild's reserved piece.
    let g0 = w.giver(12);
    assert_eq!(w.give(b, Source::Carve, g0), Err(Error::Invalid));
    // Nor does memory of A's borrowed piece, or of another job's piece.
    let lb = w.piece(a, Source::Lend, 14).expect("A's borrowed piece");
    let ub = w.split(lb, 12).expect("a split");
    assert_eq!(w.give(b, Source::Carve, ub), Err(Error::Invalid));
    let kr = w.piece(k, Source::Carve, 14).expect("K's piece");
    let uk = w.split(kr, 12).expect("a split");
    assert_eq!(w.give(b, Source::Carve, uk), Err(Error::Invalid));
    // Nor a giver with something derived from it, nor device memory.
    let u = w.split(ar, 13).expect("a split");
    let under = w.split(u, 12).expect("a split below it");
    assert_eq!(w.give(b, Source::Carve, u), Err(Error::Invalid));
    w.delete(under);
    let dev = w.slot();
    mdb::insert_root(
        &mut w.clone(),
        dev,
        Cap::Untyped {
            base: 0x9000_0000,
            bits: 12,
            device: true,
            watermark: 0,
            job: 0,
            piece: None,
        },
    );
    assert_eq!(w.give(b, Source::Carve, dev), Err(Error::Invalid));
    let before = acc(&w, a);
    let before_b = acc(&w, b);
    let u2 = w.split(ar, 13).expect("a split");
    w.give(b, Source::Carve, u2).expect("a piece of A's piece");
    // Two pages move from A's net reserved pieces and reservation to B's;
    // A's subtree is unchanged.
    let after = acc(&w, a);
    assert_eq!(after.piece_reserved, before.piece_reserved - 2);
    assert_eq!(after.reserved, before.reserved - 2);
    assert_eq!(after.subtree, before.subtree);
    let ab = acc(&w, b);
    assert_eq!(ab.reserved, before_b.reserved + 2);
    assert_eq!(ab.piece_reserved, 2);
    assert_eq!(ab.subtree, before_b.subtree + 2);
    assert_eq!(acc(&w, ROOT).bound_reserved, 4 + 4);
    w.check();
}

#[test]
fn a_lend_needs_root_job_untyped() {
    let w = World::new();
    let a = w.root_child(1000);
    let small = w.root_child(3);
    let ar = w.piece(a, Source::Carve, 14).expect("A's reserved piece");
    let u = w.split(ar, 12).expect("a split");
    assert_eq!(w.give(small, Source::Lend, u), Err(Error::Invalid));
    // Past the target's limit.
    let g = w.giver(14);
    assert_eq!(w.give(small, Source::Lend, g), Err(Error::AtLimit));
    // Never to the root job.
    assert_eq!(w.give(ROOT, Source::Lend, g), Err(Error::Invalid));
    // The pool's free pages don't matter: the untyped memory exists.
    let big = w.root_child(1 << 20);
    let free = acc(&w, ROOT).free;
    accounts::lend_pages(&mut w.clone(), ROOT, big, free).expect("lend every page");
    w.give(a, Source::Lend, g).expect("a lent piece");
    assert_eq!(acc(&w, a).borrowed, 4);
    // A dying target.
    w.run(small, Want::End, 1000).expect("end");
    let g2 = w.giver(12);
    assert_eq!(w.give(small, Source::Lend, g2), Err(Error::Dying));
    w.check();
}

#[test]
fn the_ninth_piece_takes_a_record_and_a_page_from_the_givers_job() {
    // A lend: the record's page is lent from the pool.
    let w = World::new();
    let a = w.root_child(1000);
    for _ in 0..8 {
        w.piece(a, Source::Lend, 12).expect("an inline piece");
    }
    assert_eq!(acc(&w, a).free, 0);
    let ut = w.piece(a, Source::Lend, 12).expect("a recorded piece");
    let node = piece::containing(&w, a, base_of(&w, ut)).expect("its binding");
    assert!(!piece::is_inline(a, node.0));
    assert_eq!(acc(&w, a).borrowed, 10);
    assert_eq!((acc(&w, a).slab, acc(&w, a).free), (1, 0));
    w.check();
    // A carve: from the parent's free pages and reservation, for a child of
    // the root job the root's.
    let c = w.root_child(1000);
    for _ in 0..9 {
        w.piece(c, Source::Carve, 12).expect("a reserved piece");
    }
    assert_eq!(acc(&w, c).reserved, 10);
    assert_eq!(acc(&w, c).slab, 1);
    w.check();
    // A grandchild whose parent has no free page gets no ninth piece.
    let server = SlotRef(w.0.borrow().server);
    let gc = w.child_from(c, server, 100).expect("a grandchild");
    for _ in 0..8 {
        w.piece(gc, Source::Carve, 12).expect("an inline piece");
    }
    assert_eq!(acc(&w, c).free, 0);
    assert_eq!(w.piece(gc, Source::Carve, 12), Err(Error::Invalid));
    w.check();
}

#[test]
fn an_empty_piece_is_taken_back_to_the_pools_untyped_and_the_copy_goes() {
    let w = World::new();
    let a = w.root_child(1000);
    let g = w.giver(13);
    let ut = w.give(a, Source::Lend, g).expect("a piece");
    let base = base_of(&w, ut);
    let free = acc(&w, ROOT).free;
    let n = w.run(a, Want::TakeBack(base), 100).expect("take back");
    // The walk, the copy's deletion, the binding's.
    assert!(n >= 3, "{n} units");
    assert!(slot::is_empty(&w, ut), "the process's copy is revoked");
    assert_eq!(acc(&w, a).borrowed, 0);
    assert_eq!(acc(&w, a).pieces(), 0);
    assert_eq!(acc(&w, ROOT).bound_borrowed, 0);
    assert_eq!(acc(&w, ROOT).free, free, "a piece isn't the store's");
    assert_eq!(piece::containing(&w, a, base), None);
    assert_eq!(w.retype(ut, ObjectType::Thread), Err(Error::NoMemory));
    // The giver has no children, so it may be given again at once, and
    // its next retype resets it.
    assert!(!mdb::has_children(&w, g));
    let again = w.give(a, Source::Lend, g).expect("lent again");
    assert_eq!(
        watermark(&w, again),
        1 << 13,
        "its first retype resets it all"
    );
    w.run(a, Want::TakeBack(base), 100).expect("take back");
    w.retype(g, ObjectType::Endpoint)
        .expect("the giver retypes");
    w.check();
}

#[test]
fn a_take_back_finds_a_nested_binding_in_use() {
    // No reserved piece is made from a borrowed one (`piece::give`), so a
    // take-back never meets a binding below its piece; if one were there,
    // the walk counts it as in use. Built here by kcap alone.
    let w = World::new();
    let a = w.root_child(1000);
    let server = SlotRef(w.0.borrow().server);
    let b = w.child_from(a, server, 100).expect("B");
    let ut = w.piece(a, Source::Lend, 13).expect("a piece");
    let base = base_of(&w, ut);
    let u = w.split(ut, 12).expect("a split");
    let node = piece::inline_slot(b, 0);
    kcap::ops::bind_piece(&mut w.clone(), u, node, b.0, Piece::Reserved).expect("bound");
    let mut m = w.clone();
    let mut got = None;
    for _ in 0..10 {
        match kjob::op::run(&mut m, ROOT, a, Want::TakeBack(base)) {
            Ok(kjob::Unit::More) => {}
            other => {
                got = Some(other);
                break;
            }
        }
    }
    assert_eq!(got, Some(Err(Error::Busy)));
    assert!(!slot::is_empty(&w, u), "the take-back deleted something");
    mdb::unlink(&mut w.clone(), node);
    w.check();
}

#[test]
fn a_piece_in_use_is_refused_and_unmarked() {
    let w = World::new();
    let a = w.root_child(1000);
    let ut = w.piece(a, Source::Lend, 14).expect("a piece");
    let base = base_of(&w, ut);
    let node = piece::containing(&w, a, base).expect("its binding");
    assert!(piece::is_empty(&w, node));
    let t = w.thread(a, ut).expect("a thread");
    assert!(!piece::is_empty(&w, node));
    let mut m = w.clone();
    let mut got = None;
    for _ in 0..10 {
        match kjob::op::run(&mut m, ROOT, a, Want::TakeBack(base)) {
            Ok(kjob::Unit::More) => {}
            other => {
                got = Some(other);
                break;
            }
        }
    }
    assert_eq!(got, Some(Err(Error::Busy)));
    assert_eq!(piece::meta(&w, a, node.0), 0, "the mark is cleared");
    assert_eq!(kjob::object::thread_job(&w, t), a);
    w.check();
}

#[test]
fn a_retype_inside_a_piece_being_taken_is_busy() {
    let w = World::new();
    let a = w.root_child(1000);
    let ut = w.piece(a, Source::Lend, 14).expect("a piece");
    let base = base_of(&w, ut);
    let mut m = w.clone();
    // The first unit marks it.
    kjob::op::run(&mut m, ROOT, a, Want::TakeBack(base)).expect("start");
    assert_eq!(w.retype(ut, ObjectType::Thread), Err(Error::Busy));
    w.run(a, Want::TakeBack(base), 100).expect("finish");
    w.check();
}

/// Takes `base` back from `a` until the call ends.
fn take_back_to_the_end(w: &World, a: kjob::Job, base: u64) -> Result<kjob::Unit, Error> {
    let mut m = w.clone();
    for _ in 0..100 {
        match kjob::op::run(&mut m, ROOT, a, Want::TakeBack(base)) {
            Ok(kjob::Unit::More) => {}
            other => return other,
        }
    }
    panic!("the take-back didn't end");
}

/// Kernel specification, "Job memory", take-back step 2: while a piece is
/// taken, capabilities to objects inside it that aren't untyped still copy
/// and move. A process deletes the untyped capability at the walk's cursor
/// and puts an endpoint's capability in its slot, by `refill`; the walk
/// starts again rather than going on from the endpoint's place, and fails
/// "busy" with the endpoint still there.
fn the_cursors_slot_refilled(refill: impl Fn(&World, SlotRef, SlotRef)) {
    let w = World::new();
    let a = w.root_child(1000);
    let ut = w.piece(a, Source::Lend, 14).expect("a piece");
    let base = base_of(&w, ut);
    // The list below the binding is ut, u1, e.
    let e = w.retype(ut, ObjectType::Endpoint).expect("an endpoint");
    let u1 = w.split(ut, 12).expect("a split");
    let mut m = w.clone();
    // The start, then the walk's cursor at ut, then at u1.
    for _ in 0..3 {
        assert_eq!(
            kjob::op::run(&mut m, ROOT, a, Want::TakeBack(base)),
            Ok(kjob::Unit::More)
        );
    }
    w.delete(u1);
    refill(&w, e, u1);
    assert!(matches!(slot::cap(&w, u1), Cap::Endpoint { .. }));
    assert_eq!(take_back_to_the_end(&w, a, base), Err(Error::Busy));
    let node = piece::containing(&w, a, base).expect("its binding");
    assert_eq!(piece::meta(&w, a, node.0), 0, "the mark is cleared");
    assert!(
        matches!(slot::cap(&w, u1), Cap::Endpoint { .. }),
        "the endpoint went"
    );
    w.check();
}

#[test]
fn a_take_back_whose_cursor_slot_gets_a_copy_of_an_endpoint_is_busy() {
    the_cursors_slot_refilled(|w, e, dst| {
        kcap::ops::copy(&mut w.clone(), e, dst).expect("an endpoint copies");
        assert!(matches!(slot::cap(w, e), Cap::Endpoint { .. }));
    });
}

#[test]
fn a_take_back_whose_cursor_slot_gets_a_moved_endpoint_is_busy() {
    the_cursors_slot_refilled(|w, e, dst| {
        kcap::ops::move_cap(&mut w.clone(), e, dst).expect("an endpoint moves");
        assert!(slot::is_empty(w, e));
    });
}

#[test]
fn reserved_and_device_pieces_are_not_taken_back() {
    let w = World::new();
    let a = w.root_child(1000);
    let mut m = w.clone();
    let ut = w.piece(a, Source::Carve, 13).expect("a reserved piece");
    let base = base_of(&w, ut);
    assert_eq!(
        kjob::op::run(&mut m, ROOT, a, Want::TakeBack(base)),
        Err(Error::Invalid)
    );
    let d = device(&w, 0x9000_0000, 12);
    let dst = w.slot();
    piece::give_device(&mut w.clone(), a, d, dst).expect("a device piece");
    assert_eq!(
        kjob::op::run(&mut m, ROOT, a, Want::TakeBack(0x9000_0000)),
        Err(Error::Invalid)
    );
    assert_eq!(acc(&w, a).piece_reserved, 2);
    w.check();
}

#[test]
fn a_raw_revoke_of_a_lent_pieces_giver_returns_it_to_the_pool() {
    // K06, D5: a holder of the pool's giver revokes it; the binding's
    // unbind returns the piece; the job runs on, and its next retype fails
    // its lookup.
    let w = World::new();
    let a = w.root_child(1000);
    let g = w.giver(14);
    let ut = w.give(a, Source::Lend, g).expect("a piece");
    let e = w.retype(ut, ObjectType::Endpoint).expect("an endpoint");
    let o = w.object(a, ut, 0).expect("an object");
    w.revoke_units(g, |w| w.check());
    for s in [ut, e, o] {
        assert!(slot::is_empty(&w, s));
    }
    let x = acc(&w, a);
    assert_eq!((x.borrowed, x.pieces(), x.subtree), (0, 0, 0));
    assert_eq!(acc(&w, ROOT).bound_borrowed, 0);
    assert!(kjob::object::is_live(&w, a) && !tree::dying(&w, a));
    assert_eq!(w.retype(ut, ObjectType::Thread), Err(Error::NoMemory));
    assert_eq!(w.0.borrow().unbinds, 1);
    w.check();
}

#[test]
fn a_raw_revoke_of_a_reserved_pieces_giver_lowers_the_running_jobs_reservation() {
    // ADR 0058, rule 3: the kernel never takes a reservation away, but a
    // holder of an ancestor of a reserved piece can, and is trusted not to
    // while the job runs.
    let w = World::new();
    let a = w.root_child(1000);
    accounts::carve_pages(&mut w.clone(), a, 5).expect("carve");
    let g = w.giver(14);
    let ut = w.give(a, Source::Carve, g).expect("a piece");
    let t = w.thread(a, ut).expect("a thread");
    assert_eq!(acc(&w, a).reserved, 9);
    w.revoke_units(g, |w| w.check());
    assert!(!w.0.borrow().threads.contains_key(&t), "the thread lives");
    let x = acc(&w, a);
    assert_eq!((x.reserved, x.piece_reserved, x.free), (5, 0, 5));
    assert_eq!(acc(&w, ROOT).bound_reserved, 0);
    assert!(kjob::object::is_live(&w, a) && !tree::dying(&w, a));
    w.check();
}

#[test]
fn a_revoke_above_nested_pieces_unbinds_the_deepest_first_and_the_counts_hold_after_every_unit() {
    // A's piece is given whole to B, and B's whole to C, each a copy with
    // nothing derived from it: g -> Ba -> Ca -> Bb -> Cb -> Bc -> Cc. A
    // revoke of the root giver unbinds C's piece, then B's, then A's, each
    // back to its giver's job, with the accounts whole after every unit.
    let w = World::new();
    let server = SlotRef(w.0.borrow().server);
    let a = w.root_child(1000);
    let b = w.child_from(a, server, 1000).expect("B");
    let c = w.child_from(b, server, 1000).expect("C");
    let g = w.giver(14);
    let ca = w.give(a, Source::Carve, g).expect("A's piece");
    let cb = w.give(b, Source::Carve, ca).expect("B's piece, A's whole");
    let cc = w.give(c, Source::Carve, cb).expect("C's piece, B's whole");
    let t = w.thread(c, cc).expect("C's thread");
    assert_eq!(
        [a, b, c].map(|j| acc(&w, j).piece_reserved),
        [0, 0, 4],
        "net counts"
    );
    assert_eq!([a, b, c].map(|j| acc(&w, j).reserved), [0, 0, 4]);
    w.check();
    let mut order = vec![];
    let mut last = 0;
    w.revoke_units(g, |w| {
        w.check();
        let n = w.0.borrow().unbinds;
        if n != last {
            last = n;
            let held: Vec<u64> = [a, b, c]
                .iter()
                .map(|&j| object::get(w, j, object::PIECE_COUNT))
                .collect();
            order.push(held);
        }
    });
    assert_eq!(order, [vec![1, 1, 0], vec![1, 0, 0], vec![0, 0, 0]]);
    assert!(!w.0.borrow().threads.contains_key(&t));
    for j in [a, b, c] {
        let x = acc(&w, j);
        assert_eq!((x.reserved, x.pieces(), x.subtree), (0, 0, 0));
    }
    assert_eq!(acc(&w, ROOT).bound_reserved, 0);
    w.check();
}

#[test]
fn deleting_a_giver_leaves_its_binding_and_a_revoke_above_still_reaches_it() {
    // Deleting the giver, not revoking it, leaves the binding below the
    // giver's parent, a larger untyped whose watermark isn't full
    // (invariant 8(d)); a revoke of that parent still reaches it.
    let w = World::new();
    let a = w.root_child(1000);
    let big = w.giver(16);
    let g = w.split(big, 13).expect("a giver");
    assert!(watermark(&w, big) < 1 << 16);
    let ut = w.give(a, Source::Lend, g).expect("a piece");
    w.delete(g);
    assert!(
        !slot::is_empty(&w, ut),
        "deleting the giver revoked the piece"
    );
    assert_eq!(acc(&w, a).piece_borrowed, 2);
    w.check();
    w.revoke_units(big, |w| w.check());
    assert!(slot::is_empty(&w, ut));
    assert_eq!(acc(&w, a).pieces(), 0);
    assert_eq!(acc(&w, ROOT).bound_borrowed, 0);
    // With nothing left above it, the job's end still unbinds it, and its
    // memory has no capability left: lost to the node, as in seL4 (K06).
    let big = w.giver(16);
    let g = w.split(big, 13).expect("a giver");
    w.give(a, Source::Lend, g).expect("a piece");
    w.delete(g);
    w.delete(big);
    w.check();
    w.run(a, Want::End, 1000).expect("end");
    assert_eq!(acc(&w, ROOT).bound_borrowed, 0);
    w.check();
}

#[test]
fn a_binding_missing_from_its_jobs_tree_is_corrupt() {
    let w = World::new();
    let a = w.root_child(1000);
    let ut = w.piece(a, Source::Lend, 12).expect("a piece");
    let node = piece::containing(&w, a, base_of(&w, ut)).expect("its binding");
    let mut m = w.clone();
    tree::remove(&mut m, a, tree::Which::Pieces(a), node.0);
    let cap = slot::cap(&w, node);
    assert_eq!(piece::unbind(&mut m, ROOT, node, &cap), Err(Error::Corrupt));
}

/// A device untyped capability of `bits`, at `base`, in a fresh slot: what
/// the root server holds of the device regions.
fn device(w: &World, base: u64, bits: u8) -> SlotRef {
    let s = w.slot();
    mdb::insert_root(
        &mut w.clone(),
        s,
        Cap::Untyped {
            base,
            bits,
            device: true,
            watermark: 0,
            job: 0,
            piece: None,
        },
    );
    s
}

#[test]
fn a_device_piece_counts_nothing_and_ends_with_its_job() {
    let w = World::new();
    let a = w.root_child(1000);
    let d = device(&w, 0x9000_0000, 16);
    let dst = w.slot();
    piece::give_device(&mut w.clone(), a, d, dst).expect("a device piece");
    assert!(slot::is_empty(&w, d), "moved");
    assert_eq!(
        acc(&w, a),
        kjob::accounts::Accounts {
            limit: 1000,
            ..Default::default()
        }
    );
    let mo = w
        .retype(dst, ObjectType::DeviceMemory(16))
        .expect("device memory");
    w.run(a, Want::End, 1000).expect("end");
    assert!(
        slot::is_empty(&w, mo),
        "the device memory object ends with its job"
    );
    assert!(slot::is_empty(&w, dst));
    w.check();
}

#[test]
fn a_device_piece_given_again_to_its_job_is_refused() {
    // Its own copy, or a region split from it, given back as a second
    // device piece would put two bindings at one base in its tree.
    let w = World::new();
    let a = w.root_child(1000);
    let d = device(&w, 0x9000_0000, 16);
    let dst = w.slot();
    piece::give_device(&mut w.clone(), a, d, dst).expect("a device piece");
    let again = w.slot();
    assert_eq!(
        piece::give_device(&mut w.clone(), a, dst, again),
        Err(Error::Invalid)
    );
    let sub = w.split(dst, 12).expect("a sub-region");
    assert_eq!(
        piece::give_device(&mut w.clone(), a, sub, again),
        Err(Error::Invalid)
    );
    assert_eq!(object::get(&w, a, object::PIECE_COUNT), 1);
    w.check();
    w.run(a, Want::End, 1000).expect("end");
    w.check();
}

/// A device region of 2^20 bytes at `base`, split into one sub-region of
/// 2^16 bytes, in fresh slots: the region and the sub-region.
fn device_split(w: &World, base: u64) -> (SlotRef, SlotRef) {
    let region = device(w, base, 20);
    let sub = w.split(region, 16).expect("split the region");
    (region, sub)
}

#[test]
fn a_device_piece_revoked_from_above_leaves_its_job() {
    let w = World::new();
    let a = w.root_child(1000);
    let (region, sub) = device_split(&w, 0x9000_0000);
    let dst = w.slot();
    piece::give_device(&mut w.clone(), a, sub, dst).expect("a device piece");
    assert_eq!(object::get(&w, a, object::PIECE_COUNT), 1);
    w.revoke(region);
    assert_eq!(object::get(&w, a, object::PIECE_COUNT), 0);
    assert!(slot::is_empty(&w, dst));
    w.run(a, Want::End, 1000).expect("end");
    w.check();
}

#[test]
fn a_dead_piece_record_is_reused_for_every_role() {
    // A binding in a piece record, deleted while its job lives, by a
    // revoke from above or a take-back, leaves its record dead; the next
    // binding reuses it, whatever its role, so a job whose pieces come and
    // go takes no more slab pages while it lives.
    let w = World::new();
    let a = w.root_child(1000);
    kjob::accounts::lend_pages(&mut w.clone(), ROOT, a, 4).expect("lend");
    for _ in 0..8 {
        w.piece(a, Source::Lend, 12).expect("an inline piece");
    }
    let mut seen = None;
    let mut same = |node: SlotRef, round: u64| {
        assert!(!piece::is_inline(a, node.0), "a record");
        let now = (node, acc(&w, a).slab);
        assert_eq!(*seen.get_or_insert(now), now, "round {round} took a record");
    };
    for round in 0..12u64 {
        match round % 3 {
            0 => {
                let (region, sub) = device_split(&w, 0x9000_0000 + (round << 20));
                let dst = w.slot();
                piece::give_device(&mut w.clone(), a, sub, dst).expect("a device piece");
                same(
                    piece::containing(&w, a, base_of(&w, dst)).expect("bound"),
                    round,
                );
                w.revoke(region);
                assert!(slot::is_empty(&w, dst));
            }
            1 => {
                let g = w.giver(12);
                let ut = w.give(a, Source::Carve, g).expect("a reserved piece");
                same(
                    piece::containing(&w, a, base_of(&w, ut)).expect("bound"),
                    round,
                );
                w.revoke(g);
            }
            _ => {
                let ut = w.piece(a, Source::Lend, 12).expect("a lent piece");
                let base = base_of(&w, ut);
                same(piece::containing(&w, a, base).expect("bound"), round);
                w.run(a, Want::TakeBack(base), 100).expect("take back");
            }
        }
        w.check();
    }
    w.run(a, Want::End, 10_000).expect("end");
    assert_eq!(acc(&w, ROOT).free, kjob::store::given(&w, ROOT));
    w.check();
}

#[test]
fn a_reused_piece_record_leaves_its_neighbors_alone() {
    // A slab page holds many records, and the next page may be anybody's. So
    // a record that is used again is cleared alone.
    let w = World::new();
    let a = w.root_child(1000);
    kjob::accounts::lend_pages(&mut w.clone(), ROOT, a, 4).expect("lend");
    for _ in 0..8 {
        w.piece(a, Source::Lend, 12).expect("an inline piece");
    }
    let mut nodes = Vec::new();
    for _ in 0..3 {
        let ut = w.piece(a, Source::Lend, 12).expect("a piece");
        let base = base_of(&w, ut);
        nodes.push((piece::containing(&w, a, base).expect("bound"), base));
    }
    let (node, base) = nodes[1];
    assert_ne!(node.0 % 4096, 0, "a record inside a page");
    let (last, _) = nodes[2];
    let after = SlotRef((node.0 & !0xfff) + 4096);
    let words = [1, 2, 3, 4];
    w.clone().write(after, words);
    let kept = w.read(last);

    w.run(a, Want::TakeBack(base), 100).expect("take back");
    let ut = w.piece(a, Source::Lend, 12).expect("a piece");
    let again = piece::containing(&w, a, base_of(&w, ut)).expect("bound");
    assert_eq!(again, node, "the record is used again");
    assert_eq!(w.read(last), kept, "the next record");
    assert_eq!(w.read(after), words, "the next page");
    w.clone().write(after, [0; 4]);
    w.check();
}

#[test]
fn a_used_and_emptied_piece_is_taken_back_with_no_reset() {
    // K06: a piece is empty once nothing made from it is left, whatever
    // the watermark of the process's copy; no system call resets a piece,
    // so a watermark of 0 can't be what a take-back asks for.
    let w = World::new();
    let a = w.root_child(1000);
    let ut = w.piece(a, Source::Lend, 14).expect("a piece");
    let base = base_of(&w, ut);
    let node = piece::containing(&w, a, base).expect("its binding");
    let e = w.retype(ut, ObjectType::Endpoint).expect("an endpoint");
    assert!(!piece::is_empty(&w, node));
    w.delete(e);
    assert!(watermark(&w, ut) > 0);
    assert!(piece::is_empty(&w, node), "emptied, it lists as empty");
    w.run(a, Want::TakeBack(base), 1_000).expect("taken back");
    assert!(slot::is_empty(&w, ut));
    assert_eq!(acc(&w, a).borrowed, 0);
    w.check();
}

#[test]
fn a_giver_too_deep_is_refused() {
    // The binding and the process's copy go one and two levels below the
    // giver, and the copy must still retype (kcap's MAX_GIVER_DEPTH).
    let w = World::new();
    let a = w.root_child(1000);
    let g = w.giver(12);
    let mut s = slot::read(&w, g);
    s.depth = kcap::ops::MAX_GIVER_DEPTH + 1;
    slot::write(&mut w.clone(), g, &s);
    assert_eq!(w.give(a, Source::Lend, g), Err(Error::TooDeep));
    s.depth = kcap::ops::MAX_GIVER_DEPTH;
    slot::write(&mut w.clone(), g, &s);
    let ut = w.give(a, Source::Lend, g).expect("a piece");
    let d = w.slot();
    kcap::ops::retype(
        &mut w.clone(),
        ut,
        ObjectType::Endpoint,
        &Cap::CNode {
            ptr: common::CNODE,
            radix: 12,
            guard_size: 0,
            guard: 0,
        },
        (d.0 - common::CNODE) / 32,
        1,
        &mut Budget::new(Never),
    )
    .expect("the deepest piece retypes");
}

#[test]
fn a_device_piece_too_deep_is_refused() {
    // The binding keeps the device capability's depth and the process's
    // copy goes one below, which must still retype (MAX_DEVICE_DEPTH).
    // Refused before anything changes.
    let w = World::new();
    let a = w.root_child(1000);
    let d = device(&w, 0x9000_0000, 12);
    let mut s = slot::read(&w, d);
    s.depth = piece::MAX_DEVICE_DEPTH + 1;
    slot::write(&mut w.clone(), d, &s);
    let dst = w.slot();
    assert_eq!(
        piece::give_device(&mut w.clone(), a, d, dst),
        Err(Error::TooDeep)
    );
    assert!(!slot::is_empty(&w, d) && slot::is_empty(&w, dst));
    assert_eq!(object::get(&w, a, object::PIECE_COUNT), 0);
    s.depth = piece::MAX_DEVICE_DEPTH;
    slot::write(&mut w.clone(), d, &s);
    piece::give_device(&mut w.clone(), a, d, dst).expect("the deepest device piece");
    w.retype(dst, ObjectType::DeviceMemory(12))
        .expect("its copy retypes");
    w.check();
    w.run(a, Want::End, 1000).expect("end");
    w.check();
}

#[test]
fn a_dying_jobs_device_copy_is_not_given_to_another_job() {
    // Kernel specification, "Job memory": every move of an untyped
    // capability checks its job, so no untyped capability appears below a
    // dying job's pieces while its end revokes them.
    let w = World::new();
    let server = SlotRef(w.0.borrow().server);
    let a = w.root_child(1000);
    let k = w.child_from(a, server, 100).expect("A's child");
    let d = device(&w, 0x9000_0000, 16);
    let dst = w.slot();
    piece::give_device(&mut w.clone(), a, d, dst).expect("a device piece");
    let part = w.split(dst, 12).expect("a part of A's region");
    let mut m = w.clone();
    assert_eq!(
        kjob::op::run(&mut m, ROOT, a, Want::End),
        Ok(kjob::Unit::More)
    );
    assert!(tree::dying(&w, a));
    let again = w.slot();
    assert_eq!(
        piece::give_device(&mut w.clone(), k, part, again),
        Err(Error::Dying)
    );
    assert!(!slot::is_empty(&w, part) && slot::is_empty(&w, again));
    assert_eq!(object::get(&w, k, object::PIECE_COUNT), 0);
    // The device copy's own check refuses it too, whatever the target.
    assert_eq!(
        piece::check_untyped(&w, &slot::cap(&w, part)),
        Err(Error::Dying)
    );
    w.run(a, Want::End, 1000).expect("end");
    assert!(slot::is_empty(&w, dst));
    w.check();
}

#[test]
fn a_device_copy_goes_only_to_a_descendant_of_its_job() {
    // Device pieces nest along the job tree, as object pieces do: A's copy
    // may become a device piece of A's child B, which ends before A, but
    // not of K, beside A, whose live piece A's end would meet below its own.
    let w = World::new();
    let server = SlotRef(w.0.borrow().server);
    let a = w.root_child(1000);
    let k = w.root_child(1000);
    let b = w.child_from(a, server, 100).expect("B");
    let (_, sub) = device_split(&w, 0x9000_0000);
    let da = w.slot();
    piece::give_device(&mut w.clone(), a, sub, da).expect("A's device piece");
    let part = w.split(da, 12).expect("a part of A's region");
    let dst = w.slot();
    assert_eq!(
        piece::give_device(&mut w.clone(), k, part, dst),
        Err(Error::Invalid)
    );
    assert!(!slot::is_empty(&w, part) && slot::is_empty(&w, dst));
    piece::give_device(&mut w.clone(), b, part, dst).expect("B's device piece");
    w.check();
    w.run(a, Want::End, 10_000).expect("end A and B");
    assert!(slot::is_empty(&w, dst) && slot::is_empty(&w, da));
    w.check();
}

#[test]
fn a_device_piece_revoked_from_above_stays_in_its_job_until_its_copy_goes() {
    // A revocation steps into a device piece's binding as into an object
    // piece's (`kcap::mdb::first_deletable_child`): the binding goes only
    // after the process's copy and everything made from it, so the job's
    // end, which walks its tree, still finds the piece.
    let w = World::new();
    let a = w.root_child(1000);
    let (region, sub) = device_split(&w, 0x9000_0000);
    let dst = w.slot();
    piece::give_device(&mut w.clone(), a, sub, dst).expect("a device piece");
    let mo = w
        .retype(dst, ObjectType::DeviceMemory(12))
        .expect("device memory");
    let units = w.revoke_units(region, |w| {
        if !slot::is_empty(w, dst) || !slot::is_empty(w, mo) {
            assert_eq!(object::get(w, a, object::PIECE_COUNT), 1, "unbound early");
        }
        w.check();
    });
    assert!(units >= 3, "the copy, the object, then the binding");
    assert_eq!(object::get(&w, a, object::PIECE_COUNT), 0);
    w.run(a, Want::End, 1000).expect("end");
    w.check();
}

#[test]
fn a_job_ending_inside_a_revoke_of_its_device_piece_leaves_no_copy() {
    // A's child B holds a part of A's device copy as its device piece. A
    // starts a revoke of its copy and stops after one unit; B's end then
    // still finds its piece, and revokes its copy with it, so no untyped
    // memory naming B outlives B.
    let w = World::new();
    let server = SlotRef(w.0.borrow().server);
    let a = w.root_child(1000);
    let b = w.child_from(a, server, 100).expect("B");
    let (_, sub) = device_split(&w, 0x9000_0000);
    let da = w.slot();
    piece::give_device(&mut w.clone(), a, sub, da).expect("A's device piece");
    let part = w.split(da, 12).expect("a part of A's region");
    let db = w.slot();
    piece::give_device(&mut w.clone(), b, part, db).expect("B's device piece");
    let d = mdb::first_deletable_child(&w, da).expect("something to delete");
    assert_eq!(d, db, "B's copy goes first");
    let mut m = w.clone();
    kcap::delete::delete_unit(&mut m, &mut common::KHooks(w.clone()), d);
    assert!(slot::is_empty(&w, db));
    assert_eq!(object::get(&w, b, object::PIECE_COUNT), 1, "still B's");
    w.check();
    w.run(b, Want::End, 1000).expect("end B");
    assert_eq!(object::get(&w, b, object::PIECE_COUNT), 0);
    assert!(object::flags(&w, b) & object::ENDED != 0);
    // Nothing below A's copy names B.
    assert_eq!(mdb::first_child(&w, da), None);
    w.check();
    w.run(a, Want::End, 1000).expect("end A");
    w.check();
}
