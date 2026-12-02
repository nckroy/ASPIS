// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The invariants' checker finds each broken invariant of the piece model
//! (`kjob::check`; kernel specification, "Job memory"): invariant 5, a
//! job's reserved bindings against its net count and its children's;
//! invariant 7's second half, a reserved piece inside its parent's
//! reserved piece; and invariant 8's (a) to (d), the binding's place in
//! its job's tree and in the derivation tree; and the store's list, with a
//! cycle or a page from outside the store. Each state is a valid one with
//! one thing changed.

mod common;

use common::{ROOT, World};
use kcap::SlotRef;
use kcap::cap::{Cap, Piece};
use kcap::slot;
use kjob::check::{self, Broken};
use kjob::piece::{self, Source};
use kjob::tree::{self, Which};
use kjob::{Use, accounts, object};

fn invariants(w: &World) -> Result<(), Broken> {
    let mut m = w.clone();
    check::invariants(&mut m, ROOT, &w.live())
}

/// The capability in `s`, with its job field set to `job`.
fn set_job(w: &World, s: SlotRef, job: u64) {
    let Cap::Untyped {
        base,
        bits,
        device,
        watermark,
        piece,
        ..
    } = slot::cap(w, s)
    else {
        panic!("not untyped memory");
    };
    let cap = Cap::Untyped {
        base,
        bits,
        device,
        watermark,
        job,
        piece,
    };
    slot::set_cap(&mut w.clone(), s, cap);
}

fn set_watermark(w: &World, s: SlotRef, watermark: u64) {
    let cap = slot::cap(w, s).with_watermark(watermark);
    slot::set_cap(&mut w.clone(), s, cap);
}

#[test]
fn a_net_reserved_count_short_of_the_bindings_is_found() {
    // Invariant 5: a job's reserved bindings are its net count and its
    // children's. A page moved from the net count to the free pages keeps
    // every other count whole.
    let w = World::new();
    let a = w.root_child(1000);
    w.piece(a, Source::Carve, 14).expect("a piece");
    assert_eq!(invariants(&w), Ok(()));
    let mut m = w.clone();
    object::sub(&mut m, a, object::PIECE_RESERVED, 1);
    object::add(&mut m, a, object::FREE, 1);
    assert_eq!(invariants(&w), Err(Broken::Bound(a)));
}

#[test]
fn a_binding_outside_its_jobs_tree_is_found() {
    // 8(a).
    let w = World::new();
    let a = w.root_child(1000);
    let ut = w.piece(a, Source::Lend, 12).expect("a piece");
    let base = slot::cap(&w, ut).object().expect("a piece").0;
    let node = piece::containing(&w, a, base).expect("its binding");
    let mut m = w.clone();
    tree::remove(&mut m, a, Which::Pieces(a), node.0);
    object::sub(&mut m, a, object::PIECE_COUNT, 1);
    assert_eq!(invariants(&w), Err(Broken::Binding(a)));
}

#[test]
fn untyped_memory_of_another_job_below_a_binding_is_found() {
    // 8(b).
    let w = World::new();
    let a = w.root_child(1000);
    let k = w.root_child(1000);
    let ut = w.piece(a, Source::Lend, 13).expect("a piece");
    let u = w.split(ut, 12).expect("a split");
    assert_eq!(invariants(&w), Ok(()));
    set_job(&w, u, k.0);
    assert_eq!(invariants(&w), Err(Broken::Binding(a)));
}

#[test]
fn a_giver_not_full_or_of_the_wrong_job_is_found() {
    // 8(c): the giver, while it remains, is full and of the giving job.
    let w = World::new();
    let a = w.root_child(1000);
    let g = w.giver(13);
    w.give(a, Source::Lend, g).expect("a piece");
    set_watermark(&w, g, 4096);
    assert_eq!(invariants(&w), Err(Broken::Binding(a)));
    set_watermark(&w, g, 1 << 13);
    assert_eq!(invariants(&w), Ok(()));
    // A grandchild's giver is its parent's.
    let server = SlotRef(w.0.borrow().server);
    let b = w.child_from(a, server, 100).expect("B");
    let ca = w.piece(a, Source::Carve, 14).expect("A's reserved piece");
    let gb = w.split(ca, 12).expect("a giver in A's piece");
    w.give(b, Source::Carve, gb).expect("B's piece");
    assert_eq!(invariants(&w), Ok(()));
    // B's own job on it passes A's 8(b), a descendant's memory below A's
    // binding, but not B's 8(c).
    set_job(&w, gb, b.0);
    assert_eq!(invariants(&w), Err(Broken::Binding(b)));
    // The root job's, below A's binding, fails A's 8(b) first.
    set_job(&w, gb, 0);
    assert_eq!(invariants(&w), Err(Broken::Binding(a)));
}

#[test]
fn a_deleted_givers_parent_must_still_hold_the_range() {
    // 8(d): with the giver deleted, the binding's parent is the larger
    // untyped memory it was split from, whose watermark covers the range;
    // with nothing above it the binding is valid too.
    let w = World::new();
    let a = w.root_child(1000);
    let big = w.giver(16);
    let g = w.split(big, 13).expect("a giver");
    w.give(a, Source::Lend, g).expect("a piece");
    w.delete(g);
    assert_eq!(invariants(&w), Ok(()));
    set_watermark(&w, big, 4096);
    assert_eq!(invariants(&w), Err(Broken::Binding(a)));
    set_watermark(&w, big, 1 << 13);
    assert_eq!(invariants(&w), Ok(()));
    w.delete(big);
    assert_eq!(invariants(&w), Ok(()));
}

/// The binding in `s` with its role set to `role`.
fn set_role(w: &World, s: SlotRef, role: Piece) {
    let Cap::Untyped {
        base,
        bits,
        device,
        watermark,
        job,
        ..
    } = slot::cap(w, s)
    else {
        panic!("not untyped memory");
    };
    let cap = Cap::Untyped {
        base,
        bits,
        device,
        watermark,
        job,
        piece: Some(role),
    };
    slot::set_cap(&mut w.clone(), s, cap);
}

#[test]
fn a_reserved_piece_inside_its_parents_borrowed_piece_is_found() {
    // Invariant 7's second half: a reserved piece below the root's
    // children lies inside one of its parent's reserved pieces, never a
    // borrowed one. A's two pieces are the same size, so swapping their
    // roles keeps every count whole, and only that check sees B's
    // reserved piece now inside a borrowed one.
    let w = World::new();
    let a = w.root_child(1000);
    let ca = w.piece(a, Source::Carve, 14).expect("A's reserved piece");
    let la = w.piece(a, Source::Lend, 14).expect("A's borrowed piece");
    let server = SlotRef(w.0.borrow().server);
    let b = w.child_from(a, server, 100).expect("B");
    let gb = w.split(ca, 12).expect("a giver in A's reserved piece");
    w.give(b, Source::Carve, gb).expect("B's reserved piece");
    assert_eq!(invariants(&w), Ok(()));
    let node = |s| {
        let base = slot::cap(&w, s).object().expect("a piece").0;
        piece::containing(&w, a, base).expect("its binding")
    };
    let (ra, ba) = (node(ca), node(la));
    set_role(&w, ra, Piece::Borrowed);
    set_role(&w, ba, Piece::Reserved);
    assert_eq!(invariants(&w), Err(Broken::Pieces(b)));
    set_role(&w, ra, Piece::Reserved);
    set_role(&w, ba, Piece::Borrowed);
    assert_eq!(invariants(&w), Ok(()));
}

#[test]
fn a_bound_count_of_the_roots_off_by_one_is_found() {
    // Invariant 5: the pieces sum to the root's bound counts, borrowed and
    // reserved. A bound count is part of the root's holding, so invariant
    // 2's sum of the holdings is the first to see it.
    for count in [object::BOUND_BORROWED, object::BOUND_RESERVED] {
        let w = World::new();
        let a = w.root_child(1000);
        w.piece(a, Source::Lend, 13).expect("a piece");
        w.piece(a, Source::Carve, 13).expect("a piece");
        assert_eq!(invariants(&w), Ok(()));
        let mut m = w.clone();
        object::add(&mut m, ROOT, count, 1);
        assert_eq!(invariants(&w), Err(Broken::Holdings), "{count:#x}");
    }
}

#[test]
fn a_page_given_back_twice_is_found() {
    // A page given back twice links the store's list into a cycle; the
    // walk stops at the pages given, not past them. The counts stay whole:
    // the second give stands in for a page that is still out.
    let w = World::new();
    let a = w.root_child(1000);
    let mut m = w.clone();
    accounts::lend_pages(&mut m, ROOT, a, 2).expect("a loan");
    let p = accounts::take_page(&mut m, ROOT, a, Use::Frame).expect("a page");
    accounts::take_page(&mut m, ROOT, a, Use::Frame).expect("a page");
    accounts::give_page(&mut m, ROOT, a, Use::Frame, p);
    assert_eq!(invariants(&w), Ok(()));
    accounts::give_page(&mut m, ROOT, a, Use::Frame, p);
    assert_eq!(invariants(&w), Err(Broken::Store));
}

#[test]
fn a_page_from_outside_the_store_is_found() {
    // A page of untyped memory given back as a store page would be both;
    // every count stays whole, and only the walk sees it.
    let w = World::new();
    let a = w.root_child(1000);
    let g = w.giver(12);
    let foreign = slot::cap(&w, g).object().expect("untyped memory").0;
    let mut m = w.clone();
    accounts::lend_pages(&mut m, ROOT, a, 1).expect("a loan");
    accounts::take_page(&mut m, ROOT, a, Use::Frame).expect("a page");
    assert_eq!(invariants(&w), Ok(()));
    accounts::give_page(&mut m, ROOT, a, Use::Frame, foreign);
    assert_eq!(invariants(&w), Err(Broken::Store));
}
