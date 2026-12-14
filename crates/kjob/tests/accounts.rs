// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Making children, carving, lending, taking back and limits (ADR 0058,
//! rules 1 to 4; kernel specification, "Job memory"; K05, K56).

mod common;

use common::{ROOT, World};
use kjob::accounts::{self, accounts as acc};
use kjob::{Error, Job, MAX_DEPTH, Use, tree};

#[test]
fn carving_moves_a_reservation_and_keeps_the_parents_subtree() {
    let w = World::new();
    let a = w.root_child(1000);
    let mut m = w.clone();
    accounts::carve_pages(&mut m, a, 100).expect("carve");
    assert_eq!(acc(&w, a).reserved, 100);
    assert_eq!(acc(&w, a).free, 100);
    assert_eq!(acc(&w, a).subtree, 100);
    let piece = w.piece(a, kjob::piece::Source::Carve, 16).expect("a piece");
    let b = w.child_from(a, piece, 500).expect("a grandchild");
    accounts::carve_pages(&mut m, b, 40).expect("carve");
    // A's own reservation fell by B's; its subtree didn't.
    assert_eq!(acc(&w, a).reserved, 100 + 16 - 40);
    assert_eq!(acc(&w, a).subtree, 116);
    assert_eq!(acc(&w, b).reserved, 40);
    w.check();
}

#[test]
fn a_carve_needs_free_reserved_pages_and_room_under_the_limit() {
    let w = World::new();
    let a = w.root_child(1000);
    let mut m = w.clone();
    accounts::lend_pages(&mut m, ROOT, a, 50).expect("lend");
    let piece = w.piece(a, kjob::piece::Source::Lend, 16).expect("a piece");
    let b = w.child_from(a, piece, 30).expect("a child");
    // A holds only borrowed pages: none of them may back B's reservation.
    assert_eq!(accounts::carve_pages(&mut m, b, 1), Err(Error::Invalid));
    accounts::carve_pages(&mut m, a, 100).expect("carve into A");
    assert_eq!(accounts::carve_pages(&mut m, b, 31), Err(Error::AtLimit));
    accounts::carve_pages(&mut m, b, 30).expect("carve into B");
    w.check();
}

#[test]
fn lending_respects_every_ancestors_limit() {
    let w = World::new();
    let a = w.root_child(200);
    let mut m = w.clone();
    accounts::carve_pages(&mut m, a, 10).expect("carve");
    let piece = w.piece(a, kjob::piece::Source::Carve, 13).expect("a piece");
    let b = w.child_from(a, piece, 150).expect("a child");
    accounts::lend_pages(&mut m, ROOT, b, 150).expect("lend within both");
    // A's 10 free pages, its 2-page piece and B's 150.
    assert_eq!(acc(&w, a).subtree, 162);
    assert_eq!(
        accounts::lend_pages(&mut m, ROOT, b, 1),
        Err(Error::AtLimit)
    );
    assert_eq!(accounts::limit_info(&w, b, 1), Some((b, 0)));
    accounts::lend_pages(&mut m, ROOT, a, 38).expect("A to its limit");
    assert_eq!(
        accounts::lend_pages(&mut m, ROOT, a, 1),
        Err(Error::AtLimit)
    );
    assert_eq!(accounts::limit_info(&w, a, 1), Some((a, 0)));
    assert_eq!(
        accounts::lend_pages(&mut m, ROOT, ROOT, 1),
        Err(Error::Invalid)
    );
    w.check();
}

#[test]
fn take_back_spares_the_reservation() {
    let w = World::new();
    let a = w.root_child(1000);
    let mut m = w.clone();
    accounts::carve_pages(&mut m, a, 10).expect("carve");
    accounts::lend_pages(&mut m, ROOT, a, 5).expect("lend");
    // Faults use 12 pages: any of the free pages, reserved or borrowed.
    let pages: Vec<u64> = (0..12)
        .map(|_| accounts::take_page(&mut m, ROOT, a, Use::Frame).expect("a page"))
        .collect();
    assert_eq!(acc(&w, a).free, 3);
    // Three free pages, which count as borrowed first.
    assert_eq!(accounts::take_back_pages(&mut m, ROOT, a, 100), 3);
    assert_eq!(acc(&w, a).borrowed, 2);
    assert_eq!(acc(&w, a).reserved, 10);
    for p in pages {
        accounts::give_page(&mut m, ROOT, a, Use::Frame, p);
    }
    assert_eq!(accounts::take_back_pages(&mut m, ROOT, a, 100), 2);
    assert_eq!(acc(&w, a).free, 10);
    assert_eq!(acc(&w, a).borrowed, 0);
    // No borrowed page left: the reservation stays.
    assert_eq!(accounts::take_back_pages(&mut m, ROOT, a, 100), 0);
    w.check();
}

#[test]
fn limits_nest() {
    let w = World::new();
    let a = w.root_child(500);
    let mut m = w.clone();
    accounts::carve_pages(&mut m, a, 16).expect("carve");
    let piece = w.piece(a, kjob::piece::Source::Carve, 14).expect("a piece");
    let b = w.child_from(a, piece, 300).expect("B");
    let c = w.child_from(a, piece, 100).expect("C");
    assert_eq!(w.child_from(a, piece, 501), Err(Error::Invalid));
    assert_eq!(tree::max_child_limit(&w, a), 300);
    // Below a child's limit, above the parent's, below the subtree.
    assert_eq!(accounts::set_limit(&mut m, a, 299), Err(Error::Invalid));
    assert_eq!(accounts::set_limit(&mut m, b, 501), Err(Error::Invalid));
    accounts::carve_pages(&mut m, c, 10).expect("carve");
    assert_eq!(accounts::set_limit(&mut m, c, 9), Err(Error::Invalid));
    accounts::set_limit(&mut m, b, 50).expect("lower B");
    assert_eq!(tree::max_child_limit(&w, a), 100);
    accounts::set_limit(&mut m, a, 100).expect("lower A to C's");
    assert_eq!(accounts::set_limit(&mut m, ROOT, 5), Err(Error::Invalid));
    w.check();
}

#[test]
fn depth_is_capped_at_32() {
    let w = World::new();
    let mut m = w.clone();
    let mut j = w.root_child(1 << 20);
    let first = j;
    for d in 2..=MAX_DEPTH {
        accounts::carve_pages(&mut m, j, 1).ok();
        let p = w.piece(j, kjob::piece::Source::Lend, 12).expect("a piece");
        j = w
            .child_from(j, p, 1 << 20)
            .unwrap_or_else(|e| panic!("depth {d}: {e:?}"));
    }
    assert_eq!(kjob::object::get(&w, j, kjob::object::DEPTH), MAX_DEPTH);
    let p = w.piece(j, kjob::piece::Source::Lend, 12).expect("a piece");
    assert_eq!(w.child_from(j, p, 1).map(|_| ()), Err(Error::TooDeep));
    assert!(tree::same_or_descendant(&w, j, ROOT));
    assert!(tree::same_or_descendant(&w, j, Job::NONE));
    // The whole chain is walked: the deepest job descends from the first,
    // and not the other way, as C17a's "contains caller" check needs
    // (K23-d).
    assert!(tree::same_or_descendant(&w, j, first));
    assert!(!tree::same_or_descendant(&w, first, j));
    w.check();
}

#[test]
fn pieces_move_the_bound_counts() {
    // Invariants 2, 4 and 5: a root child's reserved piece and every lent
    // piece are root-job untyped memory, counted as bound; a reserved piece
    // below moves net pages from its parent and leaves the bound counts.
    let w = World::new();
    let a = w.root_child(1000);
    let root = acc(&w, ROOT);
    let pa = w.piece(a, kjob::piece::Source::Carve, 14).expect("a piece");
    w.piece(a, kjob::piece::Source::Lend, 13)
        .expect("a lent piece");
    let r = acc(&w, ROOT);
    assert_eq!((r.bound_reserved, r.bound_borrowed), (4, 2));
    assert_eq!((r.free, r.reserved), (root.free, root.reserved));
    let x = acc(&w, a);
    assert_eq!((x.reserved, x.borrowed, x.subtree), (4, 2, 6));
    let b = w.child_from(a, pa, 100).expect("a grandchild");
    w.piece(b, kjob::piece::Source::Carve, 12)
        .expect("a nested piece");
    let r = acc(&w, ROOT);
    assert_eq!((r.bound_reserved, r.bound_borrowed), (4, 2));
    assert_eq!(acc(&w, a).piece_reserved, 3);
    assert_eq!(acc(&w, a).subtree, 6);
    assert_eq!(acc(&w, b).piece_reserved, 1);
    w.check();
}
