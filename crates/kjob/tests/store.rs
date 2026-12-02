// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The node's store of fault pages (kernel specification, "Job memory";
//! K03, K05): pages cut from untaken space and returned to one list, always
//! zero, with its size the sum of every job's free count. It cuts no
//! pieces: those are made from their givers' untyped memory.

mod common;

use common::{BOOT_BASE, BOOT_BITS, ROOT, World};
use kcap::slot::Mem;
use kjob::accounts::{self, accounts as acc};
use kjob::piece::Source;
use kjob::{PAGE_SIZE, Use, store};

#[test]
fn the_boot_piece_is_all_untaken_and_the_roots() {
    let w = World::new();
    let pages = 1 << (BOOT_BITS - 12);
    assert_eq!(store::given(&w, ROOT), pages);
    assert_eq!(store::size(&w, ROOT), pages);
    assert_eq!(acc(&w, ROOT).free, pages);
    assert_eq!(acc(&w, ROOT).reserved, pages);
    assert_eq!(store::untaken(&w, ROOT), pages);
    w.check();
}

#[test]
fn pages_are_cut_in_order_and_a_page_returns_zeroed() {
    let mut w = World::new();
    let a = store::take_page(&mut w, ROOT).expect("a page");
    let b = store::take_page(&mut w, ROOT).expect("a page");
    assert_eq!((a, b), (BOOT_BASE, BOOT_BASE + PAGE_SIZE));
    w.write_word(a + 8, 7);
    w.clear(a, PAGE_SIZE);
    store::push(&mut w, ROOT, a);
    assert_eq!(store::walk(&w, ROOT, 100), Ok(1));
    // The list first, then untaken space.
    let p = store::take_page(&mut w, ROOT).expect("a page");
    assert_eq!(p, a);
    assert_eq!(w.read_word(p), 0, "the link word is cleared as it leaves");
    assert!(w.zero_but_link(p, PAGE_SIZE));
    assert_eq!(
        store::take_page(&mut w, ROOT),
        Some(BOOT_BASE + 2 * PAGE_SIZE)
    );
    assert_eq!(store::walk(&w, ROOT, 100), Ok(0));
}

#[test]
fn every_page_is_taken_once_and_comes_back() {
    let mut w = World::with_bits(16);
    let total = 1u64 << (16 - 12);
    let mut got = vec![];
    while let Some(p) = store::take_page(&mut w, ROOT) {
        got.push(p);
    }
    assert_eq!(got.len() as u64, total);
    assert_eq!(store::size(&w, ROOT), 0);
    for p in got {
        store::push(&mut w, ROOT, p);
    }
    assert_eq!(store::size(&w, ROOT), total);
    assert_eq!(store::walk(&w, ROOT, 100), Ok(total));
}

#[test]
fn pieces_take_nothing_from_the_store() {
    // ADR 0047, rule 3: the store keeps fault pages only. A piece is made
    // from its giver's untyped memory, so the store's size and the root's
    // free pages don't move; only the record page of a ninth piece does,
    // as pages move.
    let w = World::new();
    let a = w.root_child(10_000);
    let size = store::size(&w, ROOT);
    for _ in 0..4 {
        w.piece(a, Source::Lend, 14).expect("a lent piece");
        w.piece(a, Source::Carve, 13).expect("a reserved piece");
    }
    assert_eq!(store::size(&w, ROOT), size);
    assert_eq!(acc(&w, ROOT).free, size);
    // A fault's page is the job's free page: a piece is no fault memory.
    assert_eq!(
        accounts::take_page(&mut w.clone(), ROOT, a, Use::Frame),
        None
    );
    w.check();
}

#[test]
fn only_a_boot_original_goes_into_the_store() {
    // A root-job untyped capability split from the pool has a parent: a
    // revoke of the pool would delete the store's slot while jobs hold its
    // pages. Refused, with nothing changed.
    let w = World::new();
    let g = w.giver(16);
    let size = store::size(&w, ROOT);
    assert_eq!(
        store::give(&mut w.clone(), ROOT, g),
        Err(kjob::Error::Invalid)
    );
    assert!(!kcap::slot::is_empty(&w, g));
    assert_eq!(store::boot_count(&w, ROOT), 1);
    assert_eq!(store::size(&w, ROOT), size);
    w.check();
}
