// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The node's store of fault pages (kernel specification, "Job memory";
//! K03, K05): pages cut from untaken space and returned to one list, always
//! zero, with its size the sum of every job's free count. It cuts no
//! pieces: those are made from their givers' untyped memory. Its boot
//! pieces' slots are a list of pages that grows with any number of
//! originals (C19a; ADR 0074, rule 1).

mod common;

use common::{BOOT_BASE, BOOT_BITS, Lcg, ROOT, World, runs};
use kcap::cap::Cap;
use kcap::ops::{self, Error as CapError};
use kcap::preempt::{Always, Budget};
use kcap::slot::{self, Mem};
use kcap::{SlotRef, mdb};
use kjob::accounts::{self, accounts as acc};
use kjob::piece::Source;
use kjob::{PAGE_SIZE, Use, store};
use kmem::untyped::ObjectType;
use std::collections::BTreeSet;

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

/// Every slot page of the store.
fn slot_pages(w: &World) -> Vec<u64> {
    let mut v = vec![];
    store::for_each_slot_page(w, ROOT, |page, first, slots| {
        assert_eq!(slots, if v.is_empty() { 128 } else { 127 });
        assert_eq!(first, u64::from(!v.is_empty()));
        v.push(page);
    });
    v
}

/// The pages the store's boot pieces hold, but for the slot pages.
fn store_pages(w: &World) -> BTreeSet<u64> {
    let mut all = BTreeSet::new();
    store::for_each_slot(w, ROOT, |s| {
        let (base, size) = slot::cap(w, s).object().expect("a boot piece");
        for pa in (base..base + size).step_by(PAGE_SIZE as usize) {
            assert!(all.insert(pa), "page {pa:#x} is in two boot pieces");
        }
    });
    for p in &slot_pages(w)[1..] {
        assert!(all.remove(p), "slot page {p:#x} is in no boot piece");
    }
    all
}

/// Takes every page of the store for the root job.
fn take_all(w: &World) -> Vec<u64> {
    let mut m = w.clone();
    std::iter::from_fn(|| accounts::take_page(&mut m, ROOT, ROOT, Use::Frame)).collect()
}

#[test]
fn any_number_of_originals_goes_in_and_every_page_comes_out_once() {
    // The boot piece and 128, 255 and 399 more: 129 pieces need a second
    // slot page, 256 a third, 400 a fourth. The 129th, the 256th and the
    // 383rd supply them, and give one page less.
    for (pieces, later) in [(128, 0), (129, 1), (255, 1), (256, 2), (400, 3)] {
        let w = World::with_bits(12);
        let mut pages = 1;
        for n in 2..=pieces {
            let supplies = n == 129 || n == 256 || n == 383;
            assert_eq!(w.feed(w.original(13)), Ok(2 - u64::from(supplies)), "{n}");
            pages += 2 - u64::from(supplies);
        }
        w.check();
        assert_eq!(store::boot_count(&w, ROOT), pieces);
        assert_eq!(store::slot_pages(&w, ROOT), later);
        assert_eq!(slot_pages(&w).len() as u64, 1 + later);
        assert_eq!(store::given(&w, ROOT), pages);
        assert_eq!(acc(&w, ROOT).free, pages);
        assert_eq!(acc(&w, ROOT).reserved, pages);
        // They are found by number, in the order given.
        assert_eq!(
            slot::cap(&w, store::boot_slot(&w, ROOT, 0).expect("the first"))
                .object()
                .map(|o| o.0),
            Some(BOOT_BASE)
        );
        let last = store::boot_slot(&w, ROOT, pieces - 1).expect("the last");
        assert_eq!(
            slot::cap(&w, last).object().map(|o| o.0 + o.1),
            Some(w.0.borrow().originals_end)
        );
        assert_eq!(store::boot_slot(&w, ROOT, pieces), None);
        // Every page but the slot pages comes out, once, zero, and the
        // slots are as they were.
        let got = take_all(&w);
        w.check();
        assert_eq!(got.len() as u64, pages);
        assert_eq!(
            got.iter().copied().collect::<BTreeSet<_>>(),
            store_pages(&w)
        );
        for &pa in &got {
            assert!(w.zero_but_link(pa, PAGE_SIZE) && w.read_word(pa) == 0);
        }
        // And back again.
        for pa in got {
            accounts::give_page(&mut w.clone(), ROOT, ROOT, Use::Frame, pa);
        }
        assert_eq!(store::walk(&w, ROOT, pages), Ok(pages));
        w.check();
    }
}

#[test]
fn an_original_of_one_page_supplies_a_slot_page_and_no_pages() {
    let w = World::with_bits(12);
    for _ in 1..128 {
        assert_eq!(w.feed(w.original(12)), Ok(1));
    }
    let o = w.original(12);
    let base = slot::cap(&w, o).object().expect("an original").0;
    let given = store::given(&w, ROOT);
    assert_eq!(w.feed(o), Ok(0));
    w.check();
    assert!(slot::is_empty(&w, o));
    assert_eq!(store::given(&w, ROOT), given);
    assert_eq!(slot_pages(&w)[1..], [base]);
    // It has room for 126 more.
    for _ in 0..126 {
        assert_eq!(w.feed(w.original(12)), Ok(1));
    }
    assert_eq!(store::slot_pages(&w, ROOT), 1);
    assert_eq!(w.feed(w.original(12)), Ok(0));
    assert_eq!(store::slot_pages(&w, ROOT), 2);
    w.check();
    assert_eq!(take_all(&w).len() as u64, 128 + 126);
    w.check();
}

#[test]
fn an_empty_store_goes_on_from_a_new_slot_page() {
    // The cursor waits at the end of the full first slot page, and follows
    // the link once an original has made one.
    let w = World::with_bits(12);
    for _ in 1..128 {
        w.feed(w.original(12)).expect("an original");
    }
    assert_eq!(take_all(&w).len(), 128);
    w.check();
    // One page, for the slots alone: still nothing to take.
    w.feed(w.original(12)).expect("an original");
    assert_eq!(take_all(&w), []);
    w.check();
    let o = w.original(13);
    let base = slot::cap(&w, o).object().expect("an original").0;
    w.feed(o).expect("an original");
    assert_eq!(take_all(&w), [base, base + PAGE_SIZE]);
    w.check();
}

#[test]
fn a_refused_original_changes_nothing() {
    // At a free slot, and at a full slot page.
    for fill in [1, 128] {
        let w = World::with_bits(12);
        for _ in 1..fill {
            w.feed(w.original(12)).expect("an original");
        }
        let refused = |w: &World, s: SlotRef, why: &str| {
            let before = w.0.borrow().words.clone();
            assert_eq!(w.feed(s), Err(kjob::Error::Invalid), "{why}");
            assert!(w.0.borrow().words == before, "{why}: something changed");
            w.check();
        };
        refused(&w, w.slot(), "an empty slot");
        refused(&w, w.giver(13), "a piece with a parent");
        refused(&w, w.pool(), "a piece with children");
        let set = |s: SlotRef, device: bool, watermark: u64, job: u64| {
            let Cap::Untyped { base, bits, .. } = slot::cap(&w, s) else {
                panic!("not untyped memory");
            };
            let c = Cap::Untyped {
                base,
                bits,
                device,
                watermark,
                job,
                piece: None,
            };
            slot::set_cap(&mut w.clone(), s, c);
        };
        let s = w.original(14);
        set(s, false, PAGE_SIZE, 0);
        refused(&w, s, "a raised watermark");
        set(s, true, 0, 0);
        refused(&w, s, "device memory");
        let a = w.root_child(100);
        set(s, false, 0, a.0);
        refused(&w, s, "another job's memory");
        set(s, false, 0, 0);
        assert_eq!(w.feed(s), Ok(4 - u64::from(fill == 128)));
        w.check();
    }
}

#[test]
fn a_piece_at_address_0_never_supplies_a_slot_page() {
    // 0 ends the list of slot pages (RAM starts at 0 on the Raspberry Pi 4).
    let w = World::with_bits(12);
    for _ in 1..128 {
        w.feed(w.original(12)).expect("an original");
    }
    let s = w.slot();
    mdb::insert_root(
        &mut w.clone(),
        s,
        Cap::Untyped {
            base: 0,
            bits: 14,
            device: false,
            watermark: 0,
            job: 0,
            piece: None,
        },
    );
    assert_eq!(w.feed(s), Err(kjob::Error::Invalid));
    assert!(!slot::is_empty(&w, s));
    w.check();
}

#[test]
fn a_used_original_is_given_after_a_reset_stopped_at_every_step() {
    // Reset-on-give (ADR 0074, rule 1), as the kernel does it: the reset,
    // which may stop at each preemption point, then the give with none.
    // Each stop leaves a valid piece, not yet the store's.
    for fill in [1, 128] {
        let w = World::with_bits(12);
        for _ in 1..fill {
            w.feed(w.original(12)).expect("an original");
        }
        let o = w.original(19);
        let base = slot::cap(&w, o).object().expect("an original").0;
        let used = 100;
        for i in 0..used {
            let f = w.retype(o, ObjectType::Frame4K).expect("a frame");
            w.clone().write_word(w.ptr(f) + 8 * (i % 512), i + 1);
        }
        let mut m = w.clone();
        let mut b = Budget::new(Always);
        assert_eq!(ops::reset(&mut m, o, &mut b), Err(CapError::InUse));
        assert_eq!(w.feed(o), Err(kjob::Error::Invalid));
        w.revoke(o);
        let (mut stops, mut at) = (0, used * PAGE_SIZE);
        loop {
            let watermark = |w: &World| match slot::cap(w, o) {
                Cap::Untyped { watermark, .. } => watermark,
                c => panic!("{c:?}"),
            };
            assert_eq!(watermark(&w), at);
            assert_eq!(w.feed(o), Err(kjob::Error::Invalid));
            w.check();
            match ops::reset(&mut m, o, &mut Budget::with_threshold(Always, 1)) {
                Ok(()) => break,
                Err(e) => assert_eq!(e, CapError::Preempted),
            }
            stops += 1;
            assert!(watermark(&w) < at, "no progress");
            at = watermark(&w);
            if at == 0 {
                break;
            }
        }
        assert!(stops > 4, "{stops}");
        let pages = 128 - u64::from(fill == 128);
        assert_eq!(w.feed(o), Ok(pages));
        w.check();
        // All of it is zero.
        for pa in take_all(&w) {
            assert!(w.read_word(pa) == 0 && w.zero_but_link(pa, PAGE_SIZE));
            if fill == 128 {
                assert_ne!(pa, base, "the slot page was handed out");
            }
        }
        w.check();
    }
}

#[test]
fn a_slot_page_or_a_count_gone_wrong_is_found() {
    let w = World::with_bits(12);
    for _ in 1..200 {
        w.feed(w.original(13)).expect("an original");
    }
    w.check();
    let page = slot_pages(&w)[1];
    let bad = |w: &World| store::check(w, ROOT) == Err(kjob::Error::Corrupt);
    // A slot page given back as a free one: only the walk sees that.
    {
        let v = w.clone();
        let before = v.0.borrow().words.clone();
        store::push(&mut v.clone(), ROOT, page);
        assert_eq!(store::walk(&v, ROOT, 1000), Err(kjob::Error::Corrupt));
        v.0.borrow_mut().words = before;
    }
    w.check();
    let with = |pa: u64, v: u64| {
        let was = w.read_word(pa);
        assert_ne!(was, v);
        w.clone().write_word(pa, v);
        assert!(bad(&w), "{pa:#x} set to {v:#x} isn't found");
        w.clone().write_word(pa, was);
        w.check();
    };
    // A link of the last page, and a spare word of it.
    with(page, page);
    with(page + 8, 1);
    with(page + 24, 1);
    // Each of the header's words (`kjob::store`'s table).
    let head = ROOT.0 + 0x600;
    let piece = store::boot_slot(&w, ROOT, 5).expect("a piece");
    let base = slot::cap(&w, piece).object().expect("a piece").0;
    with(head + 0x18, 0);
    with(head + 0x18, base);
    with(head + 0x20, slot_pages(&w)[0]);
    with(head + 0x28, 40);
    with(head + 0x30, base);
    with(head + 0x38, 0);
    with(head + 0x38, 2);
    with(head + 0x88, 199);
    with(head + 0x90, 3);
    with(head + 0x98, 1);
    with(head + 0xa0, 1);
}

#[test]
fn random_gives_and_takes_hand_out_every_page_once() {
    // Originals of 1 to 4 pages, pages taken and returned in any order,
    // against a plain set of what is out: across slot pages' borders both
    // ways, the store empty at times.
    let mut later = 0;
    for seed in 0..runs(12) {
        let w = World::with_bits(12);
        let mut m = w.clone();
        let mut rng = Lcg(0x5_7000 + seed);
        let mut out: Vec<u64> = vec![];
        // How keen this run is on taking: some keep the store near empty.
        let keen = 2 + rng.below(5);
        for step in 0..900 {
            match rng.below(8) {
                0..=2 => {
                    let bits = 12 + rng.below(3) as u8;
                    w.feed(w.original(bits)).expect("an original");
                }
                3 => {
                    if !out.is_empty() {
                        let pa = out.swap_remove(rng.below(out.len() as u64) as usize);
                        m.write_word(pa + 16, 9);
                        accounts::give_page(&mut m, ROOT, ROOT, Use::Frame, pa);
                    }
                }
                _ => {
                    for _ in 0..rng.below(keen) {
                        let free = store::size(&w, ROOT);
                        let Some(pa) = accounts::take_page(&mut m, ROOT, ROOT, Use::Frame) else {
                            assert_eq!(free, 0);
                            break;
                        };
                        assert!(w.read_word(pa) == 0 && w.zero_but_link(pa, PAGE_SIZE));
                        out.push(pa);
                    }
                }
            }
            let total = store::size(&w, ROOT) + out.len() as u64;
            assert_eq!(total, store::given(&w, ROOT), "seed {seed}, step {step}");
            if step % 30 == 0 {
                w.check();
            }
        }
        out.extend(take_all(&w));
        let n = out.len();
        let out: BTreeSet<u64> = out.into_iter().collect();
        assert_eq!(out.len(), n, "seed {seed}: a page is out twice");
        assert_eq!(out, store_pages(&w), "seed {seed}");
        w.check();
        later += store::slot_pages(&w, ROOT);
    }
    assert!(later > 12, "{later} slot pages in all the runs");
}
