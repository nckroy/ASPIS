// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A memory object's page index: a radix tree of 512-byte nodes from its
//! job's slab pages, six levels for 2^36 pages, whose empty nodes go back
//! at once, and whose walks step over absent subtrees.

mod common;

use std::collections::BTreeMap;

use common::{Host, J1, J2, Lcg, runs};
use kvm::index::{self, Entry, MAX_HEIGHT, Root, span};
use kvm::job::JobMem;
use kvm::{MAX_PAGES, Status};

fn resident(frame: u64) -> Entry {
    Entry::Resident {
        frame,
        dirty: false,
        accessed: false,
        pins: 0,
    }
}

/// Every non-absent entry, through `next`.
fn all(h: &Host, r: &Root) -> Vec<(u64, Entry)> {
    let mut out = Vec::new();
    let mut at = 0;
    loop {
        let n = index::next(h, r, at, MAX_PAGES, 1_000_000);
        match n.found {
            Some(f) => {
                out.push(f);
                at = n.resume;
            }
            None => return out,
        }
    }
}

#[test]
fn entries_round_trip() {
    let es = [
        Entry::Absent,
        Entry::Resident {
            frame: (1 << 48) - 0x1000,
            dirty: true,
            accessed: true,
            pins: 255,
        },
        Entry::Resident {
            frame: 0x1000,
            dirty: false,
            accessed: true,
            pins: 1,
        },
        Entry::Shared(0x20),
        Entry::Shared((1 << 48) - 32),
        Entry::Pending(0x80),
        Entry::Pending((1 << 48) - 128),
    ];
    for e in es {
        assert_eq!(Entry::decode(e.encode()), Some(e), "{e:x?}");
    }
    // Words no encoder writes.
    assert_eq!(Entry::decode(1 << 56 | 1), None);
    assert_eq!(Entry::decode(0x10 | 2), None, "a share record misaligned");
    assert_eq!(Entry::decode(0x40 | 3), None, "a pending record misaligned");
    assert_eq!(Entry::decode(0x800 | 1), None, "a frame misaligned");
    let r = Root {
        node: (1 << 48) - 512,
        height: 6,
        count: 64,
    };
    assert_eq!(Root::from_words(r.node, r.shape_word()), r);
}

#[test]
fn six_levels_cover_2_36_pages() {
    assert_eq!(MAX_HEIGHT, 6);
    assert_eq!(span(6), MAX_PAGES);
    let mut h = Host::two_jobs(16, 0);
    let mut r = Root::default();
    index::set(&mut h, J1, &mut r, MAX_PAGES - 1, resident(0x1000)).unwrap();
    assert_eq!(r.height, 6);
    assert_eq!(index::lookup(&h, &r, MAX_PAGES - 1), resident(0x1000));
    assert_eq!(
        index::set(&mut h, J1, &mut r, MAX_PAGES, resident(0x2000)),
        Err(Status::InvalidArgument)
    );
    assert_eq!(h.charged(J1).slab_pages, 1, "six nodes in one slab page");
}

/// What a full object's index takes of its job. `aspis-boot` reserves this
/// for a server's keep memory, and its test has the same numbers.
#[test]
fn a_full_objects_index_takes_a_node_for_64() {
    let mut h = Host::two_jobs(16, 0);
    let mut r = Root::default();
    let mut at = 0;
    for (pages, slabs) in [
        (1, 1),
        (64, 1),
        (384, 1),
        (385, 2),
        (3_520, 8),
        (3_521, 9),
        (4_096, 10),
    ] {
        while at < pages {
            index::set(&mut h, J1, &mut r, at, resident(0x1000)).unwrap();
            at += 1;
        }
        assert_eq!(h.charged(J1).slab_pages, slabs, "{pages} pages");
    }
}

#[test]
fn insert_lookup_remove_at_every_height() {
    for h_ in 1..=MAX_HEIGHT {
        let page = span(h_) - 1;
        let mut h = Host::two_jobs(4, 0);
        let mut r = Root::default();
        assert_eq!(index::lookup(&h, &r, page), Entry::Absent);
        assert_eq!(
            index::set(&mut h, J1, &mut r, page, resident(0x5000)),
            Ok(Entry::Absent)
        );
        assert_eq!(r.height, h_);
        assert_eq!(index::lookup(&h, &r, page), resident(0x5000));
        assert_eq!(index::lookup(&h, &r, 0), Entry::Absent);
        // Replacing an entry needs no node.
        assert_eq!(
            index::set(&mut h, J1, &mut r, page, Entry::Pending(0x80)),
            Ok(resident(0x5000))
        );
        // Page 0 grows nothing at this height.
        index::set(&mut h, J1, &mut r, 0, Entry::Shared(0x40)).unwrap();
        assert_eq!(r.height, h_);
        assert_eq!(
            all(&h, &r),
            [(0, Entry::Shared(0x40)), (page, Entry::Pending(0x80))]
        );
        assert_eq!(
            index::set(&mut h, J1, &mut r, page, Entry::Absent),
            Ok(Entry::Pending(0x80))
        );
        assert_eq!(
            index::set(&mut h, J1, &mut r, 0, Entry::Absent),
            Ok(Entry::Shared(0x40))
        );
        assert_eq!(r, Root::default());
        assert_eq!(h.charged(J1).total(), 0);
        h.check();
    }
}

#[test]
fn growing_keeps_what_the_tree_held() {
    let mut h = Host::two_jobs(4, 0);
    let mut r = Root::default();
    index::set(&mut h, J1, &mut r, 5, resident(0x1000)).unwrap();
    assert_eq!(r.height, 1);
    // Each step up holds the old root at entry 0.
    for (page, height) in [(64, 2), (64 * 64 + 3, 3), (span(5) + 1, 6)] {
        index::set(&mut h, J1, &mut r, page, resident(0x2000 + page * 0x1000)).unwrap();
        assert_eq!(r.height, height);
        assert_eq!(index::lookup(&h, &r, 5), resident(0x1000));
    }
    assert_eq!(all(&h, &r).len(), 4);
}

#[test]
fn empty_nodes_are_freed() {
    let mut h = Host::two_jobs(4, 0);
    let mut r = Root::default();
    let pages = [3, 64 * 7 + 1, 64 * 64 * 9, span(4) + 77];
    for (i, &p) in pages.iter().enumerate() {
        index::set(&mut h, J1, &mut r, p, resident(0x1000 * (i as u64 + 1))).unwrap();
    }
    let nodes = |h: &Host| {
        let pg = h.taken.keys().copied().collect::<Vec<_>>();
        pg.iter()
            .map(|&p| kvm::slab::header(h, p).map_or(0, |x| x.used))
            .sum::<u64>()
    };
    let before = nodes(&h);
    // Removing one page frees exactly the nodes only it used.
    index::set(&mut h, J1, &mut r, span(4) + 77, Entry::Absent).unwrap();
    assert!(nodes(&h) < before);
    for &p in &pages[..3] {
        index::set(&mut h, J1, &mut r, p, Entry::Absent).unwrap();
    }
    assert_eq!(r, Root::default());
    assert_eq!(h.charged(J1).total(), 0);
    // Clearing an absent entry, in an empty tree or past its span, does
    // nothing.
    assert_eq!(
        index::set(&mut h, J1, &mut r, 9, Entry::Absent),
        Ok(Entry::Absent)
    );
    h.check();
}

#[test]
fn a_change_that_finds_no_memory_changes_nothing() {
    // J2 has no pages at all: the first node can't be had.
    let mut h = Host::two_jobs(4, 0);
    let mut r = Root::default();
    assert_eq!(
        index::set(&mut h, J2, &mut r, span(5), resident(0x1000)),
        Err(Status::NoMemory)
    );
    assert_eq!(r, Root::default());
    // Two slab pages hold 14 nodes. Page 0 takes one; then page 2^30 takes
    // five levels above it and five below the new root's entry 1: eleven.
    // A page on a third path needs five more, and only three are left.
    let mut h = Host::two_jobs(2, 0);
    let mut r = Root::default();
    index::set(&mut h, J1, &mut r, 0, resident(0x1000)).unwrap();
    index::set(&mut h, J1, &mut r, span(5), resident(0x2000)).unwrap();
    assert_eq!(r.height, 6);
    // The nodes it took go back to their slab page's free list; the tree,
    // its entries and the charges are as they were.
    let before = (r, all(&h, &r), h.charged(J1));
    assert_eq!(
        index::set(&mut h, J1, &mut r, 2 * span(5) + span(4), resident(0x3000)),
        Err(Status::NoMemory)
    );
    assert_eq!((r, all(&h, &r), h.charged(J1)), before);
    assert_eq!(index::lookup(&h, &r, 0), resident(0x1000));
    h.check();
}

#[test]
fn pin_count_stops_at_255_with_busy() {
    let mut h = Host::two_jobs(2, 0);
    let mut r = Root::default();
    index::set(&mut h, J1, &mut r, 7, resident(0x9000)).unwrap();
    for n in 1..=255u8 {
        assert_eq!(index::pin(&mut h, &r, 7, true), Ok(n));
    }
    assert_eq!(index::pin(&mut h, &r, 7, true), Err(Status::Busy));
    assert_eq!(index::pin(&mut h, &r, 7, false), Ok(254));
    // Only a page resident and owned is pinned.
    index::set(&mut h, J1, &mut r, 8, Entry::Shared(0x20)).unwrap();
    assert_eq!(index::pin(&mut h, &r, 8, true), Err(Status::NotResident));
    assert_eq!(index::pin(&mut h, &r, 9, true), Err(Status::NotResident));
    assert_eq!(
        index::pin(&mut h, &r, 1 << 30, true),
        Err(Status::NotResident)
    );
}

#[test]
fn root_fills_to_64_at_every_height_and_keeps_its_address() {
    for h_ in 1..=MAX_HEIGHT {
        let mut h = Host::two_jobs(64, 0);
        let mut r = Root::default();
        let step = span(h_ - 1);
        // The last entry first, so the tree has its height from the start.
        let mut node = 0;
        for (n, i) in (0..64u64).rev().enumerate() {
            index::set(&mut h, J1, &mut r, i * step, resident(0x1000 * (i + 1))).unwrap();
            if node == 0 {
                node = r.node;
            }
            assert_eq!((r.node, r.height, r.count as u64), (node, h_, n as u64 + 1));
        }
        assert_eq!(Root::from_words(r.node, r.shape_word()), r);
        for i in 0..64u64 {
            assert_eq!(index::lookup(&h, &r, i * step), resident(0x1000 * (i + 1)));
        }
    }
}

#[test]
fn next_steps_over_absent_subtrees() {
    let mut h = Host::two_jobs(16, 0);
    let mut r = Root::default();
    let pages = [1, span(3) + 5, MAX_PAGES - 1];
    for &p in &pages {
        index::set(&mut h, J1, &mut r, p, resident(0x1000)).unwrap();
    }
    let mut at = 0;
    let mut visits = 0u64;
    let mut found = Vec::new();
    loop {
        let n = index::next(&h, &r, at, MAX_PAGES, 1_000_000);
        visits += n.visits as u64;
        match n.found {
            Some((p, _)) => {
                found.push(p);
                at = n.resume;
            }
            None => break,
        }
    }
    assert_eq!(found, pages);
    // Bounded by the nodes present, each read at most once with a few
    // descents, never by the 2^36 pages of the range.
    let nodes = 1 + 3 * 5;
    assert!(visits <= nodes * (64 + 8), "{visits} visits");
    // A budget stops it, with where to go on.
    let n = index::next(&h, &r, 2, MAX_PAGES, 3);
    assert!(n.found.is_none() && n.resume > 2 && n.resume < MAX_PAGES);
    let m = index::next(&h, &r, n.resume, MAX_PAGES, 1_000_000);
    assert_eq!(m.found.map(|(p, _)| p), Some(pages[1]));
    // An empty tree, and a range past the span.
    let e = Root::default();
    assert_eq!(index::next(&h, &e, 0, 100, 10).found, None);
    assert_eq!(index::next(&h, &e, 0, 100, 10).resume, 100);
}

#[test]
fn update_rewrites_in_place() {
    let mut h = Host::two_jobs(2, 0);
    let mut r = Root::default();
    index::set(&mut h, J1, &mut r, 3, resident(0x4000)).unwrap();
    let old = index::update(&mut h, &r, 3, |e| match e {
        Entry::Resident { frame, pins, .. } => Entry::Resident {
            frame,
            dirty: true,
            accessed: true,
            pins,
        },
        e => e,
    });
    assert_eq!(old, Some(resident(0x4000)));
    assert!(matches!(
        index::lookup(&h, &r, 3),
        Entry::Resident {
            dirty: true,
            accessed: true,
            ..
        }
    ));
    assert_eq!(index::update(&mut h, &r, 4, |e| e), None);
    // It never makes an entry absent: that frees nodes, which is set's.
    assert_eq!(index::update(&mut h, &r, 3, |_| Entry::Absent), None);
    assert!(!index::lookup(&h, &r, 3).is_absent());
}

#[test]
fn random_changes_follow_a_model() {
    for run in 0..runs(20) {
        let mut rng = Lcg(0x1dc5 + run);
        let mut h = Host::two_jobs(64, 0);
        let mut r = Root::default();
        let mut model: BTreeMap<u64, Entry> = BTreeMap::new();
        // Pages clustered near a few bases, at every height.
        let bases = [0, 64 * 3, span(2) * 5, span(4) + 9, MAX_PAGES - 200];
        for _ in 0..300 {
            let page = bases[rng.below(5) as usize] + rng.below(130);
            let page = page.min(MAX_PAGES - 1);
            let e = match rng.below(4) {
                0 => Entry::Absent,
                1 => resident(0x1000 * (1 + rng.below(1 << 20))),
                2 => Entry::Shared(32 * (1 + rng.below(1 << 20))),
                _ => Entry::Pending(128 * (1 + rng.below(1 << 20))),
            };
            let old = index::set(&mut h, J1, &mut r, page, e).unwrap();
            let want = if e.is_absent() {
                model.remove(&page)
            } else {
                model.insert(page, e)
            };
            assert_eq!(old, want.unwrap_or(Entry::Absent), "run {run}, page {page}");
            assert_eq!(index::lookup(&h, &r, page), e);
            h.check();
        }
        assert_eq!(
            all(&h, &r),
            model.iter().map(|(&p, &e)| (p, e)).collect::<Vec<_>>()
        );
        for p in model.keys().copied().collect::<Vec<_>>() {
            index::set(&mut h, J1, &mut r, p, Entry::Absent).unwrap();
        }
        assert_eq!(r, Root::default());
        assert_eq!(h.charged(J1).total(), 0, "run {run}: nodes leaked");
    }
}
