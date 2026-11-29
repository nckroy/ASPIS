// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot allocator: top-down, limited on request, sealed after boot (ADR
//! 0048, rule 1).

use kmem::boot_alloc::{AllocError, BootAlloc};
use kmem::memmap::ClassSet;

const PAGE: u64 = 4096;
const GIB: u64 = 1 << 30;

fn usable(ranges: &[(u64, u64)]) -> ClassSet {
    let mut s = ClassSet::new();
    for &(a, b) in ranges {
        s.insert(a, b).unwrap();
    }
    s
}

#[test]
fn pages_come_top_down_and_cross_to_the_next_range() {
    let mut a = BootAlloc::new();
    a.start(&usable(&[(0x1000, 0x3000), (0x10_0000, 0x10_2000)]))
        .unwrap();
    let got: Vec<u64> = (0..4).map(|_| a.alloc(None).unwrap()).collect();
    assert_eq!(got, [0x10_1000, 0x10_0000, 0x2000, 0x1000]);
    assert_eq!(a.alloc(None), Err(AllocError::Exhausted));
    assert_eq!(a.taken().total(), 4 * PAGE);
    assert!(a.free().is_empty());
}

#[test]
fn a_limit_is_honored() {
    let mut a = BootAlloc::new();
    // RAM from 1 GiB to 6 GiB; the bootstrap identity map reaches 4 GiB.
    a.start(&usable(&[(GIB, 6 * GIB)])).unwrap();
    let early = Some((GIB, 4 * GIB));
    assert_eq!(a.alloc(early), Ok(4 * GIB - PAGE));
    assert_eq!(a.alloc(early), Ok(4 * GIB - 2 * PAGE));
    // Unlimited, it takes from the very top.
    assert_eq!(a.alloc(None), Ok(6 * GIB - PAGE));
    // The taken pages and the free ones still add up.
    assert_eq!(a.taken().total() + a.free().total(), 5 * GIB);
    // A limit with no usable RAM in it.
    assert_eq!(a.alloc(Some((0, GIB))), Err(AllocError::Exhausted));
    // A limit narrower than a page.
    assert_eq!(
        a.alloc(Some((GIB, GIB + 0x800))),
        Err(AllocError::Exhausted)
    );
}

#[test]
fn a_sealed_allocator_refuses_every_request() {
    let mut a = BootAlloc::new();
    a.start(&usable(&[(0, 16 * PAGE)])).unwrap();
    a.alloc(None).unwrap();
    a.seal();
    assert!(a.is_sealed());
    assert_eq!(a.alloc(None), Err(AllocError::Sealed));
    assert_eq!(a.alloc(Some((0, 16 * PAGE))), Err(AllocError::Sealed));
    // What it never handed out is left for untyped memory.
    assert_eq!(a.free().as_slice(), &[(0, 15 * PAGE)]);
    assert_eq!(a.taken().as_slice(), &[(15 * PAGE, 16 * PAGE)]);
}

#[test]
fn alloc_run_alignment_highest_first() {
    // C13b: runs of pages with an alignment, for the interrupt table and
    // the LPI tables. RAM from 0x10_0000 to 0x13_5000.
    let mut a = BootAlloc::new();
    a.start(&usable(&[(0x10_0000, 0x13_5000)])).unwrap();
    // The highest 64 KiB-aligned page: 0x13_0000.
    assert_eq!(a.alloc_run(1, 0x1_0000), Ok(0x13_0000));
    // The highest 2 pages aligned to 4 KiB: above it, from the pages the
    // alignment left free.
    assert_eq!(a.alloc_run(2, PAGE), Ok(0x13_3000));
    // An alignment below a page is a page; a single page as alloc gives.
    assert_eq!(a.alloc_run(1, 1), Ok(0x13_2000));
    // A run of 4 aligned to 16 KiB doesn't fit the one page left above, so
    // it comes from below.
    assert_eq!(a.alloc_run(4, 0x4000), Ok(0x12_c000));
    assert_eq!(a.alloc(None), Ok(0x13_1000));
}

#[test]
fn alloc_run_keeps_untaken_pages_free() {
    let mut a = BootAlloc::new();
    a.start(&usable(&[(0x10_0000, 0x13_5000)])).unwrap();
    assert_eq!(a.alloc_run(1, 0x1_0000), Ok(0x13_0000));
    // The pages above the run, 0x13_1000 to 0x13_5000, stay free.
    assert_eq!(a.taken().as_slice(), &[(0x13_0000, 0x13_1000)]);
    assert_eq!(
        a.free().as_slice(),
        &[(0x10_0000, 0x13_0000), (0x13_1000, 0x13_5000)]
    );
    assert_eq!(a.taken().total() + a.free().total(), 0x3_5000);
}

#[test]
fn alloc_run_exhausted() {
    let mut a = BootAlloc::new();
    // Two ranges, neither holding 4 aligned pages, though 5 pages are free.
    a.start(&usable(&[(0x1000, 0x4000), (0x10_1000, 0x10_3000)]))
        .unwrap();
    assert_eq!(a.alloc_run(4, PAGE), Err(AllocError::Exhausted));
    // A run must fit in one range: 3 pages fit only the lower one.
    assert_eq!(a.alloc_run(3, PAGE), Ok(0x1000));
    // No 64 KiB-aligned page is free.
    assert_eq!(a.alloc_run(1, 0x1_0000), Err(AllocError::Exhausted));
    // A run of 0, an alignment not a power of two, an overflowing length.
    assert_eq!(a.alloc_run(0, PAGE), Err(AllocError::Exhausted));
    assert_eq!(a.alloc_run(1, 3 * PAGE), Err(AllocError::Exhausted));
    assert_eq!(a.alloc_run(u64::MAX, PAGE), Err(AllocError::Exhausted));
    assert_eq!(a.free().total(), 2 * PAGE);
}

#[test]
fn alloc_run_sealed() {
    let mut a = BootAlloc::new();
    a.start(&usable(&[(0, 16 * PAGE)])).unwrap();
    a.seal();
    assert_eq!(a.alloc_run(1, PAGE), Err(AllocError::Sealed));
    assert_eq!(a.alloc_run(0, 3), Err(AllocError::Sealed));
    assert_eq!(a.free().total(), 16 * PAGE);
}

#[test]
fn alloc_run_passes_over_a_split_the_free_set_cant_hold() {
    // 250 small usable ranges and a 1 GiB one above them: 251 ranges, near
    // the free set's bound of 256. Each 64 KiB-aligned pending table,
    // the first included, leaves a gap above it, since the page-aligned
    // runs before it leave the range's end off a 64 KiB boundary: it
    // splits the 1 GiB range, until the set is full. Then a run at a range's 64 KiB-aligned base, which
    // splits nothing, is taken instead: first the 1 GiB range's, then a
    // small range's. Every core's table fits.
    let mut s = ClassSet::new();
    for i in 0..250u64 {
        let b = 0x100_0000 + i * 0x2_0000;
        s.insert(b, b + 0x1_0000).unwrap();
    }
    s.insert(GIB, 2 * GIB).unwrap();
    let mut a = BootAlloc::new();
    a.start(&s).unwrap();
    let total = a.free().total();
    for _ in 0..30 {
        a.alloc(None).unwrap();
    }
    // The interrupt table and the LPI property table, then 8 pending
    // tables, as `irq::state::reserve` takes them.
    a.alloc_run(267, PAGE).unwrap();
    a.alloc_run(2, PAGE).unwrap();
    let mut taken = Vec::new();
    for _ in 0..8 {
        let p = a.alloc_run(1, 0x1_0000).unwrap();
        assert!(p.is_multiple_of(0x1_0000), "{p:#x}");
        assert!(a.free().as_slice().len() <= kmem::memmap::CLASS_RANGES);
        taken.push(p);
    }
    // Five from the top of the 1 GiB range, then its base, then a small
    // range's base.
    assert!(taken[..5].iter().all(|&p| p > 2 * GIB - 0x100_0000));
    assert_eq!(taken[5], GIB);
    assert!(taken[6] < GIB && taken[7] < GIB);
    assert_eq!(a.free().as_slice().len(), kmem::memmap::CLASS_RANGES);
    assert_eq!(a.taken().total() + a.free().total(), total);
}

#[test]
fn alloc_run_full_when_every_run_would_split() {
    // 256 ranges, each holding one 64 KiB-aligned page with free pages on
    // both sides, so every run splits a range, and the set is full: the
    // request fails Full, and changes nothing.
    let mut s = ClassSet::new();
    for i in 0..256u64 {
        let b = 0x100_0000 + i * 0x4_0000;
        s.insert(b + PAGE, b + 0x1_2000).unwrap();
    }
    let mut a = BootAlloc::new();
    a.start(&s).unwrap();
    let before = a.free().clone();
    assert_eq!(a.alloc_run(1, 0x1_0000), Err(AllocError::Full));
    assert_eq!(a.free().as_slice(), before.as_slice());
    assert!(a.taken().as_slice().is_empty());
    // A run that ends at a range's end splits nothing, and is taken.
    assert_eq!(
        a.alloc_run(1, PAGE),
        Ok(0x100_0000 + 255 * 0x4_0000 + 0x1_1000)
    );
    // Single pages come from a range's end, so the free set never fills.
    assert!(a.alloc(None).is_ok());
}
