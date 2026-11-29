// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The LPIs the kernel takes, their tables and their bitmap (C13b; kernel
//! specification K37).

use kirq::lpi::{
    self, BITMAP_WORDS, LPI_COUNT, PENDING_ALIGN, PENDING_BYTES, PROPERTY_BYTES, PROPERTY_DISABLED,
    PROPERTY_ENABLED,
};
use kirq::regs::gicd;

/// A `GICD_TYPER` with `LPIS`, `IDbits` and `num_LPIs`.
fn typer(lpis: bool, id_bits: u32, num_lpis: u32) -> u32 {
    let lpis = if lpis { gicd::TYPER_LPIS } else { 0 };
    lpis | ((id_bits - 1) << gicd::TYPER_IDBITS_SHIFT)
        | (num_lpis << gicd::TYPER_NUM_LPIS_SHIFT)
        | 8
}

#[test]
fn lpi_count_from_typer() {
    // No LPIS: none, whatever IDbits says.
    assert_eq!(lpi::available(typer(false, 16, 0)), 0);
    assert_eq!(lpi::count(typer(false, 16, 0), true), 0);
    // 13 ID bits leave no LPI; 14 and 16 allow 8192 or more.
    assert_eq!(lpi::available(typer(true, 13, 0)), 0);
    assert_eq!(lpi::count(typer(true, 13, 0), true), 0);
    assert_eq!(lpi::count(typer(true, 14, 0), true), 8192);
    assert_eq!(lpi::available(typer(true, 16, 0)), 65536 - 8192);
    assert_eq!(lpi::count(typer(true, 16, 0), true), LPI_COUNT);
    // num_LPIs 0 leaves IDbits alone; 9 allows 1024, too few; 12 and 13
    // allow 8192 and 16384.
    assert_eq!(lpi::available(typer(true, 16, 9)), 1024);
    assert_eq!(lpi::count(typer(true, 16, 9), true), 0);
    assert_eq!(lpi::count(typer(true, 16, 12), true), 8192);
    assert_eq!(lpi::available(typer(true, 16, 13)), 16384);
    assert_eq!(lpi::count(typer(true, 16, 13), true), 8192);
    // A core without PLPIS: none.
    assert_eq!(lpi::count(typer(true, 16, 0), false), 0);
    assert!(lpi::plpis(1) && !lpi::plpis(0xffff_ffff_ffff_fffe));
    // QEMU's GICv3: LPIS, 16 ID bits, num_LPIs 0.
    assert_eq!(lpi::count(0x0078_0000 | gicd::TYPER_LPIS | 8, true), 8192);
}

#[test]
fn shareability_readbacks() {
    // Each readback of bits 11:10, after the kernel wrote Inner Shareable
    // write-back: (rewrite non-cacheable, clean each write to the PoC).
    let written = lpi::propbaser(0x4_1234_5000, true);
    let cases = [
        (0b00, true, true),
        (0b01, false, false),
        (0b10, false, true),
        (0b11, true, true),
    ];
    for (share, nc, flush) in cases {
        let readback = written & !(3 << 10) | share << 10;
        assert_eq!(lpi::shareability(readback), share);
        assert_eq!(lpi::rewrite_nc(readback), nc, "{share:#04b}");
        assert_eq!(lpi::needs_flush(readback), flush, "{share:#04b}");
    }
}

/// A base register that reads back what was written, with its
/// shareability replaced by `share`: the writes it took, and the
/// programming's result.
fn programmed(cacheable: bool, share: u64) -> (Vec<u64>, lpi::Programmed) {
    let pa = 0x4_1234_0000;
    let mut writes = Vec::new();
    let p = lpi::program(cacheable, |c| {
        let v = lpi::pendbaser(pa, c);
        writes.push(v);
        v & !(3 << 10) | share << 10
    });
    (writes, p)
}

#[test]
fn programming_picks_the_value_and_the_flush() {
    // The glue in `GICR_PROPBASER`'s, `GICR_PENDBASER`'s, `GITS_CBASER`'s
    // and `GITS_BASER<n>`'s programming, for each readback of bits 11:10
    // after the write-back value: (rewritten non-cacheable, cleaned).
    let pa = 0x4_1234_0000;
    let (wb, nc) = (lpi::pendbaser(pa, true), lpi::pendbaser(pa, false));
    let cases = [
        (0b00, true, true),
        (0b01, false, false),
        (0b10, false, true),
        (0b11, true, true),
    ];
    for (share, rewrite, flush) in cases {
        let (writes, p) = programmed(true, share);
        let want: &[u64] = if rewrite { &[wb, nc] } else { &[wb] };
        assert_eq!(writes, want, "{share:#04b}");
        assert_eq!(p.cacheable, !rewrite, "{share:#04b}");
        assert_eq!(p.flush, flush, "{share:#04b}");
        assert_eq!(lpi::shareability(p.readback), share, "{share:#04b}");
    }
    // A redistributor after one that was rewritten non-cacheable writes
    // that at once, and only once; its writes are cleaned.
    for share in 0..4 {
        let (writes, p) = programmed(false, share);
        assert_eq!(writes, [nc], "{share:#04b}");
        assert!(!p.cacheable);
        assert_eq!(p.flush, share != 1);
    }
}

#[test]
fn propbaser_idbits() {
    let pa = 0x4_1234_5000;
    let v = lpi::propbaser(pa, true);
    assert_eq!(v & 0x1f, 13, "14 ID bits");
    assert_eq!((v >> 7) & 7, 0b111, "inner write-back");
    assert_eq!(lpi::shareability(v), 1);
    assert_eq!(v & 0x000f_ffff_ffff_f000, pa);
    assert_eq!(v >> 56 & 7, 0, "outer the same as inner");
    // The non-coherent rewrite.
    let v = lpi::propbaser(pa, false);
    assert_eq!((v >> 7) & 7, 0b001);
    assert!(lpi::rewrite_nc(v) && lpi::needs_flush(v));
    let v = lpi::propbaser(pa, true);
    assert!(!lpi::rewrite_nc(v) && !lpi::needs_flush(v));
    // Processor numbers, for an ITS without PTA.
    assert_eq!(lpi::processor_number(0x0000_0102_0000_0300), 3);
    assert_eq!(lpi::processor_number(0xffff_ff00), 0xffff);
}

#[test]
fn property_byte() {
    assert_eq!(PROPERTY_DISABLED, 0xa2);
    assert_eq!(PROPERTY_ENABLED, 0xa3);
    assert_eq!(lpi::property(true) & !1, kirq::PRIORITY | 2);
    assert_eq!(PROPERTY_BYTES, 8192);
}

#[test]
fn pending_table_size_and_alignment() {
    assert_eq!(PENDING_BYTES, 2048);
    assert_eq!(PENDING_ALIGN, 64 * 1024);
    let pa = 0x4_0003_0000;
    let v = lpi::pendbaser(pa, true);
    assert_eq!(v & 1 << 62, 1 << 62, "PTZ: the table is zero");
    assert_eq!(v & 0x000f_ffff_ffff_0000, pa);
    assert_eq!(v & 0xffff & !0xf80 & !0xc00, 0, "no address bits below 16");
    assert_eq!((lpi::pendbaser(pa, false) >> 7) & 7, 0b001);
}

#[test]
fn bitmap_alloc_free_contiguous_first_fit() {
    let mut bm = [0u64; BITMAP_WORDS];
    assert_eq!(BITMAP_WORDS * 64, 8192);
    assert_eq!(lpi::alloc(&mut bm, 8192, 4), Some(0));
    assert_eq!(lpi::alloc(&mut bm, 8192, 64), Some(4));
    assert_eq!(lpi::alloc(&mut bm, 8192, 1), Some(68));
    // A freed hole is reused only by a request it holds.
    lpi::free(&mut bm, 0, 4);
    assert_eq!(lpi::alloc(&mut bm, 8192, 5), Some(69));
    assert_eq!(lpi::alloc(&mut bm, 8192, 3), Some(0));
    assert_eq!(lpi::alloc(&mut bm, 8192, 1), Some(3));
    assert!(lpi::is_set(&bm, 3) && lpi::is_set(&bm, 73) && !lpi::is_set(&bm, 74));
    // A run across a word boundary.
    lpi::free(&mut bm, 60, 10);
    assert_eq!(lpi::alloc(&mut bm, 8192, 10), Some(60));
    assert_eq!(lpi::alloc(&mut bm, 8192, 0), None);
}

#[test]
fn bitmap_exhaustion() {
    let mut bm = [0u64; BITMAP_WORDS];
    for i in 0..128 {
        assert_eq!(lpi::alloc(&mut bm, 8192, 64), Some(64 * i));
    }
    assert_eq!(lpi::alloc(&mut bm, 8192, 1), None);
    lpi::free(&mut bm, 8191, 1);
    assert_eq!(lpi::alloc(&mut bm, 8192, 2), None);
    assert_eq!(lpi::alloc(&mut bm, 8192, 1), Some(8191));
    // The total bounds the search, and bits past the slice are ignored.
    let mut small = [0u64; 1];
    assert_eq!(lpi::alloc(&mut small, 10, 11), None);
    assert_eq!(lpi::alloc(&mut small, 1000, 64), Some(0));
    assert_eq!(lpi::alloc(&mut small, 1000, 1), None);
    lpi::set_range(&mut small, 60, 100, false);
    assert_eq!(small[0], (1 << 60) - 1);
    assert!(!lpi::is_set(&small, 1000));
}
