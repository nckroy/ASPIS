// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The shared tables' sizes and the piece they need (K85).

use aspis_ksmmu::queue::{COMMANDS, EVENTS};
use aspis_ksmmu::size::{Role, streams};

#[test]
fn qemus_tables_need_8_mib() {
    // `iommu-map` gives streams 0 to 0xffff: 2^16 entries of 64 octets are
    // 4 MiB, and the two queues take it past that.
    let t = streams(0xffff, 16);
    assert_eq!(t.stream_bits(), 16);
    assert_eq!(
        t.sizes(),
        [
            (Role::StreamTable, 22),
            (Role::CommandQueue, 12),
            (Role::EventQueue, 12)
        ]
    );
    assert_eq!(t.total(), (4 << 20) + 0x2000);
    assert_eq!(t.need_bits(|_| false), 23);
    assert_eq!(1 << t.sizes()[1].1, COMMANDS.bytes());
    assert_eq!(1 << t.sizes()[2].1, EVENTS.bytes());
}

#[test]
fn the_table_holds_the_largest_stream() {
    let cases = [
        // A page at least: 64 entries.
        (0, 6),
        (1, 6),
        (63, 6),
        (64, 7),
        (127, 7),
        (0x7fff, 15),
        (0x8000, 16),
        (0xffff, 16),
        // Never more than 2^16.
        (0x1_0000, 16),
        (u32::MAX, 16),
    ];
    for (largest, bits) in cases {
        let t = streams(largest, 32);
        assert_eq!(t.stream_bits(), bits, "{largest:#x}");
        assert!(t.covers((1 << bits) - 1) && !t.covers(1 << bits));
        assert_eq!(t.covers(largest), largest <= 0xffff);
    }
}

#[test]
fn an_smmu_with_few_stream_bits_limits_the_table() {
    let t = streams(0xffff, 10);
    assert_eq!(t.stream_bits(), 10);
    assert!(t.covers(0x3ff) && !t.covers(0x400));
    // The table is still a page, but no transaction can name the rest.
    let t = streams(0xffff, 0);
    assert_eq!(t.stream_bits(), 6);
    assert!(t.covers(0) && !t.covers(1));
}

#[test]
fn need_bits_counts_what_is_missing() {
    let t = streams(0xffff, 16);
    // With the stream table made, two pages remain, then one.
    assert_eq!(t.need_bits(|r| r == Role::StreamTable), 13);
    assert_eq!(t.need_bits(|r| r != Role::EventQueue), 12);
    assert_eq!(t.need_bits(|r| r != Role::StreamTable), 22);
    assert_eq!(t.need_bits(|_| true), 12);
}

#[test]
fn a_piece_of_need_bits_fits_and_a_smaller_one_does_not() {
    for bits in 6..=16 {
        let t = streams((1u32 << bits) - 1, 16);
        // Every subset of the tables, from a fresh piece.
        for made in 0..8 {
            let is_made = |r: Role| made & 1 << r as u32 != 0;
            let need = t.need_bits(is_made);
            assert!(t.fits(0, 1 << need, is_made));
            if made != 7 && need > 12 {
                assert!(!t.fits(0, 1 << (need - 1), is_made), "{bits} {made}");
            }
        }
    }
}

#[test]
fn a_watermark_costs_alignment() {
    let t = streams(0xffff, 16);
    // From octet 1, the stream table starts at 4 MiB, and ends the piece.
    assert!(!t.fits(1, 8 << 20, |_| false));
    assert!(t.fits(1, 16 << 20, |_| false));
    // Nothing overflows.
    assert!(!t.fits(u64::MAX, u64::MAX, |_| false));
    assert!(!t.fits(u64::MAX - 0xfff, u64::MAX, |_| false));
    assert!(t.fits(5, 5, |_| true));
}
