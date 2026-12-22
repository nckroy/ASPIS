// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the ID registers say, and every reason to refuse an SMMU (Arm IHI
//! 0070 H.a, 6.3.1, 6.3.2, 6.3.4 and 6.3.6).

use aspis_ksmmu::caps::{Caps, Unusable};

/// QEMU 11.1.3's `IDR0`, `IDR1`, `IDR3` and `IDR5` on `virt,iommu=smmuv3`,
/// read through its monitor.
///
/// `IDR0`: `S2P` 0, `S1P` 1, `TTF` 0b10 (3:2), `COHACC` 4, `ASID16` 12,
/// `VMID16` 18, `TTENDIAN` 0b10 (22:21), `STALL_MODEL` 0b01 (25:24),
/// `TERM_MODEL` 26, `ST_LEVEL` 0b01 (28:27). `BTM` and `ATS` are 0.
/// `IDR1`: `SIDSIZE` 16, `EVENTQS` 19, `CMDQS` 19.
/// `IDR3`: `HAD` 2, `XNX` 4, `RIL` 10, `BBML` 0b10 (12:11).
/// `IDR5`: `OAS` 0b100, 44 bits, and all three granules (6:4).
const QEMU: [u32; 4] = [0x0d44_101b, 0x0273_0010, 0x0000_1414, 0x0000_0074];

fn decode(r: [u32; 4]) -> Result<Caps, Unusable> {
    Caps::decode(r[0], r[1], r[2], r[3])
}

/// QEMU's registers with register `i`'s bits `high:low` set to `v`.
fn with(i: usize, high: u32, low: u32, v: u32) -> [u32; 4] {
    let mask = ((1u64 << (high + 1)) - (1u64 << low)) as u32;
    let mut r = QEMU;
    r[i] = r[i] & !mask | v << low;
    r
}

#[test]
fn qemus_smmu_is_usable() {
    let c = decode(QEMU).unwrap();
    assert_eq!(
        c,
        Caps {
            oas_bits: 44,
            sid_bits: 16,
            stall_configurable: false,
            ats: false,
            btm: false,
            range_invalidation: true,
        }
    );
    assert_eq!(c.pa_bits(), 44);
    assert!(c.reaches(0) && c.reaches((1 << 44) - 1) && !c.reaches(1 << 44));
    // Without `ATS` and `BTM`, their control bits are reserved, and never
    // acknowledged.
    assert_eq!(c.cr0_atschk(), 0);
    assert_eq!(c.cr2(), 0b010);
}

#[test]
fn optional_features_are_reported() {
    let c = decode(with(0, 10, 10, 1)).unwrap();
    assert!(c.ats && !c.btm);
    assert_eq!(c.cr0_atschk(), 1 << 4);
    let c = decode(with(0, 5, 5, 1)).unwrap();
    assert!(c.btm && !c.ats);
    assert_eq!(c.cr2(), 0b110);
    assert!(decode(with(0, 25, 24, 0b00)).unwrap().stall_configurable);
    assert!(!decode(with(2, 10, 10, 0)).unwrap().range_invalidation);
}

#[test]
fn each_missing_feature_makes_an_smmu_unusable() {
    let cases = [
        // IDR0.
        (with(0, 1, 1, 0), Unusable::Stage1),
        (with(0, 3, 2, 0b00), Unusable::TableFormat),
        (with(0, 3, 2, 0b01), Unusable::TableFormat),
        (with(0, 22, 21, 0b01), Unusable::Endian),
        (with(0, 22, 21, 0b11), Unusable::Endian),
        (with(0, 25, 24, 0b10), Unusable::Stall),
        (with(0, 25, 24, 0b11), Unusable::Stall),
        (with(0, 12, 12, 0), Unusable::Asid),
        (with(0, 4, 4, 0), Unusable::Coherence),
        // IDR5.
        (with(3, 4, 4, 0), Unusable::Granule),
        // IDR1.
        (with(1, 29, 29, 1), Unusable::Preset),
        (with(1, 30, 30, 1), Unusable::Preset),
    ];
    for (r, why) in cases {
        assert_eq!(decode(r), Err(why), "{r:x?}");
    }
}

#[test]
fn queue_and_stream_sizes_have_bounds() {
    // Every value of `CMDQS` and `EVENTQS`: usable from the kernel's queue
    // size, 2^8 commands and 2^7 events, to the architecture's 2^19.
    for n in 0..32 {
        let c = decode(with(1, 25, 21, n));
        assert_eq!(c.is_ok(), (8..=19).contains(&n), "CMDQS {n}");
        assert!(c.is_ok() || c == Err(Unusable::CommandQueue));
        let e = decode(with(1, 20, 16, n));
        assert_eq!(e.is_ok(), (7..=19).contains(&n), "EVENTQS {n}");
        assert!(e.is_ok() || e == Err(Unusable::EventQueue));
    }
    for n in 0..64 {
        match decode(with(1, 5, 0, n)) {
            Ok(c) => assert!(n <= 32 && c.sid_bits as u32 == n),
            Err(e) => assert!(n > 32 && e == Unusable::StreamIds),
        }
    }
}

#[test]
fn either_table_endianness_choice_that_allows_little_is_usable() {
    assert!(decode(with(0, 22, 21, 0b00)).is_ok());
    assert!(decode(with(0, 22, 21, 0b10)).is_ok());
    // Both table formats, too.
    assert!(decode(with(0, 3, 2, 0b11)).is_ok());
}

#[test]
fn output_sizes_are_capped_at_the_tables_48_bits() {
    let sizes = [32, 36, 40, 42, 44, 48, 52, 56];
    for (code, bits) in sizes.into_iter().enumerate() {
        let c = decode(with(3, 2, 0, code as u32)).unwrap();
        assert_eq!(c.oas_bits, bits);
        assert_eq!(c.pa_bits(), bits.min(48));
        assert!(c.reaches((1 << bits.min(48)) - 1) && !c.reaches(1 << bits.min(48)));
    }
}

#[test]
fn registers_of_all_zeros_or_all_ones_are_refused() {
    // What a frame that isn't there reads as.
    assert_eq!(decode([0; 4]), Err(Unusable::Stage1));
    assert!(decode([u32::MAX; 4]).is_err());
}
