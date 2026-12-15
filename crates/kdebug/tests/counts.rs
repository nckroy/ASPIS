// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The slot counts (`aspis_kdebug::counts`; kernel specification K70):
//! read from `ID_AA64DFR0_EL1`, the minimum over the online cores, capped,
//! and none before the bring-up settles.

use aspis_kdebug::counts::{
    Counts, MAX_BREAKPOINTS, MAX_WATCHPOINTS, has_double_lock, has_fine_grained_traps, implemented,
    published,
};

/// An `ID_AA64DFR0_EL1` with `brps` and `wrps` (the counts less one) and
/// `double_lock`'s field.
fn dfr0(brps: u64, wrps: u64, double_lock: u64) -> u64 {
    brps << 12 | wrps << 20 | double_lock << 36
}

const fn counts(breakpoints: u8, watchpoints: u8) -> Counts {
    Counts {
        breakpoints,
        watchpoints,
    }
}

#[test]
fn implemented_counts_are_the_fields_plus_one() {
    for brps in 0..16 {
        for wrps in 0..16 {
            // Other fields set, so only the two count.
            let id = dfr0(brps, wrps, 0xf) | 0xf << 28 | 0xff;
            assert_eq!(
                implemented(id),
                counts(brps as u8 + 1, wrps as u8 + 1),
                "BRPs {brps}, WRPs {wrps}"
            );
        }
    }
    // QEMU's cortex-a72 and max: 6 breakpoints and 4 watchpoints.
    assert_eq!(implemented(dfr0(5, 3, 0)), counts(6, 4));
}

#[test]
fn capped_at_what_a_thread_holds() {
    assert_eq!(MAX_BREAKPOINTS, 6);
    assert_eq!(MAX_WATCHPOINTS, 4);
    assert_eq!(counts(16, 16).capped(), counts(6, 4));
    assert_eq!(counts(2, 2).capped(), counts(2, 2));
    assert_eq!(counts(6, 4).capped(), counts(6, 4));
    assert_eq!(counts(7, 3).capped(), counts(6, 3));
}

#[test]
fn double_lock_and_fine_grained_traps() {
    // DoubleLock: 0 is implemented, 0b1111 isn't.
    assert!(has_double_lock(dfr0(5, 3, 0)));
    assert!(!has_double_lock(dfr0(5, 3, 0xf)));
    // FGT: any nonzero value.
    assert!(!has_fine_grained_traps(0));
    assert!(!has_fine_grained_traps(!(0xf << 56)));
    assert!(has_fine_grained_traps(1 << 56));
    assert!(has_fine_grained_traps(2 << 56));
}

#[test]
fn published_counts() {
    let cores = [counts(6, 4), counts(16, 16), counts(4, 2), counts(6, 4)];
    // None until the bring-up has settled.
    assert_eq!(published(false, cores), Counts::NONE);
    // Then the minimum, capped.
    assert_eq!(published(true, cores), counts(4, 2));
    assert_eq!(published(true, [counts(16, 16)]), counts(6, 4));
    assert_eq!(
        published(true, [counts(16, 2), counts(3, 16)]),
        counts(3, 2)
    );
    // No core at all: none.
    assert_eq!(published(true, []), Counts::NONE);
}

#[test]
fn counts_round_trip_through_a_word() {
    for b in 0..=16 {
        for w in 0..=16 {
            let c = counts(b, w);
            assert_eq!(Counts::from_u16(c.to_u16()), c);
        }
    }
    assert_eq!(Counts::NONE.to_u16(), 0);
    assert_eq!(counts(6, 4).to_u16(), 0x0406);
}
