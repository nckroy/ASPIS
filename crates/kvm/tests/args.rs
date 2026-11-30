// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every C15 call's arguments are checked before anything else (kernel
//! specification, "Until C17: the test trap"): each bound at 0, at its
//! maximum, one past it, and at values that wrap.

use kvm::args::{
    self, DEFAULT_TIMEOUT, MapRights, Pages, Timeout, address_range, fetch_timeout, map_rights,
    object_range, object_size, pager_range,
};
use kvm::{MAX_PAGER_PAGES, MAX_PAGES, MAX_TIMEOUT, Status, USER_TOP};

const BAD: Result<Pages, Status> = Err(Status::InvalidArgument);

#[test]
fn pages_zero_is_refused() {
    assert_eq!(object_size(0), Err(Status::InvalidArgument));
    assert_eq!(object_range(0, 0, 10), BAD);
    assert_eq!(pager_range(0, 0, 10), BAD);
    assert_eq!(address_range(0x1000, 0), Err(Status::InvalidArgument));
}

#[test]
fn offset_plus_pages_past_the_size_is_refused() {
    assert_eq!(
        object_range(0, 10, 10),
        Ok(Pages {
            first: 0,
            count: 10
        })
    );
    assert_eq!(object_range(9, 1, 10).map(|p| p.end()), Ok(10));
    assert_eq!(object_range(9, 2, 10), BAD);
    assert_eq!(object_range(10, 1, 10), BAD);
    // Values that wrap.
    assert_eq!(object_range(u64::MAX, 2, 10), BAD);
    assert_eq!(object_range(2, u64::MAX, 10), BAD);
    assert_eq!(object_range(u64::MAX, u64::MAX, u64::MAX), BAD);
}

#[test]
fn size_at_2_36_is_accepted_and_past_it_refused() {
    assert_eq!(MAX_PAGES, 1 << 36);
    assert_eq!(object_size(1), Ok(1));
    assert_eq!(object_size(MAX_PAGES), Ok(MAX_PAGES));
    assert_eq!(object_size(MAX_PAGES + 1), Err(Status::InvalidArgument));
    assert_eq!(object_size(u64::MAX), Err(Status::InvalidArgument));
    assert!(object_range(MAX_PAGES - 1, 1, MAX_PAGES).is_ok());
    assert_eq!(object_range(0, 1, MAX_PAGES + 1), BAD);
}

#[test]
fn address_must_be_page_aligned() {
    assert_eq!(address_range(0, 1), Ok(0x1000));
    for va in [1, 0x800, 0x1008, USER_TOP - 1] {
        assert_eq!(
            address_range(va, 1),
            Err(Status::InvalidArgument),
            "{va:#x}"
        );
    }
}

#[test]
fn address_range_that_wraps_or_passes_2_48_is_refused() {
    assert_eq!(address_range(USER_TOP - 0x1000, 1), Ok(USER_TOP));
    assert_eq!(
        address_range(USER_TOP - 0x1000, 2),
        Err(Status::InvalidArgument)
    );
    assert_eq!(address_range(USER_TOP, 1), Err(Status::InvalidArgument));
    assert_eq!(address_range(0, USER_TOP / 0x1000), Ok(USER_TOP));
    assert_eq!(
        address_range(0, USER_TOP / 0x1000 + 1),
        Err(Status::InvalidArgument)
    );
    // A count whose bytes wrap, and an address whose end wraps.
    assert_eq!(address_range(0x1000, 1 << 52), Err(Status::InvalidArgument));
    assert_eq!(
        address_range(0xffff_ffff_ffff_f000, 2),
        Err(Status::InvalidArgument)
    );
}

#[test]
fn rights_with_other_bits_are_refused() {
    assert_eq!(
        map_rights(1),
        Ok(MapRights {
            write: false,
            exec: false
        })
    );
    assert_eq!(
        map_rights(3),
        Ok(MapRights {
            write: true,
            exec: false
        })
    );
    assert_eq!(
        map_rights(5),
        Ok(MapRights {
            write: false,
            exec: true
        })
    );
    for w in [8, 9, 1 << 63, u64::MAX, 0x11] {
        assert_eq!(map_rights(w), Err(Status::InvalidArgument), "{w:#x}");
    }
    // Every mapping is readable.
    for w in [0, 2, 4, 6] {
        assert_eq!(map_rights(w), Err(Status::InvalidArgument), "{w:#x}");
    }
}

#[test]
fn write_and_execute_is_refused() {
    assert_eq!(map_rights(7), Err(Status::InvalidArgument));
    assert_eq!(map_rights(6), Err(Status::InvalidArgument));
}

#[test]
fn timeout_at_2_62_accepted_and_past_it_refused() {
    assert_eq!(MAX_TIMEOUT, 1 << 62);
    assert_eq!(fetch_timeout(0), Ok(Timeout::Counts(0)));
    assert_eq!(fetch_timeout(MAX_TIMEOUT), Ok(Timeout::Counts(MAX_TIMEOUT)));
    assert_eq!(fetch_timeout(MAX_TIMEOUT + 1), Err(Status::InvalidArgument));
    assert_eq!(fetch_timeout(u64::MAX - 1), Err(Status::InvalidArgument));
    assert_eq!(args::default_timeout(MAX_TIMEOUT), Ok(MAX_TIMEOUT));
    assert_eq!(
        args::default_timeout(MAX_TIMEOUT + 1),
        Err(Status::InvalidArgument)
    );
    // The count stays below 2^63 for 290 years at 1 GHz, so a timeout
    // added to it never overflows (K52).
    assert!((1u64 << 63).checked_add(MAX_TIMEOUT).is_some());
}

#[test]
fn default_timeout_sentinel_needs_a_pager_backed_root() {
    // The sentinel itself is the call's to refuse, once it knows whether
    // the mapping's pages have a pager-backed root; here it parses.
    assert_eq!(fetch_timeout(DEFAULT_TIMEOUT), Ok(Timeout::Default));
    assert_eq!(DEFAULT_TIMEOUT, u64::MAX);
    // A pager's default can't be "default".
    assert_eq!(
        args::default_timeout(DEFAULT_TIMEOUT),
        Err(Status::InvalidArgument)
    );
}

#[test]
fn query_flags_other_than_bit_0_are_refused() {
    assert_eq!(args::query_flags(0), Ok(false));
    assert_eq!(args::query_flags(1), Ok(true));
    for w in [2, 3, 1 << 63, u64::MAX] {
        assert_eq!(args::query_flags(w), Err(Status::InvalidArgument));
        assert_eq!(args::pager_flags(w), Err(Status::InvalidArgument));
    }
    assert_eq!(args::pager_flags(1), Ok(true));
}

#[test]
fn pager_calls_take_1_to_64_pages() {
    assert_eq!(MAX_PAGER_PAGES, 64);
    assert!(pager_range(0, 1, 100).is_ok());
    assert!(pager_range(0, 64, 100).is_ok());
    assert_eq!(pager_range(0, 65, 100), BAD);
    assert_eq!(pager_range(40, 64, 100), BAD, "past the object");
    assert_eq!(pager_range(u64::MAX, 64, u64::MAX), BAD);
}

#[test]
fn supply_source_must_be_aligned_and_in_range() {
    assert_eq!(args::supply_source(0x4000, 64), Ok(0x4000 + 64 * 0x1000));
    assert_eq!(args::supply_source(0x4004, 1), Err(Status::InvalidArgument));
    assert_eq!(args::supply_source(USER_TOP - 0x1000, 1), Ok(USER_TOP));
    assert_eq!(
        args::supply_source(USER_TOP - 0x1000, 2),
        Err(Status::InvalidArgument)
    );
}

#[test]
fn device_size_bits_12_to_47_inside_the_untyped() {
    assert_eq!(args::device_object(12, 21), Ok(12));
    assert_eq!(args::device_object(21, 21), Ok(21));
    assert_eq!(args::device_object(47, 47), Ok(47));
    for bits in [0, 11, 22, 48, 64, u64::MAX] {
        assert_eq!(
            args::device_object(bits, 21),
            Err(Status::InvalidArgument),
            "{bits}"
        );
    }
    // Larger than the piece.
    assert_eq!(args::device_object(13, 12), Err(Status::InvalidArgument));
}

#[test]
fn word_size_4_or_8_aligned_below_2_48() {
    assert_eq!(args::word(0x1000, 4), Ok(4));
    assert_eq!(args::word(0x1004, 4), Ok(4));
    assert_eq!(args::word(0x1004, 8), Err(Status::Misaligned));
    assert_eq!(args::word(0x1002, 4), Err(Status::Misaligned));
    for size in [0, 1, 2, 3, 5, 16, u64::MAX] {
        assert_eq!(
            args::word(0x1000, size),
            Err(Status::InvalidArgument),
            "{size}"
        );
    }
    assert_eq!(args::word(USER_TOP - 8, 8), Ok(8));
    assert_eq!(args::word(USER_TOP, 8), Err(Status::InvalidArgument));
    assert_eq!(args::word(u64::MAX - 7, 8), Err(Status::InvalidArgument));
}

/// A key's five registers, from its 36 octets and 4 more.
fn key_words(o: &[u8; 40]) -> [u64; 5] {
    let mut w = [0u64; 5];
    for (i, x) in w.iter_mut().enumerate() {
        *x = u64::from_be_bytes(o[i * 8..i * 8 + 8].try_into().unwrap());
    }
    w
}

const KERNEL: [u8; 32] = [7; 32];

fn pager_octets(code: u16) -> [u8; 40] {
    let mut o = [0u8; 40];
    o[0] = 0x5a;
    o[33] = 1;
    o[34..36].copy_from_slice(&code.to_be_bytes());
    o
}

#[test]
fn fail_refuses_a_zero_code() {
    assert!(args::fail_key(&key_words(&pager_octets(1)), &KERNEL).is_ok());
    assert!(args::fail_key(&key_words(&pager_octets(0xffff)), &KERNEL).is_ok());
    assert_eq!(
        args::fail_key(&key_words(&pager_octets(0)), &KERNEL),
        Err(Status::InvalidArgument)
    );
    let k = args::fail_key(&key_words(&pager_octets(0x1234)), &KERNEL).unwrap();
    assert_eq!(&k[32..], &[0, 1, 0x12, 0x34]);
}

#[test]
fn fail_refuses_nonzero_trailing_octets() {
    for i in 36..40 {
        let mut o = pager_octets(1);
        o[i] = 1;
        assert_eq!(
            args::fail_key(&key_words(&o), &KERNEL),
            Err(Status::InvalidArgument)
        );
    }
}

#[test]
fn fail_refuses_the_kernels_fault_interface() {
    let mut o = pager_octets(1);
    o[..32].copy_from_slice(&KERNEL);
    assert_eq!(
        args::fail_key(&key_words(&o), &KERNEL),
        Err(Status::InvalidArgument)
    );
}
