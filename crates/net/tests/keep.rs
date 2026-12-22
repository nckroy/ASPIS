// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The identifiers of the node's addresses, and the record that outlives a
//! run of the server.

use core::net::Ipv6Addr;

use aspis_net::{
    Keep, Prefix,
    keep::{COUNTS, KEEP_OCTETS, is_reserved},
};

fn prefix(text: &str) -> Prefix {
    Prefix::slash_64(&text.parse::<Ipv6Addr>().unwrap())
}

#[test]
fn an_identifier_depends_on_everything() {
    let (a, b) = (prefix("2001:db8:1::"), prefix("2001:db8:2::"));
    let keep = Keep::new([1; 32]);
    let first = keep.address(&a, 0);
    assert_eq!(first, Keep::new([1; 32]).address(&a, 0));
    assert_eq!(first.1, 0);
    let low = |ip: Ipv6Addr| ip.to_bits() as u64;
    let others = [
        keep.address(&b, 0).0,
        keep.address(&a, 1).0,
        Keep::new([2; 32]).address(&a, 0).0,
    ];
    for other in others {
        assert_ne!(low(first.0), low(other));
    }
    assert!(a.contains(&first.0) && b.contains(&others[0]));
}

/// The formula, worked out once by hand with another SHA3-256 (Python's
/// hashlib): the label, the secret, the prefix's upper half, card 0 and the
/// count, and of the hash the last 8 octets.
#[test]
fn an_identifier_is_the_formulas() {
    let keep = Keep::new(core::array::from_fn(|i| i as u8));
    let (ip, count) = keep.address(&prefix("2001:db8:1:2::"), 3);
    assert_eq!(ip.to_string(), "2001:db8:1:2:e164:f262:4028:6961");
    assert_eq!(count, 3);
}

/// RFC 5453, and IANA's list.
#[test]
fn reserved_identifiers() {
    for (first, last) in [
        (0, 0),
        (0x0200_5eff_fe00_0000, 0x0200_5eff_feff_ffff),
        (0xfdff_ffff_ffff_ff80, 0xfdff_ffff_ffff_ffff),
    ] {
        assert!(is_reserved(first) && is_reserved(last));
        assert!(first == 0 || !is_reserved(first - 1));
        assert!(!is_reserved(last + 1));
    }
}

#[test]
fn a_record_reads_back() {
    let keep = Keep::new(core::array::from_fn(|i| i as u8));
    let record = keep.write();
    assert_eq!(record[..4], [0, 0, 0, 1]);
    // A page is longer than the record.
    let page = [&record[..], &[0xff; 100]].concat();
    assert_eq!(Keep::read(&page), Some(keep));
}

/// A run that ended while it wrote leaves a record that isn't one. The next
/// run then draws a new secret.
#[test]
fn a_damaged_record_is_none() {
    let record = Keep::new([7; 32]).write();
    for at in 0..KEEP_OCTETS {
        let mut bad = record;
        bad[at] ^= 1;
        assert_eq!(Keep::read(&bad), None, "octet {at}");
        assert_eq!(Keep::read(&record[..at]), None, "cut at {at}");
    }
    assert_eq!(Keep::read(&[0; 4096]), None, "a new page");
}

#[test]
fn a_debug_print_has_no_secret() {
    let text = format!("{:?}", Keep::new([0xab; 32]));
    assert!(!text.contains("171") && !text.contains("ab, "), "{text}");
    assert_eq!(COUNTS, 8);
}
