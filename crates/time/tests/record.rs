// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Record`]: its octets, and what is refused.

use aspis_time::{
    clock::LARGEST_OFFSET_ERROR,
    record::{BadRecord, FROM_REALM, RECORD_MAX, Record, Trust},
};

/// The last second of 9999.
const LAST: i64 = 253_402_300_799;

fn with(floor: i64, offset_ms: i64, error_ms: u32) -> Record {
    Record {
        floor,
        trust: Some(Trust {
            offset_ms,
            error_ms,
        }),
        hops: 0,
    }
}

#[test]
fn a_record_is_what_the_interface_says() {
    // Big-endian and of fixed width (ADR 0062), written out by hand.
    let bare = Record {
        floor: 0x0102_0304,
        trust: None,
        hops: 0,
    };
    assert_eq!(
        bare.encode().unwrap().octets(),
        [0, 0, 0, 0, 1, 2, 3, 4, 0, 0]
    );
    assert_eq!(
        with(1, -2, 0x0506).encode().unwrap().octets(),
        [
            0, 0, 0, 0, 0, 0, 0, 1, 1, 255, 255, 255, 255, 255, 255, 255, 254, 0, 0, 5, 6, 0
        ]
    );
}

/// Who vouched is the last octet, and a time from further away than the
/// realm's founding node was never taken.
#[test]
fn a_record_says_whose_time_it_was() {
    for bare in [true, false] {
        let mut record = with(1, -2, 3);
        if bare {
            record.trust = None;
        }
        for hops in [0, 1, 2, 255] {
            let octets = Record { hops, ..record }.encode().unwrap();
            assert_eq!(octets.octets().last(), Some(&hops));
            let want = if hops <= FROM_REALM {
                Ok(Record { hops, ..record })
            } else {
                Err(BadRecord::Hops)
            };
            assert_eq!(Record::decode(octets.octets()), want);
        }
    }
}

/// The form from before the field, 9 or 21 octets long, is no record.
#[test]
fn a_record_without_the_hops_is_none() {
    for record in [
        with(1, -2, 3),
        Record {
            trust: None,
            ..with(1, 0, 0)
        },
    ] {
        let octets = record.encode().unwrap();
        let (_, old) = octets.octets().split_last().unwrap();
        assert!([9, 21].contains(&old.len()));
        assert_eq!(Record::decode(old), Err(BadRecord::Malformed));
    }
}

#[test]
fn a_record_comes_back() {
    let most = (LARGEST_OFFSET_ERROR / 1_000_000) as u32;
    for record in [
        Record {
            floor: 0,
            trust: None,
            hops: 0,
        },
        Record {
            floor: LAST,
            trust: None,
            hops: 0,
        },
        with(1, 0, 0),
        with(LAST, i64::MAX, most),
        with(0, i64::MIN, most),
    ] {
        let octets = record.encode().unwrap();
        assert!(octets.octets().len() <= RECORD_MAX);
        assert_eq!(Record::decode(octets.octets()), Ok(record));
    }
    assert_eq!(with(0, 0, 0).encode().unwrap().octets().len(), RECORD_MAX);
}

#[test]
fn a_damaged_record_is_refused() {
    let good = with(5, 6, 7).encode().unwrap();
    let good = good.octets();
    for len in 0..good.len() {
        let bad = Record::decode(&good[..len]);
        assert_eq!(bad, Err(BadRecord::Malformed), "{len} octets");
    }
    let mut long = good.to_vec();
    long.push(0);
    assert_eq!(Record::decode(&long), Err(BadRecord::Malformed));
    let mut presence = good.to_vec();
    presence[8] = 2;
    assert_eq!(Record::decode(&presence), Err(BadRecord::Malformed));

    for (floor, want) in [(-1, false), (0, true), (LAST, true), (LAST + 1, false)] {
        let record = Record {
            floor,
            trust: None,
            hops: 0,
        };
        let got = Record::decode(record.encode().unwrap().octets());
        assert_eq!(
            got,
            if want {
                Ok(record)
            } else {
                Err(BadRecord::Floor)
            }
        );
    }
    // An error that no confirmation leaves.
    let most = (LARGEST_OFFSET_ERROR / 1_000_000) as u32;
    for error in [most + 1, u32::MAX] {
        let got = Record::decode(with(5, 6, error).encode().unwrap().octets());
        assert_eq!(got, Err(BadRecord::Error));
    }
}
