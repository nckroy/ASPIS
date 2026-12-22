// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The record: what is encoded decodes to the same manifest, and octets
//! cut or added anywhere are refused.

mod common;

use aspis_boot::manifest::types::Manifest;
use aspis_boot::{decode, encode, encoded_len};
use common::{manifest, manifest_of};

fn octets(m: &Manifest<'_>) -> Vec<u8> {
    let mut b = vec![0xee; encoded_len(m).expect("encodes")];
    let n = encode(m, &mut b).expect("encodes").len();
    assert_eq!(n, b.len());
    b
}

#[test]
fn what_is_encoded_decodes_to_the_same() {
    for m in [manifest(), manifest_of(Vec::new())] {
        let b = octets(&m);
        let back = decode(&b).expect("decodes");
        assert_eq!(back, m);
        // The decoded views encode to the same octets.
        assert_eq!(octets(&back), b);
    }
}

#[test]
fn octets_cut_or_added_anywhere_are_refused() {
    for m in [manifest(), manifest_of(Vec::new())] {
        let mut b = octets(&m);
        for n in 0..b.len() {
            assert!(decode(&b[..n]).is_err(), "cut to {n} of {}", b.len());
        }
        b.push(0);
        assert!(decode(&b).is_err(), "an octet added");
    }
}

/// Every octet changed is refused or gives another manifest: none is
/// ignored.
#[test]
fn no_octet_is_ignored() {
    let m = manifest();
    let b = octets(&m);
    for i in 0..b.len() {
        for bit in [0x01, 0x80] {
            let mut c = b.clone();
            c[i] ^= bit;
            assert!(decode(&c) != Ok(m.clone()), "octet {i} with {bit:#x}");
        }
    }
}

#[test]
fn a_buffer_too_small_is_refused() {
    let m = manifest();
    let n = encoded_len(&m).expect("encodes");
    assert!(encode(&m, &mut vec![0; n - 1]).is_err());
}
