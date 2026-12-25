// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a new passphrase is refused for, and its hash.

use aspis_crypto::argon2::{Cost, Memory};
use aspis_interfaces::aspis::login::v1::types::Weakness;
use aspis_provider::passphrase::{check_new, derive, new_cost};
use aspis_seal::SealCost;

#[test]
fn the_rules_are_the_disks() {
    let of = |typed: &str| check_new(typed);
    assert_eq!(of("a horse on the third floor"), Ok(()));
    assert_eq!(of("abcde abcde abc"), Ok(()));
    assert_eq!(of("abcde abcde ab"), Err(Weakness::TOO_SHORT));
    assert_eq!(of(""), Err(Weakness::TOO_SHORT));
    let long: String = "abcde ".repeat(30);
    assert_eq!(of(&long[..128]), Ok(()));
    assert_eq!(of(&long[..129]), Err(Weakness::TOO_LONG));
    assert_eq!(of("abcdabcdabcdabcdabcd"), Err(Weakness::FEW_DIFFERENT));
    assert_eq!(of("correct horse battery staple"), Err(Weakness::LISTED));
    for bad in [
        "a h\u{f6}rse on the third floor",
        "a horse\ton the third floor",
    ] {
        assert_eq!(of(bad), Err(Weakness::CHARACTER));
    }
}

/// The hash is Argon2id's with one lane, as RFC 9106 has it, and nothing is
/// done to what was typed.
#[test]
fn the_hash_is_argon2id_of_what_was_typed() {
    let weak = SealCost::weak_for_tests();
    let mut memory = weak.reserve().unwrap();
    let cost = Cost::new(weak.memory_kib(), weak.passes()).unwrap();
    let mut other = Memory::new(cost).unwrap();
    // What isn't a passphrase at all is hashed as well.
    for typed in [
        "",
        "ab",
        "a horse on the third floor",
        "\u{f6}\u{0}",
        &"x".repeat(500),
    ] {
        let hash = derive(typed.as_bytes(), &[1; 16], weak, &mut memory).unwrap();
        let same = aspis_crypto::argon2::derive(typed.as_bytes(), &[1; 16], cost, &mut other);
        assert_eq!(&*hash, same.unwrap().as_bytes());
    }
    let hash = |typed: &[u8], salt| derive(typed, &[salt; 16], weak, &mut weak.reserve().unwrap());
    assert_ne!(hash(b"a", 1).unwrap(), hash(b"a", 2).unwrap());
    assert_ne!(hash(b"a", 1).unwrap(), hash(b"b", 1).unwrap());
}

#[test]
fn a_new_one_costs_what_the_record_says() {
    let cost = new_cost().unwrap();
    assert_eq!((cost.memory_kib(), cost.passes()), (65_536, 3));
}
