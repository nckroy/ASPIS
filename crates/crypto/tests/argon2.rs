// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Argon2id through the public API: OpenSSL's tags
//! (`data/argon2id-openssl.json`), and what the secret types promise (ADR
//! 0069, rules 5 and 7). RFC 9106's own vector needs inputs that the API
//! doesn't take, so it is in `src/kat.rs`, and `fuzz/gate/tests/argon2.rs`
//! compares with a second implementation.

mod common;

use std::time::Instant;

use aspis_crypto::argon2::{Cost, DerivedKey, Memory, SALT_LEN, derive};
use common::{Value, array, field, vectors};
use subtle::ConstantTimeEq;
use zeroize::ZeroizeOnDrop;

fn number(t: &Value, key: &str) -> u32 {
    t.get(key).as_u64().try_into().unwrap()
}

/// Holds each of OpenSSL's tags whose cost `which` accepts to ours, and gives
/// those costs. The first tag has a salt of 8 octets, which `src/kat.rs`
/// runs.
fn openssl(which: impl Fn(Cost) -> bool) -> Vec<(u32, u32)> {
    let v = vectors(include_str!("data/argon2id-openssl.json"));
    let mut ran = Vec::new();
    for t in v.get("tests").as_array() {
        assert_eq!(number(t, "lanes"), 1);
        let cost = Cost::new(number(t, "memoryKiB"), number(t, "passes")).unwrap();
        let Ok(salt) = <[u8; SALT_LEN]>::try_from(field(t, "salt")) else {
            continue;
        };
        if !which(cost) {
            continue;
        }
        let mut memory = Memory::new(cost).unwrap();
        let start = Instant::now();
        let key = derive(&field(t, "passphrase"), &salt, cost, &mut memory).unwrap();
        let name = t.get("tcId").as_str();
        println!("{name}: {:?}", start.elapsed());
        assert_eq!(key.as_bytes(), &array::<32>(t, "tag"), "{name}");
        ran.push((cost.memory_kib(), cost.passes()));
    }
    ran
}

/// The least memory that `aspis-seal` accepts, in KiB.
const REAL_KIB: u32 = 64 << 10;

#[test]
fn openssl_at_real_costs() {
    let ran = openssl(|c| c.memory_kib() >= REAL_KIB);
    assert_eq!(ran, [(64 << 10, 3), (256 << 10, 3)]);
}

#[test]
fn openssl_at_weak_costs() {
    let ran = openssl(|c| c.memory_kib() < REAL_KIB);
    assert_eq!(ran, [(8, 1), (11, 2), (256, 1), (1024, 3)]);
}

#[test]
fn secrets_at_a_weak_cost() {
    fn zod<T: ZeroizeOnDrop>() {}
    fn ct<T: ConstantTimeEq + Eq>() {}
    zod::<Memory>();
    zod::<DerivedKey>();
    ct::<DerivedKey>();

    let cost = Cost::new(8, 1).unwrap();
    let mut memory = Memory::new(cost).unwrap();
    let mut key = |salt: u8| derive(b"words", &[salt; 16], cost, &mut memory).unwrap();
    let (a, b, c) = (key(1), key(1), key(2));
    assert!(bool::from(a.ct_eq(&b)));
    assert!(!bool::from(a.ct_eq(&c)));
    assert_eq!(a, b);
    assert_ne!(a, c);
    assert_eq!(format!("{a:?}"), "DerivedKey(..)");
    assert_eq!(format!("{memory:?}"), "Memory(8 KiB, ..)");
}
