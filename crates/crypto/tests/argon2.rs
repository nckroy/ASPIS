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

#[test]
fn openssl() {
    let v = vectors(include_str!("data/argon2id-openssl.json"));
    let mut real = 0;
    let mut ran = 0;
    for t in v.get("tests").as_array() {
        // The first has a salt of 8 octets, which src/kat.rs runs.
        let Ok(salt) = <[u8; SALT_LEN]>::try_from(field(t, "salt")) else {
            continue;
        };
        assert_eq!(number(t, "lanes"), 1);
        let cost = Cost::new(number(t, "memoryKiB"), number(t, "passes")).unwrap();
        let mut memory = Memory::new(cost).unwrap();
        let start = Instant::now();
        let key = derive(&field(t, "passphrase"), &salt, cost, &mut memory).unwrap();
        let name = t.get("tcId").as_str();
        println!("{name}: {:?}", start.elapsed());
        assert_eq!(key.as_bytes(), &array::<32>(t, "tag"), "{name}");
        ran += 1;
        real += u32::from((cost.memory_kib(), cost.passes()) == (256 << 10, 3));
    }
    assert_eq!((ran, real), (6, 1));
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
