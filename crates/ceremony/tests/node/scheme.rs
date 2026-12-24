// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The composite scheme over the committed **TEST keys,** with signatures
//! that are remembered.
//!
//! A signature is a real one, since every certificate, request and root is
//! verified for real. Making one takes 9 ms and verifying it 0.4 ms. So each
//! is made once in a test's process, for its key, digest and context, and
//! with random octets that follow from them.

use std::{
    cell::Cell,
    collections::HashMap,
    hash::Hash,
    sync::{LazyLock, Mutex},
};

use aspis_crypto::{
    composite::{CompositeSigningKey, PREHASH_LEN, RANDOMNESS_LEN},
    hash::sha512,
};
use aspis_keys::{
    Composite, PrivateKey, Scheme,
    job::Found,
    scheme::{Signature, Statement},
};

/// The test keys, which searches find in this order.
pub static KEYS: LazyLock<Vec<CompositeSigningKey>> = LazyLock::new(|| {
    super::super::common::keys()
        .iter()
        .map(|k| k.open())
        .collect()
});

/// The public keys' octets.
pub static PUBLIC: LazyLock<Vec<Vec<u8>>> = LazyLock::new(|| {
    let octets = |k: &CompositeSigningKey| k.verifying_key().to_bytes().to_vec();
    KEYS.iter().map(octets).collect()
});

/// Which key this is.
pub fn place(public: &[u8]) -> Option<usize> {
    PUBLIC.iter().position(|key| key == public)
}

/// What a search finds when it finds the `n`th key.
pub fn found(n: usize) -> Found {
    Found::of(&KEYS[n])
}

/// The `n`th key's private octets, which no log may have.
pub fn private(n: usize) -> PrivateKey {
    PrivateKey::of(&KEYS[n])
}

type Memory<K, V> = LazyLock<Mutex<HashMap<K, V>>>;

/// What was made for `key`, or what `make` makes now.
fn once<K: Eq + Hash, V: Clone>(memory: &Memory<K, V>, key: K, make: impl FnOnce() -> V) -> V {
    if let Some(made) = memory.lock().unwrap().get(&key) {
        return made.clone();
    }
    // Two threads may make the same one, which is the same.
    let made = make();
    memory.lock().unwrap().insert(key, made.clone());
    made
}

type Made = (usize, [u8; PREHASH_LEN], Vec<u8>);
static SIGNATURES: Memory<Made, Box<Signature>> = LazyLock::new(Mutex::default);
static CERTIFICATES: Memory<Vec<u8>, Vec<u8>> = LazyLock::new(Mutex::default);

/// How many signatures and certificates were made in this process.
pub fn made() -> usize {
    SIGNATURES.lock().unwrap().len() + CERTIFICATES.lock().unwrap().len()
}

thread_local! {
    /// How many keys are open now, and the most there were.
    static OPEN: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
}

/// The most keys that this thread's services had open at once.
pub fn most_open() -> usize {
    OPEN.get().1
}

/// None is open. A crash forgets those that a service had.
pub fn none_open() {
    assert_eq!(OPEN.replace((0, 0)).0, 0, "a key outlives its service");
}

/// The scheme.
pub struct Remembered;

/// An open key, by its place.
pub struct Open(usize);

impl Drop for Open {
    fn drop(&mut self) {
        let (now, most) = OPEN.get();
        OPEN.set((now - 1, most));
    }
}

fn is_drawn(random: &[u8; RANDOMNESS_LEN]) -> bool {
    [&random[..32], &random[32..64], &random[64..]]
        .iter()
        .all(|part| part.iter().any(|octet| *octet != 0))
}

impl Scheme for Remembered {
    type Key = Open;

    fn open(private_key: &PrivateKey, public: &[u8]) -> Option<Box<Open>> {
        let n = place(public)?;
        if *private_key.octets() != *private(n).octets() {
            return None;
        }
        let (now, most) = OPEN.get();
        OPEN.set((now + 1, most.max(now + 1)));
        Some(Box::new(Open(n)))
    }

    fn sign(
        key: &Open,
        digest: &[u8; PREHASH_LEN],
        context: &[u8],
        random: &[u8; RANDOMNESS_LEN],
    ) -> Option<Box<Signature>> {
        // The octets must be good ones, though others are used.
        is_drawn(random).then(|| {
            once(&SIGNATURES, (key.0, *digest, context.to_vec()), || {
                let seed = sha512(&[&digest[..], context].concat());
                let random = core::array::from_fn(|i| seed[i % seed.len()] | 1);
                Composite::sign(&KEYS[key.0], digest, context, &random).unwrap()
            })
        })
    }

    fn certify(
        genesis: &Open,
        statement: &Statement<'_>,
        random: &[u8; RANDOMNESS_LEN],
    ) -> Option<Vec<u8>> {
        if !is_drawn(random) {
            return None;
        }
        let name = [
            &[genesis.0 as u8][..],
            statement.realm.as_str().as_bytes(),
            &sha512(statement.key),
            &statement.at.seconds().to_be_bytes(),
            statement.serial,
        ]
        .concat();
        let make = || Composite::certify(&KEYS[genesis.0], statement, &[7; RANDOMNESS_LEN]);
        Some(once(&CERTIFICATES, name, || make().unwrap()))
    }

    fn request(key: &Open, random: &[u8; RANDOMNESS_LEN]) -> Option<Vec<u8>> {
        is_drawn(random).then(|| Composite::request(&KEYS[key.0], &[7; RANDOMNESS_LEN]).unwrap())
    }
}
