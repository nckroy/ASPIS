// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the copies of crashed servers' memory leave on the stack, and how
//! deep they go (ADR 0069, rule 5).
//!
//! The administrator's key pair is made by the boot stub, which has no
//! process isolation. Its secret key opens every copy of a passphrase's time.

mod used_stack;

use std::collections::HashMap;
use std::hint::black_box;

use aspis_crypto::argon2::{Cost, Memory, derive};
use aspis_crypto::hash::{Sha3_256, shake256};
use aspis_crypto::xwing::XWingSecretKey;
use aspis_seal::{Salt, SealCost, UnlockKey, crash};
use used_stack::{depth, found, on_own_stack, want};

const NOTHING: Vec<String> = Vec::new();

/// How far below a wipe its caller's frames may reach.
const FRAMES: usize = 2 << 10;

/// [`on_own_stack`], without what a thread's first use of the heap leaves
/// (`seal_secrets.rs`).
fn stack_of(mut run: impl FnMut()) -> Vec<u8> {
    on_own_stack(|| {
        drop(black_box(Box::new(0u8)));
        run();
    })
}

// The administrator's pair.

const PASSPHRASE: &[u8] = b"a phrase that this test looks for";
const SALT: [u8; 16] = *b"0123456789abcdef";
const KIB: u32 = 64 << 10;

fn unlock_key() -> UnlockKey {
    let cost = SealCost::check(KIB, 1).unwrap();
    let mut memory = cost.reserve().unwrap();
    UnlockKey::derive(PASSPHRASE, &Salt::new(SALT).unwrap(), cost, &mut memory).unwrap()
}

/// The unlock key's octets and the pair's secret key, worked out apart from
/// `aspis-seal`, and everything of them to look for.
fn pair() -> ([u8; 32], [u8; 32], HashMap<[u8; 16], String>) {
    let cost = Cost::new(KIB, 1).unwrap();
    let mut memory = Memory::new(cost).unwrap();
    let unlock = *derive(PASSPHRASE, &SALT, cost, &mut memory)
        .unwrap()
        .as_bytes();
    let secret = secret_of(&unlock);
    let mut wanted = HashMap::new();
    want(&mut wanted, "the unlock key", &unlock);
    want(&mut wanted, "the secret key", &secret);
    // ML-KEM's seed and X25519's secret key.
    let mut expanded = [0; 96];
    shake256(&secret, &mut expanded);
    want(&mut wanted, "the expanded secret key", &expanded);
    (unlock, secret, wanted)
}

fn secret_of(unlock: &[u8; 32]) -> [u8; 32] {
    let mut hash = Sha3_256::new();
    hash.update(b"aspis-crash1-adm");
    hash.update(unlock);
    hash.finalize()
}

#[test]
fn making_the_pair_leaves_nothing_on_the_stack() {
    let (_, secret, wanted) = pair();
    let unlock = unlock_key();
    let known = XWingSecretKey::from_bytes(&secret).unwrap();
    assert_eq!(crash::secret_key(&unlock).unwrap(), known);

    let works: [(&str, &dyn Fn()); 2] = [
        ("secret_key", &|| {
            drop(black_box(crash::secret_key(&unlock).unwrap()))
        }),
        ("public_key", &|| {
            drop(black_box(crash::public_key(&unlock).unwrap()))
        }),
    ];
    for (name, run) in works {
        run();
        let stack = stack_of(run);
        assert_eq!(found(&stack, &wanted), NOTHING, "{name}");
        let depth = depth(&stack);
        println!("{name}: {depth} octets down");
        // A public key is returned by way of a few frames of its own size.
        let most = crash::STACK + FRAMES + 8 * 1216;
        assert!((crash::STACK..most).contains(&depth), "{name}: {depth}");
    }
}

/// The control: the same work without the wipe leaves the secret key behind,
/// and goes less than a third as deep as the wipe.
#[test]
fn the_pair_without_the_wipe_stays_on_the_stack() {
    let (unlock, secret, wanted) = pair();
    let mut own = Box::new([0; 32]);
    let mut work = || {
        *own = secret_of(&unlock);
        let key = XWingSecretKey::from_bytes(&own).unwrap();
        drop(black_box(key.public_key()));
    };
    work();
    let stack = stack_of(&mut work);
    assert_eq!(*own, secret);
    let found = found(&stack, &wanted);
    let depth = depth(&stack);
    println!("the pair: {depth} octets down, and left {found:?}");
    assert!(!found.is_empty());
    assert!(depth <= crash::STACK / 3, "{depth}");
}
