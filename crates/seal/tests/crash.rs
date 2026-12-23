// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The administrator's key pair for copies of crashed servers' memory:
//! against octets that `data/crash.py` works out apart from the crate, and
//! that it follows the passphrase and the salt.
//!
//! What it leaves on the stack is `crates/rt/tests/crash_stack.rs`' business.

mod common;

use aspis_crypto::xwing::XWingSecretKey;
use aspis_seal::{Salt, UnlockKey, crash};
use common::{salt, weak_unlock_key};

/// The octets called `name` in `data/crash.txt`.
fn golden(name: &str) -> Vec<u8> {
    let hex = include_str!("data/crash.txt")
        .lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '))
        .unwrap_or_else(|| panic!("no golden {name}"));
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn unlock() -> UnlockKey {
    let salt = Salt::new(golden("salt").try_into().unwrap()).unwrap();
    weak_unlock_key(&golden("passphrase"), &salt).unwrap()
}

#[test]
fn the_pair_is_the_one_that_python_and_openssl_give() {
    let unlock = unlock();
    let known = golden("secret_key").try_into().unwrap();
    assert_eq!(
        crash::secret_key(&unlock).unwrap(),
        XWingSecretKey::from_bytes(&known).unwrap()
    );
    let public = crash::public_key(&unlock).unwrap();
    assert_eq!(public.to_bytes()[..], golden("public_key")[..]);
}

/// What is encrypted to the public key opens with the secret key.
#[test]
fn both_halves_belong_together() {
    let unlock = unlock();
    let (ct, sent) = crash::public_key(&unlock)
        .unwrap()
        .encapsulate(&[7; 64])
        .unwrap();
    let secret = crash::secret_key(&unlock).unwrap();
    assert_eq!(secret.decapsulate(&ct).unwrap(), sent);
}

/// Another passphrase or another salt gives another pair, and the same ones
/// the same.
#[test]
fn it_follows_the_passphrase_and_the_salt() {
    let of = |passphrase: &[u8], n: u8| {
        crash::public_key(&weak_unlock_key(passphrase, &salt(n)).unwrap()).unwrap()
    };
    let first = of(b"one passphrase", 1);
    assert_eq!(first, of(b"one passphrase", 1));
    assert_ne!(first, of(b"one passphrase", 2));
    assert_ne!(first, of(b"another passphrase", 1));
}

/// The secret key prints nothing of itself.
#[test]
fn the_secret_key_is_not_printed() {
    let printed = format!("{:?}", crash::secret_key(&unlock()));
    assert_eq!(printed, "Ok(XWingSecretKey(..))");
}
