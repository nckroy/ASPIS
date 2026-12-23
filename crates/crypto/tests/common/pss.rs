// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! RSASSA-PSS with a key of a whole number of octets, SHA-256, MGF1 with
//! SHA-256 and a 32-octet salt, written from RFC 8017 (sections 8.1 and 9.1 and appendix
//! B.2.1) on crypto-bigint alone. The tests compare aspis-crypto's RSA half
//! with it, and make halves with it as an attacker could, since
//! aspis-crypto gives out no RSA signer. It is for tests only, and leaks
//! everything.
//!
//! `mod.rs` doesn't declare it, because crates that include `mod.rs` don't
//! all have crypto-bigint.

use aspis_crypto::hash::sha256;
use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
use crypto_bigint::{BoxedUint, Odd};

// `LEN` is the length in octets of the modulus and of the encoded message,
// whose masked data block has 33 fewer.

fn uint<const LEN: usize>(octets: &[u8; LEN]) -> BoxedUint {
    BoxedUint::from_be_slice(octets, 8 * LEN as u32).unwrap()
}

/// base^exp mod n.
fn pow<const LEN: usize>(base: &[u8; LEN], exp: &BoxedUint, n: &[u8; LEN]) -> [u8; LEN] {
    let params = BoxedMontyParams::new(Odd::new(uint(n)).unwrap());
    let out = BoxedMontyForm::new(uint(base), &params).pow(exp).retrieve();
    (*out.to_be_bytes()).try_into().unwrap()
}

/// H = SHA-256(eight zero octets ‖ SHA-256(m) ‖ salt).
fn salted_hash(m: &[u8], salt: &[u8]) -> [u8; 32] {
    sha256(&[&[0; 8], &sha256(m)[..], salt].concat())
}

/// `db` masked with MGF1-SHA-256(h), and its first bit cleared: the same
/// operation masks and unmasks.
fn mask(db: &[u8], h: &[u8]) -> Vec<u8> {
    let stream = (0u32..).flat_map(|i| sha256(&[h, &i.to_be_bytes()].concat()));
    let mut out: Vec<u8> = db.iter().zip(stream).map(|(a, b)| a ^ b).collect();
    out[0] &= 0x7f;
    out
}

/// The signature of `m` with `salt`, under the modulus `n` and the private
/// exponent `d`.
pub fn sign<const LEN: usize>(
    n: &[u8; LEN],
    d: &[u8; LEN],
    salt: &[u8; 32],
    m: &[u8],
) -> [u8; LEN] {
    let h = salted_hash(m, salt);
    let mut db = vec![0; LEN - 33 - 33];
    db.push(1);
    db.extend_from_slice(salt);
    let em = [&mask(&db, &h)[..], &h, &[0xbc]].concat();
    pow(&em.try_into().unwrap(), &uint(d), n)
}

/// Whether `sig` verifies over `m` under `n` and the exponent 65537.
pub fn verify<const LEN: usize>(n: &[u8; LEN], m: &[u8], sig: &[u8; LEN]) -> bool {
    if n[0] < 0x80 || n[LEN - 1] & 1 == 0 || sig >= n {
        return false;
    }
    let em = pow(sig, &BoxedUint::from(65537u32), n);
    let (masked, rest) = em.split_at(LEN - 33);
    let h = &rest[..32];
    if em[0] >= 0x80 || rest[32] != 0xbc {
        return false;
    }
    let db = mask(masked, h);
    let (pad, salt) = db.split_at(LEN - 33 - 32);
    let (one, zeros) = pad.split_last().unwrap();
    *one == 1 && zeros.iter().all(|&o| o == 0) && salted_hash(m, salt) == h
}
