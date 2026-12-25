// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What holds a secret prints `..`, and so a line that somebody formats one
//! into has none of its octets, neither in the server's ring nor on the
//! serial port.
//!
//! **A new type that holds a secret comes onto this list.** The list can't
//! find one that nobody put here. That is why a server that holds secrets
//! logs with `fixed!` alone, which formats no type at all.

mod common;

use std::fmt::Debug;

use aspis_crypto::{
    SharedSecret, aead::ChaCha20Poly1305Key, drbg::HmacDrbg, ml_kem::MlKem768DecapsulationKey,
    xwing::XWingSecretKey,
};
use aspis_interfaces::aspis::{ceremony, crash, entropy, keys};
use aspis_log::{Level, info};
use aspis_seal::{
    Phrase,
    lock::LockKey,
    slot::{SlotKey, SlotPage},
};
use aspis_storage::start::Secret;
use common::{Stand, log, pages, setup, texts};
use idl_rt::view::{Array, Seq};

/// The secret: no octet comes twice, and each prints as a letter too.
const SECRET: [u8; 32] = *b"QkZ7vXw2Jp9LmRt4Yb6NcHs8Fd3Gg5Ee";

/// The ways in which octets show in a text: as they are, in hexadecimal, as
/// a list of numbers, and in base64url. Four octets in a row are enough.
fn shown(text: &str) -> Option<String> {
    let base64 = |three: &[u8]| {
        let n = three.iter().fold(0, |n, b| n << 8 | u32::from(*b));
        let digits = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        (0..4)
            .rev()
            .map(|i| char::from(digits[(n >> (6 * i) & 63) as usize]))
            .collect::<String>()
    };
    let lower = text.to_lowercase();
    let plain: Vec<_> = SECRET
        .windows(4)
        .map(|w| String::from_utf8(w.to_vec()).unwrap())
        .collect();
    let hex = SECRET
        .windows(4)
        .map(|w| w.iter().map(|b| format!("{b:02x}")).collect::<String>());
    let spaced = SECRET
        .windows(4)
        .map(|w| w.iter().map(|b| format!("{b:02x} ")).collect::<String>());
    let list = SECRET
        .windows(4)
        .map(|w| format!("{}, {}, {}, {}", w[0], w[1], w[2], w[3]));
    let base = SECRET
        .windows(6)
        .map(|w| base64(&w[..3]) + &base64(&w[3..]));
    let found = plain.into_iter().chain(base).find(|s| text.contains(s));
    found.or_else(|| hex.chain(spaced).chain(list).find(|s| lower.contains(s)))
}

#[test]
fn the_search_finds_one() {
    let s = &SECRET;
    let hex: String = s.iter().map(|b| format!("{b:02X}")).collect();
    for text in [
        format!("{s:?}"),
        format!("key {hex}"),
        String::from_utf8(s.to_vec()).unwrap(),
        "UWtaN3ZYdzJKcDlMbVJ0NFliNk5jSHM4RmQzR2c1RWU".to_owned(),
    ] {
        assert!(shown(&text).is_some(), "{text}");
    }
    assert_eq!(shown("SlotKey(..)"), None);
}

#[test]
fn no_line_has_a_secret() {
    let mut phrase = Phrase::new();
    assert!(SECRET.iter().all(|c| phrase.push(char::from(*c))));
    let mut state = [0; HmacDrbg::STATE_LEN];
    state[..32].copy_from_slice(&SECRET);
    state[32..64].copy_from_slice(&SECRET);
    state[HmacDrbg::STATE_LEN - 1] = 1;
    let seed: [u8; 64] = [SECRET, SECRET].concat().try_into().unwrap();
    // 416 octets: ML-DSA-65's seed, then RSA's primes.
    let private = SECRET.repeat(13);
    let mut disk = Secret::<32>::zeros();
    disk.octets_mut().copy_from_slice(&SECRET);
    let octets = || Array(Seq::Slice(&SECRET[..]));
    let values: Vec<(&str, Box<dyn Debug>)> = vec![
        // aspis-crypto's.
        (
            "a shared secret",
            Box::new(SharedSecret::from_bytes(&SECRET)),
        ),
        (
            "a cipher's key",
            Box::new(ChaCha20Poly1305Key::from_bytes(&SECRET)),
        ),
        ("a generator", Box::new(HmacDrbg::import(&state).unwrap())),
        (
            "ML-KEM's key",
            Box::new(MlKem768DecapsulationKey::from_seed(&seed)),
        ),
        (
            "X-Wing's key",
            Box::new(XWingSecretKey::from_bytes(&SECRET).unwrap()),
        ),
        // The disk's and the key records'.
        ("a passphrase", Box::new(phrase)),
        ("the slot's key", Box::new(SlotKey::new(&SECRET).unwrap())),
        (
            "the page with the slot's keys",
            Box::new(SlotPage {
                present: SlotKey::new(&SECRET).ok(),
                next: SlotKey::new(&SECRET).ok(),
            }),
        ),
        ("storage's copy of the disk's key", Box::new(disk)),
        ("a lock's key", Box::new(LockKey::new(&SECRET).unwrap())),
        // The key service's.
        (
            "a private key",
            Box::new(aspis_keys::PrivateKey::copied(&private).unwrap()),
        ),
        (
            "a row's key",
            Box::new(aspis_keys::WrappingKey::new(&SECRET).unwrap()),
        ),
        (
            "a recovery key",
            Box::new(aspis_keys::RecoveryKey::new(&SECRET).unwrap()),
        ),
        (
            "the emergency secret",
            Box::new(aspis_keys::EmergencySecret::new(&SECRET).unwrap()),
        ),
        // The ceremony's.
        (
            "its recovery key",
            Box::new(aspis_ceremony::disk::RecoveryKey::copied(&SECRET).unwrap()),
        ),
        (
            "a person's first code",
            Box::new(
                aspis_ceremony::code::Code::copied(&SECRET[..16].try_into().unwrap()).unwrap(),
            ),
        ),
        (
            "its text",
            Box::new(
                aspis_ceremony::code::Code::copied(&SECRET[..16].try_into().unwrap())
                    .unwrap()
                    .text(),
            ),
        ),
        // `[sensitive]` fields of the interfaces.
        (
            "a stored recovery key",
            Box::new(ceremony::record::v1::types::RecoveryKey { key: octets() }),
        ),
        (
            "a stored row's key",
            Box::new(keys::record::v1::types::WrappingKey {
                row: 1,
                key: octets(),
            }),
        ),
        (
            "a crash copy's key",
            Box::new(crash::record::v1::types::SealedKey {
                kind: crash::record::v1::types::KeyKind::Emergency,
                ciphertext: Array(Seq::Slice(&[0; 1120])),
                wrapped: SECRET[..].into(),
            }),
        ),
        (
            "random octets",
            Box::new(entropy::v1::methods::generate::Reply {
                octets: SECRET[..].into(),
                unknown_: Default::default(),
            }),
        ),
    ];
    let (pages, kernel) = (pages(), Stand::default());
    let log = log(&pages, &kernel);
    log.start(&setup(Level::INFO));
    for (what, value) in &values {
        info!(log, "{value:?}");
        for text in [format!("{value:?}"), format!("{value:#?}")] {
            assert!(text.contains(".."), "{what} prints {text}");
            assert_eq!(shown(&text), None, "{what} is printed");
        }
    }
    let lines = [texts(&pages.0), kernel.taken()].concat();
    assert_eq!(lines.len(), 2 * values.len());
    for line in lines {
        assert_eq!(shown(&line), None, "{line}");
    }
}
