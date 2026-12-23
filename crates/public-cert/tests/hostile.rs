// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a hostile server may send: sizes at and over each limit, bombs, and
//! a good chain with any one bit changed.

mod common;

use aspis_public_cert::testing::{NAME, stand_in, tlv, verify_with};
use aspis_public_cert::{
    DecodeError, Error, MAX_CERTIFICATE, MAX_CERTIFICATES, MAX_CHAIN, Root, verify,
};
use common::{Made, made_one, slices};

/// A good chain with `extra` after it.
fn with(good: &Made, extra: &[&[u8]]) -> Result<(), Error> {
    let mut chain = slices(&good.chain);
    chain.extend(extra);
    verify(&chain, NAME, &Root::new("a test root", &good.root)).map(drop)
}

/// The limits hold for the whole chain, what follows the root's child
/// included, and each is exact.
#[test]
fn sizes_have_limits() {
    let good = made_one("root-alone");
    let server = good.chain[0].len();
    let whole = [0; MAX_CERTIFICATE];
    assert_eq!(with(&good, &[&whole]), Ok(()));
    assert_eq!(
        with(&good, &[&[0; MAX_CERTIFICATE + 1]]),
        Err(Error::CertificateTooLong)
    );
    let rest = MAX_CHAIN - server - 2 * MAX_CERTIFICATE;
    assert_eq!(with(&good, &[&whole, &whole, &whole[..rest]]), Ok(()));
    assert_eq!(
        with(&good, &[&whole, &whole, &whole[..rest + 1]]),
        Err(Error::ChainTooLong)
    );
    let none: &[u8] = &[];
    assert_eq!(with(&good, &[none; MAX_CERTIFICATES - 1]), Ok(()));
    assert_eq!(
        with(&good, &[none; MAX_CERTIFICATES]),
        Err(Error::TooManyCertificates)
    );
    // The number comes first, then each length, then the sum.
    assert_eq!(
        with(&good, &[&vec![0; 1 << 20][..]; 100]),
        Err(Error::TooManyCertificates)
    );
    let root = Root::new("a test root", &good.root);
    assert_eq!(verify(&[], NAME, &root), Err(Error::Empty));
}

/// A server's own certificate that is a bomb is refused by the scan, before
/// anything is allocated for it and before any signature is checked.
#[test]
fn bombs_are_refused_by_the_scan() {
    let good = made_one("root-alone");
    let root = Root::new("a test root", &good.root);
    let mut deep = vec![5, 0];
    while deep.len() < MAX_CERTIFICATE - 4 {
        deep = tlv(0x30, &[&deep]);
    }
    let many = tlv(0x30, &[&[5, 0].repeat(2000)]);
    // A SEQUENCE that says it has 4 GiB, and one of no stated length.
    let long = [0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 0];
    let endless = [0x30, 0x80, 0x30, 0x80, 0, 0, 0, 0];
    for (what, bytes, reason) in [
        ("deep", &deep[..], DecodeError::TooDeep),
        ("many", &many, DecodeError::TooMany),
        ("long", &long, DecodeError::Truncated),
        ("endless", &endless, DecodeError::Length),
        ("no octets", &[], DecodeError::Truncated),
        ("text", b"-----BEGIN CERTIFICATE-----", DecodeError::Tag),
        ("another structure", &[0x30, 2, 5, 0], DecodeError::Syntax),
    ] {
        let answer = verify_with(|_| panic!("a signature check"), &[bytes], NAME, &root);
        assert_eq!(answer, Err(Error::Decode(reason)), "{what}");
    }
}

/// Every single bit of every certificate counts: a chain with one changed
/// is refused, and so is one that stops early anywhere. Real signatures are
/// checked.
#[test]
fn any_changed_bit_is_refused() {
    let good = made_one("shape-mbix");
    let root = Root::new("a test root", &good.root);
    let mut chain = good.chain.clone();
    let mut reasons = std::collections::BTreeSet::new();
    for i in 0..chain.len() {
        for at in 0..chain[i].len() {
            // One bit of each octet, a different one each time.
            let bit = 1 << (at % 8);
            chain[i][at] ^= bit;
            let answer = verify(&slices(&chain), NAME, &root);
            reasons.insert(format!("{:?}", answer.expect_err("a changed bit")));
            chain[i][at] ^= bit;
        }
        for len in 0..chain[i].len() {
            let mut cut = slices(&chain);
            cut[i] = &cut[i][..len];
            assert!(verify(&cut, NAME, &root).is_err(), "{i} cut to {len}");
        }
    }
    assert!(verify(&slices(&chain), NAME, &root).is_ok());
    // The changes went deep, and not only into the framing.
    for reason in [
        "Signature",
        "Issuer",
        "NoRoot",
        "AlgorithmMismatch",
        "Key",
        "KeySize",
        "ExtendedKeyUsage",
        "UnknownCritical",
        "Validity",
    ] {
        assert!(reasons.contains(reason), "{reason} of {reasons:?}");
    }
}

/// The stand-in for signatures isn't one that the real check takes.
#[test]
fn the_stand_in_is_no_signature() {
    let good = made_one("root-alone");
    let root = Root::new("a test root", &good.root);
    let mut checked = 0;
    let answer = verify_with(
        |s| {
            checked += 1;
            assert!(s.key.verify_pkcs1v15(s.content, s.signature).is_ok());
            let false_one = stand_in(s.key_der, s.content);
            assert!(s.key.verify_pkcs1v15(s.content, &false_one).is_err());
            assert!(s.key.verify_pss(s.content, s.signature).is_err());
            true
        },
        &slices(&good.chain),
        NAME,
        &root,
    );
    assert!(answer.is_ok());
    assert_eq!(checked, 1);
}
