// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The verification of RSA signatures with SHA-256 (RFC 8017), for the
//! certificates and the TLS handshakes of servers outside the realm.
//!
//! **There is no signing here.** The composite's RSA half, which signs,
//! stays crate-private.
//!
//! - **PKCS #1 v1.5** (section 8.2.2), as `sha256WithRSAEncryption` names
//!   it in certificates. The library builds the one encoding that the
//!   standard gives, with the NULL parameters, and compares it whole. So
//!   there is nothing of the signature to parse.
//! - **PSS** (section 8.1.2) with MGF1 with SHA-256 and a salt of 32
//!   octets, as TLS 1.3's `rsa_pss_rsae_sha256` asks (RFC 9846, section
//!   4.2.3).
//!
//! **A key's bounds come before any arithmetic with it:** a modulus of
//! 2,048 to 4,096 bits, odd and a whole number of octets, and the exponent
//! 65537. The CA/Browser Forum's Baseline Requirements ask for at least
//! 2,048 bits, in whole octets, too. So the longest work is that of one
//! 4,096-bit verification.

use alloc::boxed::Box;

use crypto_bigint::BoxedUint;
use rsa::pkcs1v15::Pkcs1v15Sign;
use rsa::pss::{Signature, VerifyingKey};
use rsa::signature::Verifier;
use rsa::{PublicKey, traits::PublicKeyParts};
use sha2::Sha256;

use crate::Error;

/// The shortest modulus, in octets: 2,048 bits.
pub const MIN_MODULUS_LEN: usize = 256;
/// The longest modulus, in octets: 4,096 bits.
pub const MAX_MODULUS_LEN: usize = 512;
/// The one public exponent.
const EXPONENT: u32 = 65537;
/// The PSS salt's length in octets.
const SALT_LEN: usize = 32;

/// The DER of a key's exponent, the INTEGER 65537.
const DER_EXPONENT: [u8; 5] = [0x02, 0x03, 0x01, 0x00, 0x01];

/// What stands before the hash in a PKCS #1 v1.5 signature with SHA-256:
/// the DER of a DigestInfo up to it (RFC 8017, section 9.2, note 1).
const DIGEST_INFO: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

/// An RSA public key that signatures are verified with, and nothing else:
/// an odd modulus of 2,048 to 4,096 bits, with the exponent 65537.
#[derive(Clone)]
pub struct RsaVerifyingKey(PublicKey);

impl RsaVerifyingKey {
    /// Decodes an `RSAPublicKey` in DER (RFC 8017, appendix A.1.1), as a
    /// certificate's `subjectPublicKey` holds it:
    ///
    /// - a modulus of under 256 or over 512 octets gives
    ///   [`Error::Length`];
    /// - anything else but the one DER encoding of an odd modulus whose
    ///   first octet has its top bit set, and the exponent 65537, gives
    ///   [`Error::Encoding`].
    ///
    /// Nothing checks that the modulus is a product of two primes, which
    /// only its maker can know.
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        let body = element(der, 0x30)?;
        let n = body.strip_suffix(&DER_EXPONENT).ok_or(Error::Encoding)?;
        let integer = element(n, 0x02)?;
        // An INTEGER with its top bit set would be negative, so such a
        // modulus has one zero octet before it.
        let n = integer.strip_prefix(&[0]).unwrap_or(integer);
        let key = Self::from_modulus(n)?;
        if integer.len() == n.len() {
            return Err(Error::Encoding);
        }
        Ok(key)
    }

    /// The key with the modulus `n`, big-endian and without leading zeros,
    /// and the exponent 65537. The refusals are [`Self::from_der`]'s.
    pub fn from_modulus(n: &[u8]) -> Result<Self, Error> {
        if !(MIN_MODULUS_LEN..=MAX_MODULUS_LEN).contains(&n.len()) {
            return Err(Error::Length);
        }
        if n.first() < Some(&0x80) || n.last().is_some_and(|low| low & 1 == 0) {
            return Err(Error::Encoding);
        }
        PublicKey::new_with_size_limits(
            BoxedUint::from_be_slice_vartime(n),
            BoxedUint::from(EXPONENT),
            MIN_MODULUS_LEN * 8..=MAX_MODULUS_LEN * 8,
        )
        .map(Self)
        .map_err(|_| Error::Encoding)
    }

    /// The modulus's length in octets, which is also each signature's.
    pub fn modulus_len(&self) -> usize {
        self.0.size()
    }

    /// The modulus, big-endian and without leading zeros, as
    /// [`Self::from_modulus`] takes it.
    pub fn modulus(&self) -> Box<[u8]> {
        self.0.n_bytes()
    }

    /// Verifies the PKCS #1 v1.5 signature `sig` over `msg`, with SHA-256
    /// (RFC 8017, section 8.2.2). A signature of another length than the
    /// modulus gives [`Error::Length`], and one that doesn't verify
    /// [`Error::Verification`], one that isn't below the modulus among
    /// them.
    pub fn verify_pkcs1v15(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        self.whole(sig)?;
        let scheme = Pkcs1v15Sign {
            hash_len: Some(32),
            prefix: DIGEST_INFO.into(),
        };
        self.0
            .verify(scheme, &crate::hash::sha256(msg), sig)
            .map_err(|_| Error::Verification)
    }

    /// Verifies the PSS signature `sig` over `msg`, with SHA-256, MGF1 with
    /// SHA-256 and a 32-octet salt (RFC 8017, section 8.1.2). The refusals
    /// are [`Self::verify_pkcs1v15`]'s. A salt of another length doesn't
    /// verify.
    pub fn verify_pss(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        self.whole(sig)?;
        let key = VerifyingKey::<Sha256>::new_with_salt_len(self.0.clone(), SALT_LEN);
        Signature::try_from(sig)
            .and_then(|sig| key.verify(msg, &sig))
            .map_err(|_| Error::Verification)
    }

    /// Refuses a signature that doesn't have the modulus's length.
    fn whole(&self, sig: &[u8]) -> Result<(), Error> {
        if sig.len() == self.modulus_len() {
            Ok(())
        } else {
            Err(Error::Length)
        }
    }
}

/// The contents of the one DER element that `der` is, with the tag `tag`
/// and a length in its shortest form, of at most two octets.
fn element(der: &[u8], tag: u8) -> Result<&[u8], Error> {
    let (len, body) = match der {
        [t, len, body @ ..] if *t == tag && *len < 0x80 => (usize::from(*len), body),
        [t, 0x81, len, body @ ..] if *t == tag && *len >= 0x80 => (usize::from(*len), body),
        [t, 0x82, high, low, body @ ..] if *t == tag && *high > 0 => {
            (usize::from(u16::from_be_bytes([*high, *low])), body)
        }
        _ => return Err(Error::Encoding),
    };
    if body.len() == len {
        Ok(body)
    } else {
        Err(Error::Encoding)
    }
}

impl PartialEq for RsaVerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl Eq for RsaVerifyingKey {}

impl core::fmt::Debug for RsaVerifyingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "RsaVerifyingKey({} bits)", self.modulus_len() * 8)
    }
}
