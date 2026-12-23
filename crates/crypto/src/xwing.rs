// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! X-Wing, a key encapsulation mechanism (KEM) of ML-KEM-768 and X25519,
//! for keys that ASPIS seals to a public key outside TLS (feature
//! `sealed`).
//!
//! It is the pair of ADR 0003, rule 1, joined by a combiner of its own. TLS's
//! joined secret ([`crate::hybrid`], feature `hybrid`) is safe inside TLS
//! alone, and another protocol needs its own combiner (ADR 0069, rule 2).
//! X-Wing's is published, with a proof.
//!
//! **X-Wing isn't a standard.** This is draft-connolly-cfrg-xwing-kem-11 of
//! 23 September 2026, an Internet-Draft and so a work in progress. The module
//! does what that revision says, and later ones may differ. So a format that
//! uses it names the method, and can take another one later (ADR 0003, rule
//! 5).
//!
//! What each part is, with the ML-KEM part first (sections 5.1 to 5.5):
//!
//! - **The secret key** has 32 octets. SHAKE256 expands them to 96: ML-KEM's
//!   seed d ‖ z, then X25519's secret key.
//! - **The public key** has 1,216 octets: ML-KEM's encapsulation key (1,184),
//!   then X25519's public key (32).
//! - **The ciphertext** has 1,120 octets: ML-KEM's (1,088), then an ephemeral
//!   X25519 public key (32).
//! - **The shared secret** has 32 octets: SHA3-256 of ML-KEM's secret,
//!   X25519's, the ephemeral public key, the recipient's X25519 public key,
//!   and the label `\.//^\`.
//!
//! What is checked, each where the input is decoded or used (ADR 0069, rule
//! 5):
//!
//! - **Exact lengths.** Any other gives [`Error::Length`].
//! - **ML-KEM's modulus check** of a public key from outside (FIPS 203,
//!   section 7.2; the draft, section 4). A key that fails gives
//!   [`Error::Modulus`].
//! - **An all-zero X25519 secret** gives [`Error::NonContributory`]. The
//!   draft is silent on it. No honest key gives one.
//! - **Zeros in place of random octets**, as the secret key or as either half
//!   of an encapsulation's, give [`Error::KeyGeneration`]: nobody drew them.
//!
//! **A changed ciphertext isn't refused.** It gives another secret, which
//! opens nothing (implicit rejection, FIPS 203, Algorithm 18). Whoever uses
//! the secret as a key learns of the change from that key's tag.
//!
//! Randomness is an input (ADR 0069, rule 3). The module gives out X-Wing's
//! shared secret only, never ML-KEM's or X25519's.

use core::fmt;

use zeroize::ZeroizeOnDrop;

use crate::hash::{Sha3_256, shake256};
use crate::ml_kem::{self, MlKem768Ciphertext, MlKem768DecapsulationKey, MlKem768EncapsulationKey};
use crate::secret::Secret;
use crate::x25519::{self, X25519PublicKey, X25519SecretKey};
use crate::{Error, SharedSecret, Zeroizing};

/// A secret key's length in octets.
pub const SECRET_KEY_LEN: usize = 32;
/// A public key's length in octets.
pub const PUBLIC_KEY_LEN: usize = ml_kem::ENCAPSULATION_KEY_LEN + x25519::KEY_LEN;
/// A ciphertext's length in octets.
pub const CIPHERTEXT_LEN: usize = ml_kem::CIPHERTEXT_LEN + x25519::KEY_LEN;
/// The length in octets of an encapsulation's random input: ML-KEM's m, then
/// the ephemeral X25519 secret key.
pub const RANDOMNESS_LEN: usize = ml_kem::RANDOMNESS_LEN + x25519::KEY_LEN;

// The sizes the draft states (section 5.1), and `eseed`'s (section 5.4.1).
const _: () = assert!(PUBLIC_KEY_LEN == 1216 && CIPHERTEXT_LEN == 1120 && RANDOMNESS_LEN == 64);

/// XWingLabel (section 5.3): `\./` and `/^\`.
const LABEL: &[u8; 6] = br"\.//^\";
const _: () = assert!(matches!(LABEL, [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c]));

/// Where a secret key keeps its octets: on the heap with `alloc`, so that
/// moving the key leaves no copy on the stack.
#[cfg(feature = "alloc")]
type Kept = alloc::boxed::Box<Secret<SECRET_KEY_LEN>>;
#[cfg(not(feature = "alloc"))]
type Kept = Secret<SECRET_KEY_LEN>;

fn kept(octets: &[u8; SECRET_KEY_LEN]) -> Kept {
    #[cfg_attr(not(feature = "alloc"), allow(clippy::useless_conversion))]
    let mut own: Kept = Secret::new(&[0; SECRET_KEY_LEN]).into();
    own.as_mut_bytes().copy_from_slice(octets);
    own
}

/// Whether every octet is zero, in a time that doesn't depend on them.
fn zeros(octets: &[u8]) -> bool {
    octets.iter().fold(0, |all, o| all | o) == 0
}

/// Combiner (section 5.3).
fn combine(
    ml_kem: &SharedSecret,
    x25519: &SharedSecret,
    ephemeral: &X25519PublicKey,
    recipient: &X25519PublicKey,
) -> SharedSecret {
    let mut hash = Sha3_256::new();
    hash.update(ml_kem.as_bytes());
    hash.update(x25519.as_bytes());
    hash.update(&ephemeral.to_bytes());
    hash.update(&recipient.to_bytes());
    hash.update(LABEL);
    SharedSecret::from_bytes(&Zeroizing::new(hash.finalize()))
}

/// An X-Wing secret key, which the draft calls a decapsulation key.
///
/// It is a secret: it clears itself on drop, is compared in constant time,
/// and prints `..`. It isn't `Clone`. It holds the 32 octets alone, and
/// expands them for each use, as the draft's Decapsulate does.
pub struct XWingSecretKey(Kept);

/// Both halves of a secret key (section 5.2, expandDecapsulationKey). Each
/// clears itself on drop.
struct Expanded {
    ml_kem: MlKem768DecapsulationKey,
    x25519: X25519SecretKey,
}

impl XWingSecretKey {
    /// The key from its 32 octets (section 5.2.1, GenerateKeyPairDerand).
    /// The caller takes them from the entropy service (ADR 0069, rule 3), or
    /// derives them from a secret of its own. Zeros give
    /// [`Error::KeyGeneration`].
    pub fn from_bytes(octets: &[u8; SECRET_KEY_LEN]) -> Result<Self, Error> {
        if zeros(octets) {
            return Err(Error::KeyGeneration);
        }
        Ok(Self(kept(octets)))
    }

    fn expand(&self) -> Expanded {
        let mut octets = Zeroizing::new([0; ml_kem::SEED_LEN + x25519::KEY_LEN]);
        shake256(self.0.as_bytes(), &mut octets[..]);
        let mut seed = Zeroizing::new([0; ml_kem::SEED_LEN]);
        let mut scalar = Zeroizing::new([0; x25519::KEY_LEN]);
        let (first, second) = octets.split_at(ml_kem::SEED_LEN);
        seed.copy_from_slice(first);
        scalar.copy_from_slice(second);
        Expanded {
            ml_kem: MlKem768DecapsulationKey::from_seed(&seed),
            x25519: X25519SecretKey::from_seed(&scalar),
        }
    }

    /// The public key that belongs to it.
    pub fn public_key(&self) -> XWingPublicKey {
        let own = self.expand();
        XWingPublicKey {
            ml_kem: own.ml_kem.encapsulation_key(),
            x25519: own.x25519.public_key(),
        }
    }

    /// The shared secret in `ciphertext` (section 5.5, Decapsulate).
    ///
    /// A ciphertext that wasn't made for this key, or was changed, gives a
    /// secret that matches nothing. One whose X25519 half gives an all-zero
    /// secret gives [`Error::NonContributory`].
    pub fn decapsulate(&self, ciphertext: &XWingCiphertext) -> Result<SharedSecret, Error> {
        let own = self.expand();
        let x25519 = own.x25519.diffie_hellman(&ciphertext.x25519)?;
        let ml_kem = own.ml_kem.decapsulate(&ciphertext.ml_kem);
        Ok(combine(
            &ml_kem,
            &x25519,
            &ciphertext.x25519,
            &own.x25519.public_key(),
        ))
    }
}

impl ZeroizeOnDrop for XWingSecretKey {}

impl subtle::ConstantTimeEq for XWingSecretKey {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.0.as_bytes()[..].ct_eq(&other.0.as_bytes()[..])
    }
}

impl PartialEq for XWingSecretKey {
    fn eq(&self, other: &Self) -> bool {
        subtle::ConstantTimeEq::ct_eq(self, other).into()
    }
}

impl Eq for XWingSecretKey {}

impl fmt::Debug for XWingSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("XWingSecretKey(..)")
    }
}

/// An X-Wing public key, which the draft calls an encapsulation key. Its
/// ML-KEM half passed FIPS 203's modulus check.
#[derive(Clone, PartialEq, Eq)]
pub struct XWingPublicKey {
    ml_kem: MlKem768EncapsulationKey,
    x25519: X25519PublicKey,
}

impl XWingPublicKey {
    /// Decodes a public key (ADR 0069, rule 5):
    ///
    /// - a length other than 1,216 gives [`Error::Length`];
    /// - an ML-KEM half that fails the modulus check gives
    ///   [`Error::Modulus`].
    ///
    /// Every 32 octets are an X25519 key (RFC 7748, section 5), and one of
    /// small order is caught at [`Self::encapsulate`]. So an accepted key's
    /// [`Self::to_bytes`] returns the input.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != PUBLIC_KEY_LEN {
            return Err(Error::Length);
        }
        let (ml_kem, x25519) = bytes.split_at(ml_kem::ENCAPSULATION_KEY_LEN);
        Ok(Self {
            ml_kem: MlKem768EncapsulationKey::from_bytes(ml_kem)?,
            x25519: X25519PublicKey::from_bytes(x25519)?,
        })
    }

    /// The key's octets.
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        let mut out = [0; PUBLIC_KEY_LEN];
        let (ml_kem, x25519) = out.split_at_mut(ml_kem::ENCAPSULATION_KEY_LEN);
        ml_kem.copy_from_slice(&self.ml_kem.to_bytes());
        x25519.copy_from_slice(&self.x25519.to_bytes());
        out
    }

    /// Makes a shared secret for this key, and the ciphertext that carries it
    /// (section 5.4.1, EncapsulateDerand).
    ///
    /// `randomness` must be fresh for every call, from the entropy service or
    /// derived from what it gave: whoever knows it knows the secret. If either
    /// of its 32-octet halves is zeros, the result is
    /// [`Error::KeyGeneration`]. A key whose X25519 half gives an all-zero
    /// secret gives [`Error::NonContributory`].
    pub fn encapsulate(
        &self,
        randomness: &[u8; RANDOMNESS_LEN],
    ) -> Result<(XWingCiphertext, SharedSecret), Error> {
        let (first, second) = randomness.split_at(ml_kem::RANDOMNESS_LEN);
        if zeros(first) || zeros(second) {
            return Err(Error::KeyGeneration);
        }
        let mut m = Zeroizing::new([0; ml_kem::RANDOMNESS_LEN]);
        let mut scalar = Zeroizing::new([0; x25519::KEY_LEN]);
        m.copy_from_slice(first);
        scalar.copy_from_slice(second);
        let ephemeral = X25519SecretKey::from_seed(&scalar);
        let x25519 = ephemeral.diffie_hellman(&self.x25519)?;
        let (ct, ml_kem) = self.ml_kem.encapsulate(&m);
        let ciphertext = XWingCiphertext {
            ml_kem: ct,
            x25519: ephemeral.public_key(),
        };
        let secret = combine(&ml_kem, &x25519, &ciphertext.x25519, &self.x25519);
        Ok((ciphertext, secret))
    }
}

impl fmt::Debug for XWingPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("XWingPublicKey(1216 octets)")
    }
}

/// An X-Wing ciphertext.
#[derive(Clone, PartialEq, Eq)]
pub struct XWingCiphertext {
    ml_kem: MlKem768Ciphertext,
    x25519: X25519PublicKey,
}

impl XWingCiphertext {
    /// Decodes a ciphertext. A length other than 1,120 gives
    /// [`Error::Length`]. Every 1,120 octets are one (FIPS 203, section 7.3;
    /// RFC 7748, section 5), so an accepted ciphertext's [`Self::to_bytes`]
    /// returns the input. A bad X25519 half is caught at
    /// [`XWingSecretKey::decapsulate`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != CIPHERTEXT_LEN {
            return Err(Error::Length);
        }
        let (ml_kem, x25519) = bytes.split_at(ml_kem::CIPHERTEXT_LEN);
        Ok(Self {
            ml_kem: MlKem768Ciphertext::from_bytes(ml_kem)?,
            x25519: X25519PublicKey::from_bytes(x25519)?,
        })
    }

    /// The ciphertext's octets.
    pub fn to_bytes(&self) -> [u8; CIPHERTEXT_LEN] {
        let mut out = [0; CIPHERTEXT_LEN];
        let (ml_kem, x25519) = out.split_at_mut(ml_kem::CIPHERTEXT_LEN);
        ml_kem.copy_from_slice(&self.ml_kem.to_bytes());
        x25519.copy_from_slice(&self.x25519.to_bytes());
        out
    }
}

impl fmt::Debug for XWingCiphertext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("XWingCiphertext(1120 octets)")
    }
}
