// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! ASPIS's signature: the composite `id-MLDSA65-RSA3072-PSS-SHA512` (OID
//! 1.3.6.1.5.5.7.6.41) of RFC 10073, sections 2 to 4 (ADR 0020, rule 2;
//! ADR 0069, rule 4; feature `composite`).
//!
//! A composite signature is an ML-DSA-65 signature and an RSASSA-PSS
//! signature, with a 3,072-bit key, over the same message representative
//!
//! ```text
//! M′ = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ SHA-512(M)
//! ```
//!
//! with [`PREFIX`] and [`LABEL`] fixed, and ctx the caller's context of at
//! most 255 octets (RFC 10073, section 2.2). ML-DSA-65 signs M′ with the
//! label as its own context (section 3.2). RSA signs M′ whole, with
//! SHA-256, MGF1 with SHA-256 and a 32-octet salt (section 6.1): the
//! "SHA512" in the name is the pre-hash only. Verification succeeds only
//! if both halves verify (section 3.3).
//!
//! **The components stay inside** (rule 4; ADR 0020, rule 2; RFC 10073,
//! section 3.1). The types' fields are private, and nothing here gives out
//! a component key, a component signature, or a component's octets. The
//! only octet forms are the composite's own: the 2,350-octet public key
//! and the 3,693-octet signature (section 4), and the 416-octet private
//! key below. RSA has no verifier of its own in this crate, and the
//! standalone one of [`crate::ml_dsa`] refuses messages that start with
//! [`PREFIX`], so a half sliced out of a composite's octets doesn't verify
//! alone either (section 9.4).
//!
//! **The private key's octets are ASPIS's own** (ADR 0069, rule 4):
//! ML-DSA's seed ξ, then RSA's primes *p* and *q*. RFC 10073 puts an
//! `RSAPrivateKey` in DER after ξ (section 4.2), and allows another form
//! where keys don't move between products (section 3.1.1).
//!
//! **Not strongly unforgeable** (RFC 10073, section 9.2.2). ML-DSA signing
//! is hedged and RSASSA-PSS is salted, so one message has many valid
//! signatures, and the halves of two of them make a third. The signer did
//! sign that message, so authentication isn't affected. But no ASPIS code
//! uses signature octets as identifiers, deduplication keys or replay keys
//! (ADR 0069, rule 4). Identify a signed object by its content instead.
//!
//! **Randomness is an input** (ADR 0069, rule 3). [`CompositeSigningKey::generate`]
//! takes 80 octets from the entropy service, and signing 112. The RSA half
//! of key generation is a search for primes, which is slow, can fail, and
//! isn't constant time: it belongs where no untrusted program can time it
//! or share a core with it. So a key is stored as its octets and loaded
//! with [`CompositeSigningKey::from_bytes`], never generated again.
//!
//! **It needs a heap**, because rsa does. rsa leaves copies of some secrets
//! in heap memory it has freed, a prime of every dropped key among them,
//! and this crate can't clear those. So a process that holds a private key
//! needs an allocator that clears each block before freeing it (ADR 0069,
//! rule 5).

use subtle::ConstantTimeEq;

use crate::hash::sha512;
use crate::ml_dsa::{MlDsa65Signature, MlDsa65SigningKey, MlDsa65VerifyingKey};
use crate::rsa::{RsaPublicKey, RsaSigningKey};
use crate::secret::Secret;
use crate::{COMPOSITE_PREFIX, Error, Zeroizing, ml_dsa, rsa};

/// The prefix of every message representative: the ASCII string
/// "CompositeAlgorithmSignatures2025" (RFC 10073, section 2.2).
pub const PREFIX: &[u8; 32] = COMPOSITE_PREFIX;
/// The signature label of `id-MLDSA65-RSA3072-PSS-SHA512` (RFC 10073,
/// section 6). It is also ML-DSA-65's context (section 3.2).
pub const LABEL: &[u8; 34] = b"COMPSIG-MLDSA65-RSA3072-PSS-SHA512";
/// A public key's length in octets: ML-DSA-65's key, then RSA's in DER
/// (RFC 10073, section 4.1).
pub const PUBLIC_KEY_LEN: usize = ml_dsa::VERIFYING_KEY_LEN + rsa::PUBLIC_KEY_LEN;
/// A private key's length in octets: ML-DSA-65's seed ξ, then RSA's primes
/// p and q, 192 octets each, big-endian (ADR 0069, rule 4).
pub const PRIVATE_KEY_LEN: usize = ml_dsa::SEED_LEN + rsa::PRIVATE_KEY_LEN;
/// The length in octets of the seed a key is generated from: ML-DSA-65's
/// seed ξ, then 48 octets that start RSA's key search.
pub const SEED_LEN: usize = ml_dsa::SEED_LEN + rsa::SEED_LEN;
/// A signature's length in octets: ML-DSA-65's signature, then RSA's
/// (RFC 10073, section 4.3).
pub const SIGNATURE_LEN: usize = ml_dsa::SIGNATURE_LEN + rsa::SIGNATURE_LEN;
/// The longest context in octets (RFC 10073, section 2.2).
pub const MAX_CONTEXT: usize = 255;
/// The pre-hash's length in octets: SHA-512's (RFC 10073, section 6).
pub const PREHASH_LEN: usize = 64;
/// The length in octets of the randomness one signature takes: ML-DSA's
/// hedge (32), the PSS salt (32), then a seed for the octets that blind
/// RSA's private operation (48).
pub const RANDOMNESS_LEN: usize = ml_dsa::RANDOMNESS_LEN + rsa::SALT_LEN + rsa::SEED_LEN;

/// The longest message representative in octets: the prefix, the label,
/// the context's length and the longest context, and the pre-hash.
const MAX_REPRESENTATIVE: usize = PREFIX.len() + LABEL.len() + 1 + MAX_CONTEXT + PREHASH_LEN;

/// The pre-hash PH(M), SHA-512 of the message (RFC 10073, section 10.5's
/// Prehash). A signer that is handed only a digest, such as C25's key
/// service signing for a client, signs it with
/// [`CompositeSigningKey::sign_prehashed`].
pub fn prehash(msg: &[u8]) -> [u8; PREHASH_LEN] {
    sha512(msg)
}

/// A message representative M′, on the stack.
pub(crate) struct Representative {
    buf: [u8; MAX_REPRESENTATIVE],
    len: usize,
}

impl Representative {
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// M′ = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ PH(M) (RFC 10073, sections 2.2
/// and 3.2, step 2), with len(ctx) a single octet. A context over 255
/// octets gives [`Error::ContextTooLong`] (step 1).
pub(crate) fn representative(ph: &[u8; PREHASH_LEN], ctx: &[u8]) -> Result<Representative, Error> {
    let ctx_len = u8::try_from(ctx.len()).map_err(|_| Error::ContextTooLong)?;
    let mut m = Representative {
        buf: [0; MAX_REPRESENTATIVE],
        len: 0,
    };
    for part in [&PREFIX[..], &LABEL[..], &[ctx_len], ctx, &ph[..]] {
        m.buf[m.len..m.len + part.len()].copy_from_slice(part);
        m.len += part.len();
    }
    Ok(m)
}

/// A signature's randomness, in its three parts, none of them all zeros.
struct Randomness<'a> {
    hedge: &'a [u8; ml_dsa::RANDOMNESS_LEN],
    salt: &'a [u8; rsa::SALT_LEN],
    blinding: &'a [u8; rsa::SEED_LEN],
}

impl<'a> Randomness<'a> {
    /// Splits `rnd`. If any of the three parts is all zeros, it gives
    /// [`Error::SigningFailed`] (ADR 0069, rule 3). The comparisons are
    /// constant time, and all three are made, since `rnd` is secret.
    fn split(rnd: &'a [u8; RANDOMNESS_LEN]) -> Result<Self, Error> {
        let (hedge, rest) = rnd.split_at(ml_dsa::RANDOMNESS_LEN);
        let (salt, blinding) = rest.split_at(rsa::SALT_LEN);
        let zero = hedge.ct_eq(&[0; ml_dsa::RANDOMNESS_LEN][..])
            | salt.ct_eq(&[0; rsa::SALT_LEN][..])
            | blinding.ct_eq(&[0; rsa::SEED_LEN][..]);
        if zero.into() {
            return Err(Error::SigningFailed);
        }
        Ok(Self {
            hedge: hedge.try_into().expect("the hedge is 32 octets"),
            salt: salt.try_into().expect("the salt is 32 octets"),
            blinding: blinding.try_into().expect("the blinding seed is 48 octets"),
        })
    }
}

/// A composite private key: ML-DSA-65's seed ξ and RSA's primes, with both
/// component keys derived from them.
///
/// It is a secret: it clears itself on drop, but for what rsa leaves in
/// freed heap memory (the module's "It needs a heap"), isn't `Clone`,
/// prints `..`, and its equality compares the 416 octets in constant time.
pub struct CompositeSigningKey {
    /// ξ ‖ p ‖ q, kept for [`Self::to_bytes`] and equality.
    octets: Secret<PRIVATE_KEY_LEN>,
    mldsa: MlDsa65SigningKey,
    rsa: RsaSigningKey,
    vk: CompositeVerifyingKey,
}

impl CompositeSigningKey {
    /// A fresh key (RFC 10073, section 3.1) from 80 octets of the entropy
    /// service (ADR 0069, rule 3; ADR 0021, rule 1): ML-DSA's seed ξ, then
    /// the 48 that start RSA's key search. Both component keys then come
    /// from fresh octets, as section 3.1 requires. Never use octets that
    /// made another key.
    ///
    /// If ξ or the search's 48 octets are all zeros, the seed is refused with
    /// [`Error::KeyGeneration`], so a zeroed buffer from an unchecked
    /// entropy read can't make a key that anyone could make again. The
    /// search can fail too, with the same error. The caller then tries
    /// again with 80 fresh octets. The search isn't constant time, so it
    /// runs only where no untrusted program can time it or share a core
    /// with it. The same seed always gives the same key, but store the key,
    /// with [`Self::to_bytes`], and never the seed.
    pub fn generate(seed: &[u8; SEED_LEN]) -> Result<Self, Error> {
        let (xi, search) = seed.split_at(ml_dsa::SEED_LEN);
        // Constant time, and both are compared, since the seed is secret.
        let zero = xi.ct_eq(&[0; ml_dsa::SEED_LEN][..]) | search.ct_eq(&[0; rsa::SEED_LEN][..]);
        if zero.into() {
            return Err(Error::KeyGeneration);
        }
        let xi = xi.try_into().expect("ξ is 32 octets");
        let search = search.try_into().expect("the search's seed is 48 octets");
        Ok(Self::from_parts(xi, RsaSigningKey::generate(search)?))
    }

    /// A stored key, from its 416 octets and the public key stored beside
    /// them (ADR 0069, rule 5):
    ///
    /// - a length other than 416 gives [`Error::Length`];
    /// - primes that can't make an RSA key give [`Error::Encoding`]: one
    ///   is even or too small, or they are too close;
    /// - a key whose public key isn't `expected` gives
    ///   [`Error::KeyMismatch`].
    ///
    /// Nothing here tests that the primes are prime, so without the last
    /// check a corrupted file could load as another key.
    pub fn from_bytes(bytes: &[u8], expected: &CompositeVerifyingKey) -> Result<Self, Error> {
        let key = Self::unchecked(bytes.try_into().map_err(|_| Error::Length)?)?;
        if key.vk != *expected {
            return Err(Error::KeyMismatch);
        }
        Ok(key)
    }

    /// [`Self::from_bytes`] without the check against a public key, for
    /// the fuzz entries, whose keys are pinned.
    pub(crate) fn unchecked(bytes: &[u8; PRIVATE_KEY_LEN]) -> Result<Self, Error> {
        let (xi, primes) = bytes.split_at(ml_dsa::SEED_LEN);
        let xi = xi.try_into().expect("ξ is 32 octets");
        let primes = primes.try_into().expect("the primes are 384 octets");
        Ok(Self::from_parts(xi, RsaSigningKey::from_primes(primes)?))
    }

    fn from_parts(xi: &[u8; ml_dsa::SEED_LEN], rsa: RsaSigningKey) -> Self {
        let mut octets = Zeroizing::new([0; PRIVATE_KEY_LEN]);
        let (seed, primes) = octets.split_at_mut(ml_dsa::SEED_LEN);
        seed.copy_from_slice(xi);
        primes.copy_from_slice(&rsa.to_bytes()[..]);
        let mldsa = MlDsa65SigningKey::from_seed(xi);
        let vk = CompositeVerifyingKey {
            mldsa: mldsa.verifying_key().clone(),
            rsa: rsa.public_key().clone(),
        };
        Self {
            octets: Secret::new(&octets),
            mldsa,
            rsa,
            vk,
        }
    }

    /// The key's 416 octets, for storage (C25), beside the octets of
    /// [`Self::verifying_key`]. The buffer clears itself on drop.
    pub fn to_bytes(&self) -> Zeroizing<[u8; PRIVATE_KEY_LEN]> {
        Zeroizing::new(*self.octets.as_bytes())
    }

    /// The public key.
    pub fn verifying_key(&self) -> &CompositeVerifyingKey {
        &self.vk
    }

    /// Signs `msg` under the context `ctx` (RFC 10073, section 3.2), with
    /// the caller's 112 random octets `rnd`: ML-DSA's hedge, the PSS salt,
    /// and the seed that blinds RSA's private operation.
    ///
    /// `rnd` must be fresh from the entropy service for every signature
    /// (ADR 0069, rule 3). If any of its three parts is all zeros it is
    /// refused with [`Error::SigningFailed`], so a zeroed buffer from an
    /// unchecked entropy read can't pass: a zero hedge would select FIPS
    /// 204's deterministic variant, which is for known-answer tests only.
    /// A context over 255 octets gives [`Error::ContextTooLong`], and a
    /// failure of either library [`Error::SigningFailed`].
    pub fn sign(
        &self,
        msg: &[u8],
        ctx: &[u8],
        rnd: &[u8; RANDOMNESS_LEN],
    ) -> Result<CompositeSignature, Error> {
        if ctx.len() > MAX_CONTEXT {
            return Err(Error::ContextTooLong);
        }
        self.sign_prehashed(&prehash(msg), ctx, rnd)
    }

    /// Signs the pre-hash `ph` = [`prehash`]`(M)` under `ctx`, as
    /// [`Self::sign`] signs M (RFC 10073, section 10.5's Sign_ph). With the
    /// same `rnd`, it gives the same octets as [`Self::sign`].
    pub fn sign_prehashed(
        &self,
        ph: &[u8; PREHASH_LEN],
        ctx: &[u8],
        rnd: &[u8; RANDOMNESS_LEN],
    ) -> Result<CompositeSignature, Error> {
        let m = representative(ph, ctx)?;
        let rnd = Randomness::split(rnd)?;
        // Section 3.2, step 4: ML-DSA-65 with the label as its context,
        // and RSASSA-PSS. Step 5: an error in either is an error.
        let mldsa = self.mldsa.sign(m.as_bytes(), LABEL, rnd.hedge)?;
        let rsa = self.rsa.sign(m.as_bytes(), rnd.salt, rnd.blinding)?;
        Ok(CompositeSignature { mldsa, rsa })
    }

    /// The RSA half, for the differential, whose oracle signs with the
    /// modulus and the private exponent.
    pub(crate) fn rsa(&self) -> &RsaSigningKey {
        &self.rsa
    }
}

impl zeroize::ZeroizeOnDrop for CompositeSigningKey {}

impl ConstantTimeEq for CompositeSigningKey {
    /// The key is determined by its 416 octets, so comparing them compares
    /// keys.
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.octets.ct_eq(&other.octets)
    }
}

impl PartialEq for CompositeSigningKey {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for CompositeSigningKey {}

impl core::fmt::Debug for CompositeSigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CompositeSigningKey(..)")
    }
}

/// A composite public key: an ML-DSA-65 key and an RSA-3072 key.
#[derive(Clone, PartialEq, Eq)]
pub struct CompositeVerifyingKey {
    mldsa: MlDsa65VerifyingKey,
    rsa: RsaPublicKey,
}

impl CompositeVerifyingKey {
    /// Decodes a public key (RFC 10073, section 4.1; ADR 0069, rule 5):
    ///
    /// - a length other than 2,350 gives [`Error::Length`];
    /// - an RSA half that isn't the DER of an `RSAPublicKey` with an odd
    ///   3,072-bit modulus and the exponent 65537 gives
    ///   [`Error::Encoding`].
    ///
    /// Every 1,952 octets are an ML-DSA-65 key. One key has one encoding:
    /// an accepted key's [`Self::to_bytes`] returns the input.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != PUBLIC_KEY_LEN {
            return Err(Error::Length);
        }
        let (mldsa, rsa) = bytes.split_at(ml_dsa::VERIFYING_KEY_LEN);
        Ok(Self {
            mldsa: MlDsa65VerifyingKey::from_bytes(mldsa)?,
            rsa: RsaPublicKey::from_der(rsa)?,
        })
    }

    /// The key's octets: ML-DSA-65's, then RSA's in DER.
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        let mut out = [0; PUBLIC_KEY_LEN];
        let (mldsa, rsa) = out.split_at_mut(ml_dsa::VERIFYING_KEY_LEN);
        mldsa.copy_from_slice(&self.mldsa.to_bytes());
        rsa.copy_from_slice(&self.rsa.to_der());
        out
    }

    /// Verifies `sig` over `msg` under the context `ctx` (RFC 10073,
    /// section 3.3). A context over 255 octets gives
    /// [`Error::ContextTooLong`]. Otherwise the result is `Ok` only if
    /// the ML-DSA-65 half verifies over M′ with the label as its context
    /// and the RSA half verifies over M′; anything else gives
    /// [`Error::Verification`].
    pub fn verify(&self, msg: &[u8], ctx: &[u8], sig: &CompositeSignature) -> Result<(), Error> {
        if ctx.len() > MAX_CONTEXT {
            return Err(Error::ContextTooLong);
        }
        self.verify_prehashed(&prehash(msg), ctx, sig)
    }

    /// Verifies `sig` over the pre-hash `ph` = [`prehash`]`(M)`, as
    /// [`Self::verify`] verifies it over M (RFC 10073, section 10.5).
    pub fn verify_prehashed(
        &self,
        ph: &[u8; PREHASH_LEN],
        ctx: &[u8],
        sig: &CompositeSignature,
    ) -> Result<(), Error> {
        let m = representative(ph, ctx)?;
        // Section 3.3, step 4. Both halves are checked even when the first
        // fails: no secret is involved, and the work doesn't depend on
        // which half is bad.
        let mldsa = self.mldsa.verify_any(m.as_bytes(), LABEL, &sig.mldsa);
        let rsa = self.rsa.verify(m.as_bytes(), &sig.rsa);
        match (mldsa, rsa) {
            (Ok(()), Ok(())) => Ok(()),
            _ => Err(Error::Verification),
        }
    }
}

impl core::fmt::Debug for CompositeVerifyingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CompositeVerifyingKey(2350 octets)")
    }
}

/// A composite signature: an ML-DSA-65 signature with a well-formed hint
/// and z, and 384 octets of RSA signature.
#[derive(Clone, PartialEq, Eq)]
pub struct CompositeSignature {
    mldsa: MlDsa65Signature,
    rsa: [u8; rsa::SIGNATURE_LEN],
}

impl CompositeSignature {
    /// Decodes a signature (RFC 10073, section 4.3; ADR 0069, rule 5):
    ///
    /// - a length other than 3,693 gives [`Error::Length`];
    /// - a malformed ML-DSA-65 hint or z gives [`Error::Encoding`].
    ///
    /// An RSA half must be below the key's modulus, which only
    /// verification can check. An accepted signature's [`Self::to_bytes`]
    /// returns the input.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != SIGNATURE_LEN {
            return Err(Error::Length);
        }
        let (mldsa, rsa) = bytes.split_at(ml_dsa::SIGNATURE_LEN);
        Ok(Self {
            mldsa: MlDsa65Signature::from_bytes(mldsa)?,
            rsa: rsa.try_into().map_err(|_| Error::Length)?,
        })
    }

    /// The signature's octets: ML-DSA-65's, then RSA's.
    pub fn to_bytes(&self) -> [u8; SIGNATURE_LEN] {
        let mut out = [0; SIGNATURE_LEN];
        let (mldsa, rsa) = out.split_at_mut(ml_dsa::SIGNATURE_LEN);
        mldsa.copy_from_slice(&self.mldsa.to_bytes());
        rsa.copy_from_slice(&self.rsa);
        out
    }
}

impl core::fmt::Debug for CompositeSignature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CompositeSignature(3693 octets)")
    }
}
