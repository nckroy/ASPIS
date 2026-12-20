// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! RSASSA-PSS with a 3,072-bit modulus, the classical half of the
//! composite signature (RFC 8017; RFC 10073, section 6; feature
//! `composite`).
//!
//! It is crate-private: only the composite signs and verifies with it, and
//! its keys are never used alone (ADR 0069, rule 2; RFC 10073, section
//! 3.1).
//!
//! **Parameters** (RFC 10073, section 6.1): SHA-256, MGF1 with SHA-256, a
//! 32-octet salt, and the public exponent 65537. The "SHA512" in the
//! composite's name is its pre-hash, not this hash.
//!
//! **Key generation** is FIPS 186-5, appendix A.1.3: random probable
//! primes, each tested with four Miller-Rabin rounds. The rsa crate's own
//! search differs from it, so [`RsaSigningKey::generate`] runs the loop
//! here. A seed always gives the same key, and `kat` checks two, but the key
//! is what is stored, never the seed (ADR 0069, rule 3).
//!
//! **The search isn't constant time.** The primes it accepts pass through
//! variable-time code in crypto-primes, so it belongs where no untrusted
//! program can time it or share a core with it (ADR 0069, rule 3). Signing
//! is meant to be constant time, and is always blinded.
//!
//! **The heap.** rsa keeps its integers there, and leaves copies of some
//! secrets in memory it has freed. This crate clears its own copies, and
//! can't clear rsa's. When a key is dropped, rsa clears d, the primes and
//! most of the CRT values, but not qInv's parameters, which hold a copy of
//! p (rsa 0.10.0, `src/private_key.rs`; RustCrypto/RSA#794). So every
//! dropped key leaves p in freed memory, and a process that holds one needs
//! an allocator that clears each block before freeing it (ADR 0069, rule
//! 5).
//!
//! **The stack.** crypto-primes leaves copies of the prime it tested in its
//! own frames, until later calls overwrite them. Those are out of reach
//! too, and process isolation protects them, as it does the other
//! libraries' temporaries.

use crypto_bigint::{BoxedUint, U1536};
use crypto_primes::Flavor;
use crypto_primes::fips::{FipsOptions, is_prime};
use rsa::pss::{Signature, SigningKey, VerifyingKey};
use rsa::rand_core::TryCryptoRng;
use rsa::signature::{Keypair, RandomizedSigner, Verifier};
use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use rsa::{PrivateKey, PublicKey};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::Error;
use crate::drbg::HmacDrbg;
use crate::rng::{Expand, SaltThenBlinding};
use crate::secret::Secret;

/// The modulus's length in bits.
const MODULUS_BITS: usize = 3072;
/// The modulus's length in octets.
const MODULUS_LEN: usize = MODULUS_BITS / 8;
/// A prime's length in octets.
const PRIME_LEN: usize = MODULUS_LEN / 2;
/// The public exponent (RFC 10073, section 6).
const EXPONENT: u32 = 65537;

/// The DER of an `RSAPublicKey` (RFC 8017, appendix A.1.1) up to the
/// modulus, which has 384 octets and its top bit set: a SEQUENCE of 394
/// octets, then an INTEGER of 385 that starts with a zero octet.
const DER_HEAD: [u8; 9] = [0x30, 0x82, 0x01, 0x8a, 0x02, 0x82, 0x01, 0x81, 0x00];
/// The DER after the modulus: the INTEGER 65537.
const DER_TAIL: [u8; 5] = [0x02, 0x03, 0x01, 0x00, 0x01];

/// A public key's length in octets: the one DER encoding of a 3,072-bit
/// modulus and the exponent 65537.
pub(crate) const PUBLIC_KEY_LEN: usize = DER_HEAD.len() + MODULUS_LEN + DER_TAIL.len();
/// A private key's length in octets: the primes p ‖ q, each big-endian.
pub(crate) const PRIVATE_KEY_LEN: usize = 2 * PRIME_LEN;
/// A signature's length in octets.
pub(crate) const SIGNATURE_LEN: usize = MODULUS_LEN;
/// The length in octets of a seed for [`RsaSigningKey::generate`], and of
/// a blinding seed for [`RsaSigningKey::sign`].
pub(crate) const SEED_LEN: usize = HmacDrbg::MIN_ENTROPY + HmacDrbg::MIN_NONCE;
/// The PSS salt's length in octets (RFC 10073, section 6.1).
pub(crate) const SALT_LEN: usize = 32;

/// The personalization strings of the DRBGs here. They are part of what a
/// seed means: changing one changes every key.
const KEYGEN: &[u8] = b"aspis-crypto rsa-3072 keygen 1";
const BASES: &[u8] = b"aspis-crypto rsa-3072 bases 1";
const BLINDING: &[u8] = b"aspis-crypto rsa-3072 blinding 1";
/// The message a fresh key signs and verifies before it is returned.
const CHECK: &[u8] = b"aspis-crypto rsa-3072 keygen check";

/// The Miller-Rabin rounds for a 1,536-bit prime at an error of 2^-128
/// (FIPS 186-5, appendix B.3, Table B.1).
const ROUNDS: usize = 4;
/// The most candidates tried for p: 5 × 3,072 (FIPS 186-5, appendix A.1.3,
/// step 4.7).
pub(crate) const P_CANDIDATES: usize = 5 * MODULUS_BITS;
/// The most candidates tried for q: 10 × 3,072 (step 5.8).
pub(crate) const Q_CANDIDATES: usize = 10 * MODULUS_BITS;

/// A DRBG from the caller's 48 octets: 32 of entropy, then a 16-octet
/// nonce.
fn drbg(seed: &[u8; SEED_LEN], personalization: &[u8]) -> HmacDrbg {
    let (entropy, nonce) = seed.split_at(HmacDrbg::MIN_ENTROPY);
    HmacDrbg::new(entropy, nonce, personalization).expect("the seed holds the least of each")
}

/// An RSA-3072 private key.
///
/// It is a secret: it isn't `Clone`, and prints `..` (ADR 0069, rule 5).
/// On drop it clears its own octets, and rsa clears most of its key, but
/// not all ("The heap", above).
pub(crate) struct RsaSigningKey {
    /// p ‖ q, kept for [`Self::to_bytes`].
    primes: Secret<PRIVATE_KEY_LEN>,
    key: SigningKey<Sha256>,
    vk: RsaPublicKey,
}

impl RsaSigningKey {
    /// A fresh key from 48 octets of the entropy service (ADR 0069, rule
    /// 3), by FIPS 186-5, appendix A.1.3.
    ///
    /// The seed starts an HMAC_DRBG, whose requests are, in this order:
    ///
    /// 1. 48 octets, which seed a second DRBG for the Miller-Rabin bases,
    ///    so the primes don't depend on how crypto-primes draws those;
    /// 2. 192 octets for each candidate, big-endian, with the top two bits
    ///    and the low bit then set: first for p, until one passes, then
    ///    for q;
    /// 3. 80 octets for the test signature: its salt, then its blinding
    ///    seed.
    ///
    /// It gives [`Error::KeyGeneration`] if the search reaches its limit,
    /// which a sound seed does about 3 times in 10^13, or if the key fails
    /// its test signature. The caller tries again with a fresh seed.
    pub(crate) fn generate(seed: &[u8; SEED_LEN]) -> Result<Self, Error> {
        Self::generate_within(seed, P_CANDIDATES, Q_CANDIDATES)
    }

    /// [`Self::generate`], trying at most `p_limit` candidates for p and
    /// `q_limit` for q. The tests pass small limits.
    pub(crate) fn generate_within(
        seed: &[u8; SEED_LEN],
        p_limit: usize,
        q_limit: usize,
    ) -> Result<Self, Error> {
        let mut candidates = drbg(seed, KEYGEN);
        let mut bases = Zeroizing::new([0; SEED_LEN]);
        request(&mut candidates, &mut bases[..])?;
        let mut bases = Expand(drbg(&bases, BASES));

        let p = search(&mut candidates, &mut bases, p_limit, |_| true)?;
        let q = search(&mut candidates, &mut bases, q_limit, |q| !close(&p, q))?;
        let key = Self::from_integers(&p, &q).map_err(|_| Error::KeyGeneration)?;

        let mut rnd = Zeroizing::new([0; SALT_LEN + SEED_LEN]);
        request(&mut candidates, &mut rnd[..])?;
        let (salt, blinding) = rnd.split_at(SALT_LEN);
        let salt = salt.try_into().expect("32 octets");
        let blinding = blinding.try_into().expect("48 octets");
        key.sign(CHECK, salt, blinding)
            .and_then(|sig| key.vk.verify(CHECK, &sig))
            .map_err(|_| Error::KeyGeneration)?;
        Ok(key)
    }

    /// The key with the primes p ‖ q, as [`Self::to_bytes`] gives them.
    ///
    /// Primes that are even, below √2 × 2^1535, or within 2^1436 of each
    /// other give [`Error::Encoding`], as do two that make no key with the
    /// exponent 65537 or a private exponent of 2^1536 or less (FIPS 186-5,
    /// appendix A.1.1).
    ///
    /// **It doesn't test that they are prime.** The input is ASPIS's own
    /// storage, so a corrupted file can load as another key. The caller
    /// compares the public key with the one it stored (ADR 0069, rule 5).
    pub(crate) fn from_primes(pq: &[u8; PRIVATE_KEY_LEN]) -> Result<Self, Error> {
        let (p, q) = pq.split_at(PRIME_LEN);
        let p = Zeroizing::new(U1536::from_be_slice(p));
        let q = Zeroizing::new(U1536::from_be_slice(q));
        Self::from_integers(&p, &q)
    }

    fn from_integers(p: &U1536, q: &U1536) -> Result<Self, Error> {
        for prime in [p, q] {
            if !bool::from(prime.is_odd()) || !large(prime) {
                return Err(Error::Encoding);
            }
        }
        if close(p, q) {
            return Err(Error::Encoding);
        }
        let key = PrivateKey::from_p_q(p.into(), q.into(), BoxedUint::from(EXPONENT))
            .map_err(|_| Error::Encoding)?;
        // d is odd, so it isn't 2^1536 itself, and is above it if it has
        // more than 1,536 bits.
        if key.n().bit_width() as usize != MODULUS_BITS
            || key.d().bit_width() as usize <= MODULUS_BITS / 2
        {
            return Err(Error::Encoding);
        }
        let key = SigningKey::new_with_salt_len(key, SALT_LEN);
        let vk = RsaPublicKey(key.verifying_key());

        let mut pq = Zeroizing::new([0; PRIVATE_KEY_LEN]);
        for (out, prime) in pq.as_chunks_mut::<PRIME_LEN>().0.iter_mut().zip([p, q]) {
            let mut octets = prime.to_be_bytes();
            out.copy_from_slice(octets.as_slice());
            octets.as_mut_slice().zeroize();
        }
        Ok(Self {
            primes: Secret::new(&pq),
            key,
            vk,
        })
    }

    /// The primes p ‖ q, for storage. The buffer clears itself on drop.
    pub(crate) fn to_bytes(&self) -> Zeroizing<[u8; PRIVATE_KEY_LEN]> {
        Zeroizing::new(*self.primes.as_bytes())
    }

    /// The private exponent d, 384 octets, big-endian, for the
    /// differential's oracle. The buffer clears itself on drop.
    pub(crate) fn private_exponent(&self) -> Zeroizing<[u8; MODULUS_LEN]> {
        let key: &PrivateKey = self.key.as_ref();
        let d = Zeroizing::new(key.d().to_be_bytes());
        let mut out = Zeroizing::new([0; MODULUS_LEN]);
        // d is below the modulus, so any octets past 384 are leading zeros.
        for (o, b) in out.iter_mut().rev().zip(d.iter().rev()) {
            *o = *b;
        }
        out
    }

    /// The public key.
    pub(crate) fn public_key(&self) -> &RsaPublicKey {
        &self.vk
    }

    /// Signs `msg` with the PSS `salt`, and blinds the private operation
    /// with octets expanded from `blinding` (RFC 8017, section 8.1.1).
    ///
    /// Both come from the entropy service, fresh for every signature (ADR
    /// 0069, rule 3). The signature depends on the salt and not on the
    /// blinding. A failure of the library gives [`Error::SigningFailed`].
    pub(crate) fn sign(
        &self,
        msg: &[u8],
        salt: &[u8; SALT_LEN],
        blinding: &[u8; SEED_LEN],
    ) -> Result<[u8; SIGNATURE_LEN], Error> {
        self.sign_with(msg, &mut signing_octets(salt, blinding))
    }

    /// The one signing path. `rng` gives the salt, then the blinding.
    pub(crate) fn sign_with<R: TryCryptoRng>(
        &self,
        msg: &[u8],
        rng: &mut R,
    ) -> Result<[u8; SIGNATURE_LEN], Error> {
        let sig = self
            .key
            .try_sign_with_rng(rng, msg)
            .map_err(|_| Error::SigningFailed)?;
        let sig: alloc::boxed::Box<[u8]> = sig.into();
        (*sig).try_into().map_err(|_| Error::SigningFailed)
    }
}

// The primes' copy clears itself, and rsa's key most of itself. This fails
// to compile if rsa's no longer says it does, but it can't show what rsa
// leaves out: the copy of p beside qInv (the module's "The heap").
const _: () = {
    fn clears<T: zeroize::ZeroizeOnDrop>() {}
    let _ = clears::<SigningKey<Sha256>>;
};

impl zeroize::ZeroizeOnDrop for RsaSigningKey {}

impl core::fmt::Debug for RsaSigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RsaSigningKey(..)")
    }
}

/// What rsa draws from for one signature: the salt, then HMAC_DRBG's output
/// for the blinding seed. It is apart from [`RsaSigningKey::sign`] because
/// blinding cancels out of a signature, so only a test of this can tell
/// that the caller's seed is the one used.
pub(crate) fn signing_octets(salt: &[u8; SALT_LEN], blinding: &[u8; SEED_LEN]) -> SaltThenBlinding {
    SaltThenBlinding::new(salt, drbg(blinding, BLINDING))
}

/// Fills `out` from the generator, for a key search.
fn request(drbg: &mut HmacDrbg, out: &mut [u8]) -> Result<(), Error> {
    drbg.generate(out, &[]).map_err(|_| Error::KeyGeneration)
}

/// Draws candidates until one is prime and `wanted` takes it (FIPS 186-5,
/// appendix A.1.3, steps 4 and 5), or `limit` have been tried.
///
/// The limit counts a q that is too close to p, which step 5.5 doesn't.
/// That only makes the search stop sooner, and practically never happens.
fn search(
    candidates: &mut HmacDrbg,
    bases: &mut Expand,
    limit: usize,
    wanted: impl Fn(&U1536) -> bool,
) -> Result<Zeroizing<U1536>, Error> {
    let options = FipsOptions::with_mr_iterations(ROUNDS).with_trial_division_test();
    let mut octets = Zeroizing::new([0; PRIME_LEN]);
    for _ in 0..limit {
        request(candidates, &mut octets[..])?;
        // Steps 4.2.1 to 4.4: with the top two bits set, every candidate is
        // at least 1.5 × 2^1535, which is over √2 × 2^1535.
        octets[0] |= 0xc0;
        octets[PRIME_LEN - 1] |= 0x01;
        let candidate = Zeroizing::new(U1536::from_be_slice(&octets[..]));
        if eligible(&candidate, &octets, &wanted)
            && is_prime(bases, Flavor::Any, &*candidate, options)
        {
            return Ok(candidate);
        }
    }
    Err(Error::KeyGeneration)
}

/// Whether a candidate, whose octets are `octets`, is worth testing for
/// primality: `wanted` takes it, and gcd(p − 1, 65537) = 1 (step 4.5).
/// 65537 is prime, so that holds unless p mod 65537 is 1.
pub(crate) fn eligible(
    candidate: &U1536,
    octets: &[u8; PRIME_LEN],
    wanted: impl Fn(&U1536) -> bool,
) -> bool {
    wanted(candidate) && remainder(octets) != 1
}

/// A big-endian integer mod 65537.
pub(crate) fn remainder(octets: &[u8; PRIME_LEN]) -> u32 {
    octets
        .iter()
        .fold(0, |r, &o| (r << 8 | u32::from(o)) % EXPONENT)
}

/// The least integer whose square is at least 2^3071, which is √2 × 2^1535
/// rounded up. `kat` checks it by squaring.
const LEAST_PRIME: U1536 = U1536::from_be_hex(concat!(
    "b504f333f9de6484597d89b3754abe9f1d6f60ba893ba84ced17ac8583339915",
    "4afc83043ab8a2c3a8b1fe6fdc83db390f74a85e439c7b4a780487363dfa2768",
    "d2202e8742af1f4e53059c6011bc337bcab1bc911688458a460abc722f7c4e33",
    "c6d5a8a38bb7e9dccb2a634331f3c84df52f120f836e582eeaa4a0899040ca4a",
    "81394ab6d8fd0efdf4d3a02cebc93e0c4264dabcd528b651b8cf341b6f8236c7",
    "0104dc01fe32352f332a5e9f7bda1ebff6a1be3fca221307dea06241f7aa81c3",
));

/// Whether `prime` is at least √2 × 2^1535 (FIPS 186-5, appendix A.1.1,
/// criterion 2). Comparing, rather than squaring, leaves no square of a
/// prime behind.
pub(crate) fn large(prime: &U1536) -> bool {
    *prime >= LEAST_PRIME
}

/// Whether |p − q| is at most 2^1436 (FIPS 186-5, appendix A.1.1,
/// criterion 2(d)).
///
/// Two [`large`] primes are less than 2^1535 apart, so p − q mod 2^1536
/// determines the distance.
pub(crate) fn close(p: &U1536, q: &U1536) -> bool {
    let bound = U1536::ONE.shl_vartime(1436);
    // The difference is secret too: with n, it gives p and q.
    let difference = Zeroizing::new(p.wrapping_sub(q));
    let shifted = Zeroizing::new(difference.wrapping_add(&bound));
    *shifted <= bound.shl_vartime(1)
}

/// An RSA-3072 public key: an odd 3,072-bit modulus, with the exponent
/// 65537.
#[derive(Clone)]
pub(crate) struct RsaPublicKey(VerifyingKey<Sha256>);

impl RsaPublicKey {
    /// Decodes an `RSAPublicKey` in DER (RFC 8017, appendix A.1.1; ADR
    /// 0069, rule 5):
    ///
    /// - a length other than 398 gives [`Error::Length`];
    /// - anything but the one DER encoding of an odd 3,072-bit modulus and
    ///   the exponent 65537 gives [`Error::Encoding`].
    ///
    /// So one key has one encoding, and an accepted key's
    /// [`Self::to_der`] returns the input. Nothing checks that the modulus
    /// is a product of two primes, which only its maker can know.
    pub(crate) fn from_der(der: &[u8]) -> Result<Self, Error> {
        if der.len() != PUBLIC_KEY_LEN {
            return Err(Error::Length);
        }
        let n = der
            .strip_prefix(&DER_HEAD)
            .and_then(|rest| rest.strip_suffix(&DER_TAIL))
            .ok_or(Error::Encoding)?;
        let n = BoxedUint::from_be_slice_vartime(n);
        let key = PublicKey::new_with_size_limits(
            n,
            BoxedUint::from(EXPONENT),
            MODULUS_BITS..=MODULUS_BITS,
        )
        .map_err(|_| Error::Encoding)?;
        Ok(Self(VerifyingKey::new_with_salt_len(key, SALT_LEN)))
    }

    /// The modulus n, 384 octets, big-endian.
    pub(crate) fn modulus(&self) -> [u8; MODULUS_LEN] {
        (*self.0.as_ref().n().to_be_bytes())
            .try_into()
            .expect("a 3,072-bit modulus")
    }

    /// The key's DER.
    pub(crate) fn to_der(&self) -> [u8; PUBLIC_KEY_LEN] {
        let mut out = [0; PUBLIC_KEY_LEN];
        let (head, rest) = out.split_at_mut(DER_HEAD.len());
        let (n, tail) = rest.split_at_mut(MODULUS_LEN);
        head.copy_from_slice(&DER_HEAD);
        n.copy_from_slice(&self.modulus());
        tail.copy_from_slice(&DER_TAIL);
        out
    }

    /// Verifies `sig` over `msg` (RFC 8017, section 8.1.2). A signature
    /// that doesn't verify gives [`Error::Verification`]: one that isn't
    /// below the modulus, or whose salt isn't 32 octets, among them.
    pub(crate) fn verify(&self, msg: &[u8], sig: &[u8; SIGNATURE_LEN]) -> Result<(), Error> {
        Signature::try_from(&sig[..])
            .and_then(|sig| self.0.verify(msg, &sig))
            .map_err(|_| Error::Verification)
    }
}

impl PartialEq for RsaPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_ref() == other.0.as_ref()
    }
}

impl Eq for RsaPublicKey {}

impl core::fmt::Debug for RsaPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RsaPublicKey(398 octets)")
    }
}
