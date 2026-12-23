// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! HMAC_DRBG with SHA-512 (NIST SP 800-90A Rev. 1, section 10.1.2;
//! feature `sha2`).
//!
//! ADR 0021, rule 8 names this generator. The entropy service (C21) builds
//! the node's root generator and each process's child generator on it
//! (rule 7), and this crate's RSA key generation expands its seed with it
//! (ADR 0069, rule 3).
//!
//! **It is no source of randomness** (ADR 0069, rule 3). It expands the
//! entropy its caller passes in, and draws nothing itself. The same inputs
//! in the same order always give the same output. Output from one large
//! request differs from output from several small ones, because the state
//! changes after each request.
//!
//! The state is a secret: it clears itself on drop, and isn't `Clone`,
//! since two copies would give the same output (ADR 0069, rule 5). It
//! needs no heap.
//!
//! **A generator may live outside of the instance,** in memory that its
//! owner chose: a process's child generator does, so that `fork` can leave
//! it out (ADR 0076, rule 8). [`HmacDrbg::export`] uses the instance up, and
//! [`HmacDrbg::import`] makes it again.

use zeroize::Zeroize;

use crate::Error;
use crate::mac::HmacSha512;
use crate::secret::Secret;

/// SHA-512's output length in octets, which is K's and V's.
const OUT_LEN: usize = HmacSha512::LEN;

/// An HMAC_DRBG instance with SHA-512, at a security strength of 256 bits.
pub struct HmacDrbg {
    /// K, the HMAC key.
    key: Secret<OUT_LEN>,
    /// V, the chaining value.
    value: Secret<OUT_LEN>,
    /// The requests served since the last seeding, plus one.
    /// Crate-visible so the known-answer tests can reach its limit.
    pub(crate) reseed_counter: u64,
}

impl HmacDrbg {
    /// The least entropy input in octets, for a security strength of 256
    /// bits (SP 800-90A, section 8.6.3 and Table 2).
    pub const MIN_ENTROPY: usize = 32;
    /// The least nonce in octets, half the security strength (section
    /// 8.6.7).
    pub const MIN_NONCE: usize = 16;
    /// The most octets of one request: 2^19 bits (Table 2).
    pub const MAX_REQUEST: usize = 1 << 16;
    /// The most requests between two seedings (Table 2).
    pub const RESEED_INTERVAL: u64 = 1 << 48;
    /// The octets of a state outside of an instance: K, V, and the count of
    /// requests since the last seeding, plus one, u64 big-endian.
    pub const STATE_LEN: usize = 2 * OUT_LEN + 8;

    /// An instance seeded with `entropy` and `nonce`, under the
    /// personalization string `personalization`, which may be empty
    /// (HMAC_DRBG_Instantiate, section 10.1.2.3).
    ///
    /// `entropy` must hold at least 256 bits of entropy, which this can't
    /// check. Fewer than [`Self::MIN_ENTROPY`] octets of it, or than
    /// [`Self::MIN_NONCE`] octets of nonce, give [`Error::Length`].
    pub fn new(entropy: &[u8], nonce: &[u8], personalization: &[u8]) -> Result<Self, Error> {
        if entropy.len() < Self::MIN_ENTROPY || nonce.len() < Self::MIN_NONCE {
            return Err(Error::Length);
        }
        let mut drbg = Self {
            key: Secret::new(&[0x00; OUT_LEN]),
            value: Secret::new(&[0x01; OUT_LEN]),
            reseed_counter: 1,
        };
        drbg.mix(&[entropy, nonce, personalization]);
        Ok(drbg)
    }

    /// Reseeds with fresh `entropy` and `additional` input, which may be
    /// empty (HMAC_DRBG_Reseed, section 10.1.2.4). Fewer than
    /// [`Self::MIN_ENTROPY`] octets of entropy give [`Error::Length`], and
    /// leave the state as it was.
    pub fn reseed(&mut self, entropy: &[u8], additional: &[u8]) -> Result<(), Error> {
        if entropy.len() < Self::MIN_ENTROPY {
            return Err(Error::Length);
        }
        self.mix(&[entropy, additional]);
        self.reseed_counter = 1;
        Ok(())
    }

    /// Fills `out`, mixing in `additional` input, which may be empty
    /// (HMAC_DRBG_Generate, section 10.1.2.5).
    ///
    /// More than [`Self::MAX_REQUEST`] octets give
    /// [`Error::OutputLength`], and a request after
    /// [`Self::RESEED_INTERVAL`] others gives [`Error::ReseedRequired`].
    /// Either leaves `out` and the state as they were.
    pub fn generate(&mut self, out: &mut [u8], additional: &[u8]) -> Result<(), Error> {
        if out.len() > Self::MAX_REQUEST {
            return Err(Error::OutputLength);
        }
        if self.reseed_counter > Self::RESEED_INTERVAL {
            return Err(Error::ReseedRequired);
        }
        if !additional.is_empty() {
            self.mix(&[additional]);
        }
        for block in out.chunks_mut(OUT_LEN) {
            self.step();
            block.copy_from_slice(&self.value.as_bytes()[..block.len()]);
        }
        self.mix(&[additional]);
        self.reseed_counter += 1;
        Ok(())
    }

    /// Writes the state to `to`, and uses the instance up, so that there is
    /// one state still. What `to` holds is as secret as the instance was: the
    /// caller clears it once [`Self::import`] has read it, and never imports
    /// it twice, since both would give the same output.
    pub fn export(self, to: &mut [u8; Self::STATE_LEN]) {
        let (key, rest) = to.split_at_mut(OUT_LEN);
        let (value, count) = rest.split_at_mut(OUT_LEN);
        key.copy_from_slice(self.key.as_bytes());
        value.copy_from_slice(self.value.as_bytes());
        count.copy_from_slice(&self.reseed_counter.to_be_bytes());
    }

    /// The instance whose state [`Self::export`] wrote to `from`, which the
    /// caller then clears. None if the count is one that no instance has: 0,
    /// which memory of zeros has, or one past the limit.
    pub fn import(from: &[u8; Self::STATE_LEN]) -> Option<Self> {
        let (key, rest) = from.split_first_chunk()?;
        let (value, count) = rest.split_first_chunk()?;
        let reseed_counter = u64::from_be_bytes(*count.first_chunk()?);
        (1..=Self::RESEED_INTERVAL + 1)
            .contains(&reseed_counter)
            .then(|| Self {
                key: Secret::new(key),
                value: Secret::new(value),
                reseed_counter,
            })
    }

    /// HMAC_DRBG_Update (section 10.1.2.2), with the provided data in
    /// `parts`.
    fn mix(&mut self, parts: &[&[u8]]) {
        self.rekey(0x00, parts);
        if parts.iter().any(|p| !p.is_empty()) {
            self.rekey(0x01, parts);
        }
    }

    /// K = HMAC(K, V ‖ `tag` ‖ `parts`), then V = HMAC(K, V).
    fn rekey(&mut self, tag: u8, parts: &[&[u8]]) {
        let mut h = HmacSha512::new(self.key.as_bytes());
        h.update(self.value.as_bytes());
        h.update(&[tag]);
        for part in parts {
            h.update(part);
        }
        set(&mut self.key, h);
        self.step();
    }

    /// V = HMAC(K, V).
    fn step(&mut self) {
        let mut h = HmacSha512::new(self.key.as_bytes());
        h.update(self.value.as_bytes());
        set(&mut self.value, h);
    }
}

/// Puts `h`'s tag in `secret`, and clears the copy of it made here.
fn set(secret: &mut Secret<OUT_LEN>, h: HmacSha512) {
    let mut tag = h.finalize();
    *secret = Secret::new(&tag);
    tag.zeroize();
}

// K and V clear themselves. The counter isn't secret.
impl zeroize::ZeroizeOnDrop for HmacDrbg {}

impl core::fmt::Debug for HmacDrbg {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("HmacDrbg(..)")
    }
}
