// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A generator, made and reseeded from digests: HMAC_DRBG with SHA-512 (ADR
//! 0021, rule 8), and a count of its requests.

use aspis_crypto::drbg::HmacDrbg;

use crate::limits::REQUESTS;

/// The part of a digest that is the entropy input. The rest is the nonce.
pub(crate) const ENTROPY: usize = 48;

/// Nothing the service asks of HMAC_DRBG is out of its bounds: its inputs
/// are digests, and its outputs short. So an error would be a bug here.
const BOUNDS: &str = "an entropy input or a length out of HMAC_DRBG's bounds";

pub(crate) struct Generator {
    drbg: HmacDrbg,
    /// The requests since the last seed.
    pub(crate) requests: u64,
}

/// The generator has answered as many requests as one seed may.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Spent;

impl Generator {
    /// A generator from a digest that holds at least 384 bits: 48 octets are
    /// the entropy, and 16 the nonce.
    pub(crate) fn new(digest: &[u8; 64], personalization: &[u8]) -> Self {
        let (entropy, nonce) = digest.split_at(ENTROPY);
        Self::from_parts(entropy, nonce, personalization)
    }

    pub(crate) fn from_parts(entropy: &[u8], nonce: &[u8], personalization: &[u8]) -> Self {
        Self {
            drbg: HmacDrbg::new(entropy, nonce, personalization).expect(BOUNDS),
            requests: 0,
        }
    }

    /// Reseeds from at least 256 bits, and what else there is to mix in.
    pub(crate) fn reseed(&mut self, entropy: &[u8], additional: &[u8]) {
        self.drbg.reseed(entropy, additional).expect(BOUNDS);
        self.requests = 0;
    }

    pub(crate) fn spent(&self) -> bool {
        self.requests >= REQUESTS
    }

    /// Fills `out`, and mixes `additional` in first.
    pub(crate) fn generate(&mut self, out: &mut [u8], additional: &[u8]) -> Result<(), Spent> {
        if self.spent() {
            return Err(Spent);
        }
        self.requests += 1;
        self.drbg.generate(out, additional).expect(BOUNDS);
        Ok(())
    }
}
