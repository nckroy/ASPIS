// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The adapters that hand the libraries the caller's random octets
//! (feature `ml-dsa`). None is a source of randomness (ADR 0069, rule 3).
//!
//! ml-dsa takes hedged signing's 32 random octets (FIPS 204, Algorithm 2)
//! only from a `TryCryptoRng`. [`OneShot`] is that trait over the caller's
//! 32 octets, so the randomness stays an input, and gives its octets once.
//! Any other request is refused, so a library change that drew more, or
//! drew differently, would fail signing loudly
//! ([`crate::Error::SigningFailed`]) rather than sign with octets nobody
//! chose.
//!
//! RSA has two more (feature `composite`). `SaltThenBlinding` hands rsa the
//! caller's PSS salt, then octets to blind the private operation with.
//! `Expand` is an [`HmacDrbg`] as the infallible generator that
//! crypto-primes takes.

use core::fmt;

use ml_dsa::signature::rand_core::{TryCryptoRng, TryRng};
use zeroize::Zeroize;

#[cfg(feature = "composite")]
use crate::drbg::HmacDrbg;

/// The caller's 32 octets, handed over once.
pub(crate) struct OneShot {
    octets: [u8; 32],
    used: bool,
}

impl OneShot {
    pub(crate) fn new(octets: &[u8; 32]) -> Self {
        Self {
            octets: *octets,
            used: false,
        }
    }
}

impl Drop for OneShot {
    fn drop(&mut self) {
        self.octets.zeroize();
    }
}

/// Why an adapter refused a request: it was asked twice, or for anything
/// but 32 octets.
#[derive(Debug)]
pub(crate) struct Refused;

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the octets are 32, given once")
    }
}

impl core::error::Error for Refused {}

impl TryRng for OneShot {
    type Error = Refused;

    fn try_next_u32(&mut self) -> Result<u32, Refused> {
        Err(Refused)
    }

    fn try_next_u64(&mut self) -> Result<u64, Refused> {
        Err(Refused)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Refused> {
        if self.used || dst.len() != self.octets.len() {
            return Err(Refused);
        }
        dst.copy_from_slice(&self.octets);
        self.octets.zeroize();
        self.used = true;
        Ok(())
    }
}

/// Marks the adapter as fit for key material, which it is only because
/// its octets come from the entropy service (ADR 0021, rule 1).
impl TryCryptoRng for OneShot {}

/// The caller's 32-octet PSS salt, then `blinding`'s output.
///
/// rsa takes the salt and the octets that blind the private operation from
/// one generator, the salt first and in one request (rsa 0.10.0,
/// `src/pss.rs`). That order is no promise of the library's, so rsa is
/// pinned exactly, a first request of any other length is refused, and
/// `kat`'s tests recover the salt from a signature.
#[cfg(feature = "composite")]
pub(crate) struct SaltThenBlinding {
    salt: OneShot,
    blinding: HmacDrbg,
}

#[cfg(feature = "composite")]
impl SaltThenBlinding {
    pub(crate) fn new(salt: &[u8; 32], blinding: HmacDrbg) -> Self {
        Self {
            salt: OneShot::new(salt),
            blinding,
        }
    }
}

#[cfg(feature = "composite")]
impl TryRng for SaltThenBlinding {
    type Error = Refused;

    fn try_next_u32(&mut self) -> Result<u32, Refused> {
        Err(Refused)
    }

    fn try_next_u64(&mut self) -> Result<u64, Refused> {
        Err(Refused)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Refused> {
        if self.salt.used {
            self.blinding.generate(dst, &[]).map_err(|_| Refused)
        } else {
            self.salt.try_fill_bytes(dst)
        }
    }
}

/// Fit for key material for the same reason as [`OneShot`].
#[cfg(feature = "composite")]
impl TryCryptoRng for SaltThenBlinding {}

/// An [`HmacDrbg`] as a generator that can't fail, for the Miller-Rabin
/// bases of one RSA key search.
#[cfg(feature = "composite")]
pub(crate) struct Expand(pub(crate) HmacDrbg);

#[cfg(feature = "composite")]
impl TryRng for Expand {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut out = [0; 4];
        self.try_fill_bytes(&mut out)?;
        Ok(u32::from_le_bytes(out))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut out = [0; 8];
        self.try_fill_bytes(&mut out)?;
        Ok(u64::from_le_bytes(out))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for part in dst.chunks_mut(HmacDrbg::MAX_REQUEST) {
            // A request within the limit fails only after 2^48 others, and
            // a key search makes a few hundred.
            self.0
                .generate(part, &[])
                .expect("a key search stays within the DRBG's limits");
        }
        Ok(())
    }
}

#[cfg(feature = "composite")]
impl TryCryptoRng for Expand {}
