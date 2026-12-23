// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The random numbers of a round (ADR 0088, rule 11).
//!
//! **One seed for one round.** Before a round starts, the entropy service
//! gives 384 bits, and all that the round draws comes from them, through an
//! HMAC_DRBG. So a round never waits for the service in its middle.
//!
//! **A sign of a restore ends the round.** A copy of this machine from
//! before has the same seed, and would send the same numbers under the same
//! keys. The sign is the service's count of restores, which is read before
//! and after the seed is drawn, and then before each packet. A count that
//! can't be read any more, since the service is gone, is taken for the same
//! sign.

use aspis_crypto::drbg::HmacDrbg;
use aspis_random::{DRAW, Error, Page, Service};
use aspis_rt::slots::CSlot;
use aspis_session::{Caller, Kernel};
use zeroize::Zeroizing;

use crate::LABEL;

/// How long the service has to give a seed, in milliseconds.
pub const SEED_MS: u64 = 5_000;

/// How often a seed is asked for at once.
const TRIES: usize = 2;
const SEED: usize = HmacDrbg::MIN_ENTROPY + HmacDrbg::MIN_NONCE;
/// What the generator is for, which goes into it.
const PURPOSE: &[u8] = b"aspis network-time, one round";

pub(crate) struct Dice<'a, K: Kernel, P: Page> {
    service: Service<'a, K, P>,
    /// The round's generator, and the count of restores that it is good for.
    round: Option<(HmacDrbg, u64)>,
    stale: bool,
}

impl<'a, K: Kernel, P: Page> Dice<'a, K, P> {
    /// Over a bind grant of the entropy service with the group `draw`.
    pub(crate) fn new(caller: &Caller<'a, K>, grant: CSlot, page: P) -> Self {
        Dice {
            service: Service::new(caller, grant, DRAW, LABEL, page),
            round: None,
            stale: false,
        }
    }

    fn restores(&self) -> Option<u64> {
        self.service.watch()?.restores()
    }

    /// A new seed, for the round that is about to start.
    pub(crate) fn fresh(&mut self) -> Result<(), Error> {
        self.round = None;
        self.stale = false;
        let by = self.service.within(SEED_MS);
        let mut seed = Zeroizing::new([0; SEED]);
        let mut good = None;
        // The first request after the service's end finds that out, and is
        // answered over a new session. Its count is another one.
        for _ in 0..TRIES {
            self.service.watch_points(by)?;
            let before = self.restores();
            self.service.generate(&mut *seed, by)?;
            // The answer may be older than a restore that came meanwhile.
            good = self.restores().filter(|r| before == Some(*r));
            if good.is_some() {
                break;
            }
        }
        let restores = good.ok_or(Error::Late)?;
        let (entropy, nonce) = seed.split_at(HmacDrbg::MIN_ENTROPY);
        let drbg = HmacDrbg::new(entropy, nonce, PURPOSE).map_err(|_| Error::Gone)?;
        self.round = Some((drbg, restores));
        Ok(())
    }

    /// Whether the machine was restored since the last seed, as far as can be
    /// seen. It stays so until the next seed.
    pub(crate) fn is_stale(&mut self) -> bool {
        if let Some((_, restores)) = &self.round {
            self.stale |= self.restores() != Some(*restores);
        }
        self.stale
    }

    /// The round's next octets. **When there are none, `out` is zeros, and
    /// nothing may be sent:** [`Dice::is_stale`] says so from then on.
    pub(crate) fn fill(&mut self, out: &mut [u8]) {
        let drawn = self.round.as_mut().map(|(drbg, _)| drbg.generate(out, &[]));
        if !matches!(drawn, Some(Ok(()))) {
            out.fill(0);
            self.stale = true;
        }
    }
}
