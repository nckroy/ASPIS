// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Random`], the process's own generator (ADR 0076, rule 8).
//!
//! HMAC_DRBG with SHA-512, seeded by the service (`instantiate_child`). It
//! gives as many octets as anybody likes without a call to the service, and
//! takes a new seed when the service has reseeded or the node was restored.
//!
//! **Its state lives in memory of its own,** which `fork` leaves out: the
//! child process gets zeros there, and zeros are no state. So the two never
//! give the same octets.
//!
//! **It never goes on with an old state.** Before each block it looks at the
//! service's generation and at the count of restores, and it takes the old
//! state out of its memory before it asks for a new seed. If the service
//! refuses that until the caller's limit, [`Random::fill`] fails.

use aspis_crypto::drbg::HmacDrbg;
use aspis_session::Kernel;
use zeroize::{Zeroize, Zeroizing};

use crate::link::{Error, ROUNDS, Waits};
use crate::service::{Page, SEED, Service};

/// The most octets that come from one look at the generation.
pub const BLOCK: usize = 4_096;

/// How long a caller without a limit waits before it counts a slice, in
/// seconds.
pub const SLICE_S: u64 = 30;

/// The name of the capability of the memory object that has the state, for
/// whoever builds `fork` (C41): the object that a child process gets zeros in
/// place of.
pub const STATE_NAME: &str = "random-state";

/// What the generator says it is for, in its first input.
const PURPOSE: &[u8] = b"ASPIS process generator 1";

/// The octets of the state's record: the generator's, the generation of its
/// seed and the count of restores from before it.
pub const RECORD: usize = HmacDrbg::STATE_LEN + 16;

/// The octets of the seed that are the generator's entropy. The rest is its
/// nonce.
const ENTROPY: usize = 32;

/// The memory that has the state: one page, to begin with all zeros, that
/// one thread uses. `aspis_rt::window::Rw` is the real one.
pub trait State {
    /// Reads the record. False when the memory is too short.
    fn load(&self, to: &mut [u8; RECORD]) -> bool;
    /// Writes it.
    fn store(&self, from: &[u8; RECORD]) -> bool;
}

/// The process's generator (module docs). One thread owns it.
pub struct Random<'a, K: Kernel, P: Page, S: State> {
    service: Service<'a, K, P>,
    state: S,
    slices: u64,
}

/// A generator, and which generation and restore its seed was drawn in.
struct Seeded {
    drbg: HmacDrbg,
    generation: u64,
    restores: u64,
}

impl<'a, K: Kernel, P: Page, S: State> Random<'a, K, P, S> {
    /// This does nothing yet. The first [`fill`](Random::fill) binds and gets
    /// a seed.
    pub fn new(service: Service<'a, K, P>, state: S) -> Self {
        Random {
            service,
            state,
            slices: 0,
        }
    }

    /// The service, for what this doesn't do.
    pub fn service(&mut self) -> &mut Service<'a, K, P> {
        &mut self.service
    }

    /// How many slices of [`SLICE_S`] seconds have ended while somebody
    /// waited without a limit, or with a longer one. A program can log it.
    pub fn slices(&self) -> u64 {
        self.slices
    }

    /// Fills `out` with random octets.
    ///
    /// **It waits while the service can't give a seed:** before the gate, and
    /// after a restore until the reseed. `by` limits that. Without a limit it
    /// waits for as long as it takes (ADR 0021, rule 10). A service that is
    /// gone is no reason to wait: that fails after [`ROUNDS`] tries, in about
    /// a second.
    ///
    /// After an error `out` is all zeros, and there is no output.
    pub fn fill(&mut self, out: &mut [u8], by: Option<u64>) -> Result<(), Error> {
        let r = out
            .chunks_mut(BLOCK)
            .try_for_each(|block| self.block(block, by));
        if r.is_err() {
            out.zeroize();
        }
        r
    }

    /// Fills `out` for a long-lived key: from the service itself, right after
    /// a reseed from physical sources alone (ADR 0076, rule 7). It waits as
    /// [`fill`](Random::fill) does. The service is to be one that asks for
    /// [`KEYS`](crate::KEYS), and the thread needs a budget of 2 ms or more.
    pub fn long_lived(&mut self, out: &mut [u8], by: Option<u64>) -> Result<(), Error> {
        const MOST: usize = aspis_interfaces::aspis::entropy::v1::consts::MAX_OUTPUT as usize;
        let r = out.chunks_mut(MOST).try_for_each(|part| {
            self.patiently(by, |service, by| {
                service.wait_points(by)?;
                service.generate_pr(part, by)
            })
        });
        if r.is_err() {
            out.zeroize();
        }
        r
    }

    fn block(&mut self, out: &mut [u8], by: Option<u64>) -> Result<(), Error> {
        let mut seeded = match self.take() {
            Some(s) => s,
            None => self.seed(by)?,
        };
        if seeded.drbg.generate(out, &[]).is_err() {
            // The seed has served 2^48 requests.
            seeded = self.seed(by)?;
            let r = seeded.drbg.generate(out, &[]);
            r.map_err(|_| Error::Gone)?;
        }
        self.keep(seeded);
        Ok(())
    }

    /// Takes the state out of its memory. None when there is none, or when
    /// it is old. Either way the memory has none then.
    fn take(&mut self) -> Option<Seeded> {
        let mut record = Zeroizing::new([0; RECORD]);
        let whole = self.state.load(&mut record);
        self.state.store(&[0; RECORD]);
        let (drbg, rest) = record.split_first_chunk()?;
        let (generation, restores) = rest.split_first_chunk()?;
        let generation = u64::from_ne_bytes(*generation);
        let restores = u64::from_ne_bytes(*restores.first_chunk()?);
        let watch = self.service.watch()?;
        let new =
            whole && watch.generation() == Some(generation) && watch.restores() == Some(restores);
        new.then_some(())?;
        Some(Seeded {
            drbg: HmacDrbg::import(drbg)?,
            generation,
            restores,
        })
    }

    fn keep(&self, seeded: Seeded) {
        let mut record = Zeroizing::new([0; RECORD]);
        if let Some((drbg, rest)) = record.split_first_chunk_mut() {
            seeded.drbg.export(drbg);
            let (generation, restores) = rest.split_at_mut(8);
            generation.copy_from_slice(&seeded.generation.to_ne_bytes());
            restores.copy_from_slice(&seeded.restores.to_ne_bytes());
        }
        // A state that can't be kept is lost, and the next block takes a new
        // seed.
        self.state.store(&record);
    }

    /// A generator with a new seed.
    fn seed(&mut self, by: Option<u64>) -> Result<Seeded, Error> {
        let mut seed = Zeroizing::new([0; SEED]);
        let (generation, restores) = self.patiently(by, |service, by| {
            service.wait_points(by)?;
            service.watch_points(by)?;
            // Read before the seed is drawn. So a restore in between makes
            // the seed old, and never the other way around.
            let restores = service.watch().and_then(|w| w.restores());
            let restores = restores.ok_or(Error::Gone)?;
            Ok((service.child(&mut seed, by)?, restores))
        })?;
        let (entropy, nonce) = seed.split_at(ENTROPY);
        let drbg = HmacDrbg::new(entropy, nonce, PURPOSE).map_err(|_| Error::Gone)?;
        Ok(Seeded {
            drbg,
            generation,
            restores,
        })
    }

    /// Has `ask` ask the service until it is answered. After a refusal it
    /// waits for what the service waits for, in slices: at the end of one,
    /// or once it has asked [`ROUNDS`] times in it, it waits until the
    /// slice's end, counts it and begins the next.
    fn patiently<T>(
        &mut self,
        limit: Option<u64>,
        mut ask: impl FnMut(&mut Service<'a, K, P>, u64) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let slice = self.service.hz().saturating_mul(SLICE_S);
        let limit = limit.unwrap_or(u64::MAX);
        let mut refused: Option<Waits> = None;
        loop {
            let end = self.service.kernel().now().saturating_add(slice).min(limit);
            for _ in 0..ROUNDS {
                let waited = match ask(&mut self.service, end) {
                    Ok(v) => return Ok(v),
                    Err(Error::NotYet(what)) => {
                        refused = Some(what);
                        self.service.wait_for(what, end)
                    }
                    Err(e) => Err(e),
                };
                match waited {
                    Ok(()) => {}
                    Err(Error::NotYet(_) | Error::Late) => break,
                    Err(e) => return Err(e),
                }
            }
            if self.service.kernel().now() < end {
                self.service.kernel().sleep_until(end);
            }
            if end >= limit {
                return Err(refused.map_or(Error::Late, Error::NotYet));
            }
            self.slices = self.slices.saturating_add(1);
        }
    }
}

/// Nobody has the state after it.
impl<K: Kernel, P: Page, S: State> Drop for Random<'_, K, P, S> {
    fn drop(&mut self) {
        self.state.store(&[0; RECORD]);
    }
}
