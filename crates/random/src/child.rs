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
//! state out of its memory before it asks for a new seed. It looks again
//! after each block, and one that is old by then is never given. If the
//! service refuses a new seed until the caller's limit, [`Random::fill`]
//! fails.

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

impl Seeded {
    /// One with a new seed.
    fn new<K: Kernel, P: Page>(service: &mut Service<'_, K, P>, by: u64) -> Result<Self, Error> {
        service.wait_points(by)?;
        // Read before the seed is drawn. So a restore in between makes the
        // seed old, and never the other way around.
        let restores = restores(service, by)?;
        let mut seed = Zeroizing::new([0; SEED]);
        let generation = service.child(&mut seed, by)?;
        let (entropy, nonce) = seed.split_at(ENTROPY);
        let drbg = HmacDrbg::new(entropy, nonce, PURPOSE).map_err(|_| Error::Gone)?;
        Ok(Seeded {
            drbg,
            generation,
            restores,
        })
    }

    /// Whether the service hasn't reseeded, and no restore was signaled,
    /// since the seed was drawn.
    fn is_current<K: Kernel, P: Page>(&self, service: &Service<'_, K, P>) -> bool {
        service.watch().is_some_and(|w| {
            w.generation() == Some(self.generation) && w.restores() == Some(self.restores)
        })
    }

    /// Fills `out`, and looks again after that: the thread may have waited
    /// long for its turn since the seed was drawn, and a restore meanwhile
    /// makes `out` what a copy of this machine gives too. None says so, and
    /// then `out` is all zeros and the state is gone.
    fn give<K: Kernel, P: Page>(
        mut self,
        out: &mut [u8],
        service: &Service<'_, K, P>,
    ) -> Option<Self> {
        if self.drbg.generate(out, &[]).is_ok() && self.is_current(service) {
            return Some(self);
        }
        out.zeroize();
        None
    }
}

/// The count of restores now. It gets what it takes to see it.
fn restores<K: Kernel, P: Page>(service: &mut Service<'_, K, P>, by: u64) -> Result<u64, Error> {
    service.watch_points(by)?;
    let watch = service.watch().ok_or(Error::Gone)?;
    watch.restores().ok_or(Error::Gone)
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
    /// None of the octets is older than a restore that was signaled before
    /// this looked last, right before it returns.
    ///
    /// After an error `out` is all zeros, and there is no output.
    pub fn fill(&mut self, out: &mut [u8], by: Option<u64>) -> Result<(), Error> {
        self.whole(out, BLOCK, |r, p| r.block(p, by))
    }

    /// Fills `out` for a long-lived key: from the service itself, right after
    /// a reseed from physical sources alone (ADR 0076, rule 7). It waits as
    /// [`fill`](Random::fill) does, and promises the same about restores. The
    /// service is to be one that asks for [`KEYS`](crate::KEYS), and the
    /// thread needs a budget of 2 ms or more.
    pub fn long_lived(&mut self, out: &mut [u8], by: Option<u64>) -> Result<(), Error> {
        const MOST: usize = aspis_interfaces::aspis::entropy::v1::consts::MAX_OUTPUT as usize;
        self.whole(out, MOST, |r, p| r.physical(p, by))
    }

    /// Fills `out` in parts of `size` octets or fewer. `part` fills one, and
    /// returns the count of restores that held before it was drawn and after.
    /// When a later part has another count, the earlier ones are from before
    /// a restore, and all begins anew.
    fn whole(
        &mut self,
        out: &mut [u8],
        size: usize,
        mut part: impl FnMut(&mut Self, &mut [u8]) -> Result<u64, Error>,
    ) -> Result<(), Error> {
        let mut parts = |out: &mut [u8]| {
            let mut first = None;
            for p in out.chunks_mut(size) {
                let restores = part(self, p)?;
                if *first.get_or_insert(restores) != restores {
                    return Ok(false);
                }
            }
            Ok(true)
        };
        for _ in 0..ROUNDS {
            let r = parts(out);
            if r == Ok(true) {
                return Ok(());
            }
            out.zeroize();
            r?;
        }
        // A restore in the middle, each time.
        Err(Error::NotYet(Waits::Reseed))
    }

    /// Fills one block from the process's generator.
    fn block(&mut self, out: &mut [u8], by: Option<u64>) -> Result<u64, Error> {
        let kept = self.take();
        let given = kept.and_then(|s| s.give(out, &self.service));
        let seeded = match given {
            Some(s) => s,
            // There is no state, or it is old, or it became so meanwhile, or
            // it has served 2^48 requests.
            None => self.patiently(by, |service, by| {
                Ok(Seeded::new(service, by)?.give(out, service))
            })?,
        };
        let restores = seeded.restores;
        self.keep(seeded);
        Ok(restores)
    }

    /// Fills one part of a long-lived key from the service.
    fn physical(&mut self, out: &mut [u8], by: Option<u64>) -> Result<u64, Error> {
        self.patiently(by, |service, by| {
            service.wait_points(by)?;
            let restores = restores(service, by)?;
            service.generate_pr(out, by)?;
            // The answer can be older than a restore that came while it was
            // on its way. A copy of this machine then has the same key.
            if service.watch().and_then(|w| w.restores()) == Some(restores) {
                return Ok(Some(restores));
            }
            out.zeroize();
            Ok(None)
        })
    }

    /// Takes the state out of its memory. None when there is none, or when
    /// it is old. Either way the memory has none then.
    fn take(&mut self) -> Option<Seeded> {
        let mut record = Zeroizing::new([0; RECORD]);
        let whole = self.state.load(&mut record);
        self.state.store(&[0; RECORD]);
        whole.then_some(())?;
        let (drbg, rest) = record.split_first_chunk()?;
        let (generation, restores) = rest.split_first_chunk()?;
        let seeded = Seeded {
            drbg: HmacDrbg::import(drbg)?,
            generation: u64::from_ne_bytes(*generation),
            restores: u64::from_ne_bytes(*restores.first_chunk()?),
        };
        seeded.is_current(&self.service).then_some(seeded)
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

    /// Has `ask` ask the service until it is answered. After a refusal it
    /// waits for what the service waits for, in slices: at the end of one,
    /// or once it has asked [`ROUNDS`] times in it, it waits until the
    /// slice's end, counts it and begins the next. `Ok(None)` says that what
    /// came is old already, and has it ask again at once.
    fn patiently<T>(
        &mut self,
        limit: Option<u64>,
        mut ask: impl FnMut(&mut Service<'a, K, P>, u64) -> Result<Option<T>, Error>,
    ) -> Result<T, Error> {
        let slice = self.service.hz().saturating_mul(SLICE_S);
        let limit = limit.unwrap_or(u64::MAX);
        let mut refused: Option<Waits> = None;
        loop {
            let end = self.service.kernel().now().saturating_add(slice).min(limit);
            for _ in 0..ROUNDS {
                let waited = match ask(&mut self.service, end) {
                    Ok(Some(v)) => return Ok(v),
                    Ok(None) => Ok(()),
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
