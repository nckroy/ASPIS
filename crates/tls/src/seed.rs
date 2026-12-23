// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The randomness of the handshake that runs.
//!
//! rustls takes its source of randomness, and its key exchange, as
//! `&'static` traits with no argument that says which connection asks. So
//! the seed is in a static while a handshake runs, and nowhere else is it
//! reached from. [`Claim::take`] puts it there and dropping the [`Claim`]
//! clears it, after a panic too where panics unwind. While nobody holds a
//! claim, a draw fails.
//!
//! Each draw is SHAKE256 of a label, the seed and the draw's number. So the
//! same seed gives the same draws in the same order, whatever their
//! lengths, and that is what makes a second run the same handshake.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use aspis_crypto::hash::Shake256;
use zeroize::Zeroizing;

/// The length of a seed in octets.
pub const LEN: usize = 32;

/// It keeps the name of the crate that this code was in at first: another
/// label would give other draws.
const LABEL: &[u8] = b"ASPIS aspis-quic handshake draw v1";

/// Whether somebody holds the claim.
static CLAIMED: AtomicBool = AtomicBool::new(false);
/// Whether the seed below is whole.
static ARMED: AtomicBool = AtomicBool::new(false);
static SEED: [AtomicU64; LEN / 8] = [const { AtomicU64::new(0) }; LEN / 8];
/// How many draws the handshake has made, over all the calls of one run.
static DRAWS: AtomicU64 = AtomicU64::new(0);

/// No handshake runs, so there is no randomness to give.
#[derive(Clone, Copy, Debug)]
pub struct NoSeed;

/// The right to be the handshake that runs. One at a time has it in a
/// process.
pub struct Claim(());

impl Claim {
    /// Puts `seed` where rustls's draws come from, after `draws` earlier
    /// draws of the same run. `None` if another handshake runs now.
    pub fn take(seed: &[u8; LEN], draws: u64) -> Option<Self> {
        CLAIMED
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()?;
        let claim = Self(());
        for (word, octets) in SEED.iter().zip(seed.as_chunks::<8>().0) {
            word.store(u64::from_ne_bytes(*octets), Ordering::Relaxed);
        }
        DRAWS.store(draws, Ordering::Relaxed);
        ARMED.store(true, Ordering::Release);
        Some(claim)
    }

    /// Gives the claim back, and says how many draws the run has made.
    pub fn end(self) -> u64 {
        DRAWS.load(Ordering::Relaxed)
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        ARMED.store(false, Ordering::Relaxed);
        for word in &SEED {
            word.store(0, Ordering::Relaxed);
        }
        DRAWS.store(0, Ordering::Relaxed);
        CLAIMED.store(false, Ordering::Release);
    }
}

/// The next draw of the handshake that runs.
pub fn draw(out: &mut [u8]) -> Result<(), NoSeed> {
    if !ARMED.load(Ordering::Acquire) {
        return Err(NoSeed);
    }
    let mut seed = Zeroizing::new([0; LEN]);
    for (octets, word) in seed.as_chunks_mut::<8>().0.iter_mut().zip(&SEED) {
        *octets = word.load(Ordering::Relaxed).to_ne_bytes();
    }
    let number = DRAWS.fetch_add(1, Ordering::Relaxed);
    expand(LABEL, &seed, number, out);
    Ok(())
}

/// SHAKE256 of a label, a seed and a number.
pub fn expand(label: &[u8], seed: &[u8; LEN], number: u64, out: &mut [u8]) {
    let mut shake = Shake256::new();
    shake.update(label);
    shake.update(seed);
    shake.update(&number.to_be_bytes());
    shake.finalize_xof().read(out);
}

/// Whether the static holds nothing at all.
#[cfg(any(test, feature = "testing"))]
pub fn is_clear() -> bool {
    !CLAIMED.load(Ordering::Relaxed)
        && !ARMED.load(Ordering::Relaxed)
        && DRAWS.load(Ordering::Relaxed) == 0
        && SEED.iter().all(|w| w.load(Ordering::Relaxed) == 0)
}
