// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Work with a key whose traces on the stack are overwritten.
//!
//! The libraries leave copies on the stack that they used: HKDF its
//! pseudorandom key, HMAC its padded key, SHA-3 a key that it hashed, ChaCha20
//! its key, Argon2 its last block. A server relies on its process isolation
//! for those (the crate's documentation). A program without such isolation, as
//! the boot stub is, runs the work through [`wiped`].

use core::hint::black_box;

use zeroize::Zeroize;

/// Runs `work`, then overwrites the `OCTETS` octets of stack below the
/// caller. That covers what `work` left there if it went less deep, which
/// the caller has to measure. A caller's stack needs `OCTETS` and a little
/// more.
///
/// What `work` gives comes back through the caller's own frame, so a secret
/// among it must be on the heap. Registers aren't cleared: what they hold
/// lasts until later code uses them, or an interrupt stores them.
#[inline(never)]
pub fn wiped<const OCTETS: usize, T>(work: impl FnOnce() -> T) -> T {
    // Both of these start where this frame ends, so the second covers the
    // first.
    let done = below(work);
    overwrite::<OCTETS>();
    done
}

/// Runs `work` in a frame of its own.
#[inline(never)]
fn below<T>(work: impl FnOnce() -> T) -> T {
    work()
}

#[inline(never)]
fn overwrite<const OCTETS: usize>() {
    let mut below = [0u8; OCTETS];
    below.zeroize();
    black_box(&mut below);
}
