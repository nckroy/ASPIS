// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Random numbers for a test: all of them follow from one value that the test
//! knows, the volume's key too. A test build of the server uses them if it is
//! given such a value, and the entropy service otherwise, as a production
//! build always does ([`Drawn`]). They are for the boots that measure times or
//! replay writes, which another server's load would change. **No production
//! program has this module:** `cargo xtask lint` checks the manifests, and
//! [`MARKER`] is what `check-production` looks for in an image.
//!
//! - **Each 32 octets** are SHA3-256 of a label, the value, the run's number
//!   and a counter. **The run's number is part of it** because a server that
//!   is started again counts from 0 again, and would draw the last run's
//!   prefix once more. Then it would seal different blocks under one number,
//!   and no test would notice. The value itself is another one at each start
//!   of the computer.
//! - **The volume's key** is one of these draws, and nobody hands it to the
//!   test. Whoever looks into the disk opens its lock with the test's
//!   passphrase, as the boot stub does.
//! - **The authority** of the objects' IDs is [`AUTHORITY`], which no node
//!   has. The program gives it a row in the store at each start.

use core::{cell::Cell, fmt};

use aspis_crypto::hash::Sha3_256;
use aspis_object_id::Uuid;
use aspis_random::Heard;
use aspis_store::{KEY_LEN, format::root::SEED_LEN};

use crate::{
    prefixes::Watch,
    start::{Random, Secret, SeedSink, Unanswered},
};

/// What an image has that this module is in.
pub const MARKER: &[u8; 18] = b"ASPIS-TEST-DISKKEY";

/// Kept in a loaded segment of every program that links this module, whether
/// or not the program can reach it.
#[used]
static KEPT: [u8; 18] = *MARKER;

/// The authority that a test's objects are minted by. A node's own comes from
/// its key (ADR 0070), which it has only once it is enrolled. The test
/// programs have the same number (`programs/test-entry/src/stored/`).
pub const AUTHORITY: Uuid = Uuid::from_octets(*b"aspis-\x80t\x80est-aut");

const _: () = assert!(AUTHORITY.is_v8());

/// What an image has that this authority is in. It is a marker of its own,
/// since a build could have one of the two and not the other.
pub const AUTHORITY_MARKER: &[u8; 20] = b"ASPIS-TEST-AUTHORITY";

#[used]
static AUTHORITY_KEPT: [u8; 20] = *AUTHORITY_MARKER;

/// The value (module docs).
#[derive(Debug)]
pub struct Value(Secret<32>);

impl Value {
    /// The value from the kernel's argument `root.storage.test-random`: 64
    /// hexadecimal digits. None if it is missing, is anything else, or is
    /// zeros.
    pub fn read(text: Option<&str>) -> Option<Self> {
        digits(text?).map(Self)
    }
}

fn digits(text: &str) -> Option<Secret<32>> {
    let (pairs, []) = text.as_bytes().as_chunks::<2>() else {
        return None;
    };
    if pairs.len() != 32 {
        return None;
    }
    let digit = |octet: u8| char::from(octet).to_digit(16);
    let mut out = Secret::zeros();
    for (to, [high, low]) in out.octets_mut().iter_mut().zip(pairs) {
        // Two digits are less than 256.
        *to = (digit(*high)? << 4 | digit(*low)?) as u8;
    }
    (*out.octets() != [0; 32]).then_some(out)
}

/// The random numbers of one run of the server (module docs). It stands in for
/// the entropy service, and never reseeds. Copies share one
/// counter, since the volume keeps one and the rest of the server needs
/// another.
#[derive(Clone, Copy)]
pub struct Stream<'v> {
    value: &'v Value,
    run: u64,
    count: &'v Cell<u64>,
}

impl<'v> Stream<'v> {
    /// The numbers of run `run`, whose counter is `count`, zero at first.
    /// **No two runs in one boot may have the same number,** and no run has
    /// two counters.
    pub const fn new(value: &'v Value, run: u64, count: &'v Cell<u64>) -> Self {
        Self { value, run, count }
    }
}

/// It prints no value.
impl fmt::Debug for Stream<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Stream(run {})", self.run)
    }
}

impl Random for Stream<'_> {
    fn generate_pr(&mut self, out: &mut [u8], within_ms: u64) -> Result<(), Unanswered> {
        if out.len() != KEY_LEN {
            return Err(Unanswered::Gone);
        }
        self.generate(out, within_ms)
    }

    fn generate(&mut self, out: &mut [u8], _: u64) -> Result<(), Unanswered> {
        for part in out.chunks_mut(32) {
            let mut hash = Sha3_256::new();
            hash.update(b"aspis-storage test stream\0");
            hash.update(self.value.0.octets());
            hash.update(&self.run.to_be_bytes());
            let count = self.count.get();
            hash.update(&count.to_be_bytes());
            self.count
                .set(count.checked_add(1).ok_or(Unanswered::Gone)?);
            for (to, from) in part.iter_mut().zip(hash.finalize()) {
                *to = from;
            }
        }
        Ok(())
    }
}

impl Watch for Stream<'_> {
    fn generation(&mut self) -> u64 {
        0
    }

    fn restores(&mut self) -> Option<u64> {
        Some(0)
    }

    fn reseeds(&mut self) -> u64 {
        0
    }

    fn await_reseed(&mut self, _: u64, _: u64) {}
}

impl SeedSink for Stream<'_> {
    /// A test's numbers have no use for one.
    fn submit(&mut self, _: &[u8; SEED_LEN], _: u64) -> Result<Heard, Unanswered> {
        Ok(Heard::Dropped)
    }
}

/// What a test build draws from: a test's numbers, or the entropy service.
#[derive(Clone, Copy)]
pub enum Drawn<'v, E> {
    /// The numbers of a test.
    Stream(Stream<'v>),
    /// The entropy service, as in a production build.
    Service(E),
}

impl<E: Random> Random for Drawn<'_, E> {
    fn generate_pr(&mut self, out: &mut [u8], within_ms: u64) -> Result<(), Unanswered> {
        match self {
            Self::Stream(s) => s.generate_pr(out, within_ms),
            Self::Service(e) => e.generate_pr(out, within_ms),
        }
    }

    fn generate(&mut self, out: &mut [u8], within_ms: u64) -> Result<(), Unanswered> {
        match self {
            Self::Stream(s) => s.generate(out, within_ms),
            Self::Service(e) => e.generate(out, within_ms),
        }
    }
}

impl<E: Watch> Watch for Drawn<'_, E> {
    fn generation(&mut self) -> u64 {
        match self {
            Self::Stream(s) => s.generation(),
            Self::Service(e) => e.generation(),
        }
    }

    fn restores(&mut self) -> Option<u64> {
        match self {
            Self::Stream(s) => s.restores(),
            Self::Service(e) => e.restores(),
        }
    }

    fn reseeds(&mut self) -> u64 {
        match self {
            Self::Stream(s) => s.reseeds(),
            Self::Service(e) => e.reseeds(),
        }
    }

    fn await_reseed(&mut self, past: u64, within_ms: u64) {
        match self {
            Self::Stream(s) => s.await_reseed(past, within_ms),
            Self::Service(e) => e.await_reseed(past, within_ms),
        }
    }
}

impl<E: SeedSink> SeedSink for Drawn<'_, E> {
    fn submit(&mut self, seed: &[u8; SEED_LEN], within_ms: u64) -> Result<Heard, Unanswered> {
        match self {
            Self::Stream(s) => s.submit(seed, within_ms),
            Self::Service(e) => e.submit(seed, within_ms),
        }
    }
}
