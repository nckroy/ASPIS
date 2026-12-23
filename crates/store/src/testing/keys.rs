// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The test volumes' key, their lock, and a source of prefixes.
//!
//! [`format`] and [`mount`] are the crate's own with these, so a test that
//! has nothing to say about keys names none. Each call takes a new prefix,
//! as each start of a storage server does. The prefixes are the same in
//! every run of a test: they come from a count that each thread has, which
//! [`restart`] sets.

use std::cell::Cell;

use aspis_object_id::Uuid;

use super::{Rng, ledger};
use crate::{
    BlockDevice, Error, KEY_LEN, LOCK_LEN, Memory, Store, Work,
    mount::{self, MountReport},
    numbers::{Answer, Numbers, PREFIX_LEN, Source},
};

/// The volume key of every test volume. No program has it.
pub static KEY: [u8; KEY_LEN] = *b"ASPIS store test key, not secret";

/// A lock of a format that no lock has, so that nobody takes a test volume
/// for a real one.
pub static LOCK: [u8; LOCK_LEN] = {
    let mut lock = [0; LOCK_LEN];
    let (head, rest) = lock.split_at_mut(2);
    head.copy_from_slice(&[0xff, 0xff]);
    let (text, _) = rest.split_at_mut(23);
    text.copy_from_slice(b"ASPIS store test lock\0\0");
    lock
};

/// A source of prefixes that follow from a seed.
#[derive(Clone, Debug)]
pub struct Seeded {
    rng: Rng,
    /// How many blocks each prefix is for.
    each: u32,
}

impl Seeded {
    /// One prefix for as long as the store runs.
    pub const fn new(seed: u64) -> Self {
        Self::renewing(seed, u32::MAX)
    }

    /// A new prefix after so many blocks.
    pub const fn renewing(seed: u64, each: u32) -> Self {
        Self {
            rng: Rng::new(seed),
            each,
        }
    }
}

impl Source for Seeded {
    fn ask(&mut self, sealed: Option<u32>) -> Answer {
        if sealed.is_some_and(|n| n < self.each) {
            return Answer::Keep;
        }
        let mut prefix = [0; PREFIX_LEN];
        self.rng.fill(&mut prefix);
        Answer::New(prefix)
    }
}

std::thread_local! {
    static STARTS: Cell<u64> = const { Cell::new(0) };
}

/// Makes this thread's prefixes follow from `count`, for a test that must
/// not depend on what ran before it on the same thread.
pub fn restart(count: u64) {
    STARTS.set(count);
    ledger::clear();
}

/// Numbers with a prefix that no other call on this thread gives.
pub fn numbers() -> Numbers<Seeded> {
    let start = STARTS.get();
    STARTS.set(start + 1);
    Numbers::new(Seeded::new(start)).expect("a seeded prefix")
}

/// [`mount::format`](mount::format()) with the test key and the test lock.
pub fn format<D: BlockDevice>(device: &mut D, work: &mut Work, uuid: Uuid) -> Result<(), Error> {
    mount::format(device, work, uuid, &KEY, &LOCK, &mut numbers())
}

/// [`mount::mount`](mount::mount()) with the test key.
pub fn mount<D: BlockDevice>(
    device: D,
    memory: Memory<'_>,
) -> Result<(Store<'_, D, Seeded>, MountReport), Error> {
    mount::mount(device, memory, &KEY, numbers())
}
