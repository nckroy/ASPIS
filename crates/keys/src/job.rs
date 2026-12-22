// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The record through which the service asks its second thread for a key.
//!
//! The service's thread, **S**, writes a seed and wakes the other, **W**,
//! which searches and does nothing else (ADR 0069, rule 3; ADR 0086, rule
//! 8). There is one search at a time. The state says whose the octets are, and it changes
//! hands with release and acquire ordering:
//!
//! | State | Whose | Next |
//! |---|---|---|
//! | idle | S's | asked, by S |
//! | asked | W's | running, by W; idle, if S takes it back |
//! | running | W's | found or nothing, by W; unwanted, by S |
//! | found, nothing | S's | idle, by S |
//! | unwanted | W's | idle, by W |
//!
//! Keys cross only here, as octets, and never as objects of either thread's
//! heap. Whoever gives a part of the record up has cleared it.

use alloc::boxed::Box;
use core::fmt;
use core::sync::atomic::{
    AtomicU8,
    Ordering::{AcqRel, Acquire, Relaxed, Release},
};

use aspis_crypto::{
    Zeroizing,
    composite::{CompositeSigningKey, PRIVATE_KEY_LEN, PUBLIC_KEY_LEN, SEED_LEN},
};

use crate::secret::PrivateKey;

const IDLE: u8 = 0;
const ASKED: u8 = 1;
const RUNNING: u8 = 2;
const FOUND: u8 = 3;
const NOTHING: u8 = 4;
const UNWANTED: u8 = 5;

/// A new key: both halves' octets.
pub struct Found {
    /// The private key.
    pub private: PrivateKey,
    /// The public key.
    pub public: Box<[u8; PUBLIC_KEY_LEN]>,
}

impl Found {
    /// The octets of an open key.
    pub fn of(key: &CompositeSigningKey) -> Self {
        Self {
            private: PrivateKey::of(key),
            public: Box::new(key.verifying_key().to_bytes()),
        }
    }
}

impl fmt::Debug for Found {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Found(..)")
    }
}

/// What has come of a search.
#[derive(Debug)]
pub enum Outcome {
    /// Nobody asked for one.
    Idle,
    /// It isn't over.
    Busy,
    /// It found no key, which happens now and then.
    Nothing,
    /// A key.
    Found(Found),
}

/// The record.
pub struct Job {
    state: AtomicU8,
    seed: [AtomicU8; SEED_LEN],
    private: [AtomicU8; PRIVATE_KEY_LEN],
    public: [AtomicU8; PUBLIC_KEY_LEN],
}

fn put(cells: &[AtomicU8], octets: &[u8]) {
    for (cell, octet) in cells.iter().zip(octets) {
        cell.store(*octet, Relaxed);
    }
}

fn get(cells: &[AtomicU8], octets: &mut [u8]) {
    for (cell, octet) in cells.iter().zip(octets) {
        *octet = cell.load(Relaxed);
    }
}

fn clear(cells: &[AtomicU8]) {
    for cell in cells {
        cell.store(0, Relaxed);
    }
}

impl Job {
    /// A record that asks for nothing.
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(IDLE),
            seed: [const { AtomicU8::new(0) }; SEED_LEN],
            private: [const { AtomicU8::new(0) }; PRIVATE_KEY_LEN],
            public: [const { AtomicU8::new(0) }; PUBLIC_KEY_LEN],
        }
    }

    fn turn(&self, from: u8, to: u8) -> bool {
        self.state
            .compare_exchange(from, to, AcqRel, Acquire)
            .is_ok()
    }

    // ---- S's side -------------------------------------------------------

    /// Whether nothing is asked for and nothing is there to be taken, so that
    /// [`Self::ask`] would succeed.
    pub fn is_idle(&self) -> bool {
        self.state.load(Acquire) == IDLE
    }

    /// Asks for a key from 80 octets of the entropy service. False if the
    /// last search isn't over, or its outcome isn't taken.
    pub fn ask(&self, seed: &[u8; SEED_LEN]) -> bool {
        if !self.is_idle() {
            return false;
        }
        put(&self.seed, seed);
        self.state.store(ASKED, Release);
        true
    }

    /// The outcome, which can be taken once.
    pub fn take(&self) -> Outcome {
        match self.state.load(Acquire) {
            IDLE => Outcome::Idle,
            NOTHING => {
                self.state.store(IDLE, Release);
                Outcome::Nothing
            }
            FOUND => {
                let mut private = PrivateKey::zeros();
                let mut public = Box::new([0; PUBLIC_KEY_LEN]);
                get(&self.private, private.octets_mut());
                get(&self.public, &mut public[..]);
                clear(&self.private);
                self.state.store(IDLE, Release);
                Outcome::Found(Found { private, public })
            }
            _ => Outcome::Busy,
        }
    }

    /// Gives a search up. What it finds is cleared, and never taken.
    pub fn cancel(&self) {
        // W only ever moves the state on, so one look at each is enough.
        if self.turn(ASKED, IDLE) {
            clear(&self.seed);
        } else if !self.turn(RUNNING, UNWANTED) && self.state.load(Acquire) != UNWANTED {
            clear(&self.private);
            self.state.store(IDLE, Release);
        }
    }

    // ---- W's side -------------------------------------------------------

    /// The seed, if there is something to do. It is cleared here.
    pub fn begin(&self) -> Option<Zeroizing<[u8; SEED_LEN]>> {
        if !self.turn(ASKED, RUNNING) {
            return None;
        }
        let mut seed = Zeroizing::new([0; SEED_LEN]);
        get(&self.seed, &mut seed[..]);
        clear(&self.seed);
        Some(seed)
    }

    /// Gives the outcome of the search that [`Self::begin`] began.
    pub fn finish(&self, found: Option<&Found>) {
        if let Some(found) = found {
            put(&self.private, found.private.octets());
            put(&self.public, &found.public[..]);
        }
        let to = if found.is_some() { FOUND } else { NOTHING };
        if !self.turn(RUNNING, to) {
            clear(&self.private);
            self.state.store(IDLE, Release);
        }
    }

    /// Searches, if it was asked to, and says whether it was. W calls it each
    /// time it is woken, from a function that isn't inlined, then clears its
    /// stack, then tells S.
    pub fn run(&self) -> bool {
        let Some(seed) = self.begin() else {
            return false;
        };
        let key = CompositeSigningKey::generate(&seed).ok();
        drop(seed);
        self.finish(key.as_ref().map(Found::of).as_ref());
        true
    }
}

impl Default for Job {
    fn default() -> Self {
        Self::new()
    }
}

/// It leaves out every octet.
impl fmt::Debug for Job {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Job")
            .field("state", &self.state.load(Relaxed))
            .finish_non_exhaustive()
    }
}
