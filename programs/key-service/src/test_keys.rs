// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The keys of a test build: with the kernel's argument
//! `root.keys.test-key=<n>`, each search gives one of 12 committed keys, from
//! number `n` on, after 2 s. **Everybody has their private halves.** No
//! production program has this module: it is behind `aspis_test_build`, its
//! keys are in no production build's `OUT_DIR` (`build.rs`), and [`MARKER`]
//! is what `check-production` looks for.
//!
//! A search for primes takes minutes under emulation, at the service's share
//! of a core. The 2 s stand for it, so that a test can look at what happens
//! before there is a key.
//!
//! **Each run of the service begins eight keys further on,** since it has to
//! find keys that the disk doesn't have yet: a run makes seven at the most,
//! which are the genesis key and one for each purpose, and has a spare. So
//! runs 1 to 3 begin with the keys 0, 8 and 4, and a test in which one run
//! makes all has no more than two. A test gives another `n` for each boot of
//! one disk.

use aspis_driver::{Process, sleep_ms};
use aspis_keys::PrivateKey;
use aspis_keys::job::{Found, Job};

/// What an image has that this module is in.
pub const MARKER: &[u8; 16] = b"ASPIS-TEST-KEYS!";

/// Kept in a loaded segment of every program that has this module, whether or
/// not the program can reach it.
#[used]
static KEPT: [u8; 16] = *MARKER;

const PRIVATE: usize = 416;
const PUBLIC: usize = 2_350;
const KEYS: usize = 12;

/// Each key's private octets, and then its public ones.
static STOCK: &[u8; KEYS * (PRIVATE + PUBLIC)] =
    include_bytes!(concat!(env!("OUT_DIR"), "/test-keys"));

/// How long a search takes.
const SEARCH_MS: u64 = 2_000;
/// How many keys one run finds at the most, before a test starts the next.
const EACH_RUN: usize = 8;

/// Which key comes next.
pub struct Stock(usize);

impl Stock {
    /// None if the kernel's arguments name no key, and then the searches are
    /// real ones.
    pub fn named(p: &Process<'_, '_>) -> Option<Stock> {
        let first: usize = p.text("test-key").parse().ok()?;
        let runs = usize::from(p.run).saturating_sub(1);
        Some(Stock(first + EACH_RUN * runs))
    }

    /// As [`Job::run`], and draws nothing else: the seed was drawn as usual.
    pub fn search(&mut self, job: &Job) -> bool {
        if job.begin().is_none() {
            return false;
        }
        sleep_ms(SEARCH_MS);
        let at = self.0 % KEYS;
        self.0 += 1;
        let key = STOCK.as_chunks::<{ PRIVATE + PUBLIC }>().0.get(at);
        let found = key.and_then(|key| {
            let (private, public) = key.split_at_checked(PRIVATE)?;
            Some(Found {
                private: PrivateKey::copied(private)?,
                public: public.to_vec().into_boxed_slice().try_into().ok()?,
            })
        });
        assert!(found.is_some(), "no test key {at}");
        job.finish(found.as_ref());
        true
    }
}
