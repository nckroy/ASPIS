// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The start of a test build: the disk's key and all random numbers follow
//! from two values that the test knows. So a test can look into the disk
//! afterwards. **No production program has this module:** `cargo xtask lint`
//! checks the manifests, and [`MARKER`] is what `check-production` looks for
//! in an image.
//!
//! - **The key** is the first value itself. [`Stream`] gives it for
//!   `generate_pr`, which storage calls for the volume's key alone.
//! - **Everything else** is SHA3-256 of a label, the second value, the run's
//!   number and a counter, for each 32 octets. **The run's number is part of
//!   it** because a server that is started again counts from 0 again, and
//!   would draw the last run's prefix once more. Then it would seal
//!   different blocks under one number, and no test would notice. The value
//!   itself is another one at each start of the computer.
//! - **The authority** of the objects' IDs is [`AUTHORITY`], which no node
//!   has. The program gives it a row in the store at each start.
//! - **The lock** has a format that no lock has, so nothing takes such a
//!   disk for a real one.

use core::{cell::Cell, fmt};

use aspis_crypto::hash::Sha3_256;
use aspis_object_id::Uuid;
use aspis_seal::{
    Nonce, Salt, Step,
    disk::DiskPage,
    lock::{LockKey, NextLock, VolumeKey},
};
use aspis_store::{KEY_LEN, LOCK_LEN, format::root::SEED_LEN, mount::Probe};

use crate::{
    handed::{Locks, PAGE_LEN, Page},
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

/// The two values (module docs).
#[derive(Debug)]
pub struct Values {
    key: Secret<KEY_LEN>,
    random: Secret<32>,
}

impl Values {
    /// The values from the kernel's arguments `root.storage.test-key` and
    /// `root.storage.test-random`: 64 hexadecimal digits each. None if one
    /// is missing, is anything else, or is zeros.
    pub fn read(key: Option<&str>, random: Option<&str>) -> Option<Self> {
        Some(Self {
            key: digits(key?)?,
            random: digits(random?)?,
        })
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

/// The random numbers of one run of the server (module docs). It is the
/// entropy service of a test build, which never reseeds. Clones share one
/// counter, since the volume keeps one and the rest of the server needs
/// another.
#[derive(Clone)]
pub struct Stream<'v> {
    values: &'v Values,
    run: u64,
    count: &'v Cell<u64>,
}

impl<'v> Stream<'v> {
    /// The numbers of run `run`, whose counter is `count`, zero at first.
    /// **No two runs in one boot may have the same number,** and no run has
    /// two counters.
    pub const fn new(values: &'v Values, run: u64, count: &'v Cell<u64>) -> Self {
        Self { values, run, count }
    }
}

/// It prints no value.
impl fmt::Debug for Stream<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Stream(run {})", self.run)
    }
}

impl Random for Stream<'_> {
    fn generate_pr(&mut self, out: &mut [u8], _: u64) -> Result<(), Unanswered> {
        if out.len() != KEY_LEN {
            return Err(Unanswered::Gone);
        }
        out.copy_from_slice(self.values.key.octets());
        Ok(())
    }

    fn generate(&mut self, out: &mut [u8], _: u64) -> Result<(), Unanswered> {
        for part in out.chunks_mut(32) {
            let mut hash = Sha3_256::new();
            hash.update(b"aspis-storage test stream\0");
            hash.update(self.values.random.octets());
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
    fn submit(&mut self, _: &[u8; SEED_LEN], _: u64) -> Result<(), Unanswered> {
        Ok(())
    }
}

/// The lock of a test build: it says that it is none.
#[derive(Debug)]
pub struct NoLock;

impl Locks for NoLock {
    fn wrap(_: &NextLock<'_>, _: VolumeKey<'_>, _: &Uuid, _: Nonce) -> Option<[u8; LOCK_LEN]> {
        let mut lock = [0; LOCK_LEN];
        let text = b"\xff\xffASPIS test disk, not locked";
        for (to, from) in lock.iter_mut().zip(text) {
            *to = *from;
        }
        Some(lock)
    }
}

/// Fills a page of zeros as the boot stub would, which gives such a page as
/// long as it asks for no passphrase: with the key if there is a volume, and
/// with what a new lock is made with if the partition is empty. Without
/// values, or for anything else on the partition, it has nothing, so nothing
/// is formatted or mounted.
///
/// **A page with anything in it is taken as it is.** The last run of the
/// server left it, and what it left is what a restart is to find: the key, and
/// the witness of the volume. A run that ended between the format and the
/// page's change leaves what a new lock is made with, and a test's lock isn't
/// made with anything, so that restart fails.
pub fn page<'p>(
    octets: &'p mut [u8; PAGE_LEN],
    found: Probe,
    values: Option<&Values>,
) -> Page<'p, NoLock> {
    if octets.iter().all(|&octet| octet == 0)
        && let Some((disk, _)) = octets.split_first_chunk_mut()
        && let Some(values) = values
    {
        let mut disk = DiskPage::make(disk);
        match found {
            Probe::Formatted => {
                disk.place().copy_from_slice(values.key.octets());
                // The values aren't zeros.
                let _ = disk.keep_key();
            }
            Probe::Empty => {
                // Nothing is ever wrapped with these.
                let fields = (
                    Salt::new([1; 16]),
                    Step::new([1; 16]),
                    LockKey::new(&[1; 32]),
                );
                if let (Ok(salt), Ok(step), Ok(key)) = fields {
                    disk.put_next(&NextLock::new([0; 2], salt, step, key));
                }
            }
            Probe::Foreign => {}
        }
    }
    Page::open(octets)
}
