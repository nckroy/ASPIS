// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The lock of a disk: its volume key, wrapped under a passphrase.
//!
//! The object store encrypts its whole volume with one key, which never
//! changes. The volume's root record has a place for this lock, whose octets
//! the store carries and never reads. The boot stub opens it with the
//! passphrase, and the storage server makes one, for a new volume and for a
//! new passphrase. This module is the one place that knows its fields.
//!
//! A lock has [`LEN`] octets. Numbers are big-endian, as everywhere on the
//! disk.
//!
//! | Octets | Field |
//! |---|---|
//! | 0–1 | format, 1 |
//! | 2 | method, 1: a passphrase |
//! | 3 | zero |
//! | 4–7 | Argon2id's memory in KiB |
//! | 8–11 | Argon2id's passes |
//! | 12–27 | Argon2id's salt |
//! | 28–43 | the step |
//! | 44–55 | the nonce |
//! | 56–103 | the volume key, encrypted with ChaCha20-Poly1305 (RFC 8439), and its tag |
//! | 104–127 | zeros |
//!
//! - **The key that wraps it** is SHA3-256 of `aspis-seal/1 disk wrapping
//!   key`, one zero octet, the unlock key (32 octets) and the step (16).
//! - **The associated data** is `aspis-seal/1 disk wrapped key`, one zero
//!   octet, then format (2 octets), method (1), memory (4), passes (4), salt
//!   (16) and step (16), as they are in the lock, and the volume's UUID
//!   (16). So a lock opens on its own disk alone.
//! - **The slot's key comes from the same unlock key and the same step,** so
//!   one derivation opens both, and a slot opens only beside its own lock.
//!   The labels differ, so neither key opens what the other one sealed.
//!
//! # Who judges the cost
//!
//! [`Lock::read`] takes any cost, since the storage server derives nothing.
//! Whoever derives calls `Lock::judge`, so that a hostile disk can't ask for
//! more memory than a node has.
//!
//! # Nothing here allocates
//!
//! The storage server has no heap, and the volume key shall be in one place
//! only. So the keys here are borrowed: they are octets that lie where the
//! caller has them, and [`Lock::unwrap`] writes to a place that the caller
//! gives. Each kind of key has a type of its own:
//!
//! ```
//! use aspis_seal::{Nonce, lock::{NextLock, VolumeKey}};
//! fn wrap(next: &NextLock, key: VolumeKey, nonce: Nonce) {
//!     let _ = next.wrap(key, &[1; 16], nonce);
//! }
//! ```
//!
//! A volume key is no slot key, so the disk's key seals no slot:
//!
//! ```compile_fail,E0308
//! use aspis_seal::{lock::VolumeKey, slot};
//! fn seal(key: VolumeKey, body: &mut [u8]) {
//!     let _ = slot::seal(key, b"open", b"contents", body);
//! }
//! ```
//!
//! Nor is a slot key a volume key:
//!
//! ```compile_fail,E0308
//! use aspis_seal::{Nonce, lock::NextLock, slot::SlotKey};
//! fn wrap(next: &NextLock, key: SlotKey, nonce: Nonce) {
//!     let _ = next.wrap(key, &[1; 16], nonce);
//! }
//! ```

use aspis_crypto::aead::{ChaCha20Poly1305Key, TAG_LEN};
use zeroize::Zeroize;

use crate::Error;
use crate::shared::{KEY_LEN, Nonce, Salt, Step, is_zeros, label, unseen, wiped};

/// A lock's length in octets.
pub const LEN: usize = 128;
/// The length of a volume's UUID in octets.
pub const UUID_LEN: usize = 16;

const FORMAT: u16 = 1;
/// A passphrase.
const METHOD: u8 = 1;

const RESERVED: usize = 3;
const MEMORY: usize = 4;
const PASSES: usize = 8;
const SALT: usize = 12;
const STEP: usize = 28;
const NONCE: usize = 44;
const WRAPPED: usize = 56;
const WRAPPED_LEN: usize = KEY_LEN + TAG_LEN;
const UNUSED: usize = WRAPPED + WRAPPED_LEN;

/// Format, method, memory, passes, salt, step and the UUID.
const BOUND: usize = label::DISK_WRAPPED_KEY.len() + 2 + 1 + 4 + 4 + Salt::LEN + Step::LEN + 16;

/// Defines a key that lies where the caller has it.
macro_rules! borrowed_key {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        ///
        /// It is only a reference, so it clears nothing. Whoever has the
        /// octets does that.
        #[derive(Clone, Copy)]
        pub struct $name<'a>(&'a [u8; KEY_LEN]);

        impl<'a> $name<'a> {
            /// The key that these octets are. [`Error::Zero`] for zeros, as
            /// they are in memory that nobody put a key in.
            pub fn new(octets: &'a [u8; KEY_LEN]) -> Result<Self, Error> {
                if is_zeros(octets) {
                    return Err(Error::Zero);
                }
                Ok(Self(octets))
            }

            /// Its octets, where they are.
            pub fn octets(&self) -> &'a [u8; KEY_LEN] {
                self.0
            }
        }

        unseen!($name<'_>);
    };
}

borrowed_key!(
    /// The key of a whole volume.
    VolumeKey
);
borrowed_key!(
    /// The key that a volume key is wrapped under, in one lock.
    LockKey
);

impl<'a> LockKey<'a> {
    /// The key that was derived.
    #[cfg(feature = "passphrase")]
    pub(crate) fn of(octets: &'a [u8; KEY_LEN]) -> Self {
        Self(octets)
    }

    /// Only for use inside [`wiped`].
    fn cipher(self) -> ChaCha20Poly1305Key {
        ChaCha20Poly1305Key::from_bytes(self.0)
    }
}

/// A lock, as it was read. Nothing about it is trusted, and nothing of it is
/// secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lock {
    memory_kib: u32,
    passes: u32,
    salt: Salt,
    step: Step,
    nonce: Nonce,
    wrapped: [u8; WRAPPED_LEN],
}

fn field<const N: usize>(octets: &[u8; LEN], at: usize) -> [u8; N] {
    let mut out = [0; N];
    out.copy_from_slice(&octets[at..at + N]);
    out
}

impl Lock {
    /// Reads a lock. [`Error::Format`] and [`Error::Method`] for one that
    /// isn't known, [`Error::Format`] if an octet that must be zero isn't,
    /// and [`Error::Zero`] if salt, step or nonce are zeros. It takes any
    /// cost (module docs).
    pub fn read(octets: &[u8; LEN]) -> Result<Self, Error> {
        Self::known(octets)?;
        Self::fields(octets)
    }

    /// Reads a lock for whoever derives its key: as [`Self::read`], and
    /// after format and method it judges the cost, which may be reserved
    /// for then. [`Error::Cost`] if it is out of bounds.
    #[cfg(feature = "passphrase")]
    pub fn judge(octets: &[u8; LEN]) -> Result<(Self, crate::SealCost), Error> {
        Self::known(octets)?;
        let [memory_kib, passes] = Self::cost(octets);
        let cost = crate::SealCost::check(memory_kib, passes)?;
        Ok((Self::fields(octets)?, cost))
    }

    /// As [`Self::judge`], and it takes the weak cost of tests too. For the
    /// boot stub of a test build and for the tools that look at its disks.
    #[cfg(feature = "testing")]
    pub fn judge_allowing_the_weak_cost_for_tests(
        octets: &[u8; LEN],
    ) -> Result<(Self, crate::SealCost), Error> {
        let weak = crate::SealCost::weak_for_tests();
        Self::known(octets)?;
        if Self::cost(octets) == [weak.memory_kib(), weak.passes()] {
            return Ok((Self::fields(octets)?, weak));
        }
        Self::judge(octets)
    }

    fn known(octets: &[u8; LEN]) -> Result<(), Error> {
        if octets[..2] != FORMAT.to_be_bytes() {
            return Err(Error::Format);
        }
        if octets[2] != METHOD {
            return Err(Error::Method);
        }
        Ok(())
    }

    fn cost(octets: &[u8; LEN]) -> [u32; 2] {
        [MEMORY, PASSES].map(|at| u32::from_be_bytes(field(octets, at)))
    }

    fn fields(octets: &[u8; LEN]) -> Result<Self, Error> {
        if octets[RESERVED] != 0 || octets[UNUSED..].iter().any(|o| *o != 0) {
            return Err(Error::Format);
        }
        let [memory_kib, passes] = Self::cost(octets);
        Ok(Self {
            memory_kib,
            passes,
            salt: Salt::new(field(octets, SALT))?,
            step: Step::new(field(octets, STEP))?,
            nonce: Nonce::new(field(octets, NONCE))?,
            wrapped: field(octets, WRAPPED),
        })
    }

    /// Its octets, as they are on the disk.
    pub fn octets(&self) -> [u8; LEN] {
        let mut out = [0; LEN];
        let mut put = |at: usize, octets: &[u8]| {
            out[at..at + octets.len()].copy_from_slice(octets);
        };
        put(0, &FORMAT.to_be_bytes());
        put(2, &[METHOD]);
        put(MEMORY, &self.memory_kib.to_be_bytes());
        put(PASSES, &self.passes.to_be_bytes());
        put(SALT, self.salt.as_bytes());
        put(STEP, self.step.as_bytes());
        put(NONCE, self.nonce.as_bytes());
        put(WRAPPED, &self.wrapped);
        out
    }

    /// Its salt, which the slot's key depends on too.
    pub fn salt(&self) -> &Salt {
        &self.salt
    }

    /// Its step.
    pub fn step(&self) -> &Step {
        &self.step
    }

    /// The associated data of the wrapped key.
    fn bound(&self, uuid: &[u8; UUID_LEN]) -> [u8; BOUND] {
        let mut out = [0; BOUND];
        let mut rest = &mut out[..];
        for part in [
            label::DISK_WRAPPED_KEY,
            &FORMAT.to_be_bytes(),
            &[METHOD],
            &self.memory_kib.to_be_bytes(),
            &self.passes.to_be_bytes(),
            self.salt.as_bytes(),
            self.step.as_bytes(),
            uuid,
        ] {
            let (here, after) = rest.split_at_mut(part.len());
            here.copy_from_slice(part);
            rest = after;
        }
        debug_assert!(rest.is_empty());
        out
    }

    /// Opens the volume key into `into`, for the volume with this UUID.
    /// [`Error::Refused`] for the wrong key, for another volume, and for any
    /// field that was changed. After an error `into` is zeros.
    ///
    /// Whether it is the key of the volume in hand is for the caller to
    /// check: somebody may have put in a lock of his own.
    pub fn unwrap(
        &self,
        key: LockKey<'_>,
        uuid: &[u8; UUID_LEN],
        into: &mut [u8; KEY_LEN],
    ) -> Result<(), Error> {
        let bound = self.bound(uuid);
        let opened = wiped(|| {
            let nonce = self.nonce.as_bytes();
            key.cipher().open(nonce, &bound, &self.wrapped, into)
        });
        let opened = match opened {
            Err(_) => Err(Error::Refused),
            Ok(_) if is_zeros(into) => Err(Error::Zero),
            Ok(_) => Ok(()),
        };
        if opened.is_err() {
            into.zeroize();
        }
        opened
    }
}

/// What the next lock is made with: what the stub hands on, so that the
/// storage server can wrap the volume key without the passphrase. Its cost
/// is Argon2id's memory in KiB, and its passes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NextLock<'a> {
    pub(crate) memory_kib: u32,
    pub(crate) passes: u32,
    pub(crate) salt: Salt,
    pub(crate) step: Step,
    pub(crate) key: LockKey<'a>,
}

impl<'a> NextLock<'a> {
    /// The fields, from whoever has them. `key` is the disk's wrapping key,
    /// from an unlock key that was derived with this salt and cost, and this
    /// step.
    pub fn new(cost: [u32; 2], salt: Salt, step: Step, key: LockKey<'a>) -> Self {
        let [memory_kib, passes] = cost;
        Self {
            memory_kib,
            passes,
            salt,
            step,
            key,
        }
    }

    /// Wraps the key of the volume with this UUID, under a new `nonce`.
    pub fn wrap(
        &self,
        key: VolumeKey<'_>,
        uuid: &[u8; UUID_LEN],
        nonce: Nonce,
    ) -> Result<Lock, Error> {
        let mut lock = Lock {
            memory_kib: self.memory_kib,
            passes: self.passes,
            salt: self.salt,
            step: self.step,
            nonce,
            wrapped: [0; WRAPPED_LEN],
        };
        let bound = lock.bound(uuid);
        let out = &mut lock.wrapped;
        let sealed = wiped(|| {
            let cipher = self.key.cipher();
            cipher.seal(nonce.as_bytes(), &bound, key.octets(), out)
        });
        sealed.map_err(|_| Error::Refused)?;
        Ok(lock)
    }

    /// Whether `lock` was made with these fields: it has their salt, step
    /// and cost.
    pub fn made(&self, lock: &Lock) -> bool {
        (self.salt, self.step, self.memory_kib, self.passes)
            == (lock.salt, lock.step, lock.memory_kib, lock.passes)
    }
}
