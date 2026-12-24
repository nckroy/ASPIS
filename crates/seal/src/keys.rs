// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The slot's keys, and how each is derived. They live on the heap.

use alloc::boxed::Box;

use aspis_crypto::aead::ChaCha20Poly1305Key;
use aspis_crypto::argon2::{DerivedKey, Memory, derive};
use aspis_crypto::hash::Sha3_256;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::lock::{LockKey, NextLock};
use crate::shared::{is_zeros, label, sha3, unseen, wiped};
use crate::slot::SlotKey;
use crate::{Error, SealCost};

pub use crate::shared::{KEY_LEN, Nonce, STACK, Salt, Step};

/// 32 secret octets on the heap, cleared on drop.
struct Octets(Box<[u8; KEY_LEN]>);

impl Octets {
    fn zeros() -> Self {
        Self(Box::new([0; KEY_LEN]))
    }

    /// A copy of `octets`. [`Error::Zero`] for zeros.
    fn new(octets: &[u8; KEY_LEN]) -> Result<Self, Error> {
        if is_zeros(octets) {
            return Err(Error::Zero);
        }
        let mut own = Self::zeros();
        own.0.copy_from_slice(octets);
        Ok(own)
    }
}

impl Drop for Octets {
    fn drop(&mut self) {
        self.0[..].zeroize();
    }
}

/// The key that the label, `key` and `more` give. Only for use inside
/// [`wiped`].
fn derived(label: &[u8], key: &[u8; KEY_LEN], more: &[u8]) -> Octets {
    let mut out = Octets::zeros();
    out.0.copy_from_slice(&sha3(&[label, key, more]));
    out
}

/// What each secret type promises: cleared on drop, compared in constant
/// time, never printed.
macro_rules! secret {
    ($name:ident) => {
        impl ZeroizeOnDrop for $name {}
        unseen!($name);
    };
}

/// What Argon2id makes of the passphrase. It lasts from one change of the
/// passphrase to the next, and wraps nothing itself.
///
/// Its octets can't be had: only wrapping keys come out of it.
pub struct UnlockKey(DerivedKey);

impl UnlockKey {
    /// Derives it. This is the slow part: about half a second on a fast
    /// machine at the cost of a new passphrase.
    pub fn derive(
        passphrase: &[u8],
        salt: &Salt,
        cost: SealCost,
        memory: &mut Memory,
    ) -> Result<Self, Error> {
        let key = derive(passphrase, salt.as_bytes(), cost.argon2(), memory)?;
        Ok(Self(key))
    }

    /// The wrapping key of the envelope with this step.
    pub fn wrapping_key(&self, step: &Step) -> WrappingKey {
        WrappingKey(wiped(|| {
            derived(label::WRAPPING_KEY, self.octets(), step.as_bytes())
        }))
    }

    /// The wrapping key of the disk's lock with this step. Its label is
    /// another one, so it opens no envelope, even one of the same step.
    pub fn disk_wrapping_key(&self, step: &Step) -> DiskWrappingKey {
        let label = label::DISK_WRAPPING_KEY;
        DiskWrappingKey {
            octets: wiped(|| derived(label, self.octets(), step.as_bytes())),
            step: *step,
        }
    }

    /// The key of the slot that is written beside the disk's lock with this
    /// step: the lock that this unlock key opened, or the one to come. The
    /// step is drawn anew for each lock, and the unlock key has the lock's
    /// salt, so a slot opens only beside its own lock.
    pub fn slot_key(&self, step: &Step) -> HeldSlotKey {
        HeldSlotKey(wiped(|| {
            derived(label::SLOT_KEY, self.octets(), step.as_bytes())
        }))
    }

    pub(crate) fn octets(&self) -> &[u8; KEY_LEN] {
        self.0.as_bytes()
    }
}

secret!(UnlockKey);

/// The key that one envelope's data key is wrapped under.
pub struct WrappingKey(Octets);

impl WrappingKey {
    /// The key from its octets, as [`crate::page`] hands them on.
    /// [`Error::Zero`] for zeros.
    pub fn new(octets: &[u8; KEY_LEN]) -> Result<Self, Error> {
        Ok(Self(Octets::new(octets)?))
    }

    pub(crate) fn octets(&self) -> &[u8; KEY_LEN] {
        &self.0.0
    }

    /// Only for use inside [`wiped`].
    pub(crate) fn cipher(&self) -> ChaCha20Poly1305Key {
        ChaCha20Poly1305Key::from_bytes(self.octets())
    }
}

secret!(WrappingKey);

/// The key that the volume key is wrapped under, in the lock with one step
/// ([`lock`](crate::lock)). The boot stub derives it. It is no
/// [`WrappingKey`], so no data key can be wrapped under it.
pub struct DiskWrappingKey {
    octets: Octets,
    step: Step,
}

impl DiskWrappingKey {
    /// The key, for [`Lock::unwrap`](crate::lock::Lock::unwrap).
    pub fn key(&self) -> LockKey<'_> {
        LockKey::of(&self.octets.0)
    }

    /// The fields of the lock that this key is for. The unlock key that it
    /// is from was derived with `cost` and `salt`.
    pub fn next(&self, cost: SealCost, salt: Salt) -> NextLock<'_> {
        NextLock {
            memory_kib: cost.memory_kib(),
            passes: cost.passes(),
            salt,
            step: self.step,
            key: self.key(),
        }
    }

    fn octets(&self) -> &[u8; KEY_LEN] {
        &self.octets.0
    }
}

secret!(DiskWrappingKey);

/// The slot's key as the boot stub derives it, which clears itself. It lends
/// the [`SlotKey`] that the [`slot`](crate::slot) and its page take.
pub struct HeldSlotKey(Octets);

impl HeldSlotKey {
    /// The key.
    pub fn key(&self) -> SlotKey<'_> {
        SlotKey::of(self.octets())
    }

    fn octets(&self) -> &[u8; KEY_LEN] {
        &self.0.0
    }
}

secret!(HeldSlotKey);

/// The random key of one boot's records.
pub struct DataKey(Octets);

impl DataKey {
    /// The key from 32 random octets. [`Error::Zero`] for zeros.
    pub fn new(octets: &[u8; KEY_LEN]) -> Result<Self, Error> {
        Ok(Self(Octets::new(octets)?))
    }

    /// Room for the octets that an unwrapping writes.
    pub(crate) fn unwrap_with(
        fill: impl FnOnce(&mut [u8]) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        let mut octets = Octets::zeros();
        fill(&mut octets.0[..])?;
        Self::new(&octets.0)
    }

    pub(crate) fn octets(&self) -> &[u8; KEY_LEN] {
        &self.0.0
    }

    /// Only for use inside [`wiped`].
    pub(crate) fn body_cipher(&self) -> ChaCha20Poly1305Key {
        ChaCha20Poly1305Key::from_bytes(&derived(label::BODY_KEY, self.octets(), &[]).0)
    }

    /// The mark of `record`. Only for use inside [`wiped`].
    pub(crate) fn mark(&self, record: &[u8]) -> [u8; Sha3_256::LEN] {
        let key = derived(label::MARK_KEY, self.octets(), &[]);
        let mut hash = Sha3_256::new();
        for part in [label::MARK, &key.0[..], record] {
            hash.update(part);
        }
        hash.finalize()
    }
}

secret!(DataKey);
