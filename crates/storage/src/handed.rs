// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the boot stub hands over, and the disk's next lock.
//!
//! The page is memory of its own, which outlives the server's process and
//! ends with the run of the computer. Its first [`PAGE_LEN`] octets are used:
//!
//! | Octets | What | Whose layout |
//! |---|---|---|
//! | 0–119 | The volume's key, and what the next lock is made with | `aspis_seal::disk` |
//! | 120–127 | Nothing | |
//! | 128–311 | The store's witness | `aspis_store` |
//!
//! **This page is the only place where the volume's key is kept.** A new one
//! is drawn into its field, one from a lock is opened into it, and the store
//! borrows it from there for as long as the volume is mounted. So the page is
//! taken apart once ([`Page::split`]), and what is left of it is only the
//! part that the next lock is made with.
//!
//! **The server's stack isn't free of it.** The store hashes the key for each
//! block, and that leaves pieces of it below. So a copy of the server's memory
//! counts as the key, even one without this page.
//!
//! # The next lock
//!
//! With a new passphrase the page has both the key and what the next lock is
//! made with. **The lock and the slot of the key service must change in one
//! write.** Otherwise a power cut between two would leave a disk that wants
//! the old passphrase for the one and the new one for the other. So the
//! start only prepares the lock, in memory ([`Relock`]), and
//! [`Relock::keep`] writes it into the same root record as the slot.

pub use aspis_seal::disk::is_filled;
pub use aspis_seal::page::HEAD_LEN;
use core::{fmt, marker::PhantomData};

use aspis_object_id::Uuid;
use aspis_seal::{
    Nonce,
    disk::{DiskPage, Following},
    lock::{Lock, NextLock, VolumeKey},
    page,
};
use aspis_store::{
    BlockDevice, Error, KEY_LEN, LOCK_LEN, Source, Store, WITNESS_LEN, is_witness, mount::Shown,
};
use zeroize::Zeroize;

/// How much of the page is used.
pub const PAGE_LEN: usize = WITNESS_AT + WITNESS_LEN;
const WITNESS_AT: usize = 128;

const _: () = assert!(page::LEN <= WITNESS_AT && LOCK_LEN == aspis_seal::lock::LEN);

/// How the volume's key is wrapped. There is one way, [`Passphrase`]. A test
/// has another one, which fails.
pub trait Locks {
    /// The lock of the volume with this UUID. None if it can't be made.
    fn wrap(
        next: &NextLock<'_>,
        key: VolumeKey<'_>,
        uuid: &Uuid,
        nonce: Nonce,
    ) -> Option<[u8; LOCK_LEN]>;
}

/// Under the key that the boot stub derived from the passphrase.
#[derive(Debug)]
pub struct Passphrase;

impl Locks for Passphrase {
    fn wrap(
        next: &NextLock<'_>,
        key: VolumeKey<'_>,
        uuid: &Uuid,
        nonce: Nonce,
    ) -> Option<[u8; LOCK_LEN]> {
        let lock = next.wrap(key, uuid.as_octets(), nonce);
        lock.ok().map(|lock| lock.octets())
    }
}

/// The page (module docs).
pub struct Page<'p, L = Passphrase> {
    /// The key's part and the witness. None if it isn't a page, or says that
    /// it has something and hasn't. Then it counts as one that has nothing,
    /// and nothing is ever written to it.
    parts: Option<(DiskPage<'p>, &'p mut [u8; WITNESS_LEN])>,
    locks: PhantomData<L>,
}

/// It prints no key.
impl<L> fmt::Debug for Page<'_, L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let disk = self.parts.as_ref().map(|(disk, _)| disk);
        f.debug_tuple("Page").field(&disk).finish()
    }
}

/// Why no key came out of the disk's lock.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Locked {
    /// No lock on the disk was made with what the page has.
    NotMade,
    /// One was, and it doesn't open, or its key isn't this volume's.
    WrongKey,
}

/// What a mounted volume borrows of the page, and the rest of it.
pub(crate) struct Split<'p, L> {
    pub(crate) key: VolumeKey<'p>,
    pub(crate) witness: &'p mut [u8; WITNESS_LEN],
    pub(crate) next: NextPart<'p, L>,
}

impl<'p, L: Locks> Page<'p, L> {
    /// The page, as the boot stub or the last run of the server left it.
    pub fn open(octets: &'p mut [u8; PAGE_LEN]) -> Self {
        let parts = octets.split_first_chunk_mut().and_then(|(disk, rest)| {
            let disk = DiskPage::open(disk).ok()?;
            let whole = disk.key().is_ok() && disk.next().is_ok();
            whole.then_some((disk, rest.last_chunk_mut()?))
        });
        Self {
            parts,
            locks: PhantomData,
        }
    }

    fn disk(&mut self) -> Option<&mut DiskPage<'p>> {
        self.parts.as_mut().map(|(disk, _)| disk)
    }

    /// Whether it has the volume's key.
    pub fn has_key(&self) -> bool {
        self.parts.as_ref().is_some_and(|(disk, _)| disk.has_key())
    }

    /// Whether it has what the next lock is made with: the salt, the cost,
    /// the step and the key that wraps.
    pub fn has_next(&self) -> bool {
        self.parts.as_ref().is_some_and(|(disk, _)| disk.has_next())
    }

    /// Whether the witness is one, or zeros.
    pub(crate) fn has_whole_witness(&self) -> bool {
        self.parts.as_ref().is_some_and(|(_, w)| is_witness(w))
    }

    /// Whether a run of the server has left its witness, since the boot stub
    /// filled the page.
    pub(crate) fn has_witness(&self) -> bool {
        let witness = self.parts.as_ref().map(|(_, w)| w);
        witness.is_some_and(|w| w.iter().any(|&octet| octet != 0))
    }

    /// Draws a new key into its field, where nobody but the caller knows of
    /// it yet. None if the page has a key already, or nothing to wrap one
    /// with: **the key of a volume is never made again.**
    pub(crate) fn draw<E>(
        &mut self,
        draw: impl FnOnce(&mut [u8; KEY_LEN]) -> Result<(), E>,
    ) -> Option<Result<(), E>> {
        if self.has_key() || !self.has_next() {
            return None;
        }
        self.disk().map(|disk| draw(disk.place()))
    }

    /// Wraps the key that was drawn, for the volume with this UUID.
    pub(crate) fn wrap(&self, uuid: &Uuid, nonce: Nonce) -> Option<[u8; LOCK_LEN]> {
        let (disk, _) = self.parts.as_ref()?;
        let next = disk.next().ok()??;
        L::wrap(&next, disk.drawn().ok()?, uuid, nonce)
    }

    /// The key that was drawn, in its field.
    pub(crate) fn drawn(&self) -> Option<&[u8; KEY_LEN]> {
        let (disk, _) = self.parts.as_ref()?;
        disk.drawn().ok().map(|key| key.octets())
    }

    /// Wipes a key that was drawn, and is no volume's.
    pub(crate) fn forget_drawn(&mut self) {
        if let Some(disk) = self.disk().filter(|disk| !disk.has_key()) {
            disk.place().zeroize();
        }
    }

    /// Says that the key that was drawn is the volume's, now that a volume
    /// with its lock is on the disk. Then the next lock's part goes, since
    /// that lock is there.
    pub(crate) fn keep_drawn(&mut self) {
        if let Some(disk) = self.disk()
            && disk.keep_key().is_ok()
        {
            disk.clear_next();
        }
    }

    /// Takes the volume's key out of the lock on the disk, for a page that
    /// has only what that lock was made with. A run of the server left that
    /// if it ended after the format and before [`Self::keep_drawn`].
    ///
    /// `records` are the root records, the newer one first. After an error
    /// the page says what it said, and the key's field is zeros if a lock was
    /// tried.
    pub(crate) fn unlock(&mut self, records: &[Option<Shown>; 2]) -> Result<(), Locked> {
        let disk = self.disk().ok_or(Locked::NotMade)?;
        let mut why = Locked::NotMade;
        for shown in records.iter().flatten() {
            let Ok(lock) = Lock::read(&shown.lock) else {
                continue;
            };
            if !matches!(disk.next(), Ok(Some(next)) if next.made(&lock)) {
                continue;
            }
            let is_right = |key: VolumeKey<'_>| shown.is_of(key.octets());
            let opened = disk.unlock_with_next(&lock, shown.uuid.as_octets(), is_right);
            if opened.is_ok() {
                disk.clear_next();
                return Ok(());
            }
            why = Locked::WrongKey;
        }
        Err(why)
    }

    /// Takes the page apart (module docs). None without a key.
    pub(crate) fn split(self) -> Option<Split<'p, L>> {
        let (disk, witness) = self.parts?;
        let (key, following) = disk.split().ok()?;
        Some(Split {
            key: key?,
            witness,
            next: NextPart {
                following,
                locks: PhantomData,
            },
        })
    }
}

/// The page's part that the next lock is made with.
pub(crate) struct NextPart<'p, L> {
    following: Following<'p>,
    locks: PhantomData<L>,
}

/// What is prepared for the slot's next change.
enum Prepared {
    /// Nothing: the lock stays as it is.
    Nothing,
    /// This lock.
    Lock([u8; LOCK_LEN]),
    /// The page has what a new lock is made with, and none was made. A slot
    /// under the new passphrase must not be stored.
    Withheld,
}

/// The disk's next lock (module docs). It isn't secret: it is what the disk
/// will show.
pub struct Relock<'p, L = Passphrase> {
    prepared: Prepared,
    next: NextPart<'p, L>,
}

/// It prints no key.
impl<L> fmt::Debug for Relock<'_, L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.prepared {
            Prepared::Nothing => "Relock(nothing)",
            Prepared::Lock(_) => "Relock(prepared)",
            Prepared::Withheld => "Relock(withheld)",
        })
    }
}

/// Why a slot wasn't stored.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NotKept {
    /// It was to come with a new lock, and this start prepared none, since
    /// it didn't take the newest state of the volume. Nothing was written.
    Withheld,
    /// The store's own error.
    Store(Error),
}

#[cfg(feature = "testing")]
impl<'p> Relock<'p> {
    /// One of a page that has a key and nothing for a next lock.
    pub fn nothing(octets: &'p mut [u8; PAGE_LEN]) -> Self {
        octets.fill(0);
        if let Some(disk) = octets.first_chunk_mut() {
            let mut disk = DiskPage::make(disk);
            disk.place().fill(1);
            let _ = disk.keep_key();
        }
        let split = Page::open(octets).split();
        #[allow(clippy::expect_used)]
        let next = split.expect("a page with a key").next;
        Self {
            prepared: Prepared::Nothing,
            next,
        }
    }
}

impl<'p, L: Locks> Relock<'p, L> {
    /// Prepares the next lock for a volume that was just mounted, if the
    /// page has what it is made with. `whole` says that the mount took the
    /// newest state there was, and that no other root record was passed
    /// over. Nothing is written to the disk.
    ///
    /// If the volume has that lock already, a run ended before it could
    /// clear the page. That is done now.
    pub(crate) fn prepare<D: BlockDevice, S: Source>(
        mut next: NextPart<'p, L>,
        key: VolumeKey<'_>,
        nonce: Option<Nonce>,
        store: &Store<'_, D, S>,
        whole: bool,
    ) -> Self {
        let prepared = match next.following.get() {
            Ok(Some(fields)) => {
                if Lock::read(&store.lock()).is_ok_and(|lock| fields.made(&lock)) {
                    next.following.clear();
                    Prepared::Nothing
                } else if let (true, Some(nonce)) = (whole, nonce) {
                    let lock = L::wrap(&fields, key, &store.info().uuid, nonce);
                    lock.map_or(Prepared::Withheld, Prepared::Lock)
                } else {
                    Prepared::Withheld
                }
            }
            _ => Prepared::Nothing,
        };
        Self { prepared, next }
    }

    /// Whether a new lock waits for the slot that comes with it.
    pub fn is_prepared(&self) -> bool {
        matches!(self.prepared, Prepared::Lock(_))
    }

    /// Whether the page asks for a new lock and this start doesn't make it.
    pub fn is_withheld(&self) -> bool {
        matches!(self.prepared, Prepared::Withheld)
    }

    /// Stores the key service's slot. **This and [`Self::renew`] are the one
    /// place that writes a new lock.** With `relock` the slot is under the new
    /// passphrase, and the new lock goes into the same root record. Then what
    /// it was made with is cleared.
    ///
    /// If this start prepared no lock because there is no new passphrase,
    /// `relock` changes nothing.
    pub fn keep<D: BlockDevice, S: Source>(
        &mut self,
        store: &mut Store<'_, D, S>,
        slot: &[u8],
        relock: bool,
    ) -> Result<(), NotKept> {
        self.change(relock, |lock| store.set_genesis(slot, lock))
    }

    /// [`Self::keep`] for the slot of a new genesis identity, whose authority
    /// gets its counter in the same root record
    /// ([`Store::renew_genesis`]).
    pub fn renew<D: BlockDevice, S: Source>(
        &mut self,
        store: &mut Store<'_, D, S>,
        slot: &[u8],
        authority: &Uuid,
        relock: bool,
    ) -> Result<(), NotKept> {
        self.change(relock, |lock| store.renew_genesis(slot, authority, lock))
    }

    /// Writes the slot with the lock that goes with it, if there is to be one.
    fn change(
        &mut self,
        relock: bool,
        write: impl FnOnce(Option<&[u8; LOCK_LEN]>) -> Result<(), Error>,
    ) -> Result<(), NotKept> {
        let lock = match &self.prepared {
            Prepared::Lock(lock) if relock => Some(lock),
            Prepared::Withheld if relock => return Err(NotKept::Withheld),
            _ => None,
        };
        write(lock).map_err(NotKept::Store)?;
        if lock.is_some() {
            self.next.following.clear();
            self.prepared = Prepared::Nothing;
        }
        Ok(())
    }
}
