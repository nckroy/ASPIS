// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The page that the boot stub hands on to the storage server: the disk's
//! volume key, and what the next [`lock`](crate::lock) is made with. Its
//! layout is [`page`](crate::page)'s, and it begins with `ASPISDSK`.
//!
//! **The page is the only place where the volume key is kept** for as long as
//! the storage server runs. So this is a view of the page where it lies. The
//! key comes out as a reference, a lock is opened into its place, and a new
//! key is drawn there. What this module does with it leaves no copy on the
//! stack. What the store does with it does (`aspis_store::seal`).
//!
//! [`DiskPage::split`] takes the view apart. The volume borrows the key for
//! as long as it is mounted, and what comes next can still be cleared.

use zeroize::Zeroize;

use crate::Error;
use crate::lock::{Lock, LockKey, NextLock, UUID_LEN, VolumeKey};
use crate::page::{
    After, Fields, HEAD_LEN, Kind, LEN, MEMORY, NEXT, NEXT_LEN, PASSES, PRESENT, Parts, SALT, STEP,
    WRAPPING_KEY, check, clear_next_of, field, has, key, set_flag, stage,
};
use crate::shared::{KEY_LEN, Salt, Step, wiped};

/// Whether the page with this head has something for the storage server: the
/// volume's key, or what the next lock is made with. The head is there with
/// neither while a person is asked, so octets that aren't zeros say nothing.
pub fn is_filled(head: &[u8; HEAD_LEN]) -> bool {
    check(head, Kind::Disk).is_ok() && has(head, PRESENT | NEXT)
}

/// A view of the page, which knows that it is one.
pub struct DiskPage<'p>(Parts<'p>);

/// It prints no key.
impl core::fmt::Debug for DiskPage<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DiskPage")
            .field("has_key", &self.has_key())
            .field("has_next", &self.has_next())
            .finish_non_exhaustive()
    }
}

impl<'p> DiskPage<'p> {
    /// Makes a page of zeros into one with no key.
    pub fn make(page: &'p mut [u8; LEN]) -> Self {
        Self::make_with(page, &mut |_, _| {})
    }

    fn make_with(page: &'p mut [u8; LEN], after: After<'_>) -> Self {
        let mut parts = Parts::of(page);
        parts.begin(Kind::Disk, after);
        Self(parts)
    }

    /// The page, if it is one: [`Error::Format`] for the key service's, for
    /// anything else, and for a version or a flag that isn't known.
    pub fn open(page: &'p mut [u8; LEN]) -> Result<Self, Error> {
        let parts = Parts::of(page);
        parts.check(Kind::Disk)?;
        Ok(Self(parts))
    }

    /// Whether it has the volume key.
    pub fn has_key(&self) -> bool {
        self.0.has(PRESENT)
    }

    /// Whether it has what the next lock is made with.
    pub fn has_next(&self) -> bool {
        self.0.has(NEXT)
    }

    /// The volume key. `None` if it isn't there. [`Error::Zero`] if the page
    /// says that it is, and it is zeros.
    pub fn key(&self) -> Result<Option<VolumeKey<'_>>, Error> {
        let key = self.has_key().then(|| VolumeKey::new(self.0.key));
        key.transpose()
    }

    /// What the next lock is made with. `None` if it isn't there, and
    /// [`Error::Zero`] if a part of it is zeros.
    pub fn next(&self) -> Result<Option<NextLock<'_>>, Error> {
        next(self.0.head, self.0.next)
    }

    /// Puts what the next lock is made with into the page, and then says
    /// that it is there.
    pub fn put_next(&mut self, next: &NextLock<'_>) {
        self.put_next_with(next, &mut |_, _| {});
    }

    fn put_next_with(&mut self, next: &NextLock<'_>, after: After<'_>) {
        let fields = Fields {
            salt: next.salt.as_bytes(),
            memory_kib: next.memory_kib,
            passes: next.passes,
            step: next.step.as_bytes(),
            key: next.key.octets(),
        };
        self.0.put_next(&fields, after);
    }

    /// The key's place, for whoever draws a key: 32 octets. The page doesn't
    /// have the key before [`Self::keep_key`] says so.
    ///
    /// Taking the place takes the key away, if there was one.
    pub fn place(&mut self) -> &mut [u8; KEY_LEN] {
        take_away(self.0.head);
        self.0.key
    }

    /// The key that was drawn into its [`Self::place`], which nobody but the
    /// caller knows of yet. [`Error::Zero`] for zeros.
    pub fn drawn(&self) -> Result<VolumeKey<'_>, Error> {
        VolumeKey::new(self.0.key)
    }

    /// Says that the key in its place is the volume's. [`Error::Zero`] if
    /// there is none.
    pub fn keep_key(&mut self) -> Result<(), Error> {
        keep(self.0.head, self.0.key, &mut |_, _| {})
    }

    /// Opens a lock into the key's place, and says that the key is there if
    /// `is_right` finds that it is this volume's. `key` opens the lock: the
    /// stub has it from the passphrase.
    ///
    /// `is_right` will hash the key. What that leaves on the stack is
    /// overwritten too, down to [`STACK`](crate::STACK) octets.
    ///
    /// [`Error::Refused`] if the lock doesn't open, or `is_right` says no.
    /// Then the page has no key, and its place is zeros.
    pub fn unlock(
        &mut self,
        lock: &Lock,
        key: LockKey<'_>,
        uuid: &[u8; UUID_LEN],
        is_right: impl FnOnce(VolumeKey<'_>) -> bool,
    ) -> Result<(), Error> {
        unlock_into(self.0.head, self.0.key, lock, key, uuid, is_right)
    }

    /// The same with the key that the next lock is made with, for a lock
    /// that it [`made`](NextLock::made). [`Error::NoNext`] without one.
    ///
    /// The storage server does this after a run that ended before it could
    /// put the key of a new volume into the page.
    pub fn unlock_with_next(
        &mut self,
        lock: &Lock,
        uuid: &[u8; UUID_LEN],
        is_right: impl FnOnce(VolumeKey<'_>) -> bool,
    ) -> Result<(), Error> {
        let Parts { head, key, next: n } = &mut self.0;
        let with = next(head, n)?.ok_or(Error::NoNext)?.key;
        unlock_into(head, key, lock, with, uuid, is_right)
    }

    /// Clears what the next lock is made with.
    pub fn clear_next(&mut self) {
        clear_next_of(self.0.head, self.0.next, &mut |_, _| {});
    }

    /// The volume key, as [`Self::key`], and the rest of the page, which can
    /// still be cleared while a volume borrows the key.
    pub fn split(self) -> Result<(Option<VolumeKey<'p>>, Following<'p>), Error> {
        let has_key = self.has_key();
        let Parts { head, key, next } = self.0;
        let key = has_key.then(|| VolumeKey::new(key)).transpose()?;
        Ok((key, Following { head, next }))
    }
}

/// The page without its key: what comes next.
pub struct Following<'p> {
    head: &'p mut [u8; HEAD_LEN],
    next: &'p mut [u8; NEXT_LEN],
}

/// It prints no key.
impl core::fmt::Debug for Following<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Following")
            .field("is_there", &self.is_there())
            .finish_non_exhaustive()
    }
}

impl Following<'_> {
    /// Whether what the next lock is made with is there.
    pub fn is_there(&self) -> bool {
        has(self.head, NEXT)
    }

    /// As [`DiskPage::next`].
    pub fn get(&self) -> Result<Option<NextLock<'_>>, Error> {
        next(self.head, self.next)
    }

    /// As [`DiskPage::clear_next`]: once the next lock is on the disk.
    pub fn clear(&mut self) {
        clear_next_of(self.head, self.next, &mut |_, _| {});
    }
}

/// Says that the page has no key, if it had one: before its place changes.
fn take_away(head: &mut [u8; HEAD_LEN]) {
    if has(head, PRESENT) {
        set_flag(head, PRESENT, false, &mut |_, _| {});
    }
}

/// Says that the key in its place is the volume's.
fn keep(
    head: &mut [u8; HEAD_LEN],
    place: &mut [u8; KEY_LEN],
    after: After<'_>,
) -> Result<(), Error> {
    VolumeKey::new(place)?;
    // The key is in the page before the flag says so.
    stage(place);
    set_flag(head, PRESENT, true, after);
    Ok(())
}

fn unlock_into(
    head: &mut [u8; HEAD_LEN],
    place: &mut [u8; KEY_LEN],
    lock: &Lock,
    with: LockKey<'_>,
    uuid: &[u8; UUID_LEN],
    is_right: impl FnOnce(VolumeKey<'_>) -> bool,
) -> Result<(), Error> {
    take_away(head);
    lock.unwrap(with, uuid, place)?;
    // A hash leaves the key that it was given on the stack.
    if !wiped(|| VolumeKey::new(place).is_ok_and(is_right)) {
        place.zeroize();
        return Err(Error::Refused);
    }
    keep(head, place, &mut |_, _| {})
}

fn next<'a>(
    head: &[u8; HEAD_LEN],
    octets: &'a [u8; NEXT_LEN],
) -> Result<Option<NextLock<'a>>, Error> {
    if !has(head, NEXT) {
        return Ok(None);
    }
    Ok(Some(NextLock {
        memory_kib: u32::from_le_bytes(field(octets, MEMORY)),
        passes: u32::from_le_bytes(field(octets, PASSES)),
        salt: Salt::new(field(octets, SALT))?,
        step: Step::new(field(octets, STEP))?,
        key: LockKey::new(key(octets, WRAPPING_KEY))?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::page::{self, states};

    const KEY: [u8; KEY_LEN] = [7; KEY_LEN];
    const WITH: [u8; KEY_LEN] = [8; KEY_LEN];

    fn next_lock() -> NextLock<'static> {
        NextLock {
            memory_kib: 64 << 10,
            passes: 1,
            salt: Salt::new([1; 16]).unwrap(),
            step: Step::new([2; 16]).unwrap(),
            key: LockKey::new(&WITH).unwrap(),
        }
    }

    /// As the stub's [`DiskPage::unlock`] does it.
    fn put_key(to: &mut DiskPage<'_>, after: After<'_>) {
        for (at, (to, from)) in to.0.key.iter_mut().zip(&KEY).enumerate() {
            *to = *from;
            after(HEAD_LEN + at, *from);
        }
        keep(to.0.head, to.0.key, after).unwrap();
    }

    fn view(page: &mut [u8; LEN]) -> DiskPage<'_> {
        DiskPage::open(page).unwrap()
    }

    /// What the page has, or that it is none: whole, whatever was cut off.
    fn holds(mut page: [u8; LEN]) -> Option<(bool, bool)> {
        let page = DiskPage::open(&mut page).ok()?;
        let key = page.key().expect("a key that isn't whole");
        assert!(key.is_none_or(|k| *k.octets() == KEY));
        let next = page.next().expect("fields that aren't whole");
        assert!(next.is_none_or(|n| n == next_lock()));
        Some((key.is_some(), next.is_some()))
    }

    /// The states of a page while it is changed, without those that say the
    /// same as the one before.
    fn told(
        start: [u8; LEN],
        change: impl FnOnce(&mut [u8; LEN], After<'_>),
    ) -> std::vec::Vec<Option<(bool, bool)>> {
        let mut told: std::vec::Vec<_> = states(start, change).into_iter().map(holds).collect();
        told.dedup();
        told
    }

    /// Whatever octet is the last one that is written, the page is none, or
    /// each of its flags is right.
    #[test]
    fn a_page_can_be_cut_off_at_any_write() {
        let (none, all) = (Some((false, false)), Some((true, true)));
        let (key, next) = (Some((true, false)), Some((false, true)));
        // The stub makes it, for each kind of start.
        let made = |keys: bool, fields: bool| {
            told([0; LEN], |page, after| {
                let mut to = DiskPage::make_with(page, after);
                if keys {
                    put_key(&mut to, after);
                }
                if fields {
                    to.put_next_with(&next_lock(), after);
                }
            })
        };
        assert_eq!(made(false, true), [None, none, next]);
        assert_eq!(made(true, false), [None, none, key]);
        assert_eq!(made(true, true), [None, none, key, all]);

        // A first start: the key is drawn, then it counts, then what it was
        // wrapped with goes.
        let mut start = [0; LEN];
        DiskPage::make(&mut start).put_next(&next_lock());
        let after_it = told(start, |page, after| {
            let mut to = view(page);
            to.place();
            put_key(&mut to, after);
            clear_next_of(to.0.head, to.0.next, after);
        });
        assert_eq!(after_it, [next, all, key]);

        // The node stops.
        let mut both = start;
        view(&mut both).place().copy_from_slice(&KEY);
        view(&mut both).keep_key().unwrap();
        let cleared = told(both, |page, after| {
            let to = Parts::of(page);
            clear_next_of(to.head, to.next, after);
            Parts::of(page).clear_key(after);
        });
        assert_eq!(cleared, [all, key, none]);
        page::clear(&mut both);
        assert_eq!(both[HEAD_LEN..], [0; LEN - HEAD_LEN]);
        assert_eq!(holds(both), none);
    }
}
