// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The page that the boot stub hands on, so that a server can open what is
//! stored and write the next one without the passphrase. Every run of that
//! server in one boot gets the same page.
//!
//! There are two kinds of page, for two servers, and neither ever gets the
//! other's:
//!
//! | Page | For | Its key | What comes next |
//! |---|---|---|---|
//! | `ASPISKEY`, this module | the key service | the slot's data key | the next envelope |
//! | `ASPISDSK`, [`disk`](crate::disk) | the storage server | the disk's volume key | the next lock |
//!
//! Both have one layout: [`LEN`] octets at the start of a page. Numbers are
//! little-endian.
//!
//! | Octets | Field |
//! |---|---|
//! | 0–7 | which kind of page it is |
//! | 8–9 | version, 1 |
//! | 10 | flags: 1, the present key is there; 2, what comes next is there |
//! | 11–15 | zeros |
//! | 16–47 | the present key |
//! | 48–63 | the next salt |
//! | 64–71 | the next cost: memory in KiB, then passes |
//! | 72–87 | the next step |
//! | 88–119 | the next wrapping key |
//!
//! At a node's first start only what comes next is there. At every other
//! start the key service's page has both, unless the firmware had no random
//! numbers for a next one. The storage server's has the key alone, and both
//! after a change of the passphrase.
//!
//! **The order of writes.** A server can end between any two writes, and its
//! next run reads what is there. So a field is written before its flag is
//! set, and a flag is taken away before its field is cleared. A reader
//! ignores what a field holds whose flag is absent. While a present data key
//! is replaced it can be read half written. That does no harm, because the
//! next envelope is still there then, and it opens the record that was just
//! stored under the new key. A volume key is never replaced.

use core::hint::black_box;
use core::sync::atomic::{Ordering, compiler_fence};

use crate::Error;
use crate::shared::KEY_LEN;
#[cfg(feature = "passphrase")]
use crate::{DataKey, Next, Salt, Step, WrappingKey};

/// The octets of the page that are used.
pub const LEN: usize = 120;

/// The two kinds of page. Each of the crate's functions writes and takes one
/// kind alone, that of the key type which it is for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// The key service's.
    Slot,
    /// The storage server's.
    Disk,
}

impl Kind {
    const fn magic(self) -> &'static [u8; 8] {
        match self {
            Self::Slot => b"ASPISKEY",
            Self::Disk => b"ASPISDSK",
        }
    }
}

const VERSION: u16 = 1;

/// The page's parts. A volume that is mounted borrows the key for as long as
/// it lives, so they can be taken apart.
pub(crate) const HEAD_LEN: usize = 16;
pub(crate) const NEXT_LEN: usize = LEN - HEAD_LEN - KEY_LEN;
const KEY_AT: usize = HEAD_LEN;
const NEXT_AT: usize = HEAD_LEN + KEY_LEN;

const FLAGS: usize = 10;
pub(crate) const PRESENT: u8 = 1;
pub(crate) const NEXT: u8 = 2;

// Within what comes next.
pub(crate) const SALT: usize = 0;
pub(crate) const MEMORY: usize = 16;
pub(crate) const PASSES: usize = 20;
pub(crate) const STEP: usize = 24;
pub(crate) const WRAPPING_KEY: usize = 40;

/// Hears of each octet as it is written, with its place in the page. The
/// tests cut a change off anywhere with it.
pub(crate) type After<'a> = &'a mut dyn FnMut(usize, u8);

pub(crate) struct Parts<'p> {
    pub(crate) head: &'p mut [u8; HEAD_LEN],
    pub(crate) key: &'p mut [u8; KEY_LEN],
    pub(crate) next: &'p mut [u8; NEXT_LEN],
}

impl<'p> Parts<'p> {
    pub(crate) fn of(page: &'p mut [u8; LEN]) -> Self {
        const FITS: &str = "the parts are the page";
        let (head, rest) = page.split_first_chunk_mut().expect(FITS);
        let (key, next) = rest.split_first_chunk_mut().expect(FITS);
        let next = next.try_into().expect(FITS);
        Self { head, key, next }
    }

    /// Makes a page of zeros one of this kind, with no key.
    pub(crate) fn begin(&mut self, kind: Kind, after: After<'_>) {
        begin(self.head, kind, after);
    }

    /// Whether it is a page of this kind, whose version and flags are known.
    pub(crate) fn check(&self, kind: Kind) -> Result<(), Error> {
        check(self.head, kind)
    }

    pub(crate) fn has(&self, flag: u8) -> bool {
        has(self.head, flag)
    }

    #[cfg(feature = "passphrase")]
    pub(crate) fn put_key(&mut self, key: &[u8; KEY_LEN], after: After<'_>) {
        put(self.key, KEY_AT, 0, key, after);
        set_flag(self.head, PRESENT, true, after);
    }

    pub(crate) fn put_next(&mut self, next: &Fields<'_>, after: After<'_>) {
        for (at, octets) in [
            (SALT, &next.salt[..]),
            (MEMORY, &next.memory_kib.to_le_bytes()),
            (PASSES, &next.passes.to_le_bytes()),
            (STEP, next.step),
            (WRAPPING_KEY, next.key),
        ] {
            put(self.next, NEXT_AT, at, octets, after);
        }
        set_flag(self.head, NEXT, true, after);
    }

    pub(crate) fn clear_key(&mut self, after: After<'_>) {
        set_flag(self.head, PRESENT, false, after);
        put(self.key, KEY_AT, 0, &[0; KEY_LEN], after);
    }
}

/// What comes next, as octets.
pub(crate) struct Fields<'a> {
    pub(crate) salt: &'a [u8; 16],
    pub(crate) memory_kib: u32,
    pub(crate) passes: u32,
    pub(crate) step: &'a [u8; 16],
    pub(crate) key: &'a [u8; KEY_LEN],
}

/// Makes a head of zeros one of this kind, with no flag.
pub(crate) fn begin(head: &mut [u8; HEAD_LEN], kind: Kind, after: After<'_>) {
    put(head, 0, 0, kind.magic(), after);
    put(head, 0, 8, &VERSION.to_le_bytes(), after);
}

/// Whether it is the head of a page of this kind, whose version and flags are
/// known.
pub(crate) fn check(head: &[u8; HEAD_LEN], kind: Kind) -> Result<(), Error> {
    let known = head[..8] == kind.magic()[..]
        && head[8..10] == VERSION.to_le_bytes()
        && head[FLAGS] & !(PRESENT | NEXT) == 0
        && head[FLAGS + 1..] == [0; 5];
    known.then_some(()).ok_or(Error::Format)
}

pub(crate) fn has(head: &[u8; HEAD_LEN], flag: u8) -> bool {
    head[FLAGS] & flag != 0
}

pub(crate) fn clear_next_of(
    head: &mut [u8; HEAD_LEN],
    next: &mut [u8; NEXT_LEN],
    after: After<'_>,
) {
    set_flag(head, NEXT, false, after);
    put(next, NEXT_AT, 0, &[0; NEXT_LEN], after);
}

/// Writes octets into the part that begins at `part_at` of the page.
pub(crate) fn put(part: &mut [u8], part_at: usize, at: usize, octets: &[u8], after: After<'_>) {
    for (i, (to, from)) in part[at..].iter_mut().zip(octets).enumerate() {
        *to = *from;
        after(part_at + at + i, *from);
    }
    stage(part);
}

/// Sets a flag, or takes it away. What was written before it is there first.
pub(crate) fn set_flag(head: &mut [u8; HEAD_LEN], flag: u8, set: bool, after: After<'_>) {
    if set {
        head[FLAGS] |= flag;
    } else {
        head[FLAGS] &= !flag;
    }
    after(FLAGS, head[FLAGS]);
    stage(head);
}

/// Keeps the writes before it before those after it. The next reader is
/// another run of the same program on the same machine, after this one has
/// ended, so only the compiler could mix them up. A fence alone says nothing
/// about memory that the compiler believes nobody else sees, so the octets
/// are shown to `black_box` too.
pub(crate) fn stage(octets: &mut [u8]) {
    compiler_fence(Ordering::SeqCst);
    black_box(octets);
    compiler_fence(Ordering::SeqCst);
}

pub(crate) fn field<const N: usize>(part: &[u8], at: usize) -> [u8; N] {
    let mut out = [0; N];
    out.copy_from_slice(&part[at..at + N]);
    out
}

/// A key where it lies, so that no copy of it is made on the stack.
pub(crate) fn key(part: &[u8; NEXT_LEN], at: usize) -> &[u8; KEY_LEN] {
    part[at..]
        .first_chunk()
        .expect("the page's keys end before it does")
}

/// What the key service's page holds.
#[cfg(feature = "passphrase")]
#[derive(Debug, PartialEq, Eq)]
pub struct Page {
    /// The key of the stored record.
    pub present: Option<DataKey>,
    /// What the next envelope is made with.
    pub next: Option<Next>,
}

/// Fills a page of zeros for the key service. A flag is set after its field.
#[cfg(feature = "passphrase")]
pub fn write(page: &mut [u8; LEN], present: Option<&DataKey>, next: Option<&Next>) {
    write_with(page, present, next, &mut |_, _| {});
}

#[cfg(feature = "passphrase")]
fn write_with(
    page: &mut [u8; LEN],
    present: Option<&DataKey>,
    next: Option<&Next>,
    after: After<'_>,
) {
    let mut to = Parts::of(page);
    to.begin(Kind::Slot, after);
    if let Some(key) = present {
        to.put_key(key.octets(), after);
    }
    if let Some(next) = next {
        let fields = Fields {
            salt: next.salt.as_bytes(),
            memory_kib: next.memory_kib,
            passes: next.passes,
            step: next.step.as_bytes(),
            key: next.key.octets(),
        };
        to.put_next(&fields, after);
    }
}

/// Reads the key service's page. [`Error::Format`] if it isn't one, or has a
/// version or a flag that isn't known, and [`Error::Zero`] if a field is
/// zeros though its flag is set.
///
/// The next cost isn't judged: only the stub derives from a passphrase, and
/// it wrote this.
#[cfg(feature = "passphrase")]
pub fn read(page: &[u8; LEN]) -> Result<Page, Error> {
    let (head, rest) = page.split_first_chunk().expect("a page has a head");
    let (present, next) = rest.split_first_chunk().expect("a page has a key");
    let next: &[u8; NEXT_LEN] = next.try_into().expect("a page has what comes next");
    check(head, Kind::Slot)?;
    let present = if has(head, PRESENT) {
        Some(DataKey::new(present)?)
    } else {
        None
    };
    let next = if has(head, NEXT) {
        Some(Next {
            memory_kib: u32::from_le_bytes(field(next, MEMORY)),
            passes: u32::from_le_bytes(field(next, PASSES)),
            salt: Salt::new(field(next, SALT))?,
            step: Step::new(field(next, STEP))?,
            key: WrappingKey::new(key(next, WRAPPING_KEY))?,
        })
    } else {
        None
    };
    Ok(Page { present, next })
}

/// Makes `data` the present data key and clears the next envelope. For once
/// the first record of a boot is stored, in the next envelope and under
/// `data`. [`Error::NoNext`] if there is no next envelope, since a page
/// without one couldn't bear being cut off halfway.
#[cfg(feature = "passphrase")]
pub fn replace_data_key(page: &mut [u8; LEN], data: &DataKey) -> Result<(), Error> {
    replace_with(page, data, &mut |_, _| {})
}

#[cfg(feature = "passphrase")]
fn replace_with(page: &mut [u8; LEN], data: &DataKey, after: After<'_>) -> Result<(), Error> {
    let mut to = Parts::of(page);
    if !to.has(NEXT) {
        return Err(Error::NoNext);
    }
    to.put_key(data.octets(), after);
    clear_next_of(to.head, to.next, after);
    Ok(())
}

/// Clears what comes next: at a noticed copy, before the mark is stored.
pub fn clear_next(page: &mut [u8; LEN]) {
    clear_next_with(page, &mut |_, _| {});
}

fn clear_next_with(page: &mut [u8; LEN], after: After<'_>) {
    let to = Parts::of(page);
    clear_next_of(to.head, to.next, after);
}

/// Clears both keys of a page of either kind: at a noticed copy, once the
/// mark is stored, and when the node stops.
pub fn clear(page: &mut [u8; LEN]) {
    clear_with(page, &mut |_, _| {});
}

fn clear_with(page: &mut [u8; LEN], after: After<'_>) {
    clear_next_with(page, after);
    Parts::of(page).clear_key(after);
}

/// Every state that a page goes through in `change`, one for each octet
/// written, the first before any.
#[cfg(test)]
pub(crate) fn states<const N: usize>(
    start: [u8; N],
    change: impl FnOnce(&mut [u8; N], After<'_>),
) -> std::vec::Vec<[u8; N]> {
    let mut seen = std::vec![start];
    let (mut own, mut page) = (start, start);
    change(&mut page, &mut |at, octet| {
        own[at] = octet;
        seen.push(own);
    });
    assert_eq!(own, page, "a write that nobody heard of");
    seen
}

#[cfg(all(test, feature = "passphrase"))]
mod tests {
    use super::*;
    use crate::{Head, Nonce};

    fn data(n: u8) -> DataKey {
        DataKey::new(&[n; 32]).unwrap()
    }

    fn next(n: u8) -> Next {
        Next {
            memory_kib: 256 << 10,
            passes: 3,
            salt: Salt::new([n; 16]).unwrap(),
            step: Step::new([n + 1; 16]).unwrap(),
            key: WrappingKey::new(&[n + 2; 32]).unwrap(),
        }
    }

    fn page(present: Option<&DataKey>, next: Option<&Next>) -> [u8; LEN] {
        let mut page = [0; LEN];
        write(&mut page, present, next);
        page
    }

    /// The key that opens a record with `head`, in the order of the key
    /// service: the next envelope first, then the present data key.
    fn opens(page: &Page, head: &Head, right: &DataKey) -> bool {
        let next = page.next.as_ref().filter(|n| n.made(head));
        next.and_then(|n| n.unwrap(head).ok()).as_ref() == Some(right)
            || page.present.as_ref() == Some(right)
    }

    #[test]
    fn a_change_of_data_key_can_be_cut_anywhere() {
        let new = data(9);
        let next = next(4);
        // The record that was just stored, in the next envelope.
        let head = next.wrap(&new, Nonce::new([7; 12]).unwrap()).unwrap();
        // An ordinary start, and a first one.
        for old in [Some(data(8)), None] {
            let start = page(old.as_ref(), Some(&next));
            let states = states(start, |to, after| replace_with(to, &new, after).unwrap());
            assert_eq!(states.len(), 1 + 32 + 1 + 1 + 72);
            for (n, state) in states.iter().enumerate() {
                let read = read(state).unwrap_or_else(|e| panic!("after {n} octets: {e}"));
                assert!(opens(&read, &head, &new), "after {n} octets");
                // A key that isn't whole yet is never given out alone.
                if read.next.is_none() {
                    assert_eq!(read.present.as_ref(), Some(&new), "after {n} octets");
                }
                if old.is_none() && read.present.is_some() {
                    assert_eq!(read.present.as_ref(), Some(&new), "after {n} octets");
                }
            }
            assert_eq!(states.last().unwrap(), &page(Some(&new), None));
        }
    }

    #[test]
    fn a_clearing_can_be_cut_anywhere() {
        let (old, next) = (data(8), next(4));
        let start = page(Some(&old), Some(&next));
        // At a noticed copy the present record still has to be marked, so its
        // key is there until its own clearing.
        let first = states(start, clear_next_with);
        for (n, state) in first.iter().enumerate() {
            let read = read(state).unwrap_or_else(|e| panic!("after {n} octets: {e}"));
            assert_eq!(read.present.as_ref(), Some(&old), "after {n} octets");
            assert!(read.next.is_none() || read.next.as_ref() == Some(&next));
        }
        assert_eq!(first.last().unwrap(), &page(Some(&old), None));

        let all = states(start, clear_with);
        for (n, state) in all.iter().enumerate() {
            let read = read(state).unwrap_or_else(|e| panic!("after {n} octets: {e}"));
            assert!(read.present.is_none() || read.present.as_ref() == Some(&old));
            assert!(read.next.is_none() || read.next.as_ref() == Some(&next));
        }
        assert_eq!(all.last().unwrap(), &page(None, None));
    }

    #[test]
    fn a_first_filling_can_be_cut_anywhere() {
        let (key, next) = (data(8), next(4));
        let states = states([0; LEN], |to, after| {
            write_with(to, Some(&key), Some(&next), after);
        });
        for (n, state) in states.iter().enumerate() {
            // Until magic and version are there it isn't a page.
            let Ok(read) = read(state) else {
                assert!(n < 9, "after {n} octets");
                continue;
            };
            assert!(read.present.is_none() || read.present.as_ref() == Some(&key));
            assert!(read.next.is_none() || read.next.as_ref() == Some(&next));
        }
    }
}
