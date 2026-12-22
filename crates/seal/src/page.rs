// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The page that the boot stub hands on, so that the key service can open the
//! stored record and write the next one without the passphrase. Every run of
//! the key service in one boot gets the same page.
//!
//! It has [`LEN`] octets at the start of a page that is otherwise zeros.
//! Numbers are little-endian.
//!
//! | Octets | Field |
//! |---|---|
//! | 0–7 | `ASPISKEY` |
//! | 8–9 | version, 1 |
//! | 10 | flags: 1, the present data key is there; 2, the next envelope is there |
//! | 11–15 | zeros |
//! | 16–47 | the present data key |
//! | 48–63 | the next salt |
//! | 64–71 | the next cost: memory in KiB, then passes |
//! | 72–87 | the next step |
//! | 88–119 | the next envelope's wrapping key |
//!
//! At a node's first start only the next envelope is there. At every other
//! start both are, unless the firmware had no random numbers for a next one.
//!
//! **The order of writes.** A key service can end between any two writes, and
//! its next run reads what is there. So a field is written before its flag is
//! set, and a flag is taken away before its field is cleared. A reader
//! ignores what a field holds whose flag is absent. While a present data key
//! is replaced it can be read half written. That does no harm, because the
//! next envelope is still there then, and it opens the record that was just
//! stored under the new key.

use core::hint::black_box;
use core::sync::atomic::{Ordering, compiler_fence};

use crate::keys::KEY_LEN;
use crate::{DataKey, Error, Next, Salt, Step, WrappingKey};

/// The octets of the page that are used.
pub const LEN: usize = 120;

const MAGIC: &[u8; 8] = b"ASPISKEY";
const VERSION: u16 = 1;

const FLAGS: usize = 10;
const PRESENT: u8 = 1;
const NEXT: u8 = 2;

const DATA_KEY: usize = 16;
const SALT: usize = 48;
const MEMORY: usize = 64;
const PASSES: usize = 68;
const STEP: usize = 72;
const WRAPPING_KEY: usize = 88;

/// What a page holds.
#[derive(Debug, PartialEq, Eq)]
pub struct Page {
    /// The key of the stored record.
    pub present: Option<DataKey>,
    /// What the next envelope is made with.
    pub next: Option<Next>,
}

/// Fills a page of zeros. A flag is set after its field.
pub fn write(page: &mut [u8; LEN], present: Option<&DataKey>, next: Option<&Next>) {
    write_with(&mut Writes::new(page, &mut |_| {}), present, next);
}

fn write_with(to: &mut Writes<'_>, present: Option<&DataKey>, next: Option<&Next>) {
    to.put(0, MAGIC);
    to.put(8, &VERSION.to_le_bytes());
    if let Some(key) = present {
        to.put(DATA_KEY, key.octets());
        to.flag(PRESENT, true);
    }
    if let Some(next) = next {
        to.put(SALT, next.salt.as_bytes());
        to.put(MEMORY, &next.memory_kib.to_le_bytes());
        to.put(PASSES, &next.passes.to_le_bytes());
        to.put(STEP, next.step.as_bytes());
        to.put(WRAPPING_KEY, next.key.octets());
        to.flag(NEXT, true);
    }
}

/// Reads a page. [`Error::Format`] if it isn't one, or has a version or a
/// flag that isn't known, and [`Error::Zero`] if a field is zeros though its
/// flag is set.
///
/// The next cost isn't judged: only the stub derives from a passphrase, and
/// it wrote this.
pub fn read(page: &[u8; LEN]) -> Result<Page, Error> {
    let flags = page[FLAGS];
    if page[..8] != MAGIC[..]
        || page[8..10] != VERSION.to_le_bytes()
        || flags & !(PRESENT | NEXT) != 0
        || page[FLAGS + 1..DATA_KEY] != [0; 5]
    {
        return Err(Error::Format);
    }
    let present = if flags & PRESENT != 0 {
        Some(DataKey::new(key(page, DATA_KEY))?)
    } else {
        None
    };
    let next = if flags & NEXT != 0 {
        Some(Next {
            memory_kib: u32::from_le_bytes(field(page, MEMORY)),
            passes: u32::from_le_bytes(field(page, PASSES)),
            salt: Salt::new(field(page, SALT))?,
            step: Step::new(field(page, STEP))?,
            key: WrappingKey::new(key(page, WRAPPING_KEY))?,
        })
    } else {
        None
    };
    Ok(Page { present, next })
}

fn field<const N: usize>(page: &[u8; LEN], at: usize) -> [u8; N] {
    let mut out = [0; N];
    out.copy_from_slice(&page[at..at + N]);
    out
}

/// A key where it lies, so that no copy of it is made on the stack.
fn key(page: &[u8; LEN], at: usize) -> &[u8; KEY_LEN] {
    page[at..]
        .first_chunk()
        .expect("the page's keys end before it does")
}

/// Makes `data` the present data key and clears the next envelope. For once
/// the first record of a boot is stored, in the next envelope and under
/// `data`. [`Error::NoNext`] if there is no next envelope, since a page
/// without one couldn't bear being cut off halfway.
pub fn replace_data_key(page: &mut [u8; LEN], data: &DataKey) -> Result<(), Error> {
    replace_with(&mut Writes::new(page, &mut |_| {}), data)
}

fn replace_with(to: &mut Writes<'_>, data: &DataKey) -> Result<(), Error> {
    if to.page[FLAGS] & NEXT == 0 {
        return Err(Error::NoNext);
    }
    to.put(DATA_KEY, data.octets());
    to.flag(PRESENT, true);
    clear_next_with(to);
    Ok(())
}

/// Clears the next envelope: at a noticed copy, before the mark is stored.
pub fn clear_next(page: &mut [u8; LEN]) {
    clear_next_with(&mut Writes::new(page, &mut |_| {}));
}

fn clear_next_with(to: &mut Writes<'_>) {
    to.flag(NEXT, false);
    to.put(SALT, &[0; LEN - SALT]);
}

/// Clears both keys: at a noticed copy, once the mark is stored.
pub fn clear(page: &mut [u8; LEN]) {
    clear_with(&mut Writes::new(page, &mut |_| {}));
}

fn clear_with(to: &mut Writes<'_>) {
    clear_next_with(to);
    to.flag(PRESENT, false);
    to.put(DATA_KEY, &[0; KEY_LEN]);
}

/// The writes into a page, in the order they are given. `after` sees the
/// page after each octet, which the tests use to cut a change off anywhere.
struct Writes<'a> {
    page: &'a mut [u8; LEN],
    after: &'a mut dyn FnMut(&[u8; LEN]),
}

impl<'a> Writes<'a> {
    fn new(page: &'a mut [u8; LEN], after: &'a mut dyn FnMut(&[u8; LEN])) -> Self {
        Self { page, after }
    }

    fn put(&mut self, at: usize, octets: &[u8]) {
        for (to, from) in (at..).zip(octets) {
            self.page[to] = *from;
            (self.after)(self.page);
        }
        self.stage();
    }

    fn flag(&mut self, flag: u8, set: bool) {
        if set {
            self.page[FLAGS] |= flag;
        } else {
            self.page[FLAGS] &= !flag;
        }
        (self.after)(self.page);
        self.stage();
    }

    /// Keeps the writes before it before those after it. The next reader is
    /// another run of the same program on the same machine, after this one
    /// has ended, so only the compiler could mix them up. A fence alone says
    /// nothing about memory that the compiler believes nobody else sees, so
    /// the page is shown to `black_box` too.
    fn stage(&mut self) {
        compiler_fence(Ordering::SeqCst);
        black_box(&mut *self.page);
        compiler_fence(Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use std::vec::Vec;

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

    /// Every state that the page goes through in `change`, one for each octet
    /// written, the first before any.
    fn states(start: [u8; LEN], change: impl FnOnce(&mut Writes<'_>)) -> Vec<[u8; LEN]> {
        let mut seen = std::vec![start];
        let mut own = start;
        change(&mut Writes::new(&mut own, &mut |p| seen.push(*p)));
        seen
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
            let states = states(start, |to| replace_with(to, &new).unwrap());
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
        let states = states([0; LEN], |to| write_with(to, Some(&key), Some(&next)));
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
