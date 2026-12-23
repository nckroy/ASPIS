// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A ledger of the numbers that blocks were sealed with. A number that was
//! given twice shows in nothing else: the volume works, and leaks.
//!
//! The one function that seals tells the ledger of each number. Every
//! thread has one, so every test that seals anything is watched:
//!
//! - **A guard is always on.** It panics if a prefix's count doesn't rise.
//!   [`restart`](super::restart) clears it, since the test prefixes begin
//!   again then too, and [`Numbers::at`](crate::Numbers) and `twin`, which
//!   give a number again on purpose, take their prefix out of it.
//! - **[`record`] and [`take`]** give a test the whole list, to compare with
//!   what [`scan`](super::scan) finds on the disk.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};

use crate::seal::{TAG_LEN, numbers::NUMBER_LEN};

/// One use of the sealing function.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Entry {
    /// The number.
    pub number: [u8; NUMBER_LEN],
    /// The block's address.
    pub address: u64,
    /// The tag that came of it.
    pub tag: [u8; TAG_LEN],
}

impl std::fmt::Debug for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:02x?} at {}", self.number, self.address)
    }
}

type Prefix = [u8; NUMBER_LEN - 4];

#[derive(Default)]
struct Ledger {
    /// Each prefix's next count.
    next: BTreeMap<Prefix, u64>,
    /// The prefixes that may repeat.
    allowed: BTreeSet<Prefix>,
    entries: Option<Vec<Entry>>,
}

std::thread_local! {
    static LEDGER: RefCell<Ledger> = RefCell::default();
}

fn split(number: &[u8; NUMBER_LEN]) -> (Prefix, u64) {
    let (prefix, count) = number.split_at(NUMBER_LEN - 4);
    let count = u32::from_be_bytes(count.try_into().expect("4 octets"));
    (prefix.try_into().expect("12 octets"), count.into())
}

/// Takes down a number that was used.
pub(crate) fn note(number: &[u8; NUMBER_LEN], address: u64, tag: &[u8; TAG_LEN]) {
    LEDGER.with_borrow_mut(|ledger| {
        let (prefix, count) = split(number);
        if !ledger.allowed.contains(&prefix) {
            let next = ledger.next.entry(prefix).or_insert(0);
            assert!(count >= *next, "the number {number:02x?} was given twice");
            *next = count + 1;
        }
        if let Some(entries) = &mut ledger.entries {
            entries.push(Entry {
                number: *number,
                address,
                tag: *tag,
            });
        }
    });
}

/// Lets a prefix give its numbers again.
pub(crate) fn allow(prefix: &Prefix) {
    LEDGER.with_borrow_mut(|ledger| ledger.allowed.insert(*prefix));
}

/// Forgets every prefix.
pub(crate) fn clear() {
    LEDGER.with_borrow_mut(|ledger| {
        ledger.next.clear();
        ledger.allowed.clear();
    });
}

/// Starts a list of what this thread seals, in order.
pub fn record() {
    LEDGER.with_borrow_mut(|ledger| ledger.entries = Some(Vec::new()));
}

/// Ends the list, and gives it.
pub fn take() -> Vec<Entry> {
    LEDGER.with_borrow_mut(|ledger| ledger.entries.take().unwrap_or_default())
}
