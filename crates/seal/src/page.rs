// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The page that the boot stub hands on, so that a server can open what is
//! stored without the passphrase. Every run of that server in one boot gets
//! the same page.
//!
//! There are two kinds of page, for two servers, and neither ever gets the
//! other's:
//!
//! | Page | For | Its key | What comes next |
//! |---|---|---|---|
//! | `ASPISKEY`, [`SlotPage`](crate::slot::SlotPage) | the key service | the slot's key | the next slot key |
//! | `ASPISDSK`, [`DiskPage`](crate::disk::DiskPage) | the storage server | the disk's volume key | the next lock |
//!
//! Both begin with the same 16 octets, but for their names. Numbers are
//! little-endian. The rest of the key service's page is in
//! [`slot`](crate::slot), and this is the layout of the storage server's,
//! which has [`LEN`] octets:
//!
//! | Octets | Field |
//! |---|---|
//! | 0–7 | which kind of page it is |
//! | 8–9 | version, 1 |
//! | 10 | flags: 1, the present key is there; 2, what comes next is there |
//! | 11–15 | zeros |
//! | 16–47 | the volume key |
//! | 48–63 | the next salt |
//! | 64–71 | the next cost: memory in KiB, then passes |
//! | 72–87 | the next step |
//! | 88–119 | the next wrapping key |
//!
//! At a node's first start only what comes next is there. At every other
//! start the page has the key alone, and both after a change of the
//! passphrase.
//!
//! **The order of writes.** A server can end between any two writes, and its
//! next run reads what is there. So a field is written before its flag is
//! set, and a flag is taken away before its field is cleared. A reader
//! ignores what a field holds whose flag is absent. A volume key is never
//! replaced.

use core::hint::black_box;
use core::sync::atomic::{Ordering, compiler_fence};

use crate::Error;
use crate::shared::KEY_LEN;

/// The octets of the storage server's page that are used.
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
/// The head of a page, which has no secret.
pub const HEAD_LEN: usize = 16;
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

/// Clears both keys of the storage server's page: when the node stops.
pub fn clear(page: &mut [u8; LEN]) {
    let mut to = Parts::of(page);
    clear_next_of(to.head, to.next, &mut |_, _| {});
    to.clear_key(&mut |_, _| {});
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
