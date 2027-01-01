// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Eschatology: the partition of a node's disk that is set aside for the
//! encrypted copies of crashed servers' memory. It has a head of its own, and
//! behind that 1 to 64 places for a copy each, as many as fit.
//!
//! The head says for how many days copies are kept, as the node was last told,
//! and since when it has copies that can open a whole disk and don't say
//! truly when they were made. [The crate's first page](crate#the-partitions-head)
//! has its octets. What erases by all this is [`crate::places::expire`].
//!
//! # Two pages
//!
//! The head is one page, kept twice. What changes is written to both, one after
//! the other and each with the next number, first to the page that doesn't hold
//! the newest head. So a cut leaves one of them whole. **A flush comes before
//! each write too.** What was read may be in the disk's cache alone, when a
//! flush failed, and then a cut in the next write could take both pages.
//!
//! **A number of days counts only if both pages say it.** If a cut came between
//! the two writes, or one page was damaged later, or a later version wrote it,
//! the other one may have a number that somebody has replaced. Copies erased by
//! that can't come back. So then no number is known, until the copier is told
//! the days again, which it is at each start.
//!
//! A partition of zeros has no head yet. Nor has one whose two pages are both
//! damaged, or of another format: then nothing is known of since when a copy is
//! there either.

use core::ops::RangeInclusive;

use aspis_crypto::hash::sha3_256;

use crate::copy::Room;
use crate::medium::{Failed, Medium, Place};
use crate::{PAGE, PLACE_LEN, PLACES};

/// The octets of the partition's own head, in front of the first place.
pub const HEAD_LEN: u64 = 1 << 20;
/// Where the head's two pages lie. They are far apart, since a disk made of
/// flash memory may lose what lies beside the octets that it writes.
pub const HEAD_AT: [u64; 2] = [0, HEAD_LEN / 2];
/// For how many days copies may be kept: the bounds of the realm's setting
/// (`aspis_tree::settings::KEEP_COPIES_DAYS`, which a test compares).
pub const DAYS: RangeInclusive<u32> = 7..=3_650;

/// What a page of the head begins with: a name, and the format's version.
const START: [u8; 12] = *b"eschatology\x01";
/// The octets that the page's hash covers.
const HASHED: usize = PAGE - 32;

/// The octets of a partition with this many places.
pub const fn partition_len(places: u64) -> u64 {
    HEAD_LEN.saturating_add(places.saturating_mul(PLACE_LEN))
}

/// The partition, on the medium that is all of it.
pub struct Eschatology<'m, M: ?Sized> {
    medium: &'m mut M,
    places: usize,
}

impl<'m, M: Medium + ?Sized> Eschatology<'m, M> {
    /// A partition of `length` octets, or None if not even one place fits
    /// behind the head. What is left behind the last place isn't used.
    pub fn new(medium: &'m mut M, length: u64) -> Option<Self> {
        let fit = length.checked_sub(HEAD_LEN)?.checked_div(PLACE_LEN)?;
        let places = usize::try_from(fit).unwrap_or(PLACES).min(PLACES);
        (places != 0).then_some(Self { medium, places })
    }

    /// How many places it has.
    pub fn places(&self) -> usize {
        self.places
    }

    /// The place `index`, from 0 on, or None if there is no such place.
    pub fn place(&mut self, index: usize) -> Option<Place<'_, M>> {
        Eschatology {
            medium: &mut *self.medium,
            places: self.places,
        }
        .into_place(index)
    }

    /// The same, for as long as the medium is borrowed.
    pub fn into_place(self, index: usize) -> Option<Place<'m, M>> {
        if index >= self.places {
            return None;
        }
        let base = u64::try_from(index).ok()?.checked_mul(PLACE_LEN)?;
        Some(Place::at(self.medium, base.checked_add(HEAD_LEN)?))
    }

    /// What the partition's head says. It has no number of days if its two
    /// pages don't both have the same one.
    pub fn head(&mut self, room: &mut Room) -> Result<Head, Failed> {
        Ok(self.newest(room)?.1)
    }

    /// Puts down for how many days copies are kept from now on, as the realm's
    /// administrators set it. False, and nothing changes, for a number outside
    /// [`DAYS`].
    ///
    /// A copier may call it whenever it is told a number. The same one again
    /// writes nothing, and only makes sure that it lasts, unless one of the two
    /// pages doesn't have it. It erases nothing: [`crate::places::expire`] does.
    pub fn keep_for(&mut self, days: u32, room: &mut Room) -> Result<bool, Failed> {
        if !DAYS.contains(&days) {
            return Ok(false);
        }
        let (at, mut head) = self.newest(room)?;
        if head.days == Some(days) {
            // It may be in the disk's cache alone, if the last call failed.
            self.flush()?;
        } else {
            head.days = Some(days);
            self.write(at, head, room)?;
        }
        Ok(true)
    }

    /// The newest head, and which of the two pages has it, with the number of
    /// days that both have. If neither has one, the first page is written next.
    pub(crate) fn newest(&mut self, room: &mut Room) -> Result<(usize, Head), Failed> {
        let mut newest: Option<(usize, Head)> = None;
        let mut days = [None; 2];
        for ((at, lies), days) in HEAD_AT.into_iter().enumerate().zip(&mut days) {
            self.medium.read(lies, &mut room.page)?;
            let Some(head) = Head::decode(&room.page) else {
                continue;
            };
            *days = head.days;
            if newest.as_ref().is_none_or(|(_, than)| head.is_after(than)) {
                newest = Some((at, head));
            }
        }
        let (at, mut head) = newest.unwrap_or((1, Head::NONE));
        let [first, second] = days;
        head.days = first.filter(|_| first == second);
        Ok((at, head))
    }

    /// Writes `head` over both pages. `at` has the newest one, and is written
    /// once the other page lasts.
    pub(crate) fn write(
        &mut self,
        at: usize,
        mut head: Head,
        room: &mut Room,
    ) -> Result<(), Failed> {
        let [first, second] = HEAD_AT;
        let order = if at == 0 {
            [second, first]
        } else {
            [first, second]
        };
        for to in order {
            head.number = head.number.wrapping_add(1);
            head.encode(&mut room.page);
            self.medium.flush()?;
            self.medium.write(to, &room.page)?;
        }
        self.medium.flush()
    }

    /// Makes everything last that was written before.
    pub(crate) fn flush(&mut self) -> Result<(), Failed> {
        self.medium.flush()
    }
}

/// Since when a trusted clock knows of a copy that can open a disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seen {
    /// The first half of [`crate::places::Entry::head`], which tells the copy
    /// from every other, so that a new copy in the same place doesn't inherit
    /// the date. Never zeros.
    pub copy: [u8; 16],
    /// The date, in seconds since 1970.
    pub first: i64,
}

/// The octets of a [`Seen`].
const SEEN: usize = 24;
/// What the head's fields take.
const USED: usize = START.len() + 4 + 8 + PLACES * SEEN;
const _: () = assert!(USED == 1_560);

/// The partition's head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Head {
    /// Which of two heads is the newer: each write counts on by one, and after
    /// 2^64 - 1 comes 0.
    pub number: u64,
    /// For how many days copies are kept, if anybody ever said it.
    pub days: Option<u32>,
    /// For each place, since when its copy is known, if that had to be put
    /// down. It may be of a copy that is gone.
    pub seen: [Option<Seen>; PLACES],
}

impl Head {
    /// What is known of a partition without a head.
    pub const NONE: Self = Self {
        number: 0,
        days: None,
        seen: [None; PLACES],
    };

    /// Whether this one was written after `than`. Of two that follow each
    /// other that is right at the end of the numbers too. Others are there only
    /// if somebody else wrote them.
    fn is_after(&self, than: &Self) -> bool {
        (1..1 << 63).contains(&self.number.wrapping_sub(than.number))
    }

    /// Reads a page of the head. None if it has none that this version wrote
    /// whole.
    pub fn decode(page: &[u8; PAGE]) -> Option<Self> {
        let (hashed, hash) = page.split_at_checked(HASHED)?;
        if sha3_256(hashed) != *hash {
            return None;
        }
        let (used, zeros) = hashed.split_at_checked(USED)?;
        if zeros.iter().any(|octet| *octet != 0) {
            return None;
        }
        let used = used.strip_prefix(&START)?;
        let (days, used) = used.split_first_chunk()?;
        let (number, used) = used.split_first_chunk()?;
        let days = match u32::from_be_bytes(*days) {
            0 => None,
            days => Some(days).filter(|days| DAYS.contains(days)).map(Some)?,
        };
        let mut seen = [None; PLACES];
        for (to, from) in seen.iter_mut().zip(used.as_chunks::<SEEN>().0) {
            let (copy, first) = from.split_first_chunk()?;
            let first = i64::from_be_bytes(*first.first_chunk()?);
            *to = match (*copy != [0; 16], first) {
                (true, first) => Some(Seen { copy: *copy, first }),
                (false, 0) => None,
                (false, _) => return None,
            };
        }
        Some(Self {
            number: u64::from_be_bytes(*number),
            days,
            seen,
        })
    }

    /// Writes the page.
    pub fn encode(&self, page: &mut [u8; PAGE]) {
        page.fill(0);
        let Some((hashed, hash)) = page.split_at_mut_checked(HASHED) else {
            return;
        };
        let mut rest = hashed.iter_mut();
        let mut put = |octets: &[u8]| {
            // The octets come first: `zip` takes one more of what it asks first.
            for (octet, to) in octets.iter().zip(rest.by_ref()) {
                *to = *octet;
            }
        };
        put(&START);
        put(&self.days.unwrap_or(0).to_be_bytes());
        put(&self.number.to_be_bytes());
        for seen in &self.seen {
            let none = Seen {
                copy: [0; 16],
                first: 0,
            };
            let seen = seen.unwrap_or(none);
            put(&seen.copy);
            put(&seen.first.to_be_bytes());
        }
        hash.copy_from_slice(&sha3_256(hashed));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn which_head_is_newer() {
        let after = |a: u64, b: u64| {
            let of = |number| Head {
                number,
                ..Head::NONE
            };
            of(a).is_after(&of(b))
        };
        assert!(after(2, 1) && !after(1, 2) && !after(1, 1));
        assert!(after(0, u64::MAX) && !after(u64::MAX, 0));
        // As far apart as can be: neither, so the first page counts.
        assert!(!after(1 << 63, 0) && !after(0, 1 << 63));
    }

    #[test]
    fn the_partitions_lengths() {
        assert_eq!(partition_len(16), 129 << 20);
        assert_eq!(partition_len(64), 513 << 20);
        assert_eq!(partition_len(u64::MAX), u64::MAX);
    }
}
