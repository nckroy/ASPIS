// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Which of 32,768 places in a file are used: a bit for each, in one page.

use alloc::boxed::Box;
use core::ops::Range;

use crate::limits::PAGE;

/// The places that a bitmap tells of.
pub const PLACES: u32 = (PAGE * 8) as u32;

const _: () = assert!(PLACES == crate::limits::NODES && PLACES == crate::limits::UNITS);

/// The used places. Place 0 is the first octet's most significant bit.
#[derive(Clone, PartialEq, Eq)]
pub struct Bitmap {
    octets: Box<[u8; PAGE]>,
    used: u32,
}

impl Bitmap {
    /// All places free.
    pub fn new() -> Self {
        Self::from_octets(&[0; PAGE])
    }

    /// The bitmap that is stored so.
    pub fn from_octets(octets: &[u8; PAGE]) -> Self {
        Self {
            octets: Box::new(*octets),
            used: octets.iter().map(|o| o.count_ones()).sum(),
        }
    }

    /// Its stored form.
    pub const fn octets(&self) -> &[u8; PAGE] {
        &self.octets
    }

    /// How many places are used.
    pub const fn used(&self) -> u32 {
        self.used
    }

    /// Whether a place is used. There is none past the last, so that isn't
    /// free either.
    pub fn is_used(&self, place: u32) -> bool {
        self.octets
            .get((place / 8) as usize)
            .is_none_or(|o| o & (0x80 >> (place % 8)) != 0)
    }

    /// Marks a place as used or free. Says whether that changed anything.
    pub fn set(&mut self, place: u32, used: bool) -> bool {
        let Some(octet) = self.octets.get_mut((place / 8) as usize) else {
            return false;
        };
        let bit = 0x80 >> (place % 8);
        if (*octet & bit != 0) == used {
            return false;
        }
        *octet ^= bit;
        self.used = if used {
            self.used.saturating_add(1)
        } else {
            self.used.saturating_sub(1)
        };
        true
    }

    /// The place after the last used one.
    pub fn end(&self) -> u32 {
        let last = self.octets.iter().rposition(|o| *o != 0);
        last.map_or(0, |i| {
            let octet = self.octets.get(i).copied().unwrap_or(0);
            i as u32 * 8 + 8 - octet.trailing_zeros()
        })
    }

    /// The first of `len` free places in a row.
    pub fn run(&self, len: u32) -> Option<u32> {
        let mut free = 0;
        for (i, octet) in (0..).step_by(8).zip(self.octets.iter()) {
            for bit in 0..8 {
                if octet & (0x80 >> bit) != 0 {
                    free = 0;
                    continue;
                }
                free += 1;
                if free >= len {
                    return Some(i + bit + 1 - free);
                }
            }
        }
        None
    }

    /// The first free place in a range.
    pub fn free_in(&self, mut range: Range<u32>) -> Option<u32> {
        range.find(|p| !self.is_used(*p))
    }

    /// Of the groups of `len` places (a multiple of 8) before `end`, the one
    /// with the most free places, and the first of these. `None` if there is
    /// no free place.
    pub fn emptiest(&self, len: u32, end: u32) -> Option<u32> {
        let groups = self.octets.chunks((len / 8) as usize);
        let mut best = None;
        for (group, octets) in (0..end / len).zip(groups) {
            let used: u32 = octets.iter().map(|o| o.count_ones()).sum();
            if used < best.map_or(len, |(used, _)| used) {
                best = Some((used, group));
            }
        }
        best.map(|(_, group)| group)
    }
}

impl Default for Bitmap {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for Bitmap {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Bitmap({} used)", self.used)
    }
}
