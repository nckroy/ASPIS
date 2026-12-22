// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Paths and their prefixes (ADR 0084, rule 1).
//!
//! A path is a tree's number, 0 to 15, in one octet, and then a key of 32.
//! Bit 0 is the most significant bit of the first octet, so there are 264
//! bits, and the first four are always 0. Any path is a place in the tree.
//! [`Key`](crate::Key) says which of them mean something.

use core::fmt;

use crate::octets::join;

/// A place in the tree: a tree's number and a key.
///
/// Its order is bytewise, which is the order of the tree's leaves from
/// left to right.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Path([u8; Path::LEN]);

impl Path {
    /// A path's length in octets.
    pub const LEN: usize = 33;
    /// A path's length in bits.
    pub const BITS: u16 = 264;
    /// The highest tree number.
    pub const MAX_TREE: u8 = 15;

    /// The path of `key` in a tree. `None` if the tree's number is above
    /// 15.
    pub fn new(tree: u8, key: [u8; 32]) -> Option<Self> {
        Self::from_octets(join(&[&[tree], &key]))
    }

    /// The path with these octets. `None` if the tree's number is above
    /// 15.
    pub const fn from_octets(octets: [u8; Self::LEN]) -> Option<Self> {
        if octets[0] > Self::MAX_TREE {
            return None;
        }
        Some(Self(octets))
    }

    /// The path of the parts, one after another with zeros after them, in
    /// tree `tree`, one of the numbers the key layouts use.
    pub(crate) fn of(tree: Tree, parts: &[&[u8]]) -> Self {
        let mut path = Self(join(&[&[tree as u8]]));
        let key = path.0.iter_mut().skip(1);
        for (to, from) in key.zip(parts.iter().copied().flatten()) {
            *to = *from;
        }
        path
    }

    /// Its octets.
    pub const fn octets(&self) -> [u8; Self::LEN] {
        self.0
    }

    /// Its octets, borrowed.
    pub const fn as_octets(&self) -> &[u8; Self::LEN] {
        &self.0
    }

    /// The tree's number, 0 to 15.
    pub const fn tree(&self) -> u8 {
        self.0[0]
    }

    /// Bit `n`, or `false` past the last.
    pub fn bit(&self, n: u16) -> bool {
        self.0
            .get(usize::from(n / 8))
            .is_some_and(|o| o & (0x80 >> (n % 8)) != 0)
    }

    /// How many leading bits this path and another share: the number of
    /// the first bit at which they differ, or 264 if they are the same.
    pub fn common(&self, other: &Path) -> u16 {
        let mut bits = 0;
        for (a, b) in self.0.iter().zip(&other.0) {
            let differ = a ^ b;
            if differ != 0 {
                // At most 7, so the cast loses nothing.
                return bits + differ.leading_zeros() as u16;
            }
            bits += 8;
        }
        bits
    }
}

impl fmt::Debug for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Path(")?;
        self.0.iter().try_for_each(|o| write!(f, "{o:02x}"))?;
        f.write_str(")")
    }
}

/// The trees whose keys are defined (rule 1). C51 defines the catalog's,
/// tree 5.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub(crate) enum Tree {
    Realm = 0,
    Grants = 1,
    Principals = 2,
    Policies = 3,
    Certificates = 4,
}

/// The first bits of a path: a branch of the tree. Every bit after them
/// is 0.
///
/// The order is the paths', and a shorter prefix before a longer one that
/// begins with it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Prefix {
    path: Path,
    bits: u16,
}

impl Prefix {
    /// The first `bits` bits of `path`. `None` above 264.
    pub fn new(path: &Path, bits: u16) -> Option<Self> {
        if bits > Path::BITS {
            return None;
        }
        let mut cut = *path;
        for (i, octet) in cut.0.iter_mut().enumerate() {
            // The bits of the prefix that are left at this octet.
            let left = usize::from(bits).saturating_sub(8 * i);
            if left < 8 {
                *octet &= !(0xff >> left);
            }
        }
        Some(Self { path: cut, bits })
    }

    /// The prefix of `bits` bits written as 33 octets. `None` if that is
    /// more than 264, if the tree's number is above 15, or if a bit after
    /// the prefix's end is set. So a prefix has one form.
    pub fn from_octets(bits: u16, octets: [u8; Path::LEN]) -> Option<Self> {
        let path = Path::from_octets(octets)?;
        Self::new(&path, bits).filter(|p| p.path == path)
    }

    /// The whole of a path.
    pub const fn whole(path: &Path) -> Self {
        Self {
            path: *path,
            bits: Path::BITS,
        }
    }

    /// The prefix of no bits, which every path begins with.
    pub(crate) const NONE: Self = Self {
        path: Path([0; Path::LEN]),
        bits: 0,
    };

    /// Its length in bits, 0 to 264.
    pub const fn bits(&self) -> u16 {
        self.bits
    }

    /// Its 33 octets, 0 after the prefix's end.
    pub const fn octets(&self) -> [u8; Path::LEN] {
        self.path.0
    }

    /// Its 33 octets, borrowed.
    pub const fn as_octets(&self) -> &[u8; Path::LEN] {
        &self.path.0
    }

    /// The first path that begins with it.
    pub const fn first(&self) -> &Path {
        &self.path
    }

    /// The last path that begins with it.
    pub fn last(&self) -> Path {
        let mut last = self.path;
        for (i, octet) in last.0.iter_mut().enumerate() {
            let left = usize::from(self.bits).saturating_sub(8 * i);
            if left < 8 {
                *octet |= 0xff >> left;
            }
        }
        // The first four bits of a path are 0, whatever the prefix's length.
        last.0[0] &= Path::MAX_TREE;
        last
    }

    /// Whether `path` begins with it.
    pub fn covers(&self, path: &Path) -> bool {
        self.path.common(path) >= self.bits
    }

    /// Whether one of the two begins with the other, so that some path
    /// begins with both.
    pub fn overlaps(&self, other: &Prefix) -> bool {
        self.path.common(&other.path) >= self.bits.min(other.bits)
    }

    /// This prefix and one more bit. A prefix of a whole path has no more,
    /// and stays as it is.
    pub(crate) fn and(&self, bit: bool) -> Self {
        let mut longer = *self;
        if let Some(octet) = longer.path.0.get_mut(usize::from(self.bits / 8)) {
            if bit {
                *octet |= 0x80 >> (self.bits % 8);
            }
            longer.bits += 1;
        }
        longer
    }
}

impl fmt::Debug for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Prefix({} bits of {:?})", self.bits, self.path)
    }
}
