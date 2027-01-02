// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the reader and the writer share: where each field is, GUIDs and
//! the checksum.

use core::fmt;

/// The header's first octets.
pub(crate) const SIGNATURE: &[u8; 8] = b"EFI PART";
/// Revision 1.0.
pub(crate) const REVISION: u32 = 0x0001_0000;
/// The length of a header of revision 1.0.
pub(crate) const HEADER_LEN: usize = 92;
/// The length of an entry.
pub(crate) const ENTRY_LEN: usize = 128;

/// Offsets in the header.
pub(crate) mod header {
    pub(crate) const REVISION: usize = 8;
    pub(crate) const SIZE: usize = 12;
    pub(crate) const CRC: usize = 16;
    pub(crate) const RESERVED: usize = 20;
    pub(crate) const OWN: usize = 24;
    pub(crate) const OTHER: usize = 32;
    pub(crate) const FIRST_USABLE: usize = 40;
    pub(crate) const LAST_USABLE: usize = 48;
    pub(crate) const DISK: usize = 56;
    pub(crate) const ENTRIES: usize = 72;
    pub(crate) const COUNT: usize = 80;
    pub(crate) const ENTRY_LEN: usize = 84;
    pub(crate) const ENTRIES_CRC: usize = 88;
}

/// Offsets in an entry.
pub(crate) mod entry {
    pub(crate) const TYPE: usize = 0;
    pub(crate) const UNIQUE: usize = 16;
    pub(crate) const FIRST: usize = 32;
    pub(crate) const LAST: usize = 40;
    pub(crate) const ATTRIBUTES: usize = 48;
    pub(crate) const NAME: usize = 56;
}

/// Offsets in the protective MBR.
pub(crate) mod mbr {
    /// Four records of 16 octets.
    pub(crate) const RECORDS: usize = 446;
    pub(crate) const RECORD_LEN: usize = 16;
    /// In a record: the partition's type, its first sector and its length.
    pub(crate) const TYPE: usize = 4;
    pub(crate) const FIRST: usize = 8;
    pub(crate) const LENGTH: usize = 12;
    /// The type of the record that covers a GPT disk.
    pub(crate) const PROTECTIVE: u8 = 0xee;
    pub(crate) const SIGNATURE: usize = 510;
}

/// A GUID. Its text form is RFC 9562's, and its octets on the disk are in
/// another order: the first three fields are little-endian.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Guid(u128);

impl Guid {
    /// An unused entry's type.
    pub const NONE: Self = Self(0);
    /// The type of an EFI system partition.
    pub const EFI_SYSTEM: Self = Self(0xc12a7328_f81f_11d2_ba4b_00a0c93ec93b);
    /// The type of a partition that holds an ASPIS object store (ADR 0077,
    /// rule 9).
    pub const ASPIS_STORE: Self = Self(0xa591b5ed_951b_4b8d_b631_926a1281e4ea);
    /// The type of eschatology, the partition that is set aside for the
    /// encrypted copies of crashed servers' memory (`aspis-crash-copy`; ADR
    /// 0098, rule 7). No node writes one yet.
    pub const ASPIS_ESCHATOLOGY: Self = Self(0xc3c59457_7723_4ba4_9878_d60ac2fc5e41);

    /// The GUID whose text form's digits are these.
    pub const fn new(digits: u128) -> Self {
        Self(digits)
    }

    /// The octets on the disk.
    pub const fn octets(self) -> [u8; 16] {
        Self::reorder(self.0.to_be_bytes())
    }

    /// Reads the octets on the disk.
    pub const fn from_octets(octets: [u8; 16]) -> Self {
        Self(u128::from_be_bytes(Self::reorder(octets)))
    }

    /// Turns round the octets of the first three fields. Twice, it changes
    /// nothing.
    const fn reorder(o: [u8; 16]) -> [u8; 16] {
        let [a, b, c, d, e, f, g, h, rest @ ..] = o;
        let [i, j, k, l, m, n, p, q] = rest;
        [d, c, b, a, f, e, h, g, i, j, k, l, m, n, p, q]
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let v = self.0;
        write!(
            f,
            "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
            (v >> 96) as u32,
            (v >> 80) as u16,
            (v >> 64) as u16,
            (v >> 48) as u16,
            v & 0xffff_ffff_ffff
        )
    }
}

impl fmt::Debug for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// A CRC-32 (cyclic redundancy check) in the making, as the header and the
/// entries have it: ISO 3309's polynomial, reflected.
#[derive(Clone, Copy)]
pub(crate) struct Crc(u32);

impl Crc {
    pub(crate) const NEW: Self = Self(!0);

    /// Takes more octets in. There is no table: a header and its entries
    /// are 16 KiB, read once a mount.
    pub(crate) fn add(&mut self, octets: &[u8]) {
        for o in octets {
            self.0 ^= u32::from(*o);
            for _ in 0..8 {
                let low = self.0 & 1;
                self.0 = (self.0 >> 1) ^ (0xedb8_8320 & low.wrapping_neg());
            }
        }
    }

    pub(crate) const fn value(self) -> u32 {
        !self.0
    }
}

/// The CRC-32 of these octets, as a table has it.
pub fn crc32(octets: &[u8]) -> u32 {
    let mut crc = Crc::NEW;
    crc.add(octets);
    crc.value()
}

/// The `N` octets at `at`, or zeros past the end, where no caller reads.
pub(crate) fn array<const N: usize>(from: &[u8], at: usize) -> [u8; N] {
    let part = from.get(at..).and_then(|f| f.first_chunk());
    part.copied().unwrap_or([0; N])
}

pub(crate) fn u32_at(from: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(array(from, at))
}

pub(crate) fn u64_at(from: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(array(from, at))
}

/// Writes `what` at `at`. Past the end, where no caller writes, it does
/// nothing.
pub(crate) fn put(into: &mut [u8], at: usize, what: &[u8]) {
    if let Some(to) = into.get_mut(at..).and_then(|i| i.get_mut(..what.len())) {
        to.copy_from_slice(what);
    }
}
