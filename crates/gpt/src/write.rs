// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The writer.

use crate::{
    MAX_ENTRIES, SECTOR_SIZE,
    layout::{ENTRY_LEN, Guid, HEADER_LEN, REVISION, SIGNATURE, crc32, entry, header, mbr, put},
};
use core::fmt;

/// The sectors of the entries: 128 of 128 octets.
const ENTRIES_SECTORS: usize = MAX_ENTRIES * ENTRY_LEN / SECTOR_SIZE;

/// How many sectors the table takes at the start of the disk: the
/// protective MBR, the header and the entries. The first sector after them
/// is the first that a partition may use.
pub const FRONT_SECTORS: usize = 2 + ENTRIES_SECTORS;

/// How many sectors the backup takes at the end of the disk: the entries
/// and the header.
pub const BACK_SECTORS: usize = ENTRIES_SECTORS + 1;

/// The most UTF-16 code units that a partition's name has.
const NAME_UNITS: usize = 36;

/// A partition to write.
#[derive(Clone, Copy, Debug)]
pub struct NewPartition<'a> {
    /// What it holds.
    pub kind: Guid,
    /// Its own GUID.
    pub unique: Guid,
    /// Its first sector.
    pub first: u64,
    /// Its last sector.
    pub last: u64,
    /// Its attribute bits.
    pub attributes: u64,
    /// Its name, for people, of at most 36 UTF-16 code units.
    pub name: &'a str,
}

/// Why a table can't be written.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WriteError {
    /// The disk has no sector left between the table and its backup.
    TooSmall,
    /// There are more than 128 partitions.
    TooMany,
    /// A partition's type, or its own GUID, is the nil one.
    NoGuid,
    /// A partition's own GUID is another's.
    SameGuid,
    /// A partition is empty or meets the table or its backup.
    Range,
    /// Two partitions share a sector.
    Overlap,
    /// A name is too long.
    Name,
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooSmall => "the disk is too small for a partition table",
            Self::TooMany => "a table has at most 128 partitions",
            Self::NoGuid => "a partition's type or GUID is nil",
            Self::SameGuid => "two partitions have the same GUID",
            Self::Range => "a partition is empty or outside the usable sectors",
            Self::Overlap => "two partitions overlap",
            Self::Name => "a partition's name has more than 36 UTF-16 code units",
        })
    }
}

/// Makes the table of a disk of `sectors`: `front` is the disk's first
/// sectors, and `back` its last. Every octet of both follows from the
/// arguments, so the same arguments give the same disk (ADR 0038, rule 1).
/// On an error, neither is to be used.
pub fn write(
    sectors: u64,
    disk: Guid,
    partitions: &[NewPartition<'_>],
    front: &mut [u8; FRONT_SECTORS * SECTOR_SIZE],
    back: &mut [u8; BACK_SECTORS * SECTOR_SIZE],
) -> Result<(), WriteError> {
    let first_usable = FRONT_SECTORS as u64;
    let last_usable = sectors
        .checked_sub(BACK_SECTORS as u64 + 1)
        .filter(|l| *l >= first_usable)
        .ok_or(WriteError::TooSmall)?;
    check(partitions, first_usable, last_usable)?;

    front.fill(0);
    back.fill(0);
    let (start, entries) = front
        .split_at_mut_checked(2 * SECTOR_SIZE)
        .ok_or(WriteError::TooSmall)?;
    for (to, p) in entries
        .as_chunks_mut::<ENTRY_LEN>()
        .0
        .iter_mut()
        .zip(partitions)
    {
        put(to, entry::TYPE, &p.kind.octets());
        put(to, entry::UNIQUE, &p.unique.octets());
        put(to, entry::FIRST, &p.first.to_le_bytes());
        put(to, entry::LAST, &p.last.to_le_bytes());
        put(to, entry::ATTRIBUTES, &p.attributes.to_le_bytes());
        for (i, unit) in p.name.encode_utf16().enumerate() {
            put(to, entry::NAME + 2 * i, &unit.to_le_bytes());
        }
    }
    let entries_crc = crc32(entries);
    put(back, 0, entries);

    let last = sectors - 1;
    let header = |into: &mut [u8], own: u64, other: u64, entries: u64| {
        put(into, 0, SIGNATURE);
        put(into, header::REVISION, &REVISION.to_le_bytes());
        put(into, header::SIZE, &(HEADER_LEN as u32).to_le_bytes());
        put(into, header::OWN, &own.to_le_bytes());
        put(into, header::OTHER, &other.to_le_bytes());
        put(into, header::FIRST_USABLE, &first_usable.to_le_bytes());
        put(into, header::LAST_USABLE, &last_usable.to_le_bytes());
        put(into, header::DISK, &disk.octets());
        put(into, header::ENTRIES, &entries.to_le_bytes());
        put(into, header::COUNT, &(MAX_ENTRIES as u32).to_le_bytes());
        put(into, header::ENTRY_LEN, &(ENTRY_LEN as u32).to_le_bytes());
        put(into, header::ENTRIES_CRC, &entries_crc.to_le_bytes());
        let crc = crc32(into.get(..HEADER_LEN).unwrap_or(&[]));
        put(into, header::CRC, &crc.to_le_bytes());
    };
    if let Some(at) = start.get_mut(SECTOR_SIZE..) {
        header(at, 1, last, 2);
    }
    if let Some(at) = back.get_mut(ENTRIES_SECTORS * SECTOR_SIZE..) {
        header(at, last, 1, last_usable + 1);
    }

    // The protective MBR: one record that covers the disk, so that a tool
    // that knows no GPT sees it as full. Its cylinders, heads and sectors
    // are UEFI's: from 0/0/2, to an end that says "past what these can
    // say".
    let record = mbr::RECORDS;
    put(start, record + 1, &[0x00, 0x02, 0x00]);
    put(start, record + mbr::TYPE, &[mbr::PROTECTIVE]);
    put(start, record + 5, &[0xff, 0xff, 0xff]);
    put(start, record + mbr::FIRST, &1u32.to_le_bytes());
    let covered = u32::try_from(last).unwrap_or(u32::MAX);
    put(start, record + mbr::LENGTH, &covered.to_le_bytes());
    put(start, mbr::SIGNATURE, &[0x55, 0xaa]);
    Ok(())
}

/// Checks that the reader would take these.
fn check(partitions: &[NewPartition<'_>], first: u64, last: u64) -> Result<(), WriteError> {
    if partitions.len() > MAX_ENTRIES {
        return Err(WriteError::TooMany);
    }
    let mut rest = partitions;
    while let [p, others @ ..] = rest {
        if p.kind == Guid::NONE || p.unique == Guid::NONE {
            return Err(WriteError::NoGuid);
        }
        if p.first < first || p.first > p.last || p.last > last {
            return Err(WriteError::Range);
        }
        if p.name.encode_utf16().count() > NAME_UNITS {
            return Err(WriteError::Name);
        }
        for o in others {
            if o.unique == p.unique {
                return Err(WriteError::SameGuid);
            }
            if p.first <= o.last && o.first <= p.last {
                return Err(WriteError::Overlap);
            }
        }
        rest = others;
    }
    Ok(())
}
