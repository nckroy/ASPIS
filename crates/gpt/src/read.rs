// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The reader.

use crate::{
    MAX_ENTRIES, SECTOR_SIZE, Sector,
    layout::{
        Crc, ENTRY_LEN, Guid, HEADER_LEN, REVISION, SIGNATURE, array, entry, header, mbr, u32_at,
        u64_at,
    },
};
use core::fmt;

/// The disk failed to read a sector.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ReadError;

/// A disk, read a sector at a time.
pub trait SectorReader {
    /// How many sectors the disk has.
    fn sectors(&self) -> u64;

    /// Reads the sector at `lba`, its logical block address, which is below
    /// [`sectors`](Self::sectors).
    fn read(&mut self, lba: u64, into: &mut Sector) -> Result<(), ReadError>;
}

/// Why no partition was found.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    /// The disk failed to read a sector.
    Read,
    /// Sector 0 isn't a protective MBR and nothing else, and no table on the
    /// disk may name a partition of the type. So it is no GPT disk, or its
    /// table is right and has no such partition.
    ProtectiveMbr,
    /// Sector 0 isn't a protective MBR and nothing else, and yet there is a
    /// table: one that names a partition of the type, or a damaged one that
    /// may. Nothing on the disk is used.
    Unprotected,
    /// The disk has too few sectors for a table and its backup.
    TooSmall,
    /// The header doesn't start with its signature.
    Signature,
    /// The header is of another revision than 1.0.
    Revision,
    /// The header's length is less than its fields' or more than a sector.
    HeaderSize,
    /// The header's checksum doesn't match.
    HeaderChecksum,
    /// The header's reserved field isn't zero.
    Reserved,
    /// The header's own address isn't where it was read.
    OwnAddress,
    /// The header puts the other header where it can't be.
    OtherAddress,
    /// The range that partitions may use is empty or meets the table.
    Usable,
    /// The entries aren't 128 octets long.
    EntrySize,
    /// There is no entry, or more than 128.
    EntryCount,
    /// The entries aren't between their header and the usable range.
    EntriesAddress,
    /// The entries' checksum doesn't match.
    EntriesChecksum,
    /// A partition is empty or not in the usable range.
    Range,
    /// Two partitions share a sector.
    Overlap,
    /// The table is right, and has no partition of the type.
    NotFound,
    /// The table is right, and has more than one partition of the type.
    Ambiguous,
}

impl Error {
    /// Every error, in declaration order.
    pub const ALL: [Self; 20] = [
        Self::Read,
        Self::ProtectiveMbr,
        Self::Unprotected,
        Self::TooSmall,
        Self::Signature,
        Self::Revision,
        Self::HeaderSize,
        Self::HeaderChecksum,
        Self::Reserved,
        Self::OwnAddress,
        Self::OtherAddress,
        Self::Usable,
        Self::EntrySize,
        Self::EntryCount,
        Self::EntriesAddress,
        Self::EntriesChecksum,
        Self::Range,
        Self::Overlap,
        Self::NotFound,
        Self::Ambiguous,
    ];

    /// The error's name, for logs, tests and the fuzz gate's kinds.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::ProtectiveMbr => "protective-mbr",
            Self::Unprotected => "unprotected",
            Self::TooSmall => "too-small",
            Self::Signature => "signature",
            Self::Revision => "revision",
            Self::HeaderSize => "header-size",
            Self::HeaderChecksum => "header-checksum",
            Self::Reserved => "reserved",
            Self::OwnAddress => "own-address",
            Self::OtherAddress => "other-address",
            Self::Usable => "usable",
            Self::EntrySize => "entry-size",
            Self::EntryCount => "entry-count",
            Self::EntriesAddress => "entries-address",
            Self::EntriesChecksum => "entries-checksum",
            Self::Range => "range",
            Self::Overlap => "overlap",
            Self::NotFound => "not-found",
            Self::Ambiguous => "ambiguous",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl From<ReadError> for Error {
    fn from(_: ReadError) -> Self {
        Self::Read
    }
}

/// A partition. Its sectors are on the disk, and no other partition's.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Partition {
    /// The partition's own GUID.
    pub unique: Guid,
    /// Its first sector.
    pub first: u64,
    /// Its last sector.
    pub last: u64,
    /// Its attribute bits.
    pub attributes: u64,
}

impl Partition {
    /// How many sectors it has, at least one.
    pub const fn sectors(&self) -> u64 {
        self.last - self.first + 1
    }
}

/// What [`find`] found.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Found {
    /// The one partition of the type.
    pub partition: Partition,
    /// The disk's GUID.
    pub disk: Guid,
    /// The first and the last sector that partitions may use, by the table that
    /// was taken. That table is outside of them.
    pub usable: (u64, u64),
    /// Why the first table was refused, if this comes from the backup.
    pub fell_back: Option<Error>,
}

/// Room for the reader: a sector, and where each partition is.
pub struct Scratch {
    sector: Sector,
    ranges: [(u64, u64); MAX_ENTRIES],
}

impl Scratch {
    /// Room, for any number of reads.
    pub const fn new() -> Self {
        Self {
            sector: [0; SECTOR_SIZE],
            ranges: [(0, 0); MAX_ENTRIES],
        }
    }
}

impl Default for Scratch {
    fn default() -> Self {
        Self::new()
    }
}

/// Finds the one partition of type `kind`.
///
/// If the table at the start of the disk is wrong anywhere, or can't be
/// read, the backup at its end is taken in its place. If that is wrong too,
/// the error is the first one's. A right table without the partition is an
/// answer, and the backup isn't asked for another.
///
/// If sector 0 isn't the one of a GPT disk, no partition is found. The error
/// then says whether one may be there all the same: [`Error::Unprotected`], or
/// [`Error::ProtectiveMbr`] if not.
///
/// The backup is looked for in the disk's last sector. An image written to
/// a larger disk has it elsewhere, so there only the first table counts.
///
/// It reads at most 67 sectors, whatever the disk holds.
pub fn find<R: SectorReader>(
    disk: &mut R,
    scratch: &mut Scratch,
    kind: Guid,
) -> Result<Found, Error> {
    disk.read_checked(0, &mut scratch.sector)?;
    let last = disk.sectors() - 1;
    if !is_protective(&scratch.sector) {
        return Err(behind(disk, scratch, kind, last));
    }
    let first = match read_table(disk, scratch, kind, 1) {
        Ok(found) => return found.answer(None),
        Err(e) => e,
    };
    if last <= 1 {
        return Err(first);
    }
    match read_table(disk, scratch, kind, last) {
        Ok(found) => found.answer(Some(first)),
        Err(_) => Err(first),
    }
}

/// Why nothing is found on a disk whose sector 0 is another system's, or lost:
/// whether a table is there that has a partition of the type, or that may.
///
/// Many a disk was a GPT disk once and still has a table that nobody uses. So
/// a right one without the partition counts as none.
fn behind<R: SectorReader>(disk: &mut R, scratch: &mut Scratch, kind: Guid, last: u64) -> Error {
    let first = read_table(disk, scratch, kind, 1);
    let backup = match first {
        Err(_) if last > 1 => read_table(disk, scratch, kind, last),
        _ => Err(Error::Signature),
    };
    match (first, backup) {
        (Ok(right), _) | (_, Ok(right)) => match right.first {
            Some(_) => Error::Unprotected,
            None => Error::ProtectiveMbr,
        },
        (Err(Error::Read), _) => Error::Read,
        // No table at all.
        (Err(Error::Signature | Error::TooSmall), Err(Error::Signature | Error::TooSmall)) => {
            Error::ProtectiveMbr
        }
        // A last sector that can't be read says no more, without a table at
        // the start. One that can has a table, whose entries can't be read.
        (Err(Error::Signature | Error::TooSmall), Err(Error::Read)) => {
            match disk.read_checked(last, &mut scratch.sector) {
                Err(_) => Error::ProtectiveMbr,
                Ok(()) => Error::Unprotected,
            }
        }
        _ => Error::Unprotected,
    }
}

trait Checked: SectorReader {
    /// Reads a sector, if the disk has it.
    fn read_checked(&mut self, lba: u64, into: &mut Sector) -> Result<(), Error> {
        if lba >= self.sectors() {
            return Err(Error::TooSmall);
        }
        Ok(self.read(lba, into)?)
    }
}

impl<R: SectorReader> Checked for R {}

/// Whether sector 0 says that the whole disk is a GPT disk's: one record,
/// of the protective type, from sector 1 on. A disk with other records too
/// (a "hybrid MBR") is refused: other systems may use its sectors as those
/// say. How long the record says the disk is doesn't matter, since an image
/// may be on a larger one.
fn is_protective(sector: &Sector) -> bool {
    let records = sector.get(mbr::RECORDS..mbr::SIGNATURE).unwrap_or(&[]);
    let Some((record, rest)) = records.split_at_checked(mbr::RECORD_LEN) else {
        return false;
    };
    array(sector, mbr::SIGNATURE) == [0x55, 0xaa]
        && record.get(mbr::TYPE) == Some(&mbr::PROTECTIVE)
        && u32_at(record, mbr::FIRST) == 1
        && rest.iter().all(|o| *o == 0)
}

/// A right table's partitions of the type.
struct Matches {
    disk: Guid,
    usable: (u64, u64),
    first: Option<Partition>,
    more: bool,
}

impl Matches {
    fn answer(self, fell_back: Option<Error>) -> Result<Found, Error> {
        match self.first {
            None => Err(Error::NotFound),
            Some(_) if self.more => Err(Error::Ambiguous),
            Some(partition) => Ok(Found {
                partition,
                disk: self.disk,
                usable: self.usable,
                fell_back,
            }),
        }
    }
}

/// A header's fields that the entries are checked by.
struct Header {
    disk: Guid,
    first_usable: u64,
    last_usable: u64,
    entries: u64,
    count: usize,
    entries_crc: u32,
}

/// Checks the header read from `lba` of a disk of `sectors`.
fn check_header(sector: &Sector, lba: u64, sectors: u64) -> Result<Header, Error> {
    if !sector.starts_with(SIGNATURE) {
        return Err(Error::Signature);
    }
    if u32_at(sector, header::REVISION) != REVISION {
        return Err(Error::Revision);
    }
    let len = u32_at(sector, header::SIZE) as usize;
    let whole = sector.get(..len).filter(|h| h.len() >= HEADER_LEN);
    let whole = whole.ok_or(Error::HeaderSize)?;
    // The checksum is over the header with its own field zero.
    let (before, rest) = whole
        .split_at_checked(header::CRC)
        .ok_or(Error::HeaderSize)?;
    let after = rest.get(4..).ok_or(Error::HeaderSize)?;
    let mut crc = Crc::NEW;
    crc.add(before);
    crc.add(&[0; 4]);
    crc.add(after);
    if crc.value() != u32_at(sector, header::CRC) {
        return Err(Error::HeaderChecksum);
    }
    if u32_at(sector, header::RESERVED) != 0 {
        return Err(Error::Reserved);
    }
    if u64_at(sector, header::OWN) != lba {
        return Err(Error::OwnAddress);
    }
    let is_first = lba == 1;
    let other = u64_at(sector, header::OTHER);
    let first_usable = u64_at(sector, header::FIRST_USABLE);
    let last_usable = u64_at(sector, header::LAST_USABLE);
    let other_right = if is_first {
        other > last_usable && other < sectors
    } else {
        other == 1
    };
    if !other_right {
        return Err(Error::OtherAddress);
    }
    if first_usable > last_usable || first_usable <= 1 || last_usable >= sectors {
        return Err(Error::Usable);
    }
    if u32_at(sector, header::ENTRY_LEN) as usize != ENTRY_LEN {
        return Err(Error::EntrySize);
    }
    let count = u32_at(sector, header::COUNT) as usize;
    if count == 0 || count > MAX_ENTRIES {
        return Err(Error::EntryCount);
    }
    let entries = u64_at(sector, header::ENTRIES);
    // The first sector past the entries.
    let end = entries
        .checked_add((count * ENTRY_LEN).div_ceil(SECTOR_SIZE) as u64)
        .ok_or(Error::EntriesAddress)?;
    let entries_right = if is_first {
        entries > lba && end <= first_usable
    } else {
        entries > last_usable && end <= lba
    };
    if !entries_right {
        return Err(Error::EntriesAddress);
    }
    Ok(Header {
        disk: Guid::from_octets(array(sector, header::DISK)),
        first_usable,
        last_usable,
        entries,
        count,
        entries_crc: u32_at(sector, header::ENTRIES_CRC),
    })
}

/// Reads and checks the table whose header is at `lba`, whole, and gives
/// its partitions of type `kind`.
fn read_table<R: SectorReader>(
    disk: &mut R,
    scratch: &mut Scratch,
    kind: Guid,
    lba: u64,
) -> Result<Matches, Error> {
    let Scratch { sector, ranges } = scratch;
    disk.read_checked(lba, sector)?;
    let h = check_header(sector, lba, disk.sectors())?;

    let mut found = Matches {
        disk: h.disk,
        usable: (h.first_usable, h.last_usable),
        first: None,
        more: false,
    };
    // What is wrong with the entries counts only if they are the ones that
    // were written.
    let mut wrong = Ok(());
    let mut crc = Crc::NEW;
    let mut used = 0;
    let mut left = h.count;
    let mut at = h.entries;
    while left > 0 {
        disk.read_checked(at, sector)?;
        at += 1;
        for e in sector.as_chunks::<ENTRY_LEN>().0.iter().take(left) {
            left -= 1;
            crc.add(e);
            let of = Guid::from_octets(array(e, entry::TYPE));
            if of == Guid::NONE {
                continue;
            }
            let partition = Partition {
                unique: Guid::from_octets(array(e, entry::UNIQUE)),
                first: u64_at(e, entry::FIRST),
                last: u64_at(e, entry::LAST),
                attributes: u64_at(e, entry::ATTRIBUTES),
            };
            let Partition { first, last, .. } = partition;
            if first < h.first_usable || first > last || last > h.last_usable {
                wrong = wrong.and(Err(Error::Range));
                continue;
            }
            let others = ranges.get(..used).unwrap_or(&[]);
            if others.iter().any(|(f, l)| first <= *l && *f <= last) {
                wrong = wrong.and(Err(Error::Overlap));
            }
            if let Some(range) = ranges.get_mut(used) {
                *range = (first, last);
                used += 1;
            }
            if of == kind {
                found.more = found.first.is_some();
                found.first.get_or_insert(partition);
            }
        }
    }
    if crc.value() != h.entries_crc {
        return Err(Error::EntriesChecksum);
    }
    wrong.map(|()| found)
}
