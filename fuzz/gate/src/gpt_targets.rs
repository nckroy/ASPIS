// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The partition table's target (C22): `gpt-read`, for the reader that the
//! storage server finds its partition with (ADR 0068, rules 1, 4 and 5;
//! ADR 0077, rule 9).
//!
//! **An input** is a disk. If bit 7 of octet 0 is set, the rest is the
//! disk's octets, padded with zeros to a whole sector. If not, the disk
//! has a sound table, octet 1 picks its size, and records of 11 octets
//! change it: what to do, where (big-endian, in the table's sectors and
//! then its backup's), and a little-endian value. Bits 0 and 1 of octet 0
//! then make the checksums of the table and of its backup right again,
//! since the fuzzer can't.
//!
//! **What is checked:**
//!
//! - [`aspis_gpt::find`] says what a second reader says, [`expect`], which
//!   is written from the UEFI Specification's text and the crate's own
//!   rules, and gives no reasons: the partition, whether it is the
//!   backup's, or that there is none, or more than one.
//! - It reads at most 67 sectors.
//! - What an earlier read left in the scratch changes nothing.

use aspis_gpt::{
    BACK_SECTORS, Error, FRONT_SECTORS, Found, Guid, NewPartition, ReadError, SECTOR_SIZE, Scratch,
    Sector, SectorReader, crc32, find, write,
};

/// The most sectors a read of both tables takes: sector 0, and a header
/// and 32 sectors of entries twice.
const MAX_READS: usize = 67;

/// The octets that records change: the table's sectors, then its backup's.
const TABLES: usize = (FRONT_SECTORS + BACK_SECTORS) * SECTOR_SIZE;

/// The longest input: octet 0, and the smallest disk that has a partition,
/// whole.
pub const GPT_MAX: usize = 1 + TABLES + SECTOR_SIZE;

/// A record's length.
const RECORD: usize = 11;

/// The sizes that octet 1 picks from, in sectors. The first has one sector
/// for partitions, and the last is as large as a volume may be, 4 PiB.
const SIZES: [u64; 4] = [68, 100, 4096, 1 << 43];

kinds! {
    /// The kinds `gpt-read` reaches: what was found, and every error, of
    /// the answer or of a table that the backup stood in for.
    pub const GPT_KINDS = ["found", "fell-back"];
    /// An error's name, which is the crate's ([`aspis_gpt::Error::name`]).
    pub fn gpt_kind(e: &Error) {
        Error::Read => "read",
        Error::ProtectiveMbr => "protective-mbr",
        Error::Unprotected => "unprotected",
        Error::TooSmall => "too-small",
        Error::Signature => "signature",
        Error::Revision => "revision",
        Error::HeaderSize => "header-size",
        Error::HeaderChecksum => "header-checksum",
        Error::Reserved => "reserved",
        Error::OwnAddress => "own-address",
        Error::OtherAddress => "other-address",
        Error::Usable => "usable",
        Error::EntrySize => "entry-size",
        Error::EntryCount => "entry-count",
        Error::EntriesAddress => "entries-address",
        Error::EntriesChecksum => "entries-checksum",
        Error::Range => "range",
        Error::Overlap => "overlap",
        Error::NotFound => "not-found",
        Error::Ambiguous => "ambiguous",
    }
}

/// A disk of which only the ends are held. The rest is zero.
pub struct Disk {
    sectors: u64,
    front: Vec<u8>,
    back: Vec<u8>,
    broken: Vec<u64>,
    reads: usize,
}

impl Disk {
    /// The disk that these octets are.
    fn raw(octets: &[u8]) -> Self {
        let mut front = octets.to_vec();
        front.resize(octets.len().next_multiple_of(SECTOR_SIZE), 0);
        Self {
            sectors: (front.len() / SECTOR_SIZE) as u64,
            front,
            back: Vec::new(),
            broken: Vec::new(),
            reads: 0,
        }
    }

    /// A disk with a sound table: an EFI system partition and a store, or
    /// only the store if there is room for no more.
    fn sound(sectors: u64) -> Self {
        let (first, last) = (FRONT_SECTORS as u64, sectors - 1 - BACK_SECTORS as u64);
        let part = |kind, unique, first, last, name| NewPartition {
            kind,
            unique: Guid::new(unique),
            first,
            last,
            attributes: 0,
            name,
        };
        let boot = part(Guid::EFI_SYSTEM, 1, first, first + 9, "boot");
        let store = part(Guid::ASPIS_STORE, 2, first + 10, last, "store");
        let alone = part(Guid::ASPIS_STORE, 2, first, last, "store");
        let both = [boot, store];
        let parts = if last - first > 10 {
            &both[..]
        } else {
            &[alone]
        };
        let mut front = [0; FRONT_SECTORS * SECTOR_SIZE];
        let mut back = [0; BACK_SECTORS * SECTOR_SIZE];
        write(sectors, Guid::new(3), parts, &mut front, &mut back).expect("a sound table");
        Self {
            sectors,
            front: front.to_vec(),
            back: back.to_vec(),
            broken: Vec::new(),
            reads: 0,
        }
    }

    /// The octets from `at` on, within the front or the back.
    fn at(&mut self, at: usize) -> &mut [u8] {
        match at.checked_sub(self.front.len()) {
            None => &mut self.front[at..],
            Some(at) => &mut self.back[at..],
        }
    }

    /// Does what a record says.
    fn change(&mut self, record: &[u8; RECORD]) {
        let [what, high, low, value @ ..] = record;
        let place = usize::from(u16::from_be_bytes([*high, *low]));
        let at = place % TABLES;
        let number = u64::from_le_bytes(*value);
        match what % 6 {
            n @ 0..=2 => {
                let len = [1, 4, 8][usize::from(n)];
                let to = self.at(at);
                let len = len.min(to.len());
                to[..len].copy_from_slice(&value[..len]);
            }
            3 => {
                // An entry's worth of octets of another place.
                let from = self.at(number as usize % TABLES);
                let from = from[..from.len().min(128)].to_vec();
                let to = self.at(at);
                let len = from.len().min(to.len());
                to[..len].copy_from_slice(&from[..len]);
            }
            4 => {
                let to = self.at(at);
                let len = to.len().min(128);
                to[..len].fill(0);
            }
            // A sector that can't be read, counted from either end.
            _ => {
                let place = place as u64 % self.sectors;
                self.broken.push(match number & 1 {
                    0 => place,
                    _ => self.sectors - 1 - place,
                });
            }
        }
    }

    /// Makes a table's checksums right: the entries' and then the header's.
    fn reseal(&mut self, backup: bool) {
        let head = if backup {
            TABLES - SECTOR_SIZE
        } else {
            SECTOR_SIZE
        };
        let header = self.at(head)[..SECTOR_SIZE].to_vec();
        let entries = u64_at(&header, 72);
        let len = (u32_at(&header, 80) as usize).min(128) * 128;
        let mut octets = Vec::new();
        for lba in 0..len.div_ceil(SECTOR_SIZE) as u64 {
            octets.extend(self.sector(entries.wrapping_add(lba)));
        }
        let sum = crc32(&octets[..len]);
        let header = &mut self.at(head)[..SECTOR_SIZE];
        header[88..92].copy_from_slice(&sum.to_le_bytes());
        let size = u32_at(header, 12) as usize;
        if (92..=SECTOR_SIZE).contains(&size) {
            header[16..20].fill(0);
            let sum = crc32(&header[..size]);
            header[16..20].copy_from_slice(&sum.to_le_bytes());
        }
    }

    /// A sector's octets, or zeros.
    fn sector(&self, lba: u64) -> Sector {
        let of = |part: &[u8], lba: u64| {
            let sectors = part.as_chunks::<SECTOR_SIZE>().0;
            usize::try_from(lba)
                .ok()
                .and_then(|l| sectors.get(l))
                .copied()
        };
        let back = self.sectors - (self.back.len() / SECTOR_SIZE) as u64;
        of(&self.front, lba)
            .or_else(|| of(&self.back, lba.checked_sub(back)?))
            .unwrap_or([0; SECTOR_SIZE])
    }
}

impl SectorReader for Disk {
    fn sectors(&self) -> u64 {
        self.sectors
    }

    fn read(&mut self, lba: u64, into: &mut Sector) -> Result<(), ReadError> {
        assert!(lba < self.sectors, "sector {lba} of {}", self.sectors);
        self.reads += 1;
        if self.broken.contains(&lba) {
            into.fill(0xa5);
            return Err(ReadError);
        }
        *into = self.sector(lba);
        Ok(())
    }
}

fn u32_at(from: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(from[at..at + 4].try_into().expect("4 octets"))
}

fn u64_at(from: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(from[at..at + 8].try_into().expect("8 octets"))
}

/// An entry that is in use: its type, its own GUID, its first and last
/// sector, and its attributes.
type Entry = ([u8; 16], [u8; 16], u64, u64, u64);

/// A whole, right table: the disk's GUID and its entries. The second
/// reader, for the header at `lba`.
fn table(disk: &Disk, lba: u64) -> Option<([u8; 16], Vec<Entry>)> {
    let readable = |lba: u64| lba < disk.sectors && !disk.broken.contains(&lba);
    if !readable(lba) {
        return None;
    }
    let h = disk.sector(lba);
    let size = u32_at(&h, 12) as usize;
    if &h[..8] != b"EFI PART" || u32_at(&h, 8) != 0x1_0000 || !(92..=512).contains(&size) {
        return None;
    }
    let mut zeroed = h[..size].to_vec();
    zeroed[16..20].fill(0);
    let sound = crc32(&zeroed) == u32_at(&h, 16)
        && u32_at(&h, 20) == 0
        && u64_at(&h, 24) == lba
        && u32_at(&h, 84) == 128
        && (1..=128).contains(&u32_at(&h, 80));
    if !sound {
        return None;
    }
    // Wide enough that no sum of two addresses overflows.
    let wide = |at: usize| u128::from(u64_at(&h, at));
    let (other, low, high, entries) = (wide(32), wide(40), wide(48), wide(72));
    let (own, sectors) = (u128::from(lba), u128::from(disk.sectors));
    let count = u32_at(&h, 80) as usize;
    let end = entries + (count as u128).div_ceil(4);
    // In order on the disk: the first header, its entries, the partitions,
    // the backup's entries, and the backup header.
    let placed = if lba == 1 {
        1 < entries && end <= low && high < other && other < sectors
    } else {
        other == 1 && high < entries && end <= own
    };
    if !placed || low < 2 || low > high || high >= sectors {
        return None;
    }
    let mut octets = Vec::new();
    for lba in entries as u64..end as u64 {
        if !readable(lba) {
            return None;
        }
        octets.extend(disk.sector(lba));
    }
    octets.truncate(count * 128);
    if crc32(&octets) != u32_at(&h, 88) {
        return None;
    }
    let guid = |from: &[u8]| -> [u8; 16] { from[..16].try_into().expect("16 octets") };
    let mut found: Vec<Entry> = octets
        .chunks(128)
        .filter(|e| e[..16] != [0; 16])
        .map(|e| {
            let (first, last) = (u64_at(e, 32), u64_at(e, 40));
            (guid(e), guid(&e[16..]), first, last, u64_at(e, 48))
        })
        .collect();
    found.sort_by_key(|e| e.2);
    let inside = found
        .iter()
        .all(|e| low <= e.2.into() && e.2 <= e.3 && u128::from(e.3) <= high);
    let apart = found.windows(2).all(|w| w[0].3 < w[1].2);
    (inside && apart).then(|| (guid(&h[56..]), found))
}

/// What the reader should say.
#[derive(PartialEq, Eq, Debug)]
enum Answer {
    /// The entry, the disk's GUID, and whether it is the backup's.
    Found(Entry, [u8; 16], bool),
    /// A right table has none, or has more.
    NotFound,
    Ambiguous,
    /// There is no right table.
    Wrong,
    /// Sector 0 isn't a GPT disk's, and no table may have the partition.
    NoTable,
    /// The same, and one has it or may, since it is damaged or can't be read.
    Unprotected,
}

/// Whether sector 0 can be read and is a GPT disk's.
fn is_protective(disk: &Disk) -> bool {
    let mbr = disk.sector(0);
    mbr[450] == 0xee
        && mbr[454..458] == [1, 0, 0, 0]
        && mbr[462..510] == [0; 48]
        && mbr[510..] == [0x55, 0xaa]
}

/// What a disk is whose sector 0 isn't a GPT disk's.
fn behind(disk: &Disk) -> Answer {
    let last = disk.sectors - 1;
    let headers = [Some(1), (last > 1).then_some(last)];
    let headers = || headers.iter().flatten().filter(|l| **l <= last);
    // The first right table says it.
    if let Some((_, entries)) = headers().find_map(|lba| table(disk, *lba)) {
        let kind = Guid::ASPIS_STORE.octets();
        return match entries.iter().any(|e| e.0 == kind) {
            true => Answer::Unprotected,
            false => Answer::NoTable,
        };
    }
    let signed = |lba: &u64| !disk.broken.contains(lba) && disk.sector(*lba)[..8] == *b"EFI PART";
    let unread = last >= 1 && disk.broken.contains(&1);
    match unread || headers().any(signed) {
        true => Answer::Unprotected,
        false => Answer::NoTable,
    }
}

/// The second reader's answer.
fn expect(disk: &Disk) -> Answer {
    if disk.sectors == 0 || disk.broken.contains(&0) {
        return Answer::Wrong;
    }
    if !is_protective(disk) {
        return behind(disk);
    }
    let last = disk.sectors - 1;
    let backup = || (last > 1).then(|| table(disk, last)).flatten();
    let (right, fell_back) = match table(disk, 1) {
        Some(right) => (Some(right), false),
        None => (backup(), true),
    };
    let Some((id, entries)) = right else {
        return Answer::Wrong;
    };
    let kind = Guid::ASPIS_STORE.octets();
    let mut of_kind = entries.into_iter().filter(|e| e.0 == kind);
    match (of_kind.next(), of_kind.next()) {
        (None, _) => Answer::NotFound,
        (Some(entry), None) => Answer::Found(entry, id, fell_back),
        (Some(_), Some(_)) => Answer::Ambiguous,
    }
}

/// The disk that an input is.
fn disk_of(data: &[u8]) -> Disk {
    let Some((first, rest)) = data.split_first() else {
        return Disk::raw(&[]);
    };
    if first & 0x80 != 0 {
        return Disk::raw(rest);
    }
    let Some((size, records)) = rest.split_first() else {
        return Disk::sound(SIZES[0]);
    };
    let mut disk = Disk::sound(SIZES[usize::from(*size) % SIZES.len()]);
    for record in records.as_chunks().0 {
        disk.change(record);
    }
    for (bit, backup) in [(1, false), (2, true)] {
        if first & bit != 0 {
            disk.reseal(backup);
        }
    }
    disk
}

/// A reader: [`find`], or a broken one (`tests/oracles.rs`).
pub type Reader = fn(&mut Disk, &mut Scratch, Guid) -> Result<Found, Error>;

/// Runs `gpt-read`'s checks on a reader and returns its kinds.
pub fn check(data: &[u8], find: Reader) -> Vec<&'static str> {
    let mut disk = disk_of(data);
    let mut scratch = Scratch::new();
    let found = find(&mut disk, &mut scratch, Guid::ASPIS_STORE);
    assert!(disk.reads <= MAX_READS, "{} reads", disk.reads);
    assert_eq!(found, find(&mut disk, &mut scratch, Guid::ASPIS_STORE));

    let said = match &found {
        Ok(Found {
            partition: p,
            disk,
            usable: (first, last),
            fell_back,
        }) => {
            assert_eq!(p.sectors(), p.last - p.first + 1);
            // The table is outside of it, and the partition isn't.
            assert!(1 < *first && *first <= p.first && p.last <= *last);
            let kind = Guid::ASPIS_STORE.octets();
            let entry = (kind, p.unique.octets(), p.first, p.last, p.attributes);
            Answer::Found(entry, disk.octets(), fell_back.is_some())
        }
        Err(Error::NotFound) => Answer::NotFound,
        Err(Error::Ambiguous) => Answer::Ambiguous,
        Err(Error::ProtectiveMbr) => Answer::NoTable,
        Err(Error::Unprotected) => Answer::Unprotected,
        // Behind another system's sector 0. If that itself can't be read,
        // nothing is known.
        Err(Error::Read) if !disk.broken.contains(&0) && !is_protective(&disk) => {
            Answer::Unprotected
        }
        Err(_) => Answer::Wrong,
    };
    assert_eq!(said, expect(&disk));

    match found {
        Ok(Found {
            fell_back: Some(why),
            ..
        }) => vec!["fell-back", gpt_kind(&why)],
        Ok(_) => vec!["found"],
        Err(e) => vec![gpt_kind(&e)],
    }
}

/// `gpt-read`: the partition table's reader on any disk (module docs).
pub fn gpt_read(data: &[u8]) {
    let _ = check(data, find);
}

/// The kinds an input reaches in `gpt-read`.
pub fn gpt_read_kinds(data: &[u8]) -> Vec<&'static str> {
    check(data, find)
}

/// `gpt-read`'s generated seeds: a disk's octets, whole; sound tables of
/// every size; and one change for each error, with the checksums made
/// right, so the change is what is refused.
pub fn gpt_read_seeds() -> Vec<(String, Vec<u8>)> {
    let sound = Disk::sound(SIZES[0]);
    let whole = |sectors: u64| -> Vec<u8> {
        let sectors = (0..sectors).flat_map(|lba| sound.sector(lba));
        [0x80].into_iter().chain(sectors).collect()
    };
    let mut out: Vec<(String, Vec<u8>)> = vec![
        ("whole-disk".into(), whole(SIZES[0])),
        ("no-backup".into(), whole(FRONT_SECTORS as u64 + 1)),
        ("empty-disk".into(), vec![0x80]),
        ("one-sector".into(), whole(1)),
        ("two-sectors".into(), whole(2)),
    ];
    assert_eq!(out[0].1.len(), GPT_MAX);
    for size in 0..SIZES.len() as u8 {
        out.push((format!("sound-{size}"), vec![0, size]));
    }
    let record = |what: u8, at: usize, value: u64| -> Vec<u8> {
        let at = u16::try_from(at).expect("a place").to_be_bytes();
        let value = value.to_le_bytes();
        [&[what][..], &at, &value].concat()
    };
    let (one, four, eight) = (0, 1, 2);
    let (copy, zero, broken) = (3, 4, 5);
    let (mbr, head, entry) = (446, SECTOR_SIZE, 2 * SECTOR_SIZE);
    let back = TABLES - SECTOR_SIZE;
    // A name, octet 0 and the records.
    type Case<'a> = (&'a str, u8, &'a [(u8, usize, u64)]);
    let cases: &[Case<'_>] = &[
        ("read-mbr", 0, &[(broken, 0, 0)]),
        ("read-header", 0, &[(broken, 1, 0)]),
        ("read-entries", 0, &[(broken, 2, 0)]),
        ("read-both", 0, &[(broken, 1, 0), (broken, 0, 1)]),
        ("mbr-type", 0, &[(one, mbr + 4, 0x83)]),
        ("mbr-first", 0, &[(four, mbr + 8, 2)]),
        ("mbr-hybrid", 0, &[(one, mbr + 16 + 4, 0x83)]),
        ("mbr-signature", 0, &[(one, 510, 0)]),
        (
            "mbr-no-table",
            0,
            &[(one, 510, 0), (one, head, 0), (one, back, 0)],
        ),
        ("mbr-no-store", 1, &[(one, 510, 0), (zero, entry + 128, 0)]),
        (
            "mbr-read-header",
            0,
            &[(one, 510, 0), (broken, 1, 0), (one, back, 0)],
        ),
        (
            "mbr-read-backup",
            0,
            &[(one, 510, 0), (one, head, 0), (broken, 1, 1)],
        ),
        ("signature", 1, &[(one, head, 0)]),
        ("signature-both", 1, &[(one, head, 0), (one, back, 0)]),
        ("revision", 1, &[(four, head + 8, 0x2_0000)]),
        ("header-short", 1, &[(four, head + 12, 91)]),
        ("header-long", 1, &[(four, head + 12, 513)]),
        ("header-whole-sector", 1, &[(four, head + 12, 512)]),
        ("header-checksum", 0, &[(one, head + 16, 0)]),
        ("reserved", 1, &[(four, head + 20, 1)]),
        ("own-address", 1, &[(eight, head + 24, 2)]),
        ("other-address", 1, &[(eight, head + 32, u64::MAX)]),
        ("other-address-low", 1, &[(eight, head + 32, 40)]),
        ("usable-none", 1, &[(eight, head + 40, 1 << 40)]),
        ("usable-high", 1, &[(eight, head + 48, 99)]),
        ("usable-low", 1, &[(eight, head + 40, 1)]),
        ("entry-size", 1, &[(four, head + 84, 256)]),
        ("entry-count-none", 1, &[(four, head + 80, 0)]),
        ("entry-count-more", 1, &[(four, head + 80, 129)]),
        ("entry-count-two", 1, &[(four, head + 80, 2)]),
        ("entries-low", 1, &[(eight, head + 72, 1)]),
        ("entries-high", 1, &[(eight, head + 72, 3)]),
        ("entries-end", 1, &[(eight, head + 72, u64::MAX)]),
        ("entries-checksum", 0, &[(one, entry + 60, 0xff)]),
        ("range-low", 1, &[(eight, entry + 32, 33)]),
        ("range-high", 1, &[(eight, entry + 128 + 40, 67)]),
        ("range-empty", 1, &[(eight, entry + 40, 33)]),
        ("overlap", 1, &[(eight, entry + 40, 44)]),
        ("overlap-same", 1, &[(copy, entry + 256, entry as u64)]),
        ("not-found", 1, &[(zero, entry + 128, 0)]),
        ("not-found-changed", 1, &[(one, entry + 128, 1)]),
        (
            "ambiguous",
            1,
            &[
                (copy, entry, entry as u64 + 128),
                (eight, entry + 32, 34),
                (eight, entry + 40, 35),
            ],
        ),
        // The backup, in the first table's place.
        (
            "backup-own-address",
            3,
            &[(one, head, 0), (eight, back + 24, 1)],
        ),
        (
            "backup-other-address",
            3,
            &[(one, head, 0), (eight, back + 32, 2)],
        ),
        (
            "backup-entries",
            3,
            &[(one, head, 0), (eight, back + 72, 65)],
        ),
        (
            "backup-ambiguous",
            3,
            &[
                (one, head, 0),
                (copy, FRONT_SECTORS * SECTOR_SIZE, entry as u64 + 128),
                (eight, FRONT_SECTORS * SECTOR_SIZE + 32, 34),
                (eight, FRONT_SECTORS * SECTOR_SIZE + 40, 34),
            ],
        ),
    ];
    for (name, flags, records) in cases {
        let records = records.iter().flat_map(|r| record(r.0, r.1, r.2));
        let input = [*flags, 1].into_iter().chain(records).collect();
        out.push(((*name).into(), input));
    }
    out
}
