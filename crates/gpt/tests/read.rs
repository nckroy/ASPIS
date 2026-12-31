// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The reader, over tables that the writer made and that were then changed.

use aspis_gpt::{
    BACK_SECTORS, Error, FRONT_SECTORS, Found, Guid, NewPartition, ReadError, SECTOR_SIZE, Scratch,
    Sector, SectorReader, crc32, find, write,
};
use std::collections::BTreeSet;

const SECTORS: u64 = 256;
const DISK: Guid = Guid::new(1);
const STORE: Guid = Guid::ASPIS_STORE;
/// The addresses of the two headers.
const FIRST: u64 = 1;
const LAST: u64 = SECTORS - 1;

struct Disk {
    octets: Vec<u8>,
    broken: BTreeSet<u64>,
    reads: Vec<u64>,
}

impl SectorReader for Disk {
    fn sectors(&self) -> u64 {
        (self.octets.len() / SECTOR_SIZE) as u64
    }

    fn read(&mut self, lba: u64, into: &mut Sector) -> Result<(), ReadError> {
        self.reads.push(lba);
        if self.broken.contains(&lba) {
            return Err(ReadError);
        }
        let at = lba as usize * SECTOR_SIZE;
        into.copy_from_slice(&self.octets[at..at + SECTOR_SIZE]);
        Ok(())
    }
}

fn partition(kind: Guid, unique: u128, first: u64, last: u64) -> NewPartition<'static> {
    NewPartition {
        kind,
        unique: Guid::new(unique),
        first,
        last,
        attributes: 4,
        name: "p",
    }
}

impl Disk {
    fn new(partitions: &[NewPartition<'_>]) -> Self {
        let mut front = [0; FRONT_SECTORS * SECTOR_SIZE];
        let mut back = [0; BACK_SECTORS * SECTOR_SIZE];
        write(SECTORS, DISK, partitions, &mut front, &mut back).unwrap();
        let mut octets = vec![0; SECTORS as usize * SECTOR_SIZE];
        octets[..front.len()].copy_from_slice(&front);
        let at = octets.len() - back.len();
        octets[at..].copy_from_slice(&back);
        Disk {
            octets,
            broken: BTreeSet::new(),
            reads: Vec::new(),
        }
    }

    /// An EFI system partition and a store.
    fn usual() -> Self {
        Self::new(&[
            partition(Guid::EFI_SYSTEM, 2, 40, 99),
            partition(STORE, 3, 100, 200),
        ])
    }

    fn find(&mut self) -> Result<Found, Error> {
        find(self, &mut Scratch::new(), STORE)
    }

    /// Changes octets of the header at `lba`, and makes its checksum right.
    fn header(mut self, lba: u64, at: usize, what: &[u8]) -> Self {
        let header = lba as usize * SECTOR_SIZE;
        self.octets[header + at..][..what.len()].copy_from_slice(what);
        self.seal(lba);
        self
    }

    /// Changes octets of the entries of the header at `lba`, and makes both
    /// checksums right.
    fn entries(mut self, lba: u64, at: usize, what: &[u8]) -> Self {
        let header = lba as usize * SECTOR_SIZE;
        let from = u64::from_le_bytes(self.octets[header + 72..][..8].try_into().unwrap());
        let count = u32::from_le_bytes(self.octets[header + 80..][..4].try_into().unwrap());
        let from = from as usize * SECTOR_SIZE;
        self.octets[from + at..][..what.len()].copy_from_slice(what);
        let crc = crc32(&self.octets[from..][..count as usize * 128]);
        self.header(lba, 88, &crc.to_le_bytes())
    }

    fn seal(&mut self, lba: u64) {
        let header = &mut self.octets[lba as usize * SECTOR_SIZE..][..SECTOR_SIZE];
        let len = u32::from_le_bytes(header[12..16].try_into().unwrap()) as usize;
        header[16..20].fill(0);
        let crc = crc32(&header[..len.min(SECTOR_SIZE)]);
        header[16..20].copy_from_slice(&crc.to_le_bytes());
    }

    /// The same disk without its backup, so nothing hides what is wrong
    /// with the first table.
    fn alone(mut self) -> Self {
        let at = self.octets.len() - SECTOR_SIZE;
        self.octets[at..].fill(0);
        self
    }
}

#[test]
fn a_written_table_reads_back() {
    let mut disk = Disk::usual();
    let found = disk.find().unwrap();
    assert_eq!((found.disk, found.fell_back), (DISK, None));
    assert_eq!(found.usable, (34, SECTORS - 34));
    let p = found.partition;
    assert_eq!((p.unique, p.first, p.last), (Guid::new(3), 100, 200));
    assert_eq!((p.sectors(), p.attributes), (101, 4));
    // Sector 0, the header and the entries, and nothing else.
    assert_eq!(disk.reads, (0..34).collect::<Vec<_>>());
    let esp = find(&mut disk, &mut Scratch::new(), Guid::EFI_SYSTEM).unwrap();
    assert_eq!(esp.partition.first, 40);
    // A full table, whose last entry is the store.
    let mut many: Vec<_> = (0..127)
        .map(|i| partition(Guid::EFI_SYSTEM, 10 + i, 40 + i as u64, 40 + i as u64))
        .collect();
    many.push(partition(STORE, 3, 167, 222));
    assert_eq!(Disk::new(&many).find().unwrap().partition.first, 167);
    // An image on a larger disk: only the first table can be found.
    let mut larger = Disk::usual();
    larger.octets.resize(SECTOR_SIZE * 1000, 0);
    assert_eq!(larger.find(), Ok(found));
    larger.octets[SECTOR_SIZE] ^= 1;
    assert_eq!(larger.find(), Err(Error::Signature));
}

/// Every way the first table can be wrong: the error without a backup, and
/// the backup's answer with one.
#[test]
fn a_wrong_table_is_refused_and_its_backup_taken() {
    let n = u64::to_le_bytes;
    let w = u32::to_le_bytes;
    let mut seen = BTreeSet::new();
    type Change<'a> = Box<dyn Fn(Disk) -> Disk + 'a>;
    let h =
        |at: usize, what: Vec<u8>| -> Change<'_> { Box::new(move |d| d.header(FIRST, at, &what)) };
    let e =
        |at: usize, what: Vec<u8>| -> Change<'_> { Box::new(move |d| d.entries(FIRST, at, &what)) };
    let raw = |at: usize| -> Change<'_> {
        Box::new(move |mut d| {
            d.octets[at] ^= 0x10;
            d
        })
    };
    let cases: Vec<(Error, Change<'_>)> = vec![
        (Error::Signature, h(3, vec![b'_'])),
        (Error::Signature, raw(SECTOR_SIZE)),
        (Error::Revision, h(8, w(0x0002_0000).into())),
        (Error::HeaderSize, h(12, w(91).into())),
        (Error::HeaderSize, h(12, w(513).into())),
        (Error::HeaderSize, h(12, w(u32::MAX).into())),
        (Error::HeaderChecksum, raw(SECTOR_SIZE + 16)),
        (Error::HeaderChecksum, raw(SECTOR_SIZE + 60)),
        (Error::Reserved, h(20, w(1).into())),
        (Error::OwnAddress, h(24, n(2).into())),
        (Error::OtherAddress, h(32, n(SECTORS).into())),
        (Error::OtherAddress, h(32, n(222).into())),
        (Error::Usable, h(40, n(223).into())),
        (Error::Usable, h(40, n(1).into())),
        (Error::Usable, h(40, n(0).into())),
        (Error::EntrySize, h(84, w(256).into())),
        (Error::EntryCount, h(80, w(0).into())),
        (Error::EntryCount, h(80, w(129).into())),
        (Error::EntryCount, h(80, w(u32::MAX).into())),
        (Error::EntriesAddress, h(72, n(1).into())),
        (Error::EntriesAddress, h(72, n(3).into())),
        (Error::EntriesAddress, h(72, n(u64::MAX).into())),
        (Error::EntriesChecksum, raw(2 * SECTOR_SIZE + 5)),
        // In the last entry, which is unused.
        (Error::EntriesChecksum, raw(34 * SECTOR_SIZE - 1)),
        (Error::Range, e(128 + 32, n(33).into())),
        (Error::Range, e(128 + 32, n(201).into())),
        (Error::Range, e(128 + 40, n(223).into())),
        (Error::Range, e(40, n(u64::MAX).into())),
        (Error::Overlap, e(128 + 32, n(99).into())),
        (Error::Overlap, e(40, n(210).into())),
        (
            Error::Read,
            Box::new(|mut d| {
                d.broken.insert(1);
                d
            }),
        ),
        (
            Error::Read,
            Box::new(|mut d| {
                d.broken.insert(33);
                d
            }),
        ),
    ];
    for (i, (want, change)) in cases.iter().enumerate() {
        assert_eq!(change(Disk::usual()).alone().find(), Err(*want), "case {i}");
        let mut disk = change(Disk::usual());
        let found = disk.find().unwrap();
        assert_eq!(found.fell_back, Some(*want), "case {i}");
        assert_eq!(found.partition.first, 100, "case {i}");
        assert!(disk.reads.len() <= 67);
        // When both are wrong, the error is the first one's.
        let mut disk = change(Disk::usual()).header(LAST, 20, &[1]);
        assert_eq!(disk.find(), Err(*want), "case {i}");
        seen.insert(want.name());
    }

    // What the backup can't help with.
    let mut hybrid = Disk::usual();
    hybrid.octets[446 + 16 + 4] = 0x0c;
    let mut fat = Disk::usual();
    fat.octets[446 + 4] = 0x0c;
    let mut unsigned = Disk::usual();
    unsigned.octets[511] = 0;
    let mut moved = Disk::usual();
    moved.octets[446 + 8] = 2;
    for mut disk in [hybrid, fat, unsigned, moved] {
        assert_eq!(disk.find(), Err(Error::Unprotected));
        assert!(disk.reads.len() <= 67);
    }
    let mut broken = Disk::usual();
    broken.broken.insert(0);
    assert_eq!(broken.find(), Err(Error::Read));
    for sectors in 0..=2 {
        let mut short = Disk::usual();
        short.octets.truncate(sectors * SECTOR_SIZE);
        let want = [Error::TooSmall, Error::TooSmall, Error::OtherAddress];
        assert_eq!(short.find(), Err(want[sectors]));
    }
    let twice = [partition(STORE, 2, 40, 50), partition(STORE, 3, 51, 60)];
    assert_eq!(Disk::new(&twice).find(), Err(Error::Ambiguous));
    let none = [partition(Guid::EFI_SYSTEM, 2, 40, 50)];
    // A right table is an answer: the backup, which has one, isn't asked.
    let mut disk = Disk::usual();
    let other = Disk::new(&none);
    disk.octets[..34 * SECTOR_SIZE].copy_from_slice(&other.octets[..34 * SECTOR_SIZE]);
    assert_eq!(disk.find(), Err(Error::NotFound));

    seen.extend([Error::ProtectiveMbr, Error::Unprotected].map(Error::name));
    seen.insert(Error::TooSmall.name());
    seen.extend([Error::NotFound, Error::Ambiguous].map(Error::name));
    let all: BTreeSet<_> = Error::ALL.iter().map(|e| e.name()).collect();
    assert_eq!(seen, all, "every error has a case");
}

/// Sector 0 is lost, or another system's. The error says whether a table is
/// there that has a store, or may have one: that disk isn't one without a
/// place for it.
#[test]
fn a_disk_without_its_protective_mbr() {
    let lost = |mut disk: Disk| {
        disk.octets[..SECTOR_SIZE].fill(0);
        disk
    };
    let without = |mut disk: Disk, headers: &[u64]| {
        for lba in headers {
            disk.octets[*lba as usize * SECTOR_SIZE..][..SECTOR_SIZE].fill(0);
        }
        lost(disk)
    };
    let broken = |mut disk: Disk, sectors: &[u64]| {
        disk.broken.extend(sectors);
        disk
    };
    let boot = || Disk::new(&[partition(Guid::EFI_SYSTEM, 2, 40, 50)]);
    let twice = [partition(STORE, 2, 40, 50), partition(STORE, 3, 51, 60)];
    let damaged = |disk: Disk| disk.header(FIRST, 20, &[1]).header(LAST, 20, &[1]);
    let short = |sectors: usize| {
        let mut disk = without(Disk::usual(), &[]);
        disk.octets.truncate(sectors * SECTOR_SIZE);
        disk
    };
    let (none, there) = (Error::ProtectiveMbr, Error::Unprotected);
    for (what, mut disk, want) in [
        ("a store", lost(Disk::usual()), there),
        ("two stores", lost(Disk::new(&twice)), there),
        ("the backup alone", without(Disk::usual(), &[FIRST]), there),
        ("no backup", without(Disk::usual(), &[LAST]), there),
        ("both damaged", lost(damaged(Disk::usual())), there),
        // Nobody can say what a damaged one had.
        ("another's, damaged", lost(damaged(boot())), there),
        (
            "the last one damaged",
            without(Disk::usual().header(LAST, 20, &[1]), &[FIRST]),
            there,
        ),
        // What a disk still has that was a GPT disk once.
        ("no store", lost(boot()), none),
        ("no store, the backup", without(boot(), &[FIRST]), none),
        ("no table", without(Disk::usual(), &[FIRST, LAST]), none),
        ("one sector", short(1), none),
        // The first header is the only one, and says that it isn't.
        ("two sectors", short(2), there),
        (
            "no table, and a last sector that can't be read",
            broken(without(boot(), &[FIRST]), &[LAST]),
            none,
        ),
        (
            "no first table, and a last one whose entries can't be read",
            broken(without(Disk::usual(), &[FIRST]), &[LAST - 1]),
            there,
        ),
        (
            "a first header that can't be read",
            broken(without(Disk::usual(), &[LAST]), &[FIRST]),
            Error::Read,
        ),
        (
            "the same with a backup",
            broken(lost(Disk::usual()), &[FIRST]),
            there,
        ),
    ] {
        assert_eq!(disk.find(), Err(want), "{what}");
        assert!(disk.reads.len() <= 67, "{what}");
    }
}

/// The backup is held to the same rules, at its own place.
#[test]
fn a_wrong_backup_is_no_help() {
    let n = u64::to_le_bytes;
    for (at, what) in [
        (24, n(1)),
        (32, n(2)),
        (40, n(0)),
        (48, n(SECTORS)),
        (72, n(222)),
        (72, n(LAST - 31)),
    ] {
        let mut disk = Disk::usual().header(LAST, at, &what);
        disk.octets[SECTOR_SIZE] = 0;
        assert_eq!(disk.find(), Err(Error::Signature), "{at}");
    }
    let mut disk = Disk::usual().entries(LAST, 128 + 32, &n(99));
    disk.octets[SECTOR_SIZE] = 0;
    assert_eq!(disk.find(), Err(Error::Signature));
}

/// A table with fewer entries, whose last sector isn't full.
#[test]
fn a_short_table_reads() {
    for lba in [FIRST, LAST] {
        let mut disk = Disk::usual()
            .header(lba, 80, &5u32.to_le_bytes())
            .entries(lba, 0, &[]);
        // Past the fifth entry nothing is the table's.
        let entries = if lba == FIRST { 2 } else { SECTORS - 33 };
        disk.octets[entries as usize * SECTOR_SIZE + 5 * 128] = 9;
        if lba == LAST {
            disk.octets[SECTOR_SIZE] = 0;
        }
        assert_eq!(disk.find().unwrap().partition.last, 200);
    }
}

/// One flipped bit anywhere in the first table is found, or changes
/// nothing: it is never another answer.
#[test]
fn any_flipped_bit_is_found() {
    let right = Disk::usual().find().unwrap();
    let mut disk = Disk::usual();
    // Every octet up to the eighth entry, and some of the unused ones.
    let unused = (4 * SECTOR_SIZE..34 * SECTOR_SIZE).step_by(13);
    for at in (0..4 * SECTOR_SIZE).chain(unused) {
        disk.octets[at] ^= 1 << (at % 8);
        match disk.find() {
            Ok(found) => assert_eq!(found.partition, right.partition, "{at}"),
            Err(e) => assert_eq!(e, Error::Unprotected, "{at}"),
        }
        disk.octets[at] ^= 1 << (at % 8);
        disk.reads.clear();
    }
}
