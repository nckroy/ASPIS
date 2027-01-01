// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The font disk: a small disk of its own, on which font files come to a node.
//! `cargo xtask fonts` writes it on the development machine, and the font service
//! reads it.
//!
//! **It has the format of the initial image** (`aspis-initfs`), with each font
//! file as an entry of kind data. The entry of kind manifest is [`MARK`], so that
//! no other image is taken for a font disk.
//!
//! **It may be written while a node reads it.** Whoever writes takes the header
//! away first and puts it back last. Whoever reads holds each file to the digest
//! that the table had, so what was written over meanwhile is found out. Nothing
//! on the disk is trusted for more than that.

use alloc::{vec, vec::Vec};
use core::fmt;

use initfs::{Kind, Listed, NAME_MAX, Table};

use crate::limits;

/// The disk's serial number, by which a node knows it.
pub const SERIAL: &str = "aspis-fonts";
/// What the manifest entry holds.
pub const MARK: &[u8] = b"ASPIS font disk 1\n";
/// The disk's octets, unless somebody says another size.
pub const SIZE: u64 = 64 << 20;
/// Where each file begins: at a multiple of this.
pub const ALIGNMENT: u32 = 4096;
/// The header and the table, which the first page has whole.
pub const HEAD: usize = 4096;
/// Most files on a disk, beside the mark.
pub const FILES: usize = (HEAD - initfs::HEADER_LEN as usize) / initfs::ENTRY_LEN as usize - 1;
pub const SECTOR: usize = 512;

/// The name of a file on the disk: 1 to 40 characters from `[a-z0-9._-]`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FileName {
    octets: [u8; NAME_MAX],
    len: u8,
}

impl FileName {
    pub fn new(name: &str) -> Option<Self> {
        let mut octets = [0; NAME_MAX];
        let is = initfs::is_valid_name(name);
        octets
            .get_mut(..name.len())?
            .copy_from_slice(name.as_bytes());
        is.then_some(Self {
            octets,
            len: name.len() as u8,
        })
    }

    pub fn as_str(&self) -> &str {
        let octets = self.octets.get(..self.len.into()).unwrap_or(&[]);
        core::str::from_utf8(octets).unwrap_or("")
    }
}

impl fmt::Debug for FileName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_str().fmt(f)
    }
}

/// Why nothing was read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unread {
    /// The node has no such disk.
    NoDisk,
    /// The disk didn't give it, or it isn't a font disk, or somebody writes it.
    Unreadable,
    /// The octets aren't those that the table was made for.
    Changed,
    /// The file is longer than a font may be.
    TooLong,
    /// There is no memory for it.
    NoMemory,
}

/// The disk.
pub trait Disk {
    /// Its length in octets. It is read anew from here on.
    fn begin(&mut self) -> Result<u64, Unread>;
    /// Reads whole sectors from this one on.
    fn read(&mut self, sector: u64, into: &mut [u8]) -> Result<(), Unread>;
}

/// A file that the table names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Offer {
    pub name: FileName,
    pub octets: u64,
    pub digest: [u8; 64],
    offset: u64,
}

impl Offer {
    fn of(listed: &Listed<'_>) -> Option<Self> {
        Some(Self {
            name: FileName::new(listed.name)?,
            octets: listed.length,
            digest: *listed.digest,
            offset: listed.offset,
        })
    }
}

/// What the disk offers, in the order of the names.
pub fn offers(disk: &mut impl Disk) -> Result<Vec<Offer>, Unread> {
    let room = disk.begin()?;
    let mut head = vec![0; HEAD];
    disk.read(0, &mut head)?;
    let table = Table::parse(&head, room).map_err(|_| Unread::Unreadable)?;
    if !table.manifest().is_some_and(|mark| mark.is(MARK)) {
        return Err(Unread::Unreadable);
    }
    let files = table.entries().filter(|entry| entry.kind == Kind::Data);
    Ok(files.filter_map(|entry| Offer::of(&entry)).collect())
}

/// Most octets that are asked for at once.
const PART: usize = 64 << 10;

/// A file's octets, which are those that the table was made for.
pub fn read(disk: &mut impl Disk, offer: &Offer) -> Result<Vec<u8>, Unread> {
    let octets = usize::try_from(offer.octets).unwrap_or(usize::MAX);
    if octets > limits::FILE {
        return Err(Unread::TooLong);
    }
    let whole = octets.next_multiple_of(SECTOR);
    let mut file = Vec::new();
    file.try_reserve_exact(whole)
        .map_err(|_| Unread::NoMemory)?;
    file.resize(whole, 0);
    // Files begin at a multiple of `initfs::MIN_ALIGNMENT`.
    let mut sector = offer.offset / SECTOR as u64;
    for part in file.chunks_mut(PART) {
        disk.read(sector, part)?;
        sector += (part.len() / SECTOR) as u64;
    }
    file.truncate(octets);
    match initfs::sha512(&file) == offer.digest {
        true => Ok(file),
        false => Err(Unread::Changed),
    }
}
