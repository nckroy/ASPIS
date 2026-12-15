// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The kernel's panic symbol table (ADR 0061, rule 2; kernel specification
//! K68, "The panic symbol table").
//!
//! The build makes the table from `kernel.elf`'s symbols, and the boot
//! stub carries it to the kernel, which names the frames of a panic's
//! backtrace with it. Every address in the table is an offset from the
//! kernel's start, the lowest address the ELF (Executable and Linkable
//! Format) file loads at, so the table doesn't depend on where the kernel
//! runs. The table also carries the build ID: the SHA3-256 digest of
//! `kernel.elf` (ADR 0003, rule 3), which a panic prints so that
//! `cargo xtask symbolize` finds the matching ELF file.
//!
//! **The format.** All fields are little-endian, at offsets from the
//! table's start. The header, 72 octets:
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 8 | magic, `ASPISSYM` ([`MAGIC`]) |
//! | 8 | 2 | version, 1 ([`VERSION`]) |
//! | 10 | 2 | header size, 72 ([`HEADER_SIZE`]) |
//! | 12 | 2 | entry size, 12 ([`ENTRY_SIZE`]) |
//! | 14 | 2 | flags, 0 |
//! | 16 | 4 | entry count |
//! | 20 | 4 | the entries' offset: right after the header |
//! | 24 | 4 | the names' offset: right after the entries |
//! | 28 | 4 | the names' size: the names run to the table's end |
//! | 32 | 4 | the end of the kernel's text, as an offset; lookups at or past it find nothing |
//! | 36 | 2 | the build ID's kind: 1, SHA3-256 of the kernel's ELF file ([`BUILD_ID_SHA3_256`]) |
//! | 38 | 2 | the build ID's length, 32 ([`BUILD_ID_LEN`]) |
//! | 40 | 32 | the build ID |
//!
//! Each entry, 12 octets, sorted by offset, with no offset twice:
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 4 | the symbol's offset from the kernel's start |
//! | 4 | 4 | its size; 0 for an assembly label, which runs to the next entry |
//! | 8 | 4 | its name's offset in the names |
//!
//! A name is a length octet, then 1 to 255 octets of printable ASCII
//! (0x20 to 0x7E). The writer cuts a longer name to 255 octets, ending in
//! `...`, and refuses one with any other octet.
//!
//! **What the table holds** is the writer's choice ([`write`], with the
//! `std` feature): every function and assembly label in the kernel's
//! text, local and global, demangled, one per address.
//!
//! **Reading.** [`Table::parse`] checks the whole table once, in time
//! linear in its size, so the kernel can check it at boot and then look up
//! a panic's frames with [`Table::lookup`], which never fails on a checked
//! table. Neither ever panics: the reader runs in the kernel's panic path
//! (ADR 0042, rule 7), and on a table the boot stub carries, which the
//! kernel checks rather than trusts.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable
)]

#[cfg(feature = "std")]
extern crate std;

#[cfg(feature = "std")]
pub mod write;
#[cfg(feature = "std")]
pub use write::{Candidate, Symbol, WriteError, fit_name, select, write};

/// The table's magic, at offset 0.
pub const MAGIC: [u8; 8] = *b"ASPISSYM";
/// The table version this crate reads and writes.
pub const VERSION: u16 = 1;
/// The header's size.
pub const HEADER_SIZE: usize = 72;
/// An entry's size.
pub const ENTRY_SIZE: usize = 12;
/// The build ID's kind: SHA3-256 of the kernel's ELF file, the only kind.
pub const BUILD_ID_SHA3_256: u16 = 1;
/// The build ID's length, in octets.
pub const BUILD_ID_LEN: usize = 32;
/// The longest name, in octets.
pub const MAX_NAME: usize = 255;
/// The largest table, in octets: the bound the boot-information record
/// gives the table's size (ADR 0041, rule 3). A test build's table is
/// about 192 KiB at C70, a production build's about 75 KiB.
pub const MAX_SIZE: usize = 1 << 20;

const OFF_VERSION: usize = 8;
const OFF_HEADER_SIZE: usize = 10;
const OFF_ENTRY_SIZE: usize = 12;
const OFF_FLAGS: usize = 14;
const OFF_COUNT: usize = 16;
const OFF_ENTRIES: usize = 20;
const OFF_NAMES: usize = 24;
const OFF_NAMES_SIZE: usize = 28;
const OFF_TEXT_END: usize = 32;
const OFF_ID_KIND: usize = 36;
const OFF_ID_LEN: usize = 38;
const OFF_ID: usize = 40;

/// Why [`Table::parse`] or [`header`] refused a table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Shorter than the header.
    Short,
    /// Larger than [`MAX_SIZE`].
    TooLarge,
    /// The magic isn't `ASPISSYM`.
    Magic,
    /// A version other than [`VERSION`].
    Version,
    /// A header or entry size other than this version's, or flags set.
    Header,
    /// A build ID of another kind or length.
    BuildId,
    /// The entries don't follow the header, or the names don't follow the
    /// entries and run to the table's end.
    Layout,
    /// The entries aren't sorted by offset, or two share one.
    Order,
    /// A symbol that starts at or past the end of the text, or runs past
    /// it.
    Bounds,
    /// A name outside the names, empty, or with an octet that isn't
    /// printable ASCII.
    Name,
}

/// The header's fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub entry_count: u32,
    pub entries: u32,
    pub names: u32,
    pub names_size: u32,
    /// The end of the kernel's text, as an offset from its start.
    pub text_end: u32,
    /// The build ID: SHA3-256 of the kernel's ELF file.
    pub build_id: [u8; BUILD_ID_LEN],
}

/// One symbol in the table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry<'a> {
    /// Its offset from the kernel's start.
    pub offset: u32,
    /// Its size; 0 for an assembly label, which runs to the next entry.
    pub size: u32,
    /// Its name: 1 to 255 octets of printable ASCII.
    pub name: &'a str,
}

/// What [`Table::lookup`] found: the symbol, and how far into it the
/// offset lies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Found<'a> {
    pub entry: Entry<'a>,
    /// The offset less the symbol's.
    pub delta: u32,
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    let end = at.checked_add(2)?;
    let s: [u8; 2] = b.get(at..end)?.try_into().ok()?;
    Some(u16::from_le_bytes(s))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    let s: [u8; 4] = b.get(at..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(s))
}

fn widen(x: u32) -> usize {
    // u32 fits usize on every target ASPIS builds for, 64-bit throughout.
    x as usize
}

/// Whether `b` is a name's text: printable ASCII, 0x20 to 0x7E.
pub fn printable(b: &[u8]) -> bool {
    b.iter().all(|c| (0x20..=0x7e).contains(c))
}

/// Reads the header alone, checking its own fields and that it fits in
/// `bytes`, but not the entries or names: the boot stub reads the build ID
/// this way, and leaves the whole check to the kernel.
pub fn header(bytes: &[u8]) -> Result<Header, Error> {
    if bytes.len() < HEADER_SIZE {
        return Err(Error::Short);
    }
    if bytes.len() > MAX_SIZE {
        return Err(Error::TooLarge);
    }
    if bytes.get(..8) != Some(&MAGIC[..]) {
        return Err(Error::Magic);
    }
    let f16 = |at| u16_at(bytes, at).ok_or(Error::Short);
    let f32 = |at| u32_at(bytes, at).ok_or(Error::Short);
    if f16(OFF_VERSION)? != VERSION {
        return Err(Error::Version);
    }
    if usize::from(f16(OFF_HEADER_SIZE)?) != HEADER_SIZE
        || usize::from(f16(OFF_ENTRY_SIZE)?) != ENTRY_SIZE
        || f16(OFF_FLAGS)? != 0
    {
        return Err(Error::Header);
    }
    if f16(OFF_ID_KIND)? != BUILD_ID_SHA3_256 || usize::from(f16(OFF_ID_LEN)?) != BUILD_ID_LEN {
        return Err(Error::BuildId);
    }
    let id_end = OFF_ID.checked_add(BUILD_ID_LEN).ok_or(Error::Short)?;
    let build_id: [u8; BUILD_ID_LEN] = bytes
        .get(OFF_ID..id_end)
        .and_then(|s| s.try_into().ok())
        .ok_or(Error::Short)?;
    Ok(Header {
        entry_count: f32(OFF_COUNT)?,
        entries: f32(OFF_ENTRIES)?,
        names: f32(OFF_NAMES)?,
        names_size: f32(OFF_NAMES_SIZE)?,
        text_end: f32(OFF_TEXT_END)?,
        build_id,
    })
}

/// A checked table.
#[derive(Clone, Copy, Debug)]
pub struct Table<'a> {
    header: Header,
    entries: &'a [u8],
    names: &'a [u8],
}

impl<'a> Table<'a> {
    /// Checks the table in `bytes`, which must hold the table exactly:
    ///
    /// - the header ([`header`]);
    /// - the entries right after the header, and the names right after the
    ///   entries, running to the end of `bytes`;
    /// - the entries sorted by offset, with no offset twice;
    /// - each symbol starting before the end of the text, and ending at or
    ///   before it;
    /// - each name inside the names, 1 to 255 octets of printable ASCII.
    ///
    /// The work is linear in the table's size: each entry costs at most a
    /// 256-octet name check.
    pub fn parse(bytes: &'a [u8]) -> Result<Table<'a>, Error> {
        let header = header(bytes)?;
        let count = widen(header.entry_count);
        let entries_end = count
            .checked_mul(ENTRY_SIZE)
            .and_then(|n| n.checked_add(HEADER_SIZE))
            .ok_or(Error::Layout)?;
        let names_end = widen(header.names)
            .checked_add(widen(header.names_size))
            .ok_or(Error::Layout)?;
        if widen(header.entries) != HEADER_SIZE
            || widen(header.names) != entries_end
            || names_end != bytes.len()
        {
            return Err(Error::Layout);
        }
        let table = Table {
            header,
            entries: bytes.get(HEADER_SIZE..entries_end).ok_or(Error::Layout)?,
            names: bytes.get(entries_end..).ok_or(Error::Layout)?,
        };
        let mut previous: Option<u32> = None;
        for i in 0..count {
            let (offset, size, name) = table.raw(i).ok_or(Error::Layout)?;
            if previous.is_some_and(|p| offset <= p) {
                return Err(Error::Order);
            }
            previous = Some(offset);
            let end = offset.checked_add(size).ok_or(Error::Bounds)?;
            if offset >= header.text_end || end > header.text_end {
                return Err(Error::Bounds);
            }
            table.name(name).ok_or(Error::Name)?;
        }
        Ok(table)
    }

    /// The header's fields.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The build ID: SHA3-256 of the kernel's ELF file.
    pub fn build_id(&self) -> &[u8; BUILD_ID_LEN] {
        &self.header.build_id
    }

    /// The number of symbols.
    pub fn len(&self) -> usize {
        widen(self.header.entry_count)
    }

    /// Whether the table holds no symbol.
    pub fn is_empty(&self) -> bool {
        self.header.entry_count == 0
    }

    /// Symbol `i`, in offset order.
    pub fn get(&self, i: usize) -> Option<Entry<'a>> {
        let (offset, size, name) = self.raw(i)?;
        Some(Entry {
            offset,
            size,
            name: self.name(name)?,
        })
    }

    /// The symbols, in offset order.
    pub fn iter(&self) -> impl Iterator<Item = Entry<'a>> + '_ {
        (0..self.len()).filter_map(|i| self.get(i))
    }

    /// The symbol that holds `offset`, an offset from the kernel's start:
    /// the last symbol at or before it, if `offset` lies before the end of
    /// the text and, for a symbol with a size, inside it. A label, with
    /// size 0, holds every offset up to the next symbol. A binary search:
    /// the panic path looks up each frame this way.
    pub fn lookup(&self, offset: u32) -> Option<Found<'a>> {
        if offset >= self.header.text_end {
            return None;
        }
        // The first symbol past `offset`; the one before it is the
        // candidate.
        let (mut lo, mut hi) = (0usize, self.len());
        while lo < hi {
            let mid = lo.checked_add(hi.checked_sub(lo)? / 2)?;
            let (start, _, _) = self.raw(mid)?;
            if start <= offset {
                lo = mid.checked_add(1)?;
            } else {
                hi = mid;
            }
        }
        let entry = self.get(lo.checked_sub(1)?)?;
        let delta = offset.checked_sub(entry.offset)?;
        if entry.size != 0 && delta >= entry.size {
            return None;
        }
        Some(Found { entry, delta })
    }

    /// Entry `i`'s three fields, unchecked.
    fn raw(&self, i: usize) -> Option<(u32, u32, u32)> {
        let at = i.checked_mul(ENTRY_SIZE)?;
        Some((
            u32_at(self.entries, at)?,
            u32_at(self.entries, at.checked_add(4)?)?,
            u32_at(self.entries, at.checked_add(8)?)?,
        ))
    }

    /// The name at `offset` in the names, if it is well formed.
    fn name(&self, offset: u32) -> Option<&'a str> {
        let at = widen(offset);
        let len = usize::from(*self.names.get(at)?);
        let start = at.checked_add(1)?;
        let text = self.names.get(start..start.checked_add(len)?)?;
        if len == 0 || !printable(text) {
            return None;
        }
        core::str::from_utf8(text).ok()
    }
}
