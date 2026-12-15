// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The kernel interface library's public formats (ADR 0059, rule 5;
//! kernel specification K59, "The kernel interface library"): the entry
//! table at the library's base, and the word its functions return.
//!
//! Programs reach the kernel only through the library's functions, which
//! they find through the entry table. Both formats are public: they
//! freeze with the library's first published table version, as the
//! private call numbers behind them never do (ADR 0059, rule 2).
//!
//! **Extending the table.** Every program links this reader statically,
//! so a later library must stay readable by it while the majors the
//! program uses are supported (ADR 0059, rule 6). The table version is the
//! only breaking signal. A reader ignores header flag bits and entry flag
//! bits it doesn't know, and an entry's reserved field, and takes a header
//! longer than 32 octets, finding the build ID after the header's own
//! size: so a later library may flag a section of its own in a longer
//! header, as K76's list of the majors the kernel sends would be, and old
//! programs still run. A writer sets only the bits and fields it knows.
//!
//! **The entry table.** All fields are little-endian, at offsets from the
//! library's base, which is where its first page is mapped. Nothing in the
//! table is an absolute address, so the library needs no relocation
//! wherever it is mapped (K60).
//!
//! The header, 32 octets:
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 8 | magic, `ASPISKIL` ([`MAGIC`]) |
//! | 8 | 2 | table version, 1 ([`VERSION`]) |
//! | 10 | 2 | header size: 32 ([`HEADER_SIZE`]), or more in a later library |
//! | 12 | 2 | entry count |
//! | 14 | 2 | entry size, 16 ([`ENTRY_SIZE`]) |
//! | 16 | 4 | the entries' offset |
//! | 20 | 4 | the code segment's start, page-aligned |
//! | 24 | 4 | the code segment's end, page-aligned; the library's last byte is before it |
//! | 28 | 2 | flags, 0; a reader ignores the bits it doesn't know |
//! | 30 | 2 | build-ID length: 0, since the library carries no build ID yet. K68 (C70) picked SHA3-256 for the kernel's; a build ID of the library's, when it has one, is SHA3-256 of its content too, and follows the header |
//!
//! Each entry, 16 octets, sorted by interface number and then major:
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 2 | the interface's ADR 0070 number |
//! | 2 | 2 | its major version |
//! | 4 | 2 | the highest minor the library carries |
//! | 6 | 2 | flags: bit 0 set aside for a deprecated mark ([`DEPRECATED`]; K61), which nothing writes yet; a reader ignores the others |
//! | 8 | 2 | the function count: the highest method number, plus one |
//! | 10 | 2 | reserved: 0, and ignored |
//! | 12 | 4 | the function table's offset |
//!
//! A function table is `count` 4-octet offsets, indexed by method number.
//! Slot 0, and a method the library lacks, hold 0. Every other offset
//! lies in the code segment.
//!
//! **A function** follows AAPCS64 (the Arm 64-bit procedure call
//! standard): `extern "C" fn(target: u64, request: *const In, result: *mut
//! Out, ipc_buffer: *mut u8) -> u64`. `target` is the capability address
//! of the object called on, which a `[static]` method ignores; `In` and
//! `Out` are the method's request and result words, as the IDL compiler's
//! ABI module for the interface major lays them out (ADR 0067, rule 10);
//! `ipc_buffer` is the calling thread's IPC buffer, which only a method
//! that passes a value in the buffer reads or writes. The function always
//! writes `Out`, whatever the result, and returns a [`word`].
//!
//! [`Table::read`] checks everything a careful writer never gets wrong, so
//! a reader can index the table with the offsets it returns. It never
//! panics (ADR 0068, rule 2).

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

pub mod word;

/// The table's magic, at offset 0.
pub const MAGIC: [u8; 8] = *b"ASPISKIL";
/// The table version this crate reads and writes.
pub const VERSION: u16 = 1;
/// The header's size.
pub const HEADER_SIZE: usize = 32;
/// An entry's size.
pub const ENTRY_SIZE: usize = 16;
/// The page size the code segment is aligned to.
pub const PAGE: u32 = 4096;
/// An entry's flag set aside for a deprecated mark: the major leaves the
/// library at a later release (K61). No producer writes it until D115
/// sets the support period: `cargo xtask build` refuses a library with
/// any entry flag set. A reader may read it, and ignores it otherwise.
pub const DEPRECATED: u16 = 1;

/// Why [`Table::read`] or [`write`] refused a table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Shorter than the header, or than the code segment's end.
    Short,
    /// The magic isn't `ASPISKIL`.
    Magic,
    /// A table version other than [`VERSION`].
    Version,
    /// A header shorter than 32 octets, an entry size this version doesn't
    /// have, or a header or build ID that runs into the entries.
    Header,
    /// The code segment's start or end isn't page-aligned, or it is empty.
    /// One that ends past the bytes given is [`Error::Short`].
    Code,
    /// The entries don't lie between the header and the code segment, or
    /// aren't word-aligned.
    Entries,
    /// The entries aren't sorted by interface and major, or two name the
    /// same major.
    Order,
    /// An entry with no function slots.
    Entry,
    /// A function table outside the read-only part, or not word-aligned.
    FunctionTable,
    /// A function's offset outside the code segment, misaligned, or in
    /// slot 0.
    Function,
}

/// The header's fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// The header's size: 32, or more in a later library (module docs).
    pub size: u16,
    pub entry_count: u16,
    pub entries: u32,
    pub code_start: u32,
    pub code_end: u32,
    pub flags: u16,
    pub build_id_len: u16,
}

/// One entry: an interface major the library carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub interface: u16,
    pub major: u16,
    /// The highest minor the library carries.
    pub minor: u16,
    pub flags: u16,
    /// The function table's length.
    pub functions: u16,
    /// The function table's offset.
    pub table: u32,
}

impl Entry {
    /// Whether the major is deprecated (K61).
    pub const fn deprecated(&self) -> bool {
        self.flags & DEPRECATED != 0
    }
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    let end = at.checked_add(2)?;
    let s = b.get(at..end)?;
    Some(u16::from_le_bytes([*s.first()?, *s.get(1)?]))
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

/// Reads the header alone, checking only its own fields: a runtime that
/// knows only the library's base reads this first, to learn how far the
/// library extends (`code_end`), and then reads the whole table.
pub fn header(bytes: &[u8]) -> Result<Header, Error> {
    if bytes.len() < HEADER_SIZE {
        return Err(Error::Short);
    }
    if bytes.get(..8) != Some(&MAGIC[..]) {
        return Err(Error::Magic);
    }
    let f16 = |at| u16_at(bytes, at).ok_or(Error::Short);
    let f32 = |at| u32_at(bytes, at).ok_or(Error::Short);
    if f16(8)? != VERSION {
        return Err(Error::Version);
    }
    if usize::from(f16(10)?) < HEADER_SIZE || usize::from(f16(14)?) != ENTRY_SIZE {
        return Err(Error::Header);
    }
    let h = Header {
        size: f16(10)?,
        entry_count: f16(12)?,
        entries: f32(16)?,
        code_start: f32(20)?,
        code_end: f32(24)?,
        flags: f16(28)?,
        build_id_len: f16(30)?,
    };
    // Unknown header flags are ignored (module docs).
    if !h.code_start.is_multiple_of(PAGE)
        || !h.code_end.is_multiple_of(PAGE)
        || h.code_start >= h.code_end
    {
        return Err(Error::Code);
    }
    Ok(h)
}

/// A checked entry table, over the library's bytes from its base.
#[derive(Clone, Copy, Debug)]
pub struct Table<'a> {
    bytes: &'a [u8],
    header: Header,
}

impl<'a> Table<'a> {
    /// Checks the table in `bytes`, the library from its base to at least
    /// the end of its code segment:
    ///
    /// - the header ([`header`]), and a code segment that ends within
    ///   `bytes`;
    /// - the entries, between the header, of the size it gives, with any
    ///   build ID, and the code segment, word-aligned, sorted by interface
    ///   and then major, with no major twice;
    /// - each entry's function count (at least 1, for slot 0); its flags
    ///   other than [`DEPRECATED`] and its reserved field are ignored
    ///   (module docs);
    /// - each function table, after the entries and before the code
    ///   segment, word-aligned;
    /// - each function offset: slot 0 holds 0, and every other is 0 or a
    ///   word-aligned offset inside the code segment.
    pub fn read(bytes: &'a [u8]) -> Result<Table<'a>, Error> {
        let h = header(bytes)?;
        if widen(h.code_end) > bytes.len() {
            return Err(Error::Short);
        }
        let after_header = usize::from(h.size)
            .checked_add(usize::from(h.build_id_len))
            .ok_or(Error::Header)?;
        let entries = widen(h.entries);
        if entries < after_header {
            return Err(Error::Header);
        }
        let entries_end = usize::from(h.entry_count)
            .checked_mul(ENTRY_SIZE)
            .and_then(|n| n.checked_add(entries))
            .ok_or(Error::Entries)?;
        if !entries.is_multiple_of(4) || entries_end > widen(h.code_start) {
            return Err(Error::Entries);
        }
        let t = Table { bytes, header: h };
        let mut last: Option<(u16, u16)> = None;
        for i in 0..usize::from(h.entry_count) {
            let e = t.entry(i).ok_or(Error::Entries)?;
            if let Some(prev) = last
                && prev >= (e.interface, e.major)
            {
                return Err(Error::Order);
            }
            last = Some((e.interface, e.major));
            if e.functions == 0 {
                return Err(Error::Entry);
            }
            let table = widen(e.table);
            let table_end = usize::from(e.functions)
                .checked_mul(4)
                .and_then(|n| n.checked_add(table))
                .ok_or(Error::FunctionTable)?;
            if !table.is_multiple_of(4) || table < entries_end || table_end > widen(h.code_start) {
                return Err(Error::FunctionTable);
            }
            for m in 0..e.functions {
                let f = t.slot(&e, m).ok_or(Error::FunctionTable)?;
                let inside = f >= h.code_start && f < h.code_end && f % 4 == 0;
                if (m == 0 && f != 0) || (f != 0 && !inside) {
                    return Err(Error::Function);
                }
            }
        }
        Ok(t)
    }

    /// A table that [`Table::read`] has already checked in these same,
    /// unchanged bytes, read again with only its header checked: for a
    /// runtime that checked the library once, when it was installed, and
    /// finds a function at each call. Every accessor stays bounds-checked,
    /// so bytes that changed since would give wrong offsets, never a
    /// panic.
    pub fn trusted(bytes: &'a [u8]) -> Result<Table<'a>, Error> {
        let h = header(bytes)?;
        if widen(h.code_end) > bytes.len() {
            return Err(Error::Short);
        }
        Ok(Table { bytes, header: h })
    }

    /// The header.
    pub const fn header(&self) -> Header {
        self.header
    }

    /// How many entries there are.
    pub fn len(&self) -> usize {
        usize::from(self.header.entry_count)
    }

    /// Whether the table has no entries.
    pub fn is_empty(&self) -> bool {
        self.header.entry_count == 0
    }

    /// Entry `i`, in the table's order.
    pub fn entry(&self, i: usize) -> Option<Entry> {
        if i >= self.len() {
            return None;
        }
        let at = i
            .checked_mul(ENTRY_SIZE)?
            .checked_add(widen(self.header.entries))?;
        let f16 = |o: usize| at.checked_add(o).and_then(|a| u16_at(self.bytes, a));
        Some(Entry {
            interface: f16(0)?,
            major: f16(2)?,
            minor: f16(4)?,
            flags: f16(6)?,
            functions: f16(8)?,
            table: at.checked_add(12).and_then(|a| u32_at(self.bytes, a))?,
        })
    }

    /// Every entry, in the table's order.
    pub fn entries(&self) -> impl Iterator<Item = Entry> + '_ {
        (0..self.len()).filter_map(|i| self.entry(i))
    }

    /// The entry for `interface`'s `major`, if the library carries it.
    pub fn find(&self, interface: u16, major: u16) -> Option<Entry> {
        self.entries()
            .find(|e| e.interface == interface && e.major == major)
    }

    /// The offset of `method`'s function in `e`'s table: `None` past the
    /// table's end or where the slot holds 0, which a caller reports as
    /// `aspis.rpc`'s `no_such_method`, or where it holds an offset outside
    /// the code segment or misaligned, as [`Table::read`] would refuse: so
    /// a table read with [`Table::trusted`] never gives one, even from
    /// bytes changed since they were checked.
    pub fn function(&self, e: &Entry, method: u16) -> Option<u32> {
        let h = self.header;
        self.slot(e, method)
            .filter(|&f| f != 0 && f >= h.code_start && f < h.code_end && f % 4 == 0)
    }

    fn slot(&self, e: &Entry, method: u16) -> Option<u32> {
        if method >= e.functions {
            return None;
        }
        let at = usize::from(method)
            .checked_mul(4)?
            .checked_add(widen(e.table))?;
        u32_at(self.bytes, at)
    }
}

/// One entry to [`write`]: an interface major and its function offsets,
/// indexed by method number (slot 0 holds 0).
#[derive(Clone, Copy, Debug)]
pub struct Spec<'s> {
    pub interface: u16,
    pub major: u16,
    pub minor: u16,
    pub flags: u16,
    pub functions: &'s [u32],
}

/// Writes a table into `out`: the header, the entries in `specs`' order,
/// then each function table, with the code segment given. Returns the
/// octets written. For tests and tools: the library's own table is
/// written in assembly by its build (`kernel-interface/build.rs`), and
/// the result is checked with [`Table::read`].
pub fn write(
    out: &mut [u8],
    specs: &[Spec<'_>],
    code_start: u32,
    code_end: u32,
) -> Result<usize, Error> {
    let count = u16::try_from(specs.len()).map_err(|_| Error::Entries)?;
    let entries_end = specs
        .len()
        .checked_mul(ENTRY_SIZE)
        .and_then(|n| n.checked_add(HEADER_SIZE))
        .ok_or(Error::Entries)?;
    let mut put = |at: usize, v: &[u8]| -> Result<(), Error> {
        let end = at.checked_add(v.len()).ok_or(Error::Short)?;
        out.get_mut(at..end).ok_or(Error::Short)?.copy_from_slice(v);
        Ok(())
    };
    put(0, &MAGIC)?;
    put(8, &VERSION.to_le_bytes())?;
    put(10, &(HEADER_SIZE as u16).to_le_bytes())?;
    put(12, &count.to_le_bytes())?;
    put(14, &(ENTRY_SIZE as u16).to_le_bytes())?;
    put(16, &(HEADER_SIZE as u32).to_le_bytes())?;
    put(20, &code_start.to_le_bytes())?;
    put(24, &code_end.to_le_bytes())?;
    put(28, &0u16.to_le_bytes())?;
    put(30, &0u16.to_le_bytes())?;
    let mut next = entries_end;
    for (i, s) in specs.iter().enumerate() {
        let at = i
            .checked_mul(ENTRY_SIZE)
            .and_then(|n| n.checked_add(HEADER_SIZE))
            .ok_or(Error::Entries)?;
        let functions = u16::try_from(s.functions.len()).map_err(|_| Error::Entry)?;
        let table = u32::try_from(next).map_err(|_| Error::FunctionTable)?;
        put(at, &s.interface.to_le_bytes())?;
        put(
            at.checked_add(2).ok_or(Error::Entries)?,
            &s.major.to_le_bytes(),
        )?;
        put(
            at.checked_add(4).ok_or(Error::Entries)?,
            &s.minor.to_le_bytes(),
        )?;
        put(
            at.checked_add(6).ok_or(Error::Entries)?,
            &s.flags.to_le_bytes(),
        )?;
        put(
            at.checked_add(8).ok_or(Error::Entries)?,
            &functions.to_le_bytes(),
        )?;
        put(
            at.checked_add(10).ok_or(Error::Entries)?,
            &0u16.to_le_bytes(),
        )?;
        put(
            at.checked_add(12).ok_or(Error::Entries)?,
            &table.to_le_bytes(),
        )?;
        for f in s.functions {
            put(next, &f.to_le_bytes())?;
            next = next.checked_add(4).ok_or(Error::FunctionTable)?;
        }
    }
    Ok(next)
}
