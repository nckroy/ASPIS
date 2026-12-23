// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The panic region: a few pages of RAM at a fixed place that no program
//! clears at boot, so that what a dying node wrote there is still there
//! after a reset (ADR 0082, rule 8; kernel specification, "The persistent
//! panic region").
//!
//! - **The place** is [`ABOVE_RAM`] above the start of RAM ([`place`]), since
//!   a place that moves couldn't be found again. The boot stub takes it from
//!   the firmware before every other allocation, and never zeroes or reads
//!   it.
//! - **Two records,** each with one writer ([`Owner`]): the first page is the
//!   root server's, and the three after it the kernel's.
//! - **The text** of the kernel's record is its panic report, line by line as
//!   on the UART, so that `cargo xtask symbolize` reads it from the next
//!   boot's log.
//!
//! A record, with every number little-endian:
//!
//! | Octets | Field |
//! |---|---|
//! | 0 to 7 | The magic number, another for each owner |
//! | 8 to 11 | The format's version, 1 |
//! | 12 to 15 | How many boots in a row didn't settle. 0 in the kernel's record |
//! | 16 to 19 | The text's length in octets |
//! | 20 to 23 | The CRC-32 of octets 0 to 19 and of the text |
//! | 24 to 31 | 0 |
//! | 32 on | The text: lines that each end in a newline |
//!
//! **A record is whole or it isn't there.** The machine may stop between any
//! two stores. So [`Writer`] puts text in behind the old length first, and
//! then writes the length and the checksum with one store of eight octets.
//! Until then the record is the old one.
//!
//! **The reader trusts nothing.** RAM holds anything after a power cut, and
//! other software may have run in between. [`read`] checks the length before
//! it reads by it, and [`Lines`] gives printable ASCII alone.
//!
//! The region is reached through [`Memory`], a word at a time, so the crate
//! has no `unsafe` and each user maps the region as it likes. It allocates
//! nothing and never panics.

#![no_std]

/// A page, in octets.
pub const PAGE: usize = 4096;
/// The two records' pages. The region that the boot information gives may be
/// larger: what lies behind them isn't this crate's.
pub const REGION_BYTES: usize = 4 * PAGE;
/// How far above the start of RAM the region begins.
pub const ABOVE_RAM: u64 = 128 << 20;
/// What the start of RAM is rounded down to, so that firmware that keeps the
/// first pages for itself doesn't move the region.
pub const RAM_ALIGN: u64 = 1 << 30;

/// The header's length in octets, where the text begins.
pub const HEADER: usize = 32;
/// The format's version.
pub const VERSION: u32 = 1;
/// The most octets of a line that a reader gives. The rest is left out.
pub const LINE: usize = 512;

/// The region's address on a machine whose RAM begins at `lowest_ram`, or
/// `None` past the end of the address space.
pub const fn place(lowest_ram: u64) -> Option<u64> {
    (lowest_ram & !(RAM_ALIGN - 1)).checked_add(ABOVE_RAM)
}

/// Whose record it is. Each has one writer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    /// The root server's: why it had the node reset, and how many boots in a
    /// row have failed.
    RootServer,
    /// The kernel's: its last panic report.
    Kernel,
}

impl Owner {
    /// Where the record begins in the region.
    pub const fn offset(self) -> usize {
        match self {
            Owner::RootServer => 0,
            Owner::Kernel => PAGE,
        }
    }

    /// The record's size, its header included.
    pub const fn bytes(self) -> usize {
        match self {
            Owner::RootServer => PAGE,
            Owner::Kernel => REGION_BYTES - PAGE,
        }
    }

    /// The most octets of text it holds.
    pub const fn capacity(self) -> usize {
        self.bytes() - HEADER
    }

    /// The first eight octets.
    pub const fn magic(self) -> [u8; 8] {
        match self {
            Owner::RootServer => *b"ASPISRB1",
            Owner::Kernel => *b"ASPISPN1",
        }
    }
}

/// The region's memory, by words of eight octets. Every offset is a multiple
/// of 8 below [`REGION_BYTES`].
pub trait Memory {
    /// The word at `at`, whose lowest octet is the first in memory.
    fn load(&self, at: usize) -> u64;
    /// Writes one word, with one store.
    fn store(&mut self, at: usize, word: u64);
    /// Everything stored so far reaches the RAM before anything stored later.
    fn order(&mut self);
}

/// A region in ordinary memory, for tests and host tools. What lies past its
/// end reads as 0 and takes no store.
pub struct Buffer<'a>(pub &'a mut [u8]);

impl Memory for Buffer<'_> {
    fn load(&self, at: usize) -> u64 {
        let word = self.0.get(at..).and_then(|b| b.first_chunk());
        word.map_or(0, |w| u64::from_le_bytes(*w))
    }

    fn store(&mut self, at: usize, word: u64) {
        if let Some(w) = self.0.get_mut(at..).and_then(|b| b.first_chunk_mut()) {
            *w = word.to_le_bytes();
        }
    }

    fn order(&mut self) {}
}

/// A CRC-32, as in IEEE 802.3, by half octets: 16 words of table.
struct Crc(u32);

const CRC: [u32; 16] = {
    let mut table = [0; 16];
    let mut i = 0;
    while i < 16 {
        let mut c = i as u32;
        let mut bit = 0;
        while bit < 4 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xedb8_8320
            } else {
                c >> 1
            };
            bit += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

impl Crc {
    const fn new() -> Self {
        Crc(!0)
    }

    fn add(&mut self, octet: u8) {
        self.0 ^= u32::from(octet);
        for _ in 0..2 {
            self.0 = (self.0 >> 4) ^ CRC[(self.0 & 15) as usize];
        }
    }

    const fn value(&self) -> u32 {
        !self.0
    }
}

/// The octet at `at` of `owner`'s record.
fn octet(mem: &impl Memory, owner: Owner, at: usize) -> u8 {
    let word = mem.load(owner.offset() + (at & !7));
    word.to_le_bytes()[at & 7]
}

/// The two numbers that share the word at `at` of `owner`'s record.
fn pair(mem: &impl Memory, owner: Owner, at: usize) -> (u32, u32) {
    let word = mem.load(owner.offset() + at);
    (word as u32, (word >> 32) as u32)
}

const fn word(low: u32, high: u32) -> u64 {
    low as u64 | (high as u64) << 32
}

/// The checksum of `owner`'s record with this count and the text of `len`
/// octets that the memory holds. The caller has checked `len`.
fn checksum(mem: &impl Memory, owner: Owner, count: u32, len: usize) -> u32 {
    let mut crc = Crc::new();
    owner.magic().iter().for_each(|&o| crc.add(o));
    for number in [VERSION, count, len as u32] {
        number.to_le_bytes().iter().for_each(|&o| crc.add(o));
    }
    let mut at = 0;
    while at < len {
        let octets = mem.load(owner.offset() + HEADER + at).to_le_bytes();
        octets.iter().take(len - at).for_each(|&o| crc.add(o));
        at += 8;
    }
    crc.value()
}

/// Writes one record, a line at a time. Nothing of it is there for a reader
/// before the first [`Writer::commit`], and after it what the last commit
/// had.
pub struct Writer<M> {
    mem: M,
    owner: Owner,
    count: u32,
    len: usize,
    /// The word that the text ends in, so far.
    last: [u8; 8],
    /// A line didn't fit, so none follows it.
    full: bool,
}

impl<M: Memory> Writer<M> {
    /// Begins `owner`'s record anew, and so takes away what it held.
    pub fn begin(mut mem: M, owner: Owner, count: u32) -> Self {
        let at = owner.offset();
        mem.store(at, 0);
        mem.order();
        mem.store(at + 8, word(VERSION, count));
        // No text yet, and a checksum that is wrong on purpose.
        let wrong = !checksum(&mem, owner, count, 0);
        mem.store(at + 16, word(0, wrong));
        mem.store(at + 24, 0);
        mem.order();
        mem.store(at, u64::from_le_bytes(owner.magic()));
        mem.order();
        Self {
            mem,
            owner,
            count,
            len: 0,
            last: [0; 8],
            full: false,
        }
    }

    fn put(&mut self, octet: u8) {
        self.last[self.len & 7] = octet;
        self.len += 1;
        if self.len & 7 == 0 {
            self.flush(self.len - 8);
            self.last = [0; 8];
        }
    }

    fn flush(&mut self, at: usize) {
        let word = u64::from_le_bytes(self.last);
        self.mem.store(self.owner.offset() + HEADER + at, word);
    }

    /// Adds one line, made of `parts`, and its newline. One that doesn't fit
    /// is cut, and what comes after it is left out. Returns whether all of
    /// it fitted.
    pub fn line(&mut self, parts: &[&str]) -> bool {
        // There is always room for a newline after a line that is cut.
        let most = self.owner.capacity() - 1;
        if self.full || self.len >= most {
            self.full = true;
            return false;
        }
        for octet in parts.iter().flat_map(|p| p.bytes()) {
            if self.len == most {
                self.full = true;
                break;
            }
            self.put(octet);
        }
        self.put(b'\n');
        !self.full
    }

    /// Makes the record whole with the lines so far.
    pub fn commit(&mut self) {
        if self.len & 7 != 0 {
            self.flush(self.len & !7);
        }
        // The text is in memory before the header that vouches for it.
        self.mem.order();
        let sum = checksum(&self.mem, self.owner, self.count, self.len);
        self.mem
            .store(self.owner.offset() + 16, word(self.len as u32, sum));
        self.mem.order();
    }
}

/// Takes `owner`'s record away.
pub fn clear(mem: &mut impl Memory, owner: Owner) {
    mem.store(owner.offset(), 0);
    mem.order();
}

/// Why there is no record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The magic number isn't there: nobody wrote one, or it was cleared.
    Nothing,
    /// Of a format that this reader doesn't know.
    Version(u32),
    /// The text is said to be longer than the record can hold.
    TooLong(u32),
    /// Octets 24 to 31 aren't 0.
    Reserved,
    /// The checksum doesn't match: the writer was cut off, or something
    /// wrote over the record.
    Checksum,
}

/// A record that was whole when [`read`] looked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    owner: Owner,
    count: u32,
    len: usize,
}

/// Reads `owner`'s record and checks all of it.
pub fn read(mem: &impl Memory, owner: Owner) -> Result<Record, Refused> {
    let at = owner.offset();
    if mem.load(at).to_le_bytes() != owner.magic() {
        return Err(Refused::Nothing);
    }
    let (version, count) = pair(mem, owner, 8);
    if version != VERSION {
        return Err(Refused::Version(version));
    }
    let (length, sum) = pair(mem, owner, 16);
    let len = length as usize;
    if len > owner.capacity() {
        return Err(Refused::TooLong(length));
    }
    if mem.load(at + 24) != 0 {
        return Err(Refused::Reserved);
    }
    if checksum(mem, owner, count, len) != sum {
        return Err(Refused::Checksum);
    }
    Ok(Record { owner, count, len })
}

impl Record {
    /// How many boots in a row had failed.
    pub fn count(&self) -> u32 {
        self.count
    }

    /// The text's length in octets.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether it has no text.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The text, a line at a time.
    pub fn lines<'m, M: Memory>(&self, mem: &'m M) -> Lines<'m, M> {
        Lines {
            mem,
            record: *self,
            at: 0,
        }
    }
}

/// A record's lines, without their newlines.
pub struct Lines<'m, M> {
    mem: &'m M,
    record: Record,
    at: usize,
}

impl<M: Memory> Iterator for Lines<'_, M> {
    type Item = Line;

    fn next(&mut self) -> Option<Line> {
        if self.at >= self.record.len {
            return None;
        }
        let mut line = Line {
            octets: [0; LINE],
            len: 0,
        };
        while self.at < self.record.len {
            let o = octet(self.mem, self.record.owner, HEADER + self.at);
            self.at += 1;
            if o == b'\n' {
                break;
            }
            // What doesn't fit is left out, up to the newline.
            if let Some(to) = line.octets.get_mut(line.len) {
                *to = if (b' '..=b'~').contains(&o) { o } else { b'?' };
                line.len += 1;
            }
        }
        Some(line)
    }
}

/// One line: printable ASCII, [`LINE`] octets at most.
#[derive(Clone, Copy, Debug)]
pub struct Line {
    octets: [u8; LINE],
    len: usize,
}

impl Line {
    pub fn as_str(&self) -> &str {
        // It holds ASCII alone, so the empty text never comes.
        let octets = self.octets.get(..self.len).unwrap_or_default();
        core::str::from_utf8(octets).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_checksum_is_the_common_one() {
        let mut crc = Crc::new();
        b"123456789".iter().for_each(|&o| crc.add(o));
        assert_eq!(crc.value(), 0xcbf4_3926);
    }
}
