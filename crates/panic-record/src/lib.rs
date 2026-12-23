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
//! - **Two records** ([`Owner`]): the first page is the root server's, and the
//!   three after it the kernel's. Each owner alone writes its record. The root
//!   server also takes the kernel's away once it has logged it ([`clear`]).
//! - **Two counts** of boots ([`Counts`]), in the root server's header, that
//!   need no record around them.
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
//! | 12 to 15 | 0 |
//! | 16 to 19 | The text's length in octets |
//! | 20 to 23 | The CRC-32 of octets 0 to 19 and of the text |
//! | 24, 25 | In the root server's page, how many boots in a row didn't settle. 0 in the kernel's |
//! | 26, 27 | In the root server's page, how many boots in a row weren't up for a day. 0 in the kernel's |
//! | 28 to 31 | In the root server's page, the CRC-32 of its magic number, the version and octets 24 to 27. 0 in the kernel's |
//! | 32 on | The text: lines that each end in a newline |
//!
//! **A record is whole or it isn't there.** The machine may stop between any
//! two stores, and of the stores since the last [`Memory::order`] any may have
//! reached the RAM, in any order. So:
//!
//! - [`Writer::begin`] takes the old record away before anything of the new
//!   one is written. From there to the first [`Writer::commit`] there is no
//!   record.
//! - A commit writes the text, then the length and the checksum with one store
//!   of eight octets, then the magic number, each after the one before is in
//!   RAM. Until the length is there, the record is what the last commit had,
//!   and the text behind it is nobody's.
//!
//! **The counts are the old ones or the new ones, never none and never one of
//! each:** [`set_counts`] is one store of eight octets, which carry their own
//! checksum. No writing of a record touches them.
//!
//! **A clearing that comes too late** loses no report. The kernel may panic on
//! one core while the root server takes the last report away on another. The
//! panic path commits once more after the other cores have stopped, and every
//! commit writes the magic number.
//!
//! **The reader trusts nothing.** RAM holds anything after a power cut, and
//! other software may have run in between. [`read`] checks the length before
//! it reads by it, and [`Lines`] gives printable ASCII alone.
//!
//! The region is reached through [`Memory`], a word at a time, so the crate
//! has no `unsafe` and each user maps the region as it likes. It allocates
//! nothing and never panics.

#![no_std]

use core::fmt;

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
/// Where the root server's header has the counts.
const COUNTS: usize = 24;
/// The format's version.
pub const VERSION: u32 = 1;
/// The most octets of a line that a reader gives. The rest is left out.
pub const LINE: usize = 512;

/// The region's address on a machine whose RAM begins at `lowest_ram`, or
/// `None` past the end of the address space.
pub const fn place(lowest_ram: u64) -> Option<u64> {
    (lowest_ram & !(RAM_ALIGN - 1)).checked_add(ABOVE_RAM)
}

/// Whose record it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    /// The root server's: why it had the node reset.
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

impl<M: Memory> Memory for &mut M {
    fn load(&self, at: usize) -> u64 {
        (**self).load(at)
    }

    fn store(&mut self, at: usize, word: u64) {
        (**self).store(at, word);
    }

    fn order(&mut self) {
        (**self).order();
    }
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

    /// Of `owner`'s magic number and these numbers.
    fn header(owner: Owner, numbers: &[u32]) -> Self {
        let mut crc = Crc::new();
        owner.magic().iter().for_each(|&o| crc.add(o));
        let octets = numbers.iter().flat_map(|n| n.to_le_bytes());
        octets.for_each(|o| crc.add(o));
        crc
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

/// The checksum of `owner`'s record with the text of `len` octets that the
/// memory holds. The caller has checked `len`.
fn checksum(mem: &impl Memory, owner: Owner, len: usize) -> u32 {
    let mut crc = Crc::header(owner, &[VERSION, 0, len as u32]);
    let mut at = 0;
    while at < len {
        let octets = mem.load(owner.offset() + HEADER + at).to_le_bytes();
        octets.iter().take(len - at).for_each(|&o| crc.add(o));
        at += 8;
    }
    crc.value()
}

/// How the boots before went (ADR 0082, rule 8). Neither count wraps: one that
/// is as large as it can be stays so.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// How many boots in a row didn't settle.
    pub failed: u16,
    /// How many boots in a row weren't up for a day.
    pub short: u16,
}

impl Counts {
    /// The same with one more boot of each kind.
    pub const fn one_more(self) -> Counts {
        Counts {
            failed: self.failed.saturating_add(1),
            short: self.short.saturating_add(1),
        }
    }

    const fn word(self) -> u32 {
        self.failed as u32 | (self.short as u32) << 16
    }
}

/// The two counts, or `None` if nobody has written any, as after a power cut.
pub fn counts(mem: &impl Memory) -> Option<Counts> {
    let (both, sum) = pair(mem, Owner::RootServer, COUNTS);
    (sum == counts_sum(both)).then_some(Counts {
        failed: both as u16,
        short: (both >> 16) as u16,
    })
}

/// Writes both counts. A reset leaves the old two or these.
pub fn set_counts(mem: &mut impl Memory, counts: Counts) {
    let at = Owner::RootServer.offset() + COUNTS;
    let both = counts.word();
    mem.store(at, word(both, counts_sum(both)));
    mem.order();
}

fn counts_sum(both: u32) -> u32 {
    Crc::header(Owner::RootServer, &[VERSION, both]).value()
}

/// Writes one record, a line at a time. Nothing of it is there for a reader
/// before the first [`Writer::commit`], and after it what the last commit
/// had.
pub struct Writer<M> {
    mem: M,
    owner: Owner,
    len: usize,
    /// The word that the text ends in, so far.
    last: [u8; 8],
    /// A line didn't fit, so none follows it.
    full: bool,
}

impl<M: Memory> Writer<M> {
    /// Begins `owner`'s record anew, and so takes away what it held.
    pub fn begin(mut mem: M, owner: Owner) -> Self {
        clear(&mut mem, owner);
        let at = owner.offset();
        mem.store(at + 8, word(VERSION, 0));
        if owner == Owner::Kernel {
            mem.store(at + COUNTS, 0);
        }
        Self {
            mem,
            owner,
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

    /// The most text before the last newline: there is always room for one
    /// after a line that is cut.
    fn most(&self) -> usize {
        self.owner.capacity() - 1
    }

    /// Adds a part of a line, as much of it as fits.
    fn part(&mut self, part: &str) {
        for octet in part.bytes() {
            if self.len >= self.most() {
                self.full = true;
                return;
            }
            self.put(octet);
        }
    }

    /// Adds one line, made of `parts`, and its newline. One that doesn't fit
    /// is cut, and what comes after it is left out. Returns whether all of
    /// it fitted.
    pub fn line(&mut self, parts: &[&str]) -> bool {
        self.one_line(|w| parts.iter().for_each(|p| w.part(p)))
    }

    /// The same for a line that is still to be put together.
    pub fn text(&mut self, line: fmt::Arguments<'_>) -> bool {
        self.one_line(|w| {
            // It takes every part, so an error is one of the caller's own
            // types, whose line ends there.
            let _ = fmt::write(&mut Parts(w), line);
        })
    }

    fn one_line(&mut self, write: impl FnOnce(&mut Self)) -> bool {
        if self.full || self.len >= self.most() {
            self.full = true;
            return false;
        }
        write(self);
        self.put(b'\n');
        !self.full
    }

    /// Makes the record whole with the lines so far. Also if somebody took it
    /// away since the last time.
    pub fn commit(&mut self) {
        if self.len & 7 != 0 {
            self.flush(self.len & !7);
        }
        // The text is in memory before the header that vouches for it.
        self.mem.order();
        let sum = checksum(&self.mem, self.owner, self.len);
        let at = self.owner.offset();
        self.mem.store(at + 16, word(self.len as u32, sum));
        // And that one before the number by which it is found: an old length
        // may fit the new text.
        self.mem.order();
        self.mem.store(at, u64::from_le_bytes(self.owner.magic()));
        self.mem.order();
    }
}

/// A line that is being put together.
struct Parts<'w, M>(&'w mut Writer<M>);

impl<M: Memory> fmt::Write for Parts<'_, M> {
    fn write_str(&mut self, part: &str) -> fmt::Result {
        self.0.part(part);
        Ok(())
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
    /// Octets that are to be 0 aren't: 12 to 15, or 24 to 31 of the kernel's.
    Reserved,
    /// The checksum doesn't match: the writer was cut off, or something
    /// wrote over the record.
    Checksum,
}

/// A record that was whole when [`read`] looked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    owner: Owner,
    len: usize,
}

/// Reads `owner`'s record and checks all of it.
pub fn read(mem: &impl Memory, owner: Owner) -> Result<Record, Refused> {
    let at = owner.offset();
    if mem.load(at).to_le_bytes() != owner.magic() {
        return Err(Refused::Nothing);
    }
    let (version, zero) = pair(mem, owner, 8);
    if version != VERSION {
        return Err(Refused::Version(version));
    }
    let (length, sum) = pair(mem, owner, 16);
    let len = length as usize;
    if len > owner.capacity() {
        return Err(Refused::TooLong(length));
    }
    if zero != 0 || owner == Owner::Kernel && mem.load(at + COUNTS) != 0 {
        return Err(Refused::Reserved);
    }
    if checksum(mem, owner, len) != sum {
        return Err(Refused::Checksum);
    }
    Ok(Record { owner, len })
}

impl Record {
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
