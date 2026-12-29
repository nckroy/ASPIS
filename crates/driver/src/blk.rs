// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A disk behind `aspis.block` (ADR 0075, rule 6): one client, and one request
//! at a time. [`Disk`] is the same for every disk, and [`Medium`] is what it
//! wants of one. A virtio disk (VIRTIO 1.4, section 5.2) is one here, and an SD
//! card in [`crate::sd`].
//!
//! **What a disk that fails may have lost** is the one thing here that a
//! client can't see for itself. Two flags keep it:
//!
//! - *dirty*: something was written since the last flush that the disk
//!   completed;
//! - *doubt*: the disk was reset while dirty, by a request that says nothing
//!   of writes. The next write or flush says it, and doesn't reach the disk.
//!
//! **Each request has a limit** ([`REQUEST_MS`], [`FLUSH_MS`]). A disk that
//! misses it, or breaks its queue, is reset, for which it has
//! [`RESET_MS`] more. A disk that can't be reset, or that comes back as
//! another one, ends the driver ([`Ended`]).
//!
//! **Without the feature `FLUSH` a virtio disk is read-only:** nothing would
//! show when a write is durable.

use core::fmt::{self, Display};

use aspis_interfaces::aspis::block::v1::consts::SECTOR_SIZE;
use aspis_virtio::queue::RINGS;
use aspis_virtio::{Broken, Fault, Features, Refused, Registers, Segment, Shared, Transport};

use crate::device::watch;
use crate::virtio::Shape;
use crate::{Buffer, Device};

/// How long a request may take, in milliseconds.
pub const REQUEST_MS: u64 = 5_000;
/// How long a flush may take: a disk may have much to write.
pub const FLUSH_MS: u64 = 15_000;
/// How long a reset may take.
pub const RESET_MS: u64 = aspis_virtio::transport::RESET_MS;
/// The longest that one call takes, at a disk that fails.
pub const LONGEST_MS: u64 = FLUSH_MS + RESET_MS;

/// A sector, in octets.
pub const SECTOR: usize = SECTOR_SIZE as usize;
/// The client's buffer, and the driver's own of the same size.
pub const BUFFER: usize = 256 << 10;
/// Most sectors of one request, for a disk behind an IOMMU (input/output
/// memory management unit), and for one that isn't: there the pages of the
/// driver's buffer needn't follow each other, and one request has one page.
const MOST: u32 = (BUFFER / SECTOR) as u32;
const MOST_IN_A_PAGE: u32 = (aspis_virtio::memory::PAGE / SECTOR) as u32;

/// The shared memory: a page of rings, one with the request's header and
/// status, and the data.
const HEADER: usize = RINGS;
const HEADER_OCTETS: u32 = 16;
const STATUS: usize = HEADER + 64;
/// Where the data starts.
pub const DATA: usize = RINGS + aspis_virtio::memory::PAGE;
/// How many pages all of it takes.
pub const PAGES: u64 = 2 + (BUFFER / aspis_virtio::memory::PAGE) as u64;
/// What the driver wants of its device.
pub const SHAPE: Shape<1> = Shape {
    parts: &[1, 1, PAGES - 2],
    rings: [0],
    counts_reads: [false],
    features: Features {
        needed: 0,
        wanted: feature::SIZE_MAX | feature::READ_ONLY | feature::FLUSH,
    },
    configuration: false,
};

/// The device's features.
pub mod feature {
    pub const SIZE_MAX: u64 = 1 << 1;
    pub const READ_ONLY: u64 = 1 << 5;
    pub const FLUSH: u64 = 1 << 9;
}

/// The device's configuration.
pub mod field {
    pub const CAPACITY: u32 = 0;
    pub const SIZE_MAX: u32 = 8;
}

/// The kinds of request.
pub mod kind {
    pub const IN: u32 = 0;
    pub const OUT: u32 = 1;
    pub const FLUSH: u32 = 4;
    pub const GET_ID: u32 = 8;
}

/// What the disk says of a request.
pub mod status {
    pub const OK: u8 = 0;
    pub const FAILED: u8 = 1;
    pub const UNSUPPORTED: u8 = 2;
    /// What the driver puts there first, and no disk says.
    pub const NONE: u8 = 0xff;
}

/// A serial number's most octets.
pub const SERIAL: usize = 20;
/// How many lines a run logs about requests that failed.
const LINES: u32 = 64;

/// Why a call failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error<F = Fault> {
    OutOfRange,
    ReadOnly,
    NotOpen,
    /// `all`: every write since the last flush that answered ok is in doubt.
    DeviceFailed {
        all: bool,
    },
    /// The driver can't go on.
    Ended(Ended<F>),
}

/// Why the driver can't go on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended<F = Fault> {
    /// The disk doesn't start, or doesn't come back from a reset.
    Fault(F),
    /// After a reset it has another size, or other limits, or says that it is
    /// another one.
    Changed,
}

impl<F: Display> Display for Ended<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Ended::Fault(e) => write!(f, "the disk doesn't start: {e}"),
            Ended::Changed => f.write_str("the disk came back as another one"),
        }
    }
}

impl<F> From<Ended<F>> for Error<F> {
    fn from(e: Ended<F>) -> Error<F> {
        Error::Ended(e)
    }
}

/// Why a virtio disk's request failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failed {
    /// The disk said so, and goes on: the status.
    Said(u8),
    /// Only a reset helps with the rest.
    Fault(Fault),
    Broken(Broken),
    Refused(Refused),
    /// It says that it is done, and gave no status that there is.
    Status(u8),
    /// It says that it wrote only this many octets.
    Short(u32),
    Late,
}

impl Display for Failed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Failed::Said(s) => write!(f, "it refused a request with the status {s}"),
            Failed::Fault(e) => e.fmt(f),
            Failed::Broken(e) => e.fmt(f),
            Failed::Refused(e) => e.fmt(f),
            Failed::Status(s) => write!(f, "it finished a request with the status {s:#x}"),
            Failed::Short(n) => write!(f, "it finished a request with only {n} octets"),
            Failed::Late => f.write_str("it didn't answer in time"),
        }
    }
}

/// What the disk is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Facts {
    pub sectors: u64,
    /// The most of one request, which has to fit in [`BUFFER`].
    pub max_sectors: u32,
    pub read_only: bool,
    /// What tells it from another disk of its size, for one that somebody can
    /// take out. Zeros say that it has nothing of the kind.
    pub identity: [u8; IDENTITY],
}

/// The octets of [`Facts::identity`].
pub const IDENTITY: usize = 15;

/// A disk that does one request at a time. The ranges that it gets are on it,
/// and no longer than it said.
pub trait Medium {
    /// Why it doesn't start.
    type Fault: Copy + fmt::Debug + Display + PartialEq;
    /// Why a request failed.
    type Failed: Display;

    /// Whether the disk refused the request and goes on. After every other
    /// failure only [`Medium::restart`] helps.
    fn refused(why: &Self::Failed) -> bool;

    /// Resets the disk, lets it work, and says what it is.
    fn restart(&mut self) -> Result<Facts, Self::Fault>;

    /// Reads `octets` octets from `sector`, and hands them to `give` in pieces,
    /// with how many went before. `number` is the request's.
    fn read(
        &mut self,
        number: u32,
        sector: u64,
        octets: u32,
        give: impl FnMut(usize, &[u8]),
    ) -> Result<(), Self::Failed>;

    /// Writes them, as `take` fills the pieces.
    fn write(
        &mut self,
        number: u32,
        sector: u64,
        octets: u32,
        take: impl FnMut(usize, &mut [u8]),
    ) -> Result<(), Self::Failed>;

    /// Makes every write that it finished durable.
    fn flush(&mut self, number: u32) -> Result<(), Self::Failed>;

    /// Its serial number, or that it has none.
    fn serial(&mut self, number: u32) -> Result<Option<Serial>, Self::Failed>;

    /// Logs that it failed. It comes before the reset.
    fn failed(&mut self, why: &dyn Display);

    /// Logs a line.
    fn say(&mut self, what: fmt::Arguments<'_>);
}

/// What `info` answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Info {
    pub sectors: u64,
    pub max_sectors: u32,
    pub read_only: bool,
    pub open: bool,
}

/// A serial number, up to its first octet that is 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Serial {
    octets: [u8; SERIAL],
    len: usize,
}

impl Serial {
    /// `None` for an empty one.
    pub fn of(octets: [u8; SERIAL]) -> Option<Serial> {
        let len = octets.iter().position(|&o| o == 0).unwrap_or(SERIAL);
        (len > 0).then_some(Serial { octets, len })
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.octets.get(..self.len).unwrap_or_default()
    }
}

/// The disk, and the client that has it. A client is a number that no other
/// has: its session's.
pub struct Disk<D, B> {
    pub device: D,
    pub buffer: B,
    facts: Facts,
    owner: Option<u64>,
    dirty: bool,
    doubt: bool,
    /// The disk's answer, once it gave one: a serial number, or that it has
    /// none.
    serial: Option<Option<Serial>>,
    /// Each request's number.
    number: u32,
    lines: u32,
}

impl<D: Medium, B: Buffer> Disk<D, B> {
    /// Resets the disk, looks at it, and asks for its serial number. A disk
    /// that doesn't tell that is still used.
    pub fn start(mut device: D, buffer: B) -> Result<Disk<D, B>, Ended<D::Fault>> {
        let facts = device.restart().map_err(|e| {
            device.failed(&e);
            Ended::Fault(e)
        })?;
        let mut disk = Disk {
            device,
            buffer,
            facts,
            owner: None,
            dirty: false,
            doubt: false,
            serial: None,
            number: 0,
            lines: 0,
        };
        match disk.serial() {
            Err(Error::Ended(e)) => Err(e),
            _ => Ok(disk),
        }
    }

    pub fn info(&self, who: u64) -> Info {
        let Facts {
            sectors,
            max_sectors,
            read_only,
            ..
        } = self.facts;
        Info {
            sectors,
            max_sectors,
            read_only,
            open: self.owner == Some(who),
        }
    }

    /// Gives the disk to `who`, with a clean count and an empty buffer.
    /// Nobody has a copy of the buffer then: the caller makes one.
    pub fn open(&mut self, who: u64) -> Result<(), Ended<D::Fault>> {
        self.owner = None;
        self.buffer.take_back();
        self.reset()?;
        self.buffer.clear();
        (self.dirty, self.doubt) = (false, false);
        self.owner = Some(who);
        Ok(())
    }

    pub fn read(
        &mut self,
        who: u64,
        sector: u64,
        sectors: u32,
        offset: u32,
    ) -> Result<(), Error<D::Fault>> {
        self.owned_by(who)?;
        let (at, octets) = self.range(sector, sectors, offset)?;
        let number = self.next();
        let to = &mut self.buffer;
        let give = |n, piece: &[u8]| to.write(at + n, piece);
        self.device
            .read(number, sector, octets, give)
            .or_else(|why| {
                self.failed_apart(why)?;
                Err(Error::DeviceFailed { all: false })
            })
    }

    pub fn write(
        &mut self,
        who: u64,
        sector: u64,
        sectors: u32,
        offset: u32,
    ) -> Result<(), Error<D::Fault>> {
        self.owned_by(who)?;
        let (at, octets) = self.range(sector, sectors, offset)?;
        if self.facts.read_only {
            return Err(Error::ReadOnly);
        }
        self.tell()?;
        self.dirty = true;
        let number = self.next();
        let from = &mut self.buffer;
        let take = |n, piece: &mut [u8]| from.read(at + n, piece);
        self.device
            .write(number, sector, octets, take)
            .or_else(|why| {
                let all = self.failed(why)?;
                if all {
                    self.dirty = false;
                }
                Err(Error::DeviceFailed { all })
            })
    }

    pub fn flush(&mut self, who: u64) -> Result<(), Error<D::Fault>> {
        self.owned_by(who)?;
        if self.facts.read_only {
            return Ok(());
        }
        self.tell()?;
        let number = self.next();
        let done = self.device.flush(number);
        // Whatever it says: a failure is told now, and not again.
        self.dirty = false;
        done.or_else(|why| {
            self.failed(why)?;
            Err(Error::DeviceFailed { all: true })
        })
    }

    /// The disk's serial number, if it has one.
    pub fn serial(&mut self) -> Result<Option<Serial>, Error<D::Fault>> {
        if let Some(known) = self.serial {
            return Ok(known);
        }
        let number = self.next();
        match self.device.serial(number) {
            Ok(answer) => {
                self.serial = Some(answer);
                Ok(answer)
            }
            Err(why) => {
                self.failed_apart(why)?;
                Err(Error::DeviceFailed { all: false })
            }
        }
    }

    fn next(&mut self) -> u32 {
        self.number = self.number.wrapping_add(1);
        self.number
    }

    fn owned_by(&self, who: u64) -> Result<(), Error<D::Fault>> {
        match self.owner {
            Some(o) if o == who => Ok(()),
            _ => Err(Error::NotOpen),
        }
    }

    /// Where the sectors are in the buffer, and how many octets they have.
    fn range(
        &self,
        sector: u64,
        sectors: u32,
        offset: u32,
    ) -> Result<(usize, u32), Error<D::Fault>> {
        let end = sector.checked_add(sectors.into());
        let on_the_disk = end.is_some_and(|e| e <= self.facts.sectors);
        if sectors == 0 || sectors > self.facts.max_sectors || !on_the_disk {
            return Err(Error::OutOfRange);
        }
        // At most the buffer's size, by `max_sectors`.
        let octets = sectors * SECTOR_SIZE;
        let end = u64::from(offset) + u64::from(octets);
        if !offset.is_multiple_of(SECTOR_SIZE) || end > BUFFER as u64 {
            return Err(Error::OutOfRange);
        }
        Ok((offset as usize, octets))
    }

    /// Says once that writes may have been lost.
    fn tell(&mut self) -> Result<(), Error<D::Fault>> {
        if !self.doubt {
            return Ok(());
        }
        (self.dirty, self.doubt) = (false, false);
        Err(Error::DeviceFailed { all: true })
    }

    /// Handles the failure of a request that says nothing of writes: a reset
    /// that may have lost some leaves the doubt.
    fn failed_apart(&mut self, why: D::Failed) -> Result<(), Ended<D::Fault>> {
        self.doubt |= self.failed(why)? && self.dirty;
        Ok(())
    }

    /// Logs a failure, and resets the disk where only that helps. Whether it
    /// did.
    fn failed(&mut self, why: D::Failed) -> Result<bool, Ended<D::Fault>> {
        self.lines = self.lines.saturating_add(1);
        match self.lines {
            ..=LINES => self.device.failed(&why),
            n if n == LINES + 1 => self.device.say(format_args!("logs no more failures")),
            _ => {}
        }
        if D::refused(&why) {
            return Ok(false);
        }
        self.reset()?;
        Ok(true)
    }

    fn reset(&mut self) -> Result<(), Ended<D::Fault>> {
        match self.device.restart() {
            Ok(facts) if facts == self.facts => Ok(()),
            Ok(_) => Err(Ended::Changed),
            Err(e) => {
                self.device.failed(&e);
                Err(Ended::Fault(e))
            }
        }
    }
}

impl<D: Device<1>> Medium for D {
    type Fault = Fault;
    type Failed = Failed;

    fn refused(why: &Failed) -> bool {
        matches!(why, Failed::Said(_))
    }

    fn restart(&mut self) -> Result<Facts, Fault> {
        self.settle()?;
        let translated = self.translated();
        let facts = facts(self.held().transport, translated)?;
        self.run()?;
        Ok(facts)
    }

    fn read(
        &mut self,
        number: u32,
        sector: u64,
        octets: u32,
        mut give: impl FnMut(usize, &[u8]),
    ) -> Result<(), Failed> {
        let data = Segment::writable(DATA, octets);
        request(self, number, kind::IN, sector, Some(data), REQUEST_MS)?;
        let from = self.held().memory;
        pieces(octets, |n, piece| {
            from.copy_out(DATA + n, piece);
            give(n, piece);
        });
        Ok(())
    }

    fn write(
        &mut self,
        number: u32,
        sector: u64,
        octets: u32,
        mut take: impl FnMut(usize, &mut [u8]),
    ) -> Result<(), Failed> {
        let to = self.held().memory;
        pieces(octets, |n, piece| {
            take(n, piece);
            to.copy_in(DATA + n, piece);
        });
        let data = Segment::readable(DATA, octets);
        request(self, number, kind::OUT, sector, Some(data), REQUEST_MS)
    }

    fn flush(&mut self, number: u32) -> Result<(), Failed> {
        request(self, number, kind::FLUSH, 0, None, FLUSH_MS)
    }

    fn serial(&mut self, number: u32) -> Result<Option<Serial>, Failed> {
        self.held().memory.copy_in(DATA, &[0; SERIAL]);
        let data = Segment::writable(DATA, SERIAL as u32);
        match request(self, number, kind::GET_ID, 0, Some(data), REQUEST_MS) {
            Ok(()) => {
                let mut octets = [0; SERIAL];
                self.held().memory.copy_out(DATA, &mut octets);
                Ok(Serial::of(octets))
            }
            Err(Failed::Said(status::UNSUPPORTED)) => Ok(None),
            Err(why) => Err(why),
        }
    }

    fn failed(&mut self, why: &dyn Display) {
        Device::failed(self, why);
    }

    fn say(&mut self, what: fmt::Arguments<'_>) {
        Device::say(self, what);
    }
}

/// One request to a virtio disk, and the wait for its end.
fn request(
    device: &mut impl Device<1>,
    number: u32,
    kind: u32,
    sector: u64,
    data: Option<Segment>,
    limit_ms: u64,
) -> Result<(), Failed> {
    let start = device.now_ms();
    let held = device.held();
    let ([queue], memory) = (held.queues, held.memory);
    memory.store32(HEADER, kind);
    memory.store32(HEADER + 4, 0);
    memory.store64(HEADER + 8, sector);
    memory.store8(STATUS, status::NONE);
    let header = Segment::readable(HEADER, HEADER_OCTETS);
    let end = Segment::writable(STATUS, 1);
    let submitted = match data {
        Some(data) => queue.submit(memory, &[header, data, end], number),
        None => queue.submit(memory, &[header, end], number),
    };
    submitted.map_err(Failed::Refused)?;
    let told = held.transport.notify(memory, queue);
    told.map_err(Failed::Fault)?;
    let written = data.filter(|d| d.writable).map_or(0, |d| d.octets) + 1;
    let done = watch(device, start, limit_ms, |device| {
        let held = device.held();
        let ([queue], memory) = (held.queues, held.memory);
        let done = queue.poll(memory).map_err(Failed::Broken)?;
        if let Some(c) = done.as_slice().first() {
            // One request is out, and the queue holds a completion to it.
            debug_assert_eq!(c.tag, number);
            return match memory.load8(STATUS) {
                status::OK if c.octets < written => Err(Failed::Short(c.octets)),
                status::OK => Ok(Some(())),
                s @ (status::FAILED | status::UNSUPPORTED) => Err(Failed::Said(s)),
                s => Err(Failed::Status(s)),
            };
        }
        if held.transport.needs_reset() {
            return Err(Failed::Fault(Fault::NeedsReset));
        }
        Ok(None)
    })?;
    done.ok_or(Failed::Late)
}

fn facts<R: Registers>(transport: &mut Transport<R>, translated: bool) -> Result<Facts, Fault> {
    let features = transport.features();
    let has = |f: u64| features & f != 0;
    let (sectors, longest) = transport.configuration(|c| {
        let longest = if has(feature::SIZE_MAX) {
            c.read32(field::SIZE_MAX)?
        } else {
            u32::MAX
        };
        Some((c.read64(field::CAPACITY)?, longest))
    })?;
    let most = if translated { MOST } else { MOST_IN_A_PAGE };
    let max_sectors = most.min(longest / SECTOR_SIZE);
    // A disk that takes no whole sector at once is of no use.
    if max_sectors == 0 {
        return Err(Fault::Configuration);
    }
    Ok(Facts {
        sectors,
        max_sectors,
        read_only: has(feature::READ_ONLY) || !has(feature::FLUSH),
        identity: [0; IDENTITY],
    })
}

/// Copies `octets` octets by way of private memory, in pieces: `copy` gets
/// how many went before, and the next piece.
fn pieces(octets: u32, mut copy: impl FnMut(usize, &mut [u8])) {
    let mut piece = [0; aspis_virtio::memory::PAGE];
    let mut before = 0;
    while before < octets as usize {
        let n = piece.len().min(octets as usize - before);
        copy(before, piece.get_mut(..n).unwrap_or_default());
        before += n;
    }
}
