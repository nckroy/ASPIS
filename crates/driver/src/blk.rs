// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A disk behind `aspis.block` (ADR 0075, rule 6): one client, or two that each
//! have a place of their own, and one request at a time. [`Disk`] is the same
//! for every disk, and [`Medium`] is what it wants of one. A virtio disk (VIRTIO
//! 1.4, section 5.2) is one here, and an SD card in [`crate::sd`].
//!
//! **What a disk that fails may have lost** is the one thing here that a
//! client can't see for itself. Two flags keep it:
//!
//! - *dirty*: something was written since the last flush that the disk
//!   completed;
//! - *doubt*: the disk was reset while dirty, by a request that says nothing
//!   of writes. The next write or flush says it, and doesn't reach the disk.
//!
//! **A disk may have two places** ([`Disk::start_shared`]; ADR 0111), one for each
//! role that a client's grant can have: [`STORE`] and [`BOOT`]. A place has a client
//! at a time, with a buffer, both flags and an area of the disk of its own. The
//! areas come from the partition table, which nobody may write, so they hold for
//! the whole run:
//!
//! | Role | Reads | Writes |
//! |---|---|---|
//! | [`STORE`] | All | The store's partition |
//! | [`BOOT`] | The table, and what is between it and the store | What is between them |
//!
//! Without a store that is certain, nobody writes, and [`BOOT`] reads nothing
//! either. **What one client does never costs the other a write without a word:**
//! an `open` resets the disk only as long as the other place was never opened, and
//! whatever else resets it, or fails to flush it, leaves the other client's writes
//! in doubt too.
//!
//! **Each request has a limit** ([`REQUEST_MS`], [`FLUSH_MS`]). A disk that
//! misses it, or breaks its queue, is reset, for which it has
//! [`RESET_MS`] more. A disk that can't be reset, or that comes back as
//! another one, ends the driver ([`Ended`]).
//!
//! **Without the feature `FLUSH` a virtio disk is read-only:** nothing would
//! show when a write is durable.

use core::fmt::{self, Display};
use core::ops::Range;

use aspis_gpt::{Guid, ReadError, Scratch, Sector, SectorReader};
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
const _: () = assert!(SECTOR == aspis_gpt::SECTOR_SIZE);
/// A client's buffer, and the driver's own of the same size.
pub const BUFFER: usize = 256 << 10;
/// Most sectors of one request, for a disk behind an IOMMU (input/output
/// memory management unit), and for one that isn't: there the pages of the
/// driver's buffer needn't follow each other, and one request has one page.
const MOST: u32 = (BUFFER / SECTOR) as u32;
const MOST_IN_A_PAGE: u32 = (aspis_virtio::memory::PAGE / SECTOR) as u32;

/// The roles of the clients of a disk with two places, which the boot manifest gives
/// with their grants: whoever has the store, and whoever has the systems that the
/// machine starts from.
pub const STORE: u32 = 1;
pub const BOOT: u32 = aspis_boot::check::BOOT_ROLE;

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
    /// Its partition table can't be read, so nobody knows who may write where.
    Table,
}

impl<F: Display> Display for Ended<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Ended::Fault(e) => write!(f, "the disk doesn't start: {e}"),
            Ended::Changed => f.write_str("the disk came back as another one"),
            Ended::Table => f.write_str("the disk's partition table can't be read"),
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

/// What the clients of one role have of the disk, but for their buffer.
#[derive(Clone, Default)]
struct Place {
    /// The client that opened it last. **Nobody says when that is gone,** so a place
    /// that was opened stays so.
    owner: Option<u64>,
    dirty: bool,
    doubt: bool,
    /// The sectors that a request may be in: whole in one of these.
    reads: [Range<u64>; 2],
    writes: Range<u64>,
}

/// The places of [`STORE`], which is also the one of a disk that has no other, and
/// of [`BOOT`].
const FIRST: usize = 0;
const SECOND: usize = 1;

/// The disk, and the clients that have it. A client is a number that no other
/// has: its session's.
pub struct Disk<D, B> {
    pub device: D,
    /// The buffer of the first place, and of the second, if there is one.
    pub buffer: B,
    pub second: Option<B>,
    facts: Facts,
    places: [Place; 2],
    /// Whose calls these are ([`Disk::turn_to`]).
    now: usize,
    /// The disk's answer, once it gave one: a serial number, or that it has
    /// none.
    serial: Option<Option<Serial>>,
    /// Each request's number.
    number: u32,
    lines: u32,
}

impl<D: Medium, B: Buffer> Disk<D, B> {
    /// Resets the disk, looks at it, and asks for its serial number. A disk
    /// that doesn't tell that is still used. It has one place, with all of the disk.
    pub fn start(mut device: D, buffer: B) -> Result<Disk<D, B>, Ended<D::Fault>> {
        let facts = device.restart().map_err(|e| {
            device.failed(&e);
            Ended::Fault(e)
        })?;
        let mut places: [Place; 2] = Default::default();
        places[FIRST].reads[0] = 0..facts.sectors;
        places[FIRST].writes = 0..facts.sectors;
        let mut disk = Disk {
            device,
            buffer,
            second: None,
            facts,
            places,
            now: FIRST,
            serial: None,
            number: 0,
            lines: 0,
        };
        match disk.serial() {
            Err(Error::Ended(e)) => Err(e),
            _ => Ok(disk),
        }
    }

    /// The same for a disk with two places, whose areas its partition table gives.
    /// It looks at that once: at a disk that fails, a look takes longer than a call
    /// may.
    pub fn start_shared(device: D, store: B, boot: B) -> Result<Disk<D, B>, Ended<D::Fault>> {
        let mut disk = Disk::start(device, store)?;
        disk.second = Some(boot);
        disk.places[FIRST].writes = 0..0;
        let mut table = Table {
            disk: &mut disk,
            unread: false,
            ended: None,
        };
        let found = aspis_gpt::find(&mut table, &mut Scratch::new(), Guid::ASPIS_STORE);
        match (table.ended, found) {
            (Some(why), _) => return Err(why),
            (None, Ok(found)) => {
                let (store, (first, last)) = (found.partition, found.usable);
                // A backup may have it that a partition can be where the first table is.
                let first = first.max(aspis_gpt::FRONT_SECTORS as u64);
                disk.places[FIRST].writes = store.first..store.last + 1;
                disk.places[SECOND].writes = first..store.first;
                disk.places[SECOND].reads = [0..store.first, last + 1..disk.facts.sectors];
            }
            // Somebody who reads it later may find a store there after all.
            (None, Err(_)) if table.unread => return Err(Ended::Table),
            (None, Err(why)) => disk.device.say(format_args!(
                "no certain store, so nobody writes to this disk: {why}"
            )),
        }
        Ok(disk)
    }

    /// Says that the calls from here on are those of a client whose grant has this
    /// role. False if it has no place here. Then none of its calls may be made.
    pub fn turn_to(&mut self, role: Option<u32>) -> bool {
        self.now = match role {
            _ if self.second.is_none() => FIRST,
            Some(STORE) => FIRST,
            Some(BOOT) => SECOND,
            _ => return false,
        };
        true
    }

    /// The buffer of the place whose turn it is.
    pub fn its_buffer(&mut self) -> &mut B {
        buffer_of(&mut self.buffer, &mut self.second, self.now)
    }

    fn place(&mut self) -> &mut Place {
        &mut self.places[self.now]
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
            open: self.places[self.now].owner == Some(who),
        }
    }

    /// Gives the place to `who`, with a clean count and an empty buffer.
    /// Nobody has a copy of the buffer then: the caller makes one.
    pub fn open(&mut self, who: u64) -> Result<(), Ended<D::Fault>> {
        self.place().owner = None;
        self.its_buffer().take_back();
        // A reset could lose what the other client wrote.
        if self.places.iter().all(|p| p.owner.is_none()) {
            self.reset()?;
        }
        self.its_buffer().clear();
        let place = self.place();
        (place.dirty, place.doubt) = (false, false);
        place.owner = Some(who);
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
        let place = &self.places[self.now];
        if !place.reads.iter().any(|r| holds(r, sector, sectors)) {
            return Err(Error::OutOfRange);
        }
        let number = self.next();
        let to = buffer_of(&mut self.buffer, &mut self.second, self.now);
        let give = |n, piece: &[u8]| to.write(at + n, piece);
        self.device
            .read(number, sector, octets, give)
            .or_else(|why| {
                self.failed(why)?;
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
        if !holds(&self.places[self.now].writes, sector, sectors) {
            return Err(Error::OutOfRange);
        }
        if self.facts.read_only {
            return Err(Error::ReadOnly);
        }
        self.tell()?;
        self.place().dirty = true;
        let number = self.next();
        let from = buffer_of(&mut self.buffer, &mut self.second, self.now);
        let take = |n, piece: &mut [u8]| from.read(at + n, piece);
        self.device
            .write(number, sector, octets, take)
            .or_else(|why| {
                let all = self.failed(why)?;
                if all {
                    // This answer tells it.
                    let place = self.place();
                    (place.dirty, place.doubt) = (false, false);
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
        self.place().dirty = false;
        done.or_else(|why| {
            self.failed(why)?;
            // It was to be the other client's flush as well, reset or not.
            self.doubts();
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
                self.failed(why)?;
                Err(Error::DeviceFailed { all: false })
            }
        }
    }

    fn next(&mut self) -> u32 {
        self.number = self.number.wrapping_add(1);
        self.number
    }

    fn owned_by(&self, who: u64) -> Result<(), Error<D::Fault>> {
        match self.places[self.now].owner {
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
        let place = self.place();
        if !place.doubt {
            return Ok(());
        }
        (place.dirty, place.doubt) = (false, false);
        Err(Error::DeviceFailed { all: true })
    }

    /// Leaves in doubt whatever was written and not flushed, whoever wrote it.
    fn doubts(&mut self) {
        for place in &mut self.places {
            place.doubt |= place.dirty;
        }
    }

    /// Logs a failure, and resets the disk where only that helps, which leaves the
    /// doubt. Whether it did.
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
        self.doubts();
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

/// The buffer of the place `now`. The first has the only one of a disk with one place.
fn buffer_of<'b, B>(first: &'b mut B, second: &'b mut Option<B>, now: usize) -> &'b mut B {
    match second {
        Some(second) if now == SECOND => second,
        _ => first,
    }
}

/// Whether the sectors are all in the area. [`Disk::range`] has checked that they
/// are on the disk.
fn holds(area: &Range<u64>, sector: u64, sectors: u32) -> bool {
    area.start <= sector && sector.saturating_add(sectors.into()) <= area.end
}

/// The disk, for the reader of its partition table.
struct Table<'d, D: Medium, B> {
    disk: &'d mut Disk<D, B>,
    /// Some sector couldn't be read.
    unread: bool,
    /// The disk didn't come back after that.
    ended: Option<Ended<D::Fault>>,
}

impl<D: Medium, B: Buffer> SectorReader for Table<'_, D, B> {
    fn sectors(&self) -> u64 {
        self.disk.facts.sectors
    }

    fn read(&mut self, lba: u64, into: &mut Sector) -> Result<(), ReadError> {
        if self.ended.is_some() {
            return Err(ReadError);
        }
        let number = self.disk.next();
        let give = |n: usize, piece: &[u8]| {
            if let Some(to) = into.get_mut(n..n + piece.len()) {
                to.copy_from_slice(piece);
            }
        };
        let read = self.disk.device.read(number, lba, SECTOR_SIZE, give);
        read.map_err(|why| {
            self.unread = true;
            // The backup may be right, and is read next.
            self.ended = self.disk.failed(why).err();
            ReadError
        })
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
