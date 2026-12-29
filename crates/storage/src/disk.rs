// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The disk under the volume: a session of `aspis.block/1` as a
//! [`SectorReader`], to find the partition, and then as a [`BlockDevice`],
//! for the store.
//!
//! **What was written and not flushed is this side's to know.** The driver
//! counts it for one session of one of its runs, and no answer of its can
//! cover the end of either (`aspis.block`, "What a client must conclude by
//! itself"). So [`Disk`] has a flag of its own, `dirty`: set before each
//! `write` goes out, cleared by each `flush` that answered ok.
//!
//! **A lost session is replaced once in each operation.** The driver was
//! restarted, or another client took the disk over. What happens next
//! depends on what was unflushed:
//!
//! | Before the loss | The operation |
//! |---|---|
//! | Nothing unflushed | Is done again, once, on a new session |
//! | Something unflushed, and it is a read | The same. The next write or flush then fails, without reaching the disk |
//! | Something unflushed, and it is a write or a flush | Fails |
//!
//! So a lost write is always reported, once, and never by a read: the store
//! goes on after a read that failed, and stops after a write that did
//! ([`BlockDevice::write`]). Writing the same block again is no harm, so a
//! write with nothing unflushed before it can be repeated, though nobody
//! knows whether the first one landed.
//!
//! **A driver that doesn't answer costs one limit in each turn.** The whole
//! operation has one ([`BlockSession::begin`]). A request that runs into it
//! isn't made again: its outcome isn't known, and the session is given up.
//! Every further operation of the same turn fails at once ([`Line`]). The
//! next turn opens the disk again. That comes after whatever the driver
//! still does for the old session, since it does one request at a time, and
//! ends it.
//!
//! **A disk that somebody changed isn't written.** A card can be taken out, and
//! another one put in its place while the driver starts again. What the store
//! would write next has its place on the old one, and would destroy what the new
//! one has there. So the serial number is asked for when the disk is opened, and
//! each new session has to give the same one, or the same answer that there is
//! none. If nobody could say at first, only the size is compared.
//!
//! **The question for the serial number does no harm to what was written.**
//! One that isn't answered in time leaves the session as it is, unlike every
//! other request: whatever the driver does with it later changes nothing on the
//! disk. A session that is really gone is replaced as before a read.

use core::cell::Cell;

use aspis_gpt::{Partition, ReadError, SECTOR_SIZE, Sector, SectorReader};
use aspis_store::{BLOCK_SIZE, Block, BlockDevice, IoError, format::MIN_BLOCKS};

/// The sectors of one block.
pub const BLOCK_SECTORS: u32 = (BLOCK_SIZE / SECTOR_SIZE) as u32;

/// The longest serial number of a disk, in octets.
pub const MAX_SERIAL: usize = 20;

/// A disk's serial number, as the disk gives it. It isn't empty.
pub type Serial = idl_rt::kernel::Bytes<MAX_SERIAL>;

/// A block device whose disk may have a serial number.
pub trait HasSerial: BlockDevice {
    /// The disk's serial number. None when the disk has none, or when its
    /// driver knows no such question. An error when it couldn't be asked, so
    /// that nobody knows. Neither changes what the volume can do.
    fn serial(&mut self) -> Result<Option<Serial>, IoError>;
}

/// What `aspis.block`'s `info` says.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Info {
    /// How many sectors the disk has.
    pub sectors: u64,
    /// The most that one request may ask for.
    pub max_sectors: u32,
    /// Whether it can't be written.
    pub read_only: bool,
    /// Whether this session has the disk.
    pub open: bool,
}

/// What a new session has.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Opened {
    /// The answer to an `info` after the `open`.
    pub info: Info,
    /// The buffer's size in octets.
    pub buffer: u32,
}

/// Why a request of the session failed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Failed {
    /// The session is gone, or no longer has the disk, or nobody knows what
    /// came of the request.
    Lost,
    /// The operation's limit passed. Nobody knows what came of the request.
    Late,
    /// `device_failed`.
    Device {
        /// Every write since the last flush is in doubt, and not only this
        /// one.
        all: bool,
    },
    /// `out_of_range`.
    OutOfRange,
    /// `read_only`.
    ReadOnly,
}

/// A client's end of `aspis.block/1`: one session at a time, and the buffer
/// that it shares with the driver, of which it uses the start.
///
/// [`calls::Driver`](crate::calls::Driver) is the one that calls.
pub trait BlockSession {
    /// Starts an operation: all that follows, up to the next one, shares one
    /// limit.
    fn begin(&mut self);

    /// Gives up the session there was, if any, and makes a new one: binds,
    /// opens the disk, maps the buffer, and asks for the `info` last.
    fn connect(&mut self) -> Result<Opened, Failed>;

    /// `info`.
    fn info(&mut self) -> Result<Info, Failed>;

    /// `read`, to the start of the buffer.
    fn read(&mut self, sector: u64, sectors: u32) -> Result<(), Failed>;

    /// `write`, from the start of the buffer.
    fn write(&mut self, sector: u64, sectors: u32) -> Result<(), Failed>;

    /// `flush`.
    fn flush(&mut self) -> Result<(), Failed>;

    /// `serial`. It needs no open disk. None when the driver knows no such
    /// method, or this server wasn't granted it: then no later answer says
    /// more.
    fn serial(&mut self) -> Result<Option<Serial>, Failed>;

    /// Copies out of the start of the buffer. Only right after a `read` that
    /// answered ok: at any other time the buffer may be gone, and the
    /// process then faults.
    fn copy_out(&mut self, into: &mut [u8]) -> Result<(), Failed>;

    /// Copies to the start of the buffer. Only right after an `info` or a
    /// `connect` that said that the session has the disk.
    fn copy_in(&mut self, from: &[u8]) -> Result<(), Failed>;
}

/// What the server and those that the store owns tell each other: when a
/// turn begins, and whether the disk's driver can be reached. The server
/// can't reach into the store to ask, or to say, that.
#[derive(Debug, Default)]
pub struct Line {
    stuck: Cell<bool>,
    away: Cell<bool>,
    turns: Cell<u64>,
}

impl Line {
    /// A line on which nothing has happened.
    pub const fn new() -> Self {
        Self {
            stuck: Cell::new(false),
            away: Cell::new(false),
            turns: Cell::new(0),
        }
    }

    /// Says that a turn of the server's begins, so the disk may be waited
    /// for once more, and the entropy service too.
    pub fn turn(&self) {
        self.stuck.set(false);
        self.turns.set(self.turns.get().wrapping_add(1));
    }

    /// How many turns have begun.
    pub fn turns(&self) -> u64 {
        self.turns.get()
    }

    /// Whether the last operation ran into its limit, in this turn.
    pub fn is_stuck(&self) -> bool {
        self.stuck.get()
    }

    /// Whether the last operation reached the driver. A read that failed
    /// while it didn't is no fault of the medium: the volume is offline.
    pub fn is_reachable(&self) -> bool {
        !self.away.get()
    }
}

/// Why a disk can't be used.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Unusable {
    /// Its driver can't be reached, or doesn't answer.
    Unreachable,
    /// One request can't take a whole block, or the buffer can't hold one.
    ShortRequests,
}

impl Unusable {
    /// The reason in words, for the log.
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Unreachable => "its driver can't be reached",
            Self::ShortRequests => "its requests are too short for a block",
        }
    }
}

/// Why a partition can't have a volume.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Unfit {
    /// It doesn't begin at a multiple of 4 KiB.
    Unaligned,
    /// It is under 8 MiB.
    TooSmall,
    /// It isn't all on the disk.
    PastEnd,
}

impl Unfit {
    /// The reason in words, for the log.
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Unaligned => "it doesn't begin at a multiple of 4 KiB",
            Self::TooSmall => "it has less than 8 MiB",
            Self::PastEnd => "it isn't all on the disk",
        }
    }
}

/// What an operation does.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Read,
    /// A write or a flush, which report what was lost.
    Change,
}

/// The whole disk, over a session (module docs). It can only be read:
/// [`Disk::volume`] gives the part that can be written.
#[derive(Debug)]
pub struct Disk<'l, S> {
    session: S,
    line: &'l Line,
    /// Whether the session is there, as far as is known.
    connected: bool,
    /// Whether a write went out since the last flush that answered ok. Only
    /// while `connected`.
    dirty: bool,
    /// Whether the next write or flush has a loss to report.
    lost: bool,
    /// The disk's size when it was opened first. A driver's next run finds
    /// the same disk, or one that isn't used.
    sectors: u64,
    /// Its serial number then, or that it has none. `None` if it couldn't be
    /// asked.
    whose: Option<Option<Serial>>,
}

impl<'l, S: BlockSession> Disk<'l, S> {
    /// Opens the disk, which takes it over from whoever has it.
    pub fn open(session: S, line: &'l Line) -> Result<Self, Unusable> {
        let mut disk = Self {
            session,
            line,
            connected: false,
            dirty: false,
            lost: false,
            sectors: 0,
            whose: None,
        };
        if line.is_stuck() {
            return Err(Unusable::Unreachable);
        }
        disk.session.begin();
        match disk.reach() {
            Ok(opened) if holds_a_block(&opened) => {
                disk.sectors = opened.info.sectors;
                disk.whose = disk.session.serial().ok();
                disk.connected = true;
                Ok(disk)
            }
            Ok(_) => Err(Unusable::ShortRequests),
            Err(_) => Err(Unusable::Unreachable),
        }
    }

    /// The part of the disk in a partition, for the volume.
    pub fn volume(self, partition: &Partition) -> Result<Volume<'l, S>, Unfit> {
        let block = u64::from(BLOCK_SECTORS);
        if partition.last >= self.sectors || partition.first > partition.last {
            return Err(Unfit::PastEnd);
        }
        if !partition.first.is_multiple_of(block) {
            return Err(Unfit::Unaligned);
        }
        let blocks = partition.sectors() / block;
        if blocks < MIN_BLOCKS {
            return Err(Unfit::TooSmall);
        }
        Ok(Volume {
            disk: self,
            first: partition.first,
            blocks,
        })
    }

    /// The session, for tests.
    pub fn session(&mut self) -> &mut S {
        &mut self.session
    }

    /// Makes a session, and notes whether that worked.
    fn reach(&mut self) -> Result<Opened, Failed> {
        let r = self.session.connect();
        self.line.away.set(r.is_err());
        if r == Err(Failed::Late) {
            self.line.stuck.set(true);
        }
        r
    }

    /// A new session in place of a lost one.
    fn reconnect(&mut self) -> Result<(), IoError> {
        let opened = self.reach().map_err(|_| IoError::Device)?;
        // A disk that shrank isn't the one that the volume is on.
        if !holds_a_block(&opened) || opened.info.sectors < self.sectors {
            self.line.away.set(true);
            return Err(IoError::Device);
        }
        // Nor is one of another serial number, or one that doesn't tell.
        if let Some(whose) = self.whose {
            let same = match self.session.serial() {
                // The buffer may be written only right after the driver said
                // that this session has the disk.
                Ok(now) if now == whose => self.session.info().map(|i| i.open),
                Ok(_) => Ok(false),
                Err(why) => Err(why),
            };
            if same == Err(Failed::Late) {
                self.line.stuck.set(true);
            }
            if same != Ok(true) {
                self.line.away.set(true);
                return Err(IoError::Device);
            }
        }
        self.connected = true;
        Ok(())
    }

    /// One operation: `ask` makes its requests, and is told whether the
    /// session is new, so that it needs no `info` of its own.
    fn operation(
        &mut self,
        kind: Kind,
        mut ask: impl FnMut(&mut S, bool, &mut bool) -> Result<(), Failed>,
    ) -> Result<(), IoError> {
        if kind == Kind::Change && self.lost {
            self.lost = false;
            return Err(IoError::Device);
        }
        if self.line.is_stuck() {
            return Err(IoError::Device);
        }
        self.session.begin();
        let mut fresh = false;
        if !self.connected {
            self.reconnect()?;
            fresh = true;
        }
        let mut before = self.dirty;
        loop {
            let why = match ask(&mut self.session, fresh, &mut self.dirty) {
                Ok(()) => {
                    self.line.away.set(false);
                    return Ok(());
                }
                Err(why) => why,
            };
            match why {
                Failed::Lost | Failed::Late => {
                    self.connected = false;
                    self.dirty = false;
                    // A loss that waits to be reported goes on waiting.
                    self.lost |= before && kind == Kind::Read;
                    self.line.away.set(true);
                    if why == Failed::Late {
                        self.line.stuck.set(true);
                        return Err(IoError::Device);
                    }
                    if fresh || (before && kind == Kind::Change) {
                        return Err(IoError::Device);
                    }
                    self.reconnect()?;
                    fresh = true;
                    // The new session has nothing unflushed.
                    before = false;
                }
                Failed::Device { all } => {
                    self.line.away.set(false);
                    // This answer reports the writes before it, all of them
                    // or none.
                    self.dirty = before && !(all && kind == Kind::Change);
                    return Err(IoError::Device);
                }
                Failed::ReadOnly => {
                    self.dirty = before;
                    return Err(IoError::Device);
                }
                Failed::OutOfRange => {
                    self.dirty = before;
                    return Err(IoError::OutOfRange);
                }
            }
        }
    }

    fn read_at(&mut self, sector: u64, into: &mut [u8]) -> Result<(), IoError> {
        let sectors = (into.len() / SECTOR_SIZE) as u32;
        self.operation(Kind::Read, |s, _, _| {
            s.read(sector, sectors)?;
            s.copy_out(into)
        })
    }

    fn write_at(&mut self, sector: u64, from: &[u8]) -> Result<(), IoError> {
        let sectors = (from.len() / SECTOR_SIZE) as u32;
        self.operation(Kind::Change, |s, fresh, dirty| {
            // The buffer goes with the driver's run. So the driver is asked
            // whether it is there right before the copy.
            if !fresh && !s.info()?.open {
                return Err(Failed::Lost);
            }
            s.copy_in(from)?;
            *dirty = true;
            s.write(sector, sectors)
        })
    }

    /// The disk's serial number ([`HasSerial::serial`]).
    pub fn serial(&mut self) -> Result<Option<Serial>, IoError> {
        let (mut serial, mut late) = (None, false);
        let asked = self.operation(Kind::Read, |s, _, _| {
            serial = s.serial().map_err(|why| match why {
                Failed::Late => {
                    late = true;
                    Failed::Device { all: false }
                }
                why => why,
            })?;
            Ok(())
        });
        if late {
            // The rest of this turn waits for nothing more, and the session
            // stays (module docs).
            self.line.away.set(true);
            self.line.stuck.set(true);
        }
        asked.map(|()| serial.filter(|s| !s.is_empty()))
    }

    fn flush(&mut self) -> Result<(), IoError> {
        self.operation(Kind::Change, |s, _, dirty| {
            s.flush().map_err(|why| match why {
                // Whatever the disk says of a flush, it is about all of
                // them.
                Failed::Lost | Failed::Late => why,
                _ => Failed::Device { all: true },
            })?;
            *dirty = false;
            Ok(())
        })
    }
}

/// Whether a block fits in one request, and in the buffer.
fn holds_a_block(opened: &Opened) -> bool {
    opened.info.open
        && opened.info.max_sectors >= BLOCK_SECTORS
        && opened.buffer as usize >= BLOCK_SIZE
}

impl<S: BlockSession> SectorReader for Disk<'_, S> {
    fn sectors(&self) -> u64 {
        self.sectors
    }

    fn read(&mut self, lba: u64, into: &mut Sector) -> Result<(), ReadError> {
        self.read_at(lba, into).map_err(|_| ReadError)
    }
}

/// The partition with the volume, as the device that the store runs on.
#[derive(Debug)]
pub struct Volume<'l, S> {
    disk: Disk<'l, S>,
    /// The partition's first sector.
    first: u64,
    blocks: u64,
}

impl<'l, S: BlockSession> Volume<'l, S> {
    /// The disk that the partition is on, for tests.
    pub fn disk(&mut self) -> &mut Disk<'l, S> {
        &mut self.disk
    }

    /// Where the block is on the disk.
    fn sector(&self, block: u64) -> Result<u64, IoError> {
        if block >= self.blocks {
            return Err(IoError::OutOfRange);
        }
        // In the partition, so on the disk: this can't overflow.
        Ok(self.first + block * u64::from(BLOCK_SECTORS))
    }
}

impl<S: BlockSession> BlockDevice for Volume<'_, S> {
    fn blocks(&self) -> u64 {
        self.blocks
    }

    fn read(&mut self, block: u64, into: &mut Block) -> Result<(), IoError> {
        let sector = self.sector(block)?;
        self.disk.read_at(sector, &mut into.0)
    }

    fn write(&mut self, block: u64, from: &Block) -> Result<(), IoError> {
        let sector = self.sector(block)?;
        self.disk.write_at(sector, &from.0)
    }

    fn flush(&mut self) -> Result<(), IoError> {
        self.disk.flush()
    }
}

impl<S: BlockSession> HasSerial for Volume<'_, S> {
    fn serial(&mut self) -> Result<Option<Serial>, IoError> {
        self.disk.serial()
    }
}
