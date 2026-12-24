// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A model of a disk and its driver. The driver does what
//! `crates/driver/src/blk.rs` does with each request, by the text of
//! `aspis.block`: one owner, one buffer, and the count of what is in doubt.
//!
//! The disk has a cache. A write is in the cache until a flush. A reset, or
//! a power cut, keeps some of the cached writes and loses the rest, a
//! sector at a time.

use std::{collections::BTreeMap, vec, vec::Vec};

use aspis_gpt::{SECTOR_SIZE, Sector};
use aspis_store::testing::Rng;

use crate::disk::{Info, Serial};

/// The buffer's size in octets.
pub const BUFFER: usize = 256 << 10;

/// What the disk does with one request.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Trouble {
    /// It says that it failed, and goes on.
    Refused,
    /// It doesn't answer, and is reset.
    Reset,
}

/// The errors of `aspis.block`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Said {
    /// `out_of_range`.
    OutOfRange,
    /// `read_only`.
    ReadOnly,
    /// `not_open`.
    NotOpen,
    /// `device_failed`.
    DeviceFailed {
        /// Its field.
        all: bool,
    },
}

/// The model. A client is a number that no other session has, of any run.
pub struct Driver {
    /// The disk's size. A test may make it another disk between two runs.
    pub sectors: u64,
    /// The most sectors of one request.
    pub max_sectors: u32,
    /// Whether it takes no writes.
    pub read_only: bool,
    /// Its serial number, if it has one.
    pub serial: Option<Serial>,
    /// What the next requests that reach the disk meet, one each.
    pub next: Vec<Option<Trouble>>,
    /// The buffer, for whoever has it mapped.
    pub buffer: Vec<u8>,
    durable: BTreeMap<u64, Sector>,
    cached: Vec<(u64, Sector)>,
    owner: Option<u64>,
    dirty: bool,
    doubt: bool,
    /// How often the disk was reset with writes in its cache, and how many
    /// requests met trouble.
    pub resets: u64,
    /// See `resets`.
    pub troubles: u64,
    rng: Rng,
}

impl Driver {
    /// A disk of zeros. The seed decides what a reset loses.
    pub fn new(sectors: u64, seed: u64) -> Self {
        Self {
            sectors,
            max_sectors: (BUFFER / SECTOR_SIZE) as u32,
            read_only: false,
            serial: None,
            next: Vec::new(),
            buffer: vec![0; BUFFER],
            durable: BTreeMap::new(),
            cached: Vec::new(),
            owner: None,
            dirty: false,
            doubt: false,
            resets: 0,
            troubles: 0,
            rng: Rng::new(seed),
        }
    }

    /// Puts sectors on the disk, durable, as whoever made its image does.
    pub fn put(&mut self, sector: u64, octets: &[u8]) {
        for (i, s) in octets.as_chunks::<SECTOR_SIZE>().0.iter().enumerate() {
            self.durable.insert(sector + i as u64, *s);
        }
    }

    /// What a read of these sectors would give now.
    pub fn shows(&self, sector: u64, sectors: u32) -> Vec<u8> {
        let mut all = Vec::new();
        for s in sector..sector + u64::from(sectors) {
            let cached = self.cached.iter().rev().find(|(at, _)| *at == s);
            let on = cached.map(|(_, o)| o).or_else(|| self.durable.get(&s));
            all.extend_from_slice(on.unwrap_or(&[0; SECTOR_SIZE]));
        }
        all
    }

    /// How many writes of a sector the cache has.
    pub fn cached(&self) -> usize {
        self.cached.len()
    }

    /// Whether the next change will be told of a loss.
    pub fn is_in_doubt(&self) -> bool {
        self.doubt
    }

    /// The driver's run ends, and the next one starts: nobody has the disk.
    /// The next `open` resets it.
    pub fn restart(&mut self) {
        self.owner = None;
        (self.dirty, self.doubt) = (false, false);
    }

    /// `info`.
    pub fn info(&self, who: u64) -> Info {
        Info {
            sectors: self.sectors,
            max_sectors: self.max_sectors,
            read_only: self.read_only,
            open: self.owner == Some(who),
        }
    }

    /// `serial`, which needs no `open`.
    pub fn serial(&mut self) -> Result<Option<Serial>, Said> {
        match self.meets() {
            None => Ok(self.serial),
            Some(t) => {
                self.doubt |= t == Trouble::Reset && self.dirty;
                Err(Said::DeviceFailed { all: false })
            }
        }
    }

    /// `open`.
    pub fn open(&mut self, who: u64) -> u32 {
        self.reset();
        self.buffer.fill(0);
        (self.dirty, self.doubt) = (false, false);
        self.owner = Some(who);
        BUFFER as u32
    }

    /// `read`.
    pub fn read(&mut self, who: u64, sector: u64, sectors: u32, offset: u32) -> Result<(), Said> {
        self.owned_by(who)?;
        let at = self.range(sector, sectors, offset)?;
        match self.meets() {
            None => {
                let octets = self.shows(sector, sectors);
                self.buffer[at..at + octets.len()].copy_from_slice(&octets);
                Ok(())
            }
            Some(t) => {
                // That part of the buffer holds anything.
                self.buffer[at] ^= 0xFF;
                self.doubt |= t == Trouble::Reset && self.dirty;
                Err(Said::DeviceFailed { all: false })
            }
        }
    }

    /// `write`.
    pub fn write(&mut self, who: u64, sector: u64, sectors: u32, offset: u32) -> Result<(), Said> {
        self.owned_by(who)?;
        let at = self.range(sector, sectors, offset)?;
        if self.read_only {
            return Err(Said::ReadOnly);
        }
        self.tell()?;
        self.dirty = true;
        let trouble = self.meets();
        let octets = self.buffer[at..at + sectors as usize * SECTOR_SIZE].to_vec();
        for (i, s) in octets.as_chunks::<SECTOR_SIZE>().0.iter().enumerate() {
            // One that fails may still have landed, in part.
            if trouble.is_none() || self.rng.one_in(2) {
                self.cached.push((sector + i as u64, *s));
            }
        }
        match trouble {
            None => Ok(()),
            Some(t) => {
                let all = t == Trouble::Reset;
                self.dirty &= !all;
                Err(Said::DeviceFailed { all })
            }
        }
    }

    /// `flush`.
    pub fn flush(&mut self, who: u64) -> Result<(), Said> {
        self.owned_by(who)?;
        if self.read_only {
            return Ok(());
        }
        self.tell()?;
        let trouble = self.meets();
        self.dirty = false;
        if trouble.is_some() {
            return Err(Said::DeviceFailed { all: true });
        }
        self.durable.extend(self.cached.drain(..));
        Ok(())
    }

    /// The power is cut, and comes back: some of the cached writes are
    /// lost. A reset of the disk may do the same.
    pub fn reset(&mut self) {
        for (sector, octets) in core::mem::take(&mut self.cached) {
            if self.rng.one_in(2) {
                self.durable.insert(sector, octets);
            }
        }
    }

    fn owned_by(&self, who: u64) -> Result<(), Said> {
        (self.owner == Some(who)).then_some(()).ok_or(Said::NotOpen)
    }

    fn range(&self, sector: u64, sectors: u32, offset: u32) -> Result<usize, Said> {
        let on_the_disk = sector
            .checked_add(sectors.into())
            .is_some_and(|e| e <= self.sectors);
        let at = offset as usize;
        let end = at + sectors as usize * SECTOR_SIZE;
        let fits = at.is_multiple_of(SECTOR_SIZE) && end <= BUFFER;
        let good = sectors > 0 && sectors <= self.max_sectors && on_the_disk && fits;
        good.then_some(at).ok_or(Said::OutOfRange)
    }

    fn tell(&mut self) -> Result<(), Said> {
        if !self.doubt {
            return Ok(());
        }
        (self.dirty, self.doubt) = (false, false);
        Err(Said::DeviceFailed { all: true })
    }

    /// What the disk does with a request, once it has reached it.
    fn meets(&mut self) -> Option<Trouble> {
        let t = if self.next.is_empty() {
            None
        } else {
            self.next.remove(0)
        };
        self.troubles += u64::from(t.is_some());
        if t == Some(Trouble::Reset) {
            self.resets += u64::from(!self.cached.is_empty());
            self.reset();
        }
        t
    }
}
