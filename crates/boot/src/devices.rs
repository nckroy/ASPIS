// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a driver's entry gets of the hardware (ADR 0073, rule 6; ADR 0075,
//! rule 1; C20b).
//!
//! The device manager names a device's registers, interrupts and PCIe
//! requesters in plain numbers. **Two threads of the root server share the
//! work,** so that no capability passes between them, and an entry can
//! start again without the device manager:
//!
//! - **D**, which serves `aspis.device_authority`, checks a request
//!   ([`Records::ask`]) and writes it down as the entry's *record*;
//! - **B**, which starts the entry, reads the record ([`Records::get`]) at
//!   each start, and makes the capabilities anew.
//!
//! # The records
//!
//! There is one for each entry, and it is **written once in a boot**. The
//! word that says it is there is stored last, with release ordering, and
//! read first, with acquire ordering. The same request may come again: a
//! device manager that starts again asks for the same. Another request for
//! the entry is refused, so what a driver has doesn't change under it.
//!
//! # A region's capability
//!
//! A driver's piece of device memory must be exactly its region, or it
//! would reach the registers of another device. The boot's pieces are
//! larger. So B halves the piece that holds a region until a half is the
//! region ([`Pieces::hold`]), and keeps every half for the boot, since a
//! later region may lie in one. Each halving takes two capability slots,
//! and there are [`MAX_HALVES`]. D counts what all the records need
//! ([`Pieces::halvings`]), and refuses a region that would need more, so B
//! never runs out.

use core::sync::atomic::AtomicU64;
use core::sync::atomic::Ordering::{Acquire, Relaxed, Release};

use aspis_interfaces::aspis::device_authority::v1::consts;

use crate::ENTRIES;
use crate::manifest::types::{Entry, Manifest, Resource, Start};

/// The most regions, and the most interrupts, of one entry.
pub const MOST: usize = consts::MAX_RESOURCES as usize;

/// The interrupts a driver may have: the shared peripheral interrupts
/// (SPIs) of a GICv2 or a GICv3.
pub const FIRST_SPI: u32 = 32;
pub const LAST_SPI: u32 = 1019;

/// The capability slots there are for the halves of the boot's pieces of
/// device memory: two CNodes of 128.
pub const MAX_HALVES: usize = 256;
/// The most pieces of device memory that the boot gives and that are used.
/// QEMU's machines have some 40.
pub const MAX_PIECES: usize = 96;

/// A device's registers: 2^`bits` octets from the physical address `base`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Region {
    pub base: u64,
    pub bits: u8,
}

impl Region {
    /// Whether its size is within bounds, its base a multiple of it, and
    /// its end an address.
    fn is_whole(self) -> bool {
        let sizes = consts::MIN_REGION_BITS..=consts::MAX_REGION_BITS;
        sizes.contains(&self.bits.into())
            && self.base.trailing_zeros() >= self.bits.into()
            && self.base.checked_add(1 << self.bits).is_some()
    }

    /// Whether two regions share an octet. Both are whole, so one holds the
    /// other or they are apart.
    fn meets(self, other: Region) -> bool {
        let bits = self.bits.max(other.bits);
        self.base >> bits == other.base >> bits
    }
}

/// A device's interrupt: its number at the interrupt controller, and
/// whether an edge triggers it, not a level.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Interrupt {
    pub intid: u32,
    pub edge: bool,
}

/// The PCIe requester IDs from `first` to `last`, both included.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Requesters {
    pub first: u32,
    pub last: u32,
}

/// What an entry is to have.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Resources {
    /// Each at its place: the first one is the entry's `mmio0`. The first
    /// None is the end.
    pub regions: [Option<Region>; MOST],
    pub interrupts: [Option<Interrupt>; MOST],
    pub requesters: Option<Requesters>,
}

impl Resources {
    pub fn regions(&self) -> impl Iterator<Item = Region> + Clone + '_ {
        self.regions.iter().map_while(|r| *r)
    }

    pub fn interrupts(&self) -> impl Iterator<Item = Interrupt> + Clone + '_ {
        self.interrupts.iter().map_while(|i| *i)
    }
}

/// Why a request is refused, as `aspis.device_authority` names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    NoSuchEntry,
    BadRegion,
    BadInterrupt,
    Different,
    BadRequesters,
}

/// What D has to know of an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Driver<'m> {
    name: &'m str,
    on_request: bool,
    /// Whether the manifest gives it device control.
    control: bool,
}

/// The manifest's entries, as D knows them.
#[derive(Clone, Copy, Debug)]
pub struct Drivers<'m>([Option<Driver<'m>>; ENTRIES]);

impl<'m> Drivers<'m> {
    /// `name` gives an entry's name, for as long as D needs it.
    pub fn of(m: &Manifest<'m>, name: impl Fn(Entry<'m>) -> &'m str) -> Drivers<'m> {
        let mut all = [None; ENTRIES];
        for (e, to) in m.entries.iter().zip(&mut all) {
            *to = Some(Driver {
                on_request: e.start == Start::OnRequest,
                control: routed(&e, Resource::DeviceControl),
                name: name(e),
            });
        }
        Drivers(all)
    }

    /// The place of the entry of this name.
    fn find(&self, name: &str) -> Option<(usize, &Driver<'m>)> {
        let mut all = self.0.iter().map_while(Option::as_ref).enumerate();
        all.find(|(_, d)| d.name == name)
    }
}

/// Whether the manifest gives the entry this resource.
pub fn routed(e: &Entry<'_>, resource: Resource) -> bool {
    e.routes.iter().any(|r| r.resource == resource)
}

// How a record's words hold its parts. A region's base is a multiple of
// 4 KiB, so its low bits are free for its size, which is never 0.
const REGION_BITS: u64 = 0xfff;
const EDGE: u64 = 1 << 32;
const THERE: u64 = 1 << 33;
/// The state's word: whether the record is there, and has requesters.
const WRITTEN: u64 = 1;
const REQUESTERS: u64 = 2;

/// One entry's record.
#[derive(Debug, Default)]
struct Record {
    state: AtomicU64,
    regions: [AtomicU64; MOST],
    interrupts: [AtomicU64; MOST],
    requesters: AtomicU64,
}

impl Record {
    const fn new() -> Record {
        Record {
            state: AtomicU64::new(0),
            regions: [const { AtomicU64::new(0) }; MOST],
            interrupts: [const { AtomicU64::new(0) }; MOST],
            requesters: AtomicU64::new(0),
        }
    }

    fn write(&self, r: &Resources) {
        for (to, region) in self.regions.iter().zip(r.regions()) {
            to.store(region.base | u64::from(region.bits), Relaxed);
        }
        for (to, i) in self.interrupts.iter().zip(r.interrupts()) {
            let edge = if i.edge { EDGE } else { 0 };
            to.store(THERE | edge | u64::from(i.intid), Relaxed);
        }
        let mut state = WRITTEN;
        if let Some(r) = r.requesters {
            let word = u64::from(r.last) << 32 | u64::from(r.first);
            self.requesters.store(word, Relaxed);
            state |= REQUESTERS;
        }
        self.state.store(state, Release);
    }

    fn read(&self) -> Option<Resources> {
        let state = self.state.load(Acquire);
        if state & WRITTEN == 0 {
            return None;
        }
        let mut r = Resources::default();
        for (to, from) in r.regions.iter_mut().zip(&self.regions) {
            let word = from.load(Relaxed);
            *to = (word != 0).then_some(Region {
                base: word & !REGION_BITS,
                bits: (word & REGION_BITS) as u8,
            });
        }
        for (to, from) in r.interrupts.iter_mut().zip(&self.interrupts) {
            let word = from.load(Relaxed);
            *to = (word & THERE != 0).then_some(Interrupt {
                intid: word as u32,
                edge: word & EDGE != 0,
            });
        }
        let word = self.requesters.load(Relaxed);
        r.requesters = (state & REQUESTERS != 0).then_some(Requesters {
            first: word as u32,
            last: (word >> 32) as u32,
        });
        Some(r)
    }
}

/// The record of each entry (module docs).
#[derive(Debug)]
pub struct Records([Record; ENTRIES]);

impl Default for Records {
    fn default() -> Records {
        Records::new()
    }
}

impl Records {
    pub const fn new() -> Records {
        Records([const { Record::new() }; ENTRIES])
    }

    /// B: what the entry at this place is to have, once D wrote it down.
    pub fn get(&self, entry: usize) -> Option<Resources> {
        self.0.get(entry)?.read()
    }

    /// Those of every entry but the one at `but`.
    fn others(&self, but: usize) -> impl Iterator<Item = Resources> + Clone + '_ {
        let all = self.0.iter().enumerate().filter(move |(n, _)| *n != but);
        all.filter_map(|(_, r)| r.read())
    }

    /// D, and no other thread: checks a request for the entry named `name`,
    /// and writes it down if nobody asked for the entry before. The entry's
    /// place, if it may run. A request that is refused changes nothing.
    pub fn ask(
        &self,
        drivers: &Drivers<'_>,
        pieces: &Pieces,
        name: &str,
        r: &Resources,
    ) -> Result<usize, Refused> {
        let (place, driver) = drivers.find(name).ok_or(Refused::NoSuchEntry)?;
        let record = self.0.get(place).ok_or(Refused::NoSuchEntry)?;
        if !driver.on_request {
            return Err(Refused::NoSuchEntry);
        }
        // What was written down has passed these checks.
        if let Some(before) = record.read() {
            return if before == *r {
                Ok(place)
            } else {
                Err(Refused::Different)
            };
        }

        let others = self.others(place);
        let taken = others.clone().flat_map(|o| o.regions);
        for (n, region) in r.regions().enumerate() {
            let own = r.regions().take(n);
            let clash = taken.clone().flatten().chain(own).any(|t| t.meets(region));
            if clash || !region.is_whole() || !pieces.hold_of(region) {
                return Err(Refused::BadRegion);
            }
        }
        let all = taken.flatten().chain(r.regions());
        if pieces.halvings(all) > MAX_HALVES / 2 {
            return Err(Refused::BadRegion);
        }

        let taken = others.flat_map(|o| o.interrupts);
        for (n, i) in r.interrupts().enumerate() {
            let own = r.interrupts().take(n);
            let mut all = taken.clone().flatten().chain(own);
            let is_spi = (FIRST_SPI..=LAST_SPI).contains(&i.intid);
            if !is_spi || all.any(|t| t.intid == i.intid) {
                return Err(Refused::BadInterrupt);
            }
        }

        if r.requesters.is_some() != driver.control
            || r.requesters.is_some_and(|q| q.first > q.last)
        {
            return Err(Refused::BadRequesters);
        }
        record.write(r);
        Ok(place)
    }
}

/// What a piece of device memory is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// Nothing was made from it.
    Whole,
    /// It was halved.
    Halved,
    /// It is a region that an entry has.
    Held,
}

/// A piece of device memory, and the address of its capability.
#[derive(Clone, Copy, Debug)]
struct Piece {
    region: Region,
    state: State,
    slot: u64,
}

/// Why B can't have a region's capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotHeld<E> {
    /// It lies in no piece that is whole. A region that [`Records::ask`]
    /// took always lies in one.
    Nowhere,
    /// There is no slot left for a half.
    Full,
    /// The kernel's refusal to halve a piece.
    Kernel(E),
}

/// The boot's pieces of device memory, and what B halved them into. D has
/// a copy of its own from the start, in which nothing is ever halved.
#[derive(Clone, Copy, Debug)]
pub struct Pieces {
    all: [Option<Piece>; MAX_PIECES + MAX_HALVES],
    len: usize,
    halves: usize,
}

impl Default for Pieces {
    fn default() -> Pieces {
        Pieces::new()
    }
}

impl Pieces {
    pub const fn new() -> Pieces {
        Pieces {
            all: [None; MAX_PIECES + MAX_HALVES],
            len: 0,
            halves: 0,
        }
    }

    /// Adds one of the boot's pieces, whose capability is at `slot`. False
    /// if [`MAX_PIECES`] are there already: then no driver can have it.
    pub fn add(&mut self, piece: Region, slot: u64) -> bool {
        self.len < MAX_PIECES && self.push(piece, slot)
    }

    fn push(&mut self, region: Region, slot: u64) -> bool {
        let Some(to) = self.all.get_mut(self.len) else {
            return false;
        };
        *to = Some(Piece {
            region,
            state: State::Whole,
            slot,
        });
        self.len += 1;
        true
    }

    /// The boot's pieces there are, and the halves made of them.
    pub fn counts(&self) -> (usize, usize) {
        (self.len - self.halves, self.halves)
    }

    fn iter(&self) -> impl Iterator<Item = &Piece> {
        self.all.iter().map_while(Option::as_ref)
    }

    /// Whether the region lies in one of the pieces. The boot divides
    /// device memory into the largest aligned pieces there are, so a region
    /// that lies in none isn't all device memory.
    fn hold_of(&self, region: Region) -> bool {
        self.boot_piece(region).is_some()
    }

    /// The boot's piece that the region lies in.
    fn boot_piece(&self, region: Region) -> Option<Region> {
        let of_boot = self.iter().take(self.len - self.halves);
        let mut all = of_boot.map(|p| p.region);
        all.find(|p| p.bits >= region.bits && p.meets(region))
    }

    /// How many pieces have to be halved in all, so that each of these
    /// regions is a piece. They are apart, and each lies in a piece of the
    /// boot's. The order doesn't matter: what is halved for one region is
    /// halved for the others too.
    pub fn halvings(&self, regions: impl Iterator<Item = Region> + Clone) -> usize {
        let mut sum = 0;
        for (n, r) in regions.clone().enumerate() {
            let Some(piece) = self.boot_piece(r) else {
                continue;
            };
            // The size of the smallest piece that holds both the region and
            // one before it: from there on up all is halved already.
            let shared = regions.clone().take(n);
            let shared = shared.map(|o| 64 - (o.base ^ r.base).leading_zeros());
            let shared = shared.min().unwrap_or(u32::MAX);
            let top = u32::from(piece.bits).min(shared.saturating_sub(1));
            sum += top.saturating_sub(r.bits.into()) as usize;
        }
        sum
    }

    /// B: the capability of exactly this region, for good. `halve` makes two
    /// pieces of 2^`bits` octets from the whole one at an address, and says
    /// where the lower and the upper one are.
    pub fn hold<E>(
        &mut self,
        region: Region,
        mut halve: impl FnMut(u64, u8) -> Result<[u64; 2], E>,
    ) -> Result<u64, NotHeld<E>> {
        // Every round halves a piece above 4 KiB, or ends.
        loop {
            // The one piece around the region that wasn't halved.
            let mut all = self.all.iter_mut().map_while(Option::as_mut);
            let piece = all.find(|p| {
                p.state != State::Halved && p.region.bits >= region.bits && p.region.meets(region)
            });
            let Some(piece) = piece else {
                return Err(NotHeld::Nowhere);
            };
            if piece.region == region {
                piece.state = State::Held;
                return Ok(piece.slot);
            }
            if piece.state == State::Held {
                return Err(NotHeld::Nowhere);
            }
            if self.halves + 2 > MAX_HALVES {
                return Err(NotHeld::Full);
            }
            let Region { base, bits } = piece.region;
            let bits = bits - 1;
            let [low, high] = halve(piece.slot, bits).map_err(NotHeld::Kernel)?;
            piece.state = State::Halved;
            let upper = base | 1 << bits;
            // `halves` counts them, so there is room.
            let _ = self.push(Region { base, bits }, low);
            let _ = self.push(Region { base: upper, bits }, high);
            self.halves += 2;
        }
    }
}
