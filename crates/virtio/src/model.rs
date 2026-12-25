// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A virtio device in memory, for tests and for the fuzz target: its
//! registers, its queues, and the memory that it shares with a driver.
//!
//! [`Device`] serves requests as the specification asks, or goes wrong as
//! its fields say. A list of [changes](Device::changes) lets it write
//! any shared octet, or answer for any register, between two of the driver's
//! accesses. [`Bench`] lends it to a driver as the library's three traits.
//!
//! It also watches the driver, with `assert!`, so that a broken rule is a
//! panic:
//!
//! - every access is inside its BAR or the shared memory, and aligned; and a
//!   field of the common configuration is accessed at its own width;
//! - the driver never reads the descriptors or the available ring, and
//!   writes to the used ring only while the queue is off;
//! - in one [step](Device::next_step) of the driver, no part of the used ring
//!   is read twice;
//! - bus mastering is on only after a reset, and no queue is told anything
//!   before the device runs;
//! - it doesn't go on without end ([`Device::most`]).
//!
//! It allocates nothing.

// A broken rule is a panic, which the tests and the fuzz target report.
#![allow(clippy::indexing_slicing, clippy::expect_used, clippy::panic)]

use core::cell::RefCell;

use crate::{
    Registers, Shared, Time,
    queue::{DEVICE, DRIVER, RINGS},
    transport::{ACCESS_PLATFORM, VERSION_1, status},
};

/// The shared memory: a page of rings for each queue, and two of data.
pub const MEMORY: usize = 4 * RINGS;
/// Where the pages of data start.
pub const DATA: usize = QUEUES * RINGS;
/// Where the device sees the memory. Both halves of an address matter.
pub const ADDRESS: u64 = 0x12_3456_7000;
/// How many queues it has. Queue `n`'s rings are in page `n`.
pub const QUEUES: usize = 2;
/// Where a queue's available ring, and its used ring, start in its page.
pub const RINGS_OF_DRIVER: usize = DRIVER;
pub const RINGS_OF_DEVICE: usize = DEVICE;
/// The BAR with its registers, and the BAR's size, as in QEMU.
pub const BAR: u8 = 4;
pub const BAR_SIZE: u64 = 0x4000;
/// Another BAR of memory, with nothing in it.
pub const OTHER_BAR: u8 = 2;
pub const OTHER_BAR_SIZE: u64 = 0x100;
/// Where its structures are in that BAR, each in a page of its own: the
/// common configuration, the interrupt status, the device's configuration
/// and the notifications, 4 octets apart.
pub const COMMON: u64 = 0;
pub const INTERRUPT: u64 = 0x1000;
pub const CONFIGURATION: u64 = 0x2000;
pub const NOTIFY: u64 = 0x3000;
/// The octets of the device's configuration: octet `n` reads as `0xa0 + n`,
/// modulo 256.
pub const CONFIGURATION_LENGTH: u32 = 0x3c;
/// How many vectors it has.
pub const VECTORS: u16 = 3;
/// A feature of its kind that it offers.
pub const FEATURE: u64 = 1 << 9;

/// Its capabilities, from 0x40 on, as QEMU 11.1.3 has them.
pub const CAPABILITIES: [u32; 24] = [
    0x0110_5009,
    4,
    COMMON as u32,
    0x1000,
    0x0310_6009,
    4,
    INTERRUPT as u32,
    0x1000,
    0x0410_7009,
    4,
    CONFIGURATION as u32,
    CONFIGURATION_LENGTH,
    0x0214_8409,
    4,
    NOTIFY as u32,
    0x1000,
    4,
    0x0514_0009,
    0,
    0,
    0,
    0,
    0,
    0,
];

/// One of the device's queues.
#[derive(Clone, Copy, Debug)]
pub struct Side {
    pub size: u16,
    pub vector: u16,
    pub on: bool,
    descriptors: u64,
    driver: u64,
    device: u64,
    /// Its indexes in the available and in the used ring.
    taken: u16,
    given: u16,
    /// The heads that it took and didn't finish, in order.
    held: [u16; 64],
    count: usize,
    /// How often it was told about requests.
    pub told: u32,
    /// How many interrupts it sent.
    pub sent: u32,
}

/// A queue that nobody set up.
const OFF: Side = Side {
    size: 0,
    vector: 0xffff,
    on: false,
    descriptors: 0,
    driver: 0,
    device: 0,
    taken: 0,
    given: 0,
    held: [0; 64],
    count: 0,
    told: 0,
    sent: 0,
};

/// A register that answers with a value of its own: its place in the BAR,
/// the value, and how many reads are left, or 0 for no end.
type Forced = Option<(u64, u32, u8)>;

/// What a device's configuration answers to a `select` and `subsel`.
#[derive(Clone, Copy, Debug)]
pub struct Answer<'a> {
    pub select: u8,
    pub subsel: u8,
    /// What it says that its length is. An honest device's is `octets`'.
    pub size: u8,
    pub octets: &'a [u8],
}

impl<'a> Answer<'a> {
    /// An honest one, of 128 octets at most.
    pub const fn new(select: u8, subsel: u8, octets: &'a [u8]) -> Answer<'a> {
        Answer {
            select,
            subsel,
            size: octets.len() as u8,
            octets,
        }
    }
}

/// A configuration that answers what is written to its first two octets, as an
/// input device's (VIRTIO 1.4, section 5.8.4): `select`, `subsel`, the
/// answer's size, five octets of nothing, and the answer.
#[derive(Clone, Copy, Debug, Default)]
pub struct Selects<'a> {
    pub answers: &'a [Answer<'a>],
    pub select: u8,
    pub subsel: u8,
}

impl<'a> Selects<'a> {
    pub const fn new(answers: &'a [Answer<'a>]) -> Selects<'a> {
        Selects {
            answers,
            select: 0,
            subsel: 0,
        }
    }

    /// An octet of it. What it has no answer for has the size 0.
    pub fn read(&self, at: usize) -> u8 {
        let asked = |a: &&Answer<'_>| (a.select, a.subsel) == (self.select, self.subsel);
        let answer = self.answers.iter().find(asked);
        match at {
            0 => self.select,
            1 => self.subsel,
            2 => answer.map_or(0, |a| a.size),
            3..8 => 0,
            _ => answer.map_or(0, |a| a.octets.get(at - 8).copied().unwrap_or(0)),
        }
    }

    /// Takes a write, and says whether it is one to a field that takes any.
    pub fn write(&mut self, at: usize, value: u8) -> bool {
        match at {
            0 => self.select = value,
            1 => self.subsel = value,
            _ => return false,
        }
        true
    }
}

/// One change, of 8 octets: what, after how many of the driver's accesses,
/// a place, and a value, both little-endian. See [`Device::change`].
pub const CHANGE: usize = 8;

/// The device. Its public fields say how it behaves.
pub struct Device<'a> {
    pub memory: [u8; MEMORY],
    /// Its configuration space, by words.
    pub space: [u32; 64],
    pub bar_size: u64,
    /// The features that it offers.
    pub offered: u64,
    /// The size that it offers for each queue.
    pub queue_size: u16,
    /// Where each queue's notification is, in steps of 4 octets.
    pub notify_off: [u16; QUEUES],
    /// How many looks its reset takes. `u32::MAX` is no end.
    pub reset_looks: u32,
    pub drops_features_ok: bool,
    /// Its configuration's generation changes at each look.
    pub generation_moves: bool,
    /// The configuration's generation, for a test to move.
    pub generation: u8,
    /// A configuration that is asked, in place of the usual octets.
    pub selects: Option<Selects<'a>>,
    pub no_vectors: bool,
    /// It works through its queues as soon as it is told, in order.
    pub serves: bool,
    /// Its hint in the used ring that it needs no notification.
    pub no_notify: bool,
    /// The clock stands still.
    pub clock_stands: bool,
    /// The longest request that it takes, in octets.
    pub longest: usize,
    /// The most accesses that a run may make.
    pub most: u64,
    /// Changes that are due, in order. Each waits for some accesses after
    /// the one before.
    pub changes: &'a [u8],

    accesses: u64,
    waited: u8,
    now: u64,
    forced: [Forced; 4],
    feature_select: u32,
    driver_select: u32,
    accepted: u64,
    vector: u16,
    status: u8,
    /// The status that the driver wrote last.
    wrote: Option<u8>,
    /// A register lied about where a queue's notification is.
    lied: bool,
    resetting: u32,
    select: u16,
    queues: [Side; QUEUES],
    master: bool,
    /// The half words of each queue's used ring that this step read.
    read: [[bool; 259]; QUEUES],
}

impl Default for Device<'_> {
    fn default() -> Self {
        Device::new()
    }
}

impl<'a> Device<'a> {
    /// An honest device, as after power on, but for memory full of 0xee.
    pub fn new() -> Device<'a> {
        let mut space = [0; 64];
        space[13] = 0x40;
        space[16..40].copy_from_slice(&CAPABILITIES);
        Device {
            memory: [0xee; MEMORY],
            space,
            bar_size: BAR_SIZE,
            offered: VERSION_1 | ACCESS_PLATFORM | FEATURE | 1 << 28 | 1 << 29 | 1 << 34,
            queue_size: 256,
            notify_off: [0, 1],
            reset_looks: 0,
            drops_features_ok: false,
            generation_moves: false,
            no_vectors: false,
            serves: false,
            no_notify: false,
            clock_stands: false,
            longest: MEMORY,
            most: 1_000_000,
            changes: &[],
            accesses: 0,
            waited: 0,
            now: 5_000,
            forced: [None; 4],
            feature_select: 0,
            driver_select: 0,
            accepted: 0,
            vector: 0xffff,
            // Firmware used it, and left it on.
            status: status::ACKNOWLEDGE | status::DRIVER | status::DRIVER_OK,
            wrote: None,
            lied: false,
            resetting: 0,
            generation: 7,
            selects: None,
            select: 0,
            queues: [OFF; QUEUES],
            master: false,
            read: [[false; 259]; QUEUES],
        }
    }

    /// Goes back to an honest device, but for its memory, its queues and its
    /// status, which wait for the driver's reset.
    pub fn behave(&mut self) {
        *self = Device {
            memory: self.memory,
            status: self.status,
            wrote: self.wrote,
            accesses: self.accesses,
            most: self.most,
            now: self.now,
            queues: self.queues,
            ..Device::new()
        };
    }

    pub fn queue(&self, n: usize) -> &Side {
        &self.queues[n]
    }

    /// The size of a BAR of memory, as the PCIe driver would tell it.
    pub fn bar(&self, bar: u8) -> Option<u64> {
        match bar {
            BAR => Some(self.bar_size),
            OTHER_BAR => Some(OTHER_BAR_SIZE),
            _ => None,
        }
    }

    /// Whether its structures are where [`CAPABILITIES`] says. Where they
    /// aren't, a driver may touch any register at any width, and only what
    /// holds for all devices is checked.
    fn usual(&self) -> bool {
        self.space[16..40] == CAPABILITIES
    }

    pub fn status(&self) -> u8 {
        self.status
    }

    /// The features that the driver took.
    pub fn accepted(&self) -> u64 {
        self.accepted
    }

    pub fn accesses(&self) -> u64 {
        self.accesses
    }

    pub fn now(&self) -> u64 {
        self.now
    }

    /// Turns bus mastering on, as the PCIe driver does when it is asked to.
    pub fn master(&mut self) {
        let reset = self.wrote == Some(0) || !self.usual();
        assert!(reset, "bus mastering without a reset");
        self.master = true;
    }

    /// The driver starts another step: a poll, a notification, or a start.
    /// It may read each part of the used ring again. Changes of the last
    /// step that weren't due yet happen now.
    pub fn next_step(&mut self, changes: &'a [u8]) {
        while self.changes.len() >= CHANGE {
            self.change();
        }
        self.read = [[false; 259]; QUEUES];
        self.changes = changes;
        self.waited = 0;
    }

    /// Counts an access, after the changes that are due.
    fn step(&mut self) {
        self.accesses += 1;
        assert!(self.accesses <= self.most, "the driver never ends");
        while let [_, wait, _, _, _, _, _, _, ..] = self.changes {
            if self.waited < *wait {
                self.waited += 1;
                return;
            }
            self.change();
        }
    }

    /// Makes the first change of the list. The low three bits of its first
    /// octet say which:
    ///
    /// | Bits | What |
    /// |---|---|
    /// | 0, 1, 2 | Writes the value's first 1, 2 or 4 octets at the place in the memory |
    /// | 3 | Adds the value to the used index of queue place mod 2 |
    /// | 4 | Puts an entry in that queue's used ring, and counts the index up: `id` is the value's low octet, and `len` the rest |
    /// | 5 | The register at the place in the BAR answers with the value: as often as bits 3 to 6 say, or without end where they are 0 |
    /// | 6 | Finishes a request of queue place mod 2, properly: the one that place / 2 picks among those it holds, with as many octets as the value allows |
    /// | 7 | All registers answer for themselves again |
    pub fn change(&mut self) {
        let [what, _, p0, p1, a, b, c, d, rest @ ..] = self.changes else {
            return;
        };
        self.changes = rest;
        self.waited = 0;
        let place = usize::from(u16::from_le_bytes([*p0, *p1]));
        let value = u32::from_le_bytes([*a, *b, *c, *d]);
        let q = place % QUEUES;
        // Where an honest driver's used ring is, whatever the device was
        // told.
        let used = q * RINGS + DEVICE;
        match what & 7 {
            n @ 0..=2 => {
                let size = 1 << n;
                let at = (place % MEMORY) & !(size - 1);
                self.memory[at..at + size].copy_from_slice(&value.to_le_bytes()[..size]);
            }
            3 => {
                let i = self.half(used + 2).wrapping_add(value as u16);
                self.memory[used + 2..used + 4].copy_from_slice(&i.to_le_bytes());
            }
            4 => {
                let i = self.half(used + 2);
                let size = self.queues[q].size.clamp(1, 64);
                let entry = used + 4 + 8 * usize::from(i % size);
                self.memory[entry..entry + 4].copy_from_slice(&(value & 0xff).to_le_bytes());
                self.memory[entry + 4..entry + 8].copy_from_slice(&(value >> 8).to_le_bytes());
                let i = i.wrapping_add(1);
                self.memory[used + 2..used + 4].copy_from_slice(&i.to_le_bytes());
            }
            5 => {
                let at = place as u64 % BAR_SIZE;
                let forced = Some((at, value, what >> 3 & 15));
                self.forced.rotate_right(1);
                self.forced[0] = forced;
            }
            6 => {
                self.serve(q, place / 2, value);
            }
            _ => self.forced = [None; 4],
        }
    }

    /// The 16 bits at `at` in the memory.
    pub fn half(&self, at: usize) -> u16 {
        u16::from_le_bytes([self.memory[at], self.memory[at + 1]])
    }

    /// Where `octets` at an address of the device's are in the memory.
    fn reach(&self, address: u64, octets: usize) -> Option<usize> {
        let at = usize::try_from(address.checked_sub(ADDRESS)?).ok()?;
        (at.checked_add(octets)? <= MEMORY).then_some(at)
    }

    fn fetch<const N: usize>(&self, address: u64) -> Option<[u8; N]> {
        let at = self.reach(address, N)?;
        self.memory[at..at + N].try_into().ok()
    }

    fn put(&mut self, address: u64, octets: &[u8]) -> Option<()> {
        let at = self.reach(address, octets.len())?;
        self.memory[at..at + octets.len()].copy_from_slice(octets);
        Some(())
    }

    /// Finishes a request of queue `q`: the `pick`th of those it holds,
    /// around the end. It reads what is readable, writes the [`answer`] in
    /// what is writable, up to `limit` octets, and puts it in the used ring.
    /// Gives how many octets it wrote.
    ///
    /// `None` when there is none, or bus mastering or the queue is off. When
    /// the rings make no sense, it stops, and needs a reset.
    pub fn serve(&mut self, q: usize, pick: usize, limit: u32) -> Option<u32> {
        if !self.master || self.status & status::DRIVER_OK == 0 || !self.queues[q].on {
            return None;
        }
        if self.status & status::NEEDS_RESET != 0 {
            return None;
        }
        let done = self.work(q, pick, limit);
        if done.is_none() {
            self.status |= status::NEEDS_RESET;
        }
        done.flatten()
    }

    /// `None` when the rings make no sense.
    fn work(&mut self, q: usize, pick: usize, limit: u32) -> Option<Option<u32>> {
        let mut s = self.queues[q];
        if s.size == 0 {
            return None;
        }
        let flags = u16::from(self.no_notify);
        self.put(s.device, &flags.to_le_bytes())?;
        // It takes what is new.
        let index = u16::from_le_bytes(self.fetch(s.driver + 2)?);
        while s.taken != index {
            let entry = s.driver + 4 + 2 * u64::from(s.taken % s.size);
            *s.held.get_mut(s.count)? = u16::from_le_bytes(self.fetch(entry)?);
            s.count += 1;
            s.taken = s.taken.wrapping_add(1);
        }
        if s.count == 0 {
            self.queues[q] = s;
            return Some(None);
        }
        let n = pick % s.count;
        let head = s.held[n];
        s.held.copy_within(n + 1..s.count, n);
        s.count -= 1;

        // Two walks: one over what it reads, one over what it writes.
        let mut sum = EMPTY;
        let mut written = 0;
        let mut all = 0;
        for writes in [false, true] {
            let mut at = head;
            for step in 0.. {
                if at >= s.size || step >= s.size {
                    return None;
                }
                let d: [u8; 16] = self.fetch(s.descriptors + 16 * u64::from(at))?;
                let address = u64::from_le_bytes(d[..8].try_into().ok()?);
                let octets = u32::from_le_bytes(d[8..12].try_into().ok()?);
                let flags = u16::from_le_bytes([d[12], d[13]]);
                let from = self.reach(address, octets as usize)?;
                all += octets as usize;
                if all > 2 * self.longest {
                    return None;
                }
                for octet in &mut self.memory[from..from + octets as usize] {
                    if flags & 2 == 0 && !writes {
                        sum = add(sum, *octet);
                    } else if flags & 2 != 0 && writes && written < limit {
                        *octet = answer(sum, written);
                        written += 1;
                    }
                }
                if flags & 1 == 0 {
                    break;
                }
                at = u16::from_le_bytes([d[14], d[15]]);
            }
        }
        let entry = s.device + 4 + 8 * u64::from(s.given % s.size);
        self.put(entry, &u32::from(head).to_le_bytes())?;
        self.put(entry + 4, &written.to_le_bytes())?;
        s.given = s.given.wrapping_add(1);
        self.put(s.device + 2, &s.given.to_le_bytes())?;
        if s.vector < VECTORS {
            s.sent += 1;
        }
        self.queues[q] = s;
        Some(Some(written))
    }

    fn restart(&mut self) {
        self.resetting = 0;
        self.status = 0;
        self.accepted = 0;
        self.vector = 0xffff;
        self.queues = [Side {
            size: self.queue_size,
            ..OFF
        }; QUEUES];
    }

    fn read_register(&mut self, bar: u8, at: u64, size: u64) -> u32 {
        self.step();
        self.in_bar(bar, at, size);
        if bar != BAR {
            return 0;
        }
        let mask = u32::MAX >> (32 - 8 * size);
        for f in &mut self.forced {
            if let Some((place, value, left)) = f
                && *place == at
            {
                let value = *value;
                match left {
                    0 => {}
                    1 => *f = None,
                    _ => *left -= 1,
                }
                self.lied |= at == COMMON + 0x1e;
                return value & mask;
            }
        }
        match at {
            COMMON..INTERRUPT => self.read_common(at - COMMON, size),
            CONFIGURATION..NOTIFY => {
                let i = (at - CONFIGURATION) as u32;
                let end = i + size as u32;
                assert!(end <= CONFIGURATION_LENGTH || !self.usual());
                // A device that lies about its length is read far out.
                let octet = |n: usize| match &self.selects {
                    Some(s) => s.read(i as usize + n),
                    None => (0xa0 + i as usize + n) as u8,
                };
                let octets = core::array::from_fn(octet);
                u32::from_le_bytes(octets) & mask
            }
            _ => 0,
        }
    }

    fn in_bar(&self, bar: u8, at: u64, size: u64) {
        assert!(at.is_multiple_of(size), "a register at {at:#x}, {size}");
        let whole = self.bar(bar).expect("a BAR that isn't there");
        assert!(at + size <= whole, "past the BAR: {at:#x}");
    }

    fn read_common(&mut self, at: u64, size: u64) -> u32 {
        let side = |d: &Device| d.queues.get(usize::from(d.select)).copied();
        let (width, value) = match at {
            0x04 => {
                let half = match self.feature_select {
                    0 => self.offered as u32,
                    1 => (self.offered >> 32) as u32,
                    _ => 0,
                };
                (4, half)
            }
            0x10 => (2, self.vector.into()),
            0x14 => {
                if self.resetting > 0 {
                    match self.resetting {
                        1 => self.restart(),
                        u32::MAX => {}
                        _ => self.resetting -= 1,
                    }
                }
                (1, self.status.into())
            }
            0x15 => {
                if self.generation_moves {
                    self.generation = self.generation.wrapping_add(1);
                }
                (1, self.generation.into())
            }
            0x18 => (2, side(self).map_or(0, |s| s.size.into())),
            0x1a => (2, side(self).map_or(0xffff, |s| s.vector.into())),
            0x1c => (2, side(self).map_or(0, |s| s.on.into())),
            0x1e => {
                let n = self.notify_off.get(usize::from(self.select));
                (2, n.copied().unwrap_or(0).into())
            }
            _ => (0, 0),
        };
        assert!(width == size || !self.usual(), "{at:#x}, {size} octets");
        value
    }

    fn write_register(&mut self, bar: u8, at: u64, size: u64, value: u32) {
        self.step();
        self.in_bar(bar, at, size);
        if bar != BAR {
            return;
        }
        if let Some(s) = &mut self.selects
            && (CONFIGURATION..NOTIFY).contains(&at)
        {
            let there = s.write((at - CONFIGURATION) as usize, value as u8);
            assert!(
                there && size == 1,
                "a write to the configuration at {at:#x}"
            );
            // QEMU's does so.
            if self.status & status::DRIVER_OK != 0 {
                self.generation = self.generation.wrapping_add(1);
            }
            return;
        }
        if at >= COMMON + 0x38 {
            self.write_notify(at, value);
            return;
        }
        let select = usize::from(self.select);
        let half = |old: u64, high: bool| match high {
            false => old & !0xffff_ffff | u64::from(value),
            true => old & 0xffff_ffff | u64::from(value) << 32,
        };
        let vector = match value as u16 {
            v if v < VECTORS && !self.no_vectors => v,
            _ => 0xffff,
        };
        let width = match at {
            0x00 => {
                self.feature_select = value;
                4
            }
            0x08 => {
                self.driver_select = value;
                4
            }
            0x0c => {
                self.accepted = half(self.accepted, self.driver_select == 1);
                4
            }
            0x10 => {
                self.vector = vector;
                2
            }
            0x14 => {
                self.write_status(value as u8);
                1
            }
            0x16 => {
                self.select = value as u16;
                2
            }
            0x18 => {
                if let Some(s) = self.queues.get_mut(select) {
                    s.size = value as u16;
                }
                2
            }
            0x1a => {
                if let Some(s) = self.queues.get_mut(select) {
                    s.vector = vector;
                }
                2
            }
            0x1c => {
                assert!(value == 1 || !self.usual(), "a queue is turned off");
                if let Some(s) = self.queues.get_mut(select) {
                    s.on = true;
                }
                2
            }
            0x20..0x38 => {
                if let Some(s) = self.queues.get_mut(select) {
                    let part = match at & !7 {
                        0x20 => &mut s.descriptors,
                        0x28 => &mut s.driver,
                        _ => &mut s.device,
                    };
                    *part = half(*part, at & 4 != 0);
                }
                4
            }
            _ => 0,
        };
        assert!(width == size || !self.usual(), "{at:#x}, {size} octets");
    }

    fn write_status(&mut self, value: u8) {
        let before = self.wrote.replace(value).unwrap_or(0);
        if value == 0 {
            self.master = false;
            self.lied = false;
            // Its queues stop at once, however long the rest takes.
            for q in &mut self.queues {
                q.on = false;
            }
            self.resetting = self.reset_looks;
            // Until it is done it doesn't read as 0, even if it was reset
            // before.
            self.status |= status::ACKNOWLEDGE;
            if self.resetting == 0 {
                self.restart();
            }
            return;
        }
        assert!(before & !value == 0 || !self.usual(), "a status taken back");
        match self.resetting {
            0 => {}
            // It never comes back, and hears nothing.
            u32::MAX => return,
            // The driver didn't wait, since a register lied.
            _ => self.restart(),
        }
        self.status = value | self.status & status::NEEDS_RESET;
        let foreign = self.accepted & !self.offered != 0;
        if foreign || self.drops_features_ok {
            self.status &= !status::FEATURES_OK;
        }
    }

    fn write_notify(&mut self, at: u64, value: u32) {
        let q = value as usize;
        if self.usual() {
            assert!(q < QUEUES, "a notification of queue {q}");
            let step = u64::from(self.notify_off[q]) * u64::from(self.space[32]);
            let there = at == NOTIFY + step || at >= NOTIFY && self.lied;
            assert!(there, "queue {q} is told at {at:#x}");
            let runs = self.wrote.is_some_and(|s| s & status::DRIVER_OK != 0);
            assert!(runs, "told before it runs");
        }
        if q >= QUEUES {
            return;
        }
        self.queues[q].told += 1;
        if self.serves {
            for _ in 0..64 {
                if self.serve(q, 0, u32::MAX).is_none() {
                    break;
                }
            }
        }
    }
}

/// The sum of no octets.
pub const EMPTY: u32 = 0x811c_9dc5;

/// The sum of the octets before, and one more.
pub const fn add(sum: u32, octet: u8) -> u32 {
    (sum ^ octet as u32).wrapping_mul(0x0100_0193)
}

/// The octet `n` of the honest answer to a request, by the sum of the
/// octets that the device read. So the answer shows that it read all of
/// them, in order.
pub const fn answer(sum: u32, n: u32) -> u8 {
    ((sum ^ n.wrapping_mul(0x9e37_79b1)) >> 11) as u8
}

/// Lends a device to a driver, as its registers, its memory and its clock.
/// Copies are the same device.
#[derive(Clone, Copy)]
pub struct Bench<'a, 'd>(pub &'a RefCell<Device<'d>>);

impl Bench<'_, '_> {
    /// Counts one access of the memory, and gives where in a page of rings it
    /// is: the queue, and the offset. `None` in the pages of data.
    fn access(device: &mut Device<'_>, at: usize, octets: usize) -> Option<(usize, usize)> {
        device.step();
        let end = at.checked_add(octets).expect("an end");
        assert!(end <= MEMORY, "past the memory: {at:#x}");
        (at < DATA).then_some((at / RINGS, at % RINGS))
    }

    fn load<const N: usize>(&self, at: usize) -> [u8; N] {
        let d = &mut *self.0.borrow_mut();
        assert!(at.is_multiple_of(N), "a load at {at:#x}, {N}");
        if let Some((q, offset)) = Self::access(d, at, N) {
            assert!(offset >= DEVICE, "read back: {offset:#x} of queue {q}");
            let halves = (offset - DEVICE) / 2..(offset - DEVICE + N).div_ceil(2);
            for half in halves {
                let was = core::mem::replace(&mut d.read[q][half], true);
                assert!(!was, "read twice: {offset:#x} of queue {q}");
            }
        }
        core::array::from_fn(|i| d.memory[at + i])
    }

    fn store<const N: usize>(&self, at: usize, value: [u8; N]) {
        let d = &mut *self.0.borrow_mut();
        assert!(at.is_multiple_of(N), "a store at {at:#x}, {N}");
        if let Some((q, offset)) = Self::access(d, at, N) {
            let own = offset < DRIVER + 6 + 2 * 64 || !d.queues[q].on || !d.usual();
            assert!(own, "written: {offset:#x} of queue {q}");
        }
        d.memory[at..at + N].copy_from_slice(&value);
    }
}

impl Registers for Bench<'_, '_> {
    fn read8(&mut self, bar: u8, at: u64) -> u8 {
        self.0.borrow_mut().read_register(bar, at, 1) as u8
    }
    fn read16(&mut self, bar: u8, at: u64) -> u16 {
        self.0.borrow_mut().read_register(bar, at, 2) as u16
    }
    fn read32(&mut self, bar: u8, at: u64) -> u32 {
        self.0.borrow_mut().read_register(bar, at, 4)
    }
    fn write8(&mut self, bar: u8, at: u64, value: u8) {
        let mut d = self.0.borrow_mut();
        d.write_register(bar, at, 1, value.into());
    }
    fn write16(&mut self, bar: u8, at: u64, value: u16) {
        let mut d = self.0.borrow_mut();
        d.write_register(bar, at, 2, value.into());
    }
    fn write32(&mut self, bar: u8, at: u64, value: u32) {
        self.0.borrow_mut().write_register(bar, at, 4, value);
    }
}

impl Shared for Bench<'_, '_> {
    fn size(&self) -> usize {
        MEMORY
    }
    fn address(&self, at: usize) -> u64 {
        ADDRESS + at as u64
    }
    fn load8(&mut self, at: usize) -> u8 {
        u8::from_le_bytes(self.load(at))
    }
    fn load16(&mut self, at: usize) -> u16 {
        u16::from_le_bytes(self.load(at))
    }
    fn load32(&mut self, at: usize) -> u32 {
        u32::from_le_bytes(self.load(at))
    }
    fn load64(&mut self, at: usize) -> u64 {
        u64::from_le_bytes(self.load(at))
    }
    fn store8(&mut self, at: usize, value: u8) {
        self.store(at, value.to_le_bytes());
    }
    fn store16(&mut self, at: usize, value: u16) {
        self.store(at, value.to_le_bytes());
    }
    fn store32(&mut self, at: usize, value: u32) {
        self.store(at, value.to_le_bytes());
    }
    fn store64(&mut self, at: usize, value: u64) {
        self.store(at, value.to_le_bytes());
    }
    fn copy_in(&mut self, at: usize, from: &[u8]) {
        let d = &mut *self.0.borrow_mut();
        let rings = Self::access(d, at, from.len());
        assert_eq!(rings, None, "data copied to the rings");
        d.memory[at..at + from.len()].copy_from_slice(from);
    }
    fn copy_out(&mut self, at: usize, to: &mut [u8]) {
        let d = &mut *self.0.borrow_mut();
        let rings = Self::access(d, at, to.len());
        assert_eq!(rings, None, "data copied from the rings");
        to.copy_from_slice(&d.memory[at..at + to.len()]);
    }
    // The host's model has one order for all, and tests/order.rs watches
    // where the barriers are.
    fn acquire(&mut self) {}
    fn publish(&mut self) {}
    fn full(&mut self) {}
}

impl Time for Bench<'_, '_> {
    fn now_ms(&mut self) -> u64 {
        self.0.borrow().now
    }
    fn pause(&mut self) {
        let mut d = self.0.borrow_mut();
        if !d.clock_stands {
            d.now += 1;
        }
    }
}
