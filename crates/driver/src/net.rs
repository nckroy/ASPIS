// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A virtio network device behind `aspis.net.link` (ADR 0075, rule 6;
//! VIRTIO 1.4, section 5.1): one client, one queue each way, and [`SLOTS`]
//! slots of [`SLOT`] octets.
//!
//! **Each slot is there twice:** in the memory that the client shares with
//! the driver, and in the driver's own, which alone the device reaches. A
//! frame is copied from one to the other when its slot changes hands.
//!
//! **The client's eventcount** advances when a frame came into a slot, when
//! one was sent, and when the link changed. A frame that is dropped advances
//! nothing. The device drops those for which the driver gave it no slot, and
//! the driver those that are none ([`Link::look`]).
//!
//! **The link's changes** are counted from the device's configuration. Its
//! generation goes on with each change, so a link that went down and is up
//! again by the time of the next look counts too.
//!
//! **A device that breaks a queue, says that it needs a reset, or isn't done
//! with a frame in [`SEND_MS`],** is reset.
//! The frames that it had are lost, their slots go back to who gave them,
//! and the client hears of it as of a change of the link. A device that
//! can't be reset, or that comes back as another one, ends the driver
//! ([`Ended`]).

use core::fmt;

use aspis_interfaces::aspis::net::link::v1::consts;
use aspis_virtio::memory::PAGE;
use aspis_virtio::queue::RINGS;
use aspis_virtio::{
    Broken, Completions, Fault, Features, Queue, Refused, Registers, Segment, Shared, Transport,
};

use crate::virtio::Shape;
use crate::worker::{Budget, Share};
use crate::{Buffer, Device};

/// A slot's size in octets, and how many there are each way.
pub const SLOT: usize = consts::SLOT_SIZE as usize;
pub const EACH_WAY: usize = 32;
/// The receive slots, and the send slots after them.
pub const SLOTS: usize = 2 * EACH_WAY;
/// The client's memory, in octets.
pub const BUFFER: usize = SLOTS * SLOT;

/// A frame's length in octets, its header included.
pub const MIN_FRAME: u16 = consts::MIN_FRAME as u16;
pub const MAX_FRAME: u16 = 1_514;
const _: () = assert!(MAX_FRAME as usize <= SLOT);
// One call names all slots of a kind.
const _: () = assert!(EACH_WAY == consts::MAX_BATCH as usize);

/// The queues.
const RECEIVE: usize = 0;
const SEND: usize = 1;

/// The shared memory: a page of rings for each queue, one with a header for
/// each slot, and the slots.
const HEADERS: usize = 2 * RINGS;
const HEADER_ROOM: usize = PAGE / SLOTS;
/// What the device and the driver put before a frame. It says nothing here:
/// the features that would use it are not taken.
pub const HEADER: usize = 12;
/// Where the slots start.
pub const DATA: usize = HEADERS + PAGE;
/// How many pages all of it takes.
pub const PAGES: u64 = 3 + (BUFFER / PAGE) as u64;
/// What the driver wants of its device.
pub const SHAPE: Shape<2> = Shape {
    parts: &[2, 1, PAGES - 3],
    rings: [0, RINGS],
    counts_reads: [false; 2],
    features: Features {
        needed: feature::MAC,
        wanted: feature::STATUS,
    },
    configuration: true,
};

/// The device's features.
pub mod feature {
    pub const MAC: u64 = 1 << 5;
    pub const STATUS: u64 = 1 << 16;
}

/// The device's configuration.
pub mod field {
    pub const MAC: u32 = 0;
    pub const STATUS: u32 = 6;
    /// The status's bit that says that the link is up.
    pub const LINK_UP: u16 = 1;
}

/// The entry's share, which the worker gets nearly whole: 2% of core 0.
pub const SHARE: Share = Share {
    core: 0,
    whole: Budget {
        budget_us: 1_000,
        period_us: 50_000,
    },
    priority: PRIORITY,
};
/// Where the drivers run, above every client.
pub const PRIORITY: u8 = 150;

/// How long the device may take to send a frame, in milliseconds. All that it
/// may have at once take 4 seconds at 100 kbit/s. While its link is down,
/// QEMU's drops them at once.
pub const SEND_MS: u64 = 5_000;

/// How many lines a run logs about a device that failed.
const LINES: u32 = 64;

/// The eventcount that the client waits on.
pub trait Events {
    /// Ends what the last client was given.
    fn take_back(&mut self);
    fn advance(&mut self);
}

/// Why a call failed. Nothing of it was done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    BadSlot,
    BadLength,
    NotOpen,
    /// The driver can't go on.
    Ended(Ended),
}

/// Why the driver can't go on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    /// The device doesn't start, or doesn't come back from a reset.
    Fault(Fault),
    /// After a reset it has another address.
    Changed,
}

impl fmt::Display for Ended {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Ended::Fault(e) => write!(f, "the network device doesn't start: {e}"),
            Ended::Changed => f.write_str("the network device came back as another one"),
        }
    }
}

impl From<Ended> for Error {
    fn from(e: Ended) -> Error {
        Error::Ended(e)
    }
}

/// Why only a reset helps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failed {
    Fault(Fault),
    Broken(Broken),
    Refused(Refused),
    /// It has a frame to send for longer than [`SEND_MS`].
    Late,
}

impl fmt::Display for Failed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Failed::Fault(e) => e.fmt(f),
            Failed::Broken(e) => e.fmt(f),
            Failed::Refused(e) => e.fmt(f),
            Failed::Late => f.write_str("it didn't send a frame in time"),
        }
    }
}

impl From<Fault> for Failed {
    fn from(e: Fault) -> Failed {
        Failed::Fault(e)
    }
}

impl From<Broken> for Failed {
    fn from(e: Broken) -> Failed {
        Failed::Broken(e)
    }
}

/// A frame in a slot, and its length in octets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Frame {
    pub slot: u16,
    pub length: u16,
}

/// Up to as many of something as there are slots each way.
#[derive(Clone, Copy, Debug)]
pub struct List<T> {
    items: [T; EACH_WAY],
    count: usize,
}

impl<T: Copy + Default> Default for List<T> {
    fn default() -> Self {
        List {
            items: [T::default(); EACH_WAY],
            count: 0,
        }
    }
}

impl<T: Copy> List<T> {
    /// Those that a call names, which are no more than there is room for.
    pub fn of(items: impl Iterator<Item = T>) -> List<T>
    where
        T: Default,
    {
        let mut list = List::default();
        items.for_each(|i| list.push(i));
        list
    }

    /// Each slot is in a list once, so there is always room.
    fn push(&mut self, item: T) {
        if let Some(to) = self.items.get_mut(self.count) {
            *to = item;
            self.count += 1;
        }
    }

    pub fn as_slice(&self) -> &[T] {
        self.items.get(..self.count).unwrap_or_default()
    }
}

/// What `info` answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Info {
    pub link_up: bool,
    pub link_changes: u32,
    pub open: bool,
}

/// Who has a slot, and what is in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slot {
    /// The client.
    Client,
    /// The driver: a receive slot that the device isn't given yet, or a send
    /// slot that it is done with.
    Driver,
    Device,
}

/// What the device's configuration says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Facts {
    address: [u8; 6],
    up: bool,
    /// The configuration's generation.
    generation: u8,
}

/// The network device, and the client that has it. A client is a number that
/// no other has: its session's.
pub struct Link<D, B, E> {
    pub device: D,
    /// The client's memory.
    pub buffer: B,
    pub events: E,
    facts: Facts,
    changes: u32,
    owner: Option<u64>,
    slots: [Slot; SLOTS],
    /// When the device got each of the slots that it has.
    since: [u64; SLOTS],
    /// The frames that came and that the client doesn't have yet, oldest
    /// first. Their slots are the driver's.
    came: List<Frame>,
    lines: u32,
}

impl<D: Device<2>, B: Buffer, E: Events> Link<D, B, E> {
    /// Resets the device and looks at it. It gets no slot before an `open`,
    /// so no frame comes yet.
    pub fn start(mut device: D, buffer: B, events: E) -> Result<Link<D, B, E>, Ended> {
        let facts = restart(&mut device).map_err(|e| {
            device.failed(&e);
            Ended::Fault(e)
        })?;
        Ok(Link {
            device,
            buffer,
            events,
            facts,
            changes: 0,
            owner: None,
            slots: [Slot::Client; SLOTS],
            since: [0; SLOTS],
            came: List::default(),
            lines: 0,
        })
    }

    /// The device's Ethernet address.
    pub fn address(&self) -> &[u8; 6] {
        &self.facts.address
    }

    pub fn info(&self, who: u64) -> Info {
        Info {
            link_up: self.facts.up,
            link_changes: self.changes,
            open: self.owner == Some(who),
        }
    }

    /// Gives the link to `who`, with empty slots. Nobody has a copy of the
    /// memory or of the eventcount then: the caller makes them.
    pub fn open(&mut self, who: u64) -> Result<(), Ended> {
        self.owner = None;
        self.buffer.take_back();
        self.events.take_back();
        self.reset()?;
        self.buffer.clear();
        for (n, slot) in self.slots.iter_mut().enumerate() {
            *slot = if n < EACH_WAY {
                Slot::Driver
            } else {
                Slot::Client
            };
        }
        self.owner = Some(who);
        self.settled(Self::give)
    }

    /// Takes slots back from the client, and gives it the frames that came.
    pub fn receive(&mut self, who: u64, give_back: &[u16]) -> Result<List<Frame>, Error> {
        self.owned_by(who)?;
        self.check(give_back.iter().copied(), 0..EACH_WAY)?;
        for &n in give_back {
            self.now(n, Slot::Driver);
        }
        self.settled(Self::poll)?;
        let frames = core::mem::take(&mut self.came);
        for f in frames.as_slice() {
            let (at, length) = (usize::from(f.slot) * SLOT, usize::from(f.length));
            let mut octets = [0; MAX_FRAME as usize];
            let octets = octets.get_mut(..length).unwrap_or_default();
            self.device.held().memory.copy_out(DATA + at, octets);
            self.buffer.write(at, octets);
            self.now(f.slot, Slot::Client);
        }
        self.settled(Self::give)?;
        Ok(frames)
    }

    /// Sends the first of these frames, and says how many. That is all of
    /// them unless the device's queue is full.
    pub fn send(&mut self, who: u64, frames: &[Frame]) -> Result<u16, Error> {
        self.owned_by(who)?;
        self.check(frames.iter().map(|f| f.slot), EACH_WAY..SLOTS)?;
        let fits = |f: &Frame| (MIN_FRAME..=MAX_FRAME).contains(&f.length);
        if !frames.iter().all(fits) {
            return Err(Error::BadLength);
        }
        // What the device is done with makes room.
        self.settled(Self::poll)?;
        let mut taken = 0;
        self.settled(|link| {
            // After a reset in the middle, the slots that were taken are
            // done with.
            for f in frames.get(usize::from(taken)..).unwrap_or_default() {
                if !link.put(f)? {
                    break;
                }
                taken += 1;
            }
            link.tell(SEND)
        })?;
        Ok(taken)
    }

    /// Gives the client the send slots that the device is done with.
    pub fn sent(&mut self, who: u64) -> Result<List<u16>, Error> {
        self.owned_by(who)?;
        self.settled(Self::poll)?;
        let mut free = List::default();
        for (n, slot) in (0..).zip(&mut self.slots).skip(EACH_WAY) {
            if *slot == Slot::Driver {
                *slot = Slot::Client;
                free.push(n);
            }
        }
        Ok(free)
    }

    /// Looks at the device after an interrupt, or when a frame is
    /// [due](Link::due): takes what it finished, and
    /// sees whether the link changed.
    pub fn look(&mut self) -> Result<(), Ended> {
        self.device.acknowledge();
        self.settled(|link| {
            if link.device.held().transport.needs_reset() {
                return Err(Fault::NeedsReset.into());
            }
            let now = facts(link.device.held().transport)?;
            // Another address is another device: the reset finds that out.
            if now.address != link.facts.address {
                return Err(Fault::NeedsReset.into());
            }
            let before = core::mem::replace(&mut link.facts, now);
            if now.up != before.up {
                link.changed(1);
            } else if now.generation != before.generation {
                // It went and came back, or something else changed.
                link.changed(2);
            }
            link.poll()
        })
    }

    /// In how many milliseconds the device is to be looked at though nothing
    /// came of it: its oldest frame to send is late then. None: it has none.
    pub fn due(&mut self) -> Option<u64> {
        let oldest = self.oldest()?;
        let passed = self.device.now_ms().saturating_sub(oldest);
        Some(SEND_MS.saturating_sub(passed))
    }

    /// Since when the device has the oldest of the frames that it is to send.
    fn oldest(&self) -> Option<u64> {
        let all = self.slots.iter().zip(&self.since).skip(EACH_WAY);
        let out = all.filter(|(s, _)| **s == Slot::Device);
        out.map(|(_, since)| *since).min()
    }

    fn changed(&mut self, times: u32) {
        self.changes = self.changes.wrapping_add(times);
        self.events.advance();
    }

    fn owned_by(&self, who: u64) -> Result<(), Error> {
        match self.owner {
            Some(o) if o == who => Ok(()),
            _ => Err(Error::NotOpen),
        }
    }

    /// Whether each of these slots is the client's, of this kind, and named
    /// once.
    fn check(
        &self,
        slots: impl Iterator<Item = u16>,
        kind: core::ops::Range<usize>,
    ) -> Result<(), Error> {
        let mut named = 0_u64;
        for n in slots {
            let n = usize::from(n);
            let its = self.slots.get(n) == Some(&Slot::Client);
            if !kind.contains(&n) || !its || named & 1 << n != 0 {
                return Err(Error::BadSlot);
            }
            named |= 1 << n;
        }
        Ok(())
    }

    fn now(&mut self, slot: u16, whose: Slot) {
        if let Some(s) = self.slots.get_mut(usize::from(slot)) {
            *s = whose;
        }
    }

    /// Does `f`, and once more after a reset if the device fails in it. If
    /// it fails again, it waits for the next call or interrupt.
    fn settled(&mut self, mut f: impl FnMut(&mut Self) -> Result<(), Failed>) -> Result<(), Ended> {
        for _ in 0..2 {
            let Err(why) = f(self) else {
                return Ok(());
            };
            self.lines = self.lines.saturating_add(1);
            match self.lines {
                ..=LINES => self.device.failed(&why),
                n if n == LINES + 1 => self.device.say(format_args!("logs no more failures")),
                _ => {}
            }
            self.reset()?;
        }
        // The slots for frames that come.
        self.give().or(Ok(()))
    }

    /// Takes what the device finished from both queues. Fails if it still
    /// has a frame that it should have sent.
    fn poll(&mut self) -> Result<(), Failed> {
        // Read before the queue: a frame that it is done with isn't late,
        // however late this look is.
        let now = self.device.now_ms();
        let mut news = false;
        for c in self.done(RECEIVE)?.as_slice() {
            let slot = c.tag as u16;
            self.now(slot, Slot::Driver);
            if let Some(length) = self.frame(slot, c.octets) {
                self.came.push(Frame { slot, length });
                news = true;
            }
        }
        for c in self.done(SEND)?.as_slice() {
            self.now(c.tag as u16, Slot::Driver);
            news = true;
        }
        if news {
            self.events.advance();
        }
        let late = |since| now.saturating_sub(since) >= SEND_MS;
        if self.oldest().is_some_and(late) {
            return Err(Failed::Late);
        }
        // Slots whose frame was none go back to the device.
        self.give()
    }

    fn done(&mut self, queue: usize) -> Result<Completions, Failed> {
        let held = self.device.held();
        Ok(way(held.queues, queue).poll(held.memory)?)
    }

    /// The length of the frame that the device put in this slot, whose
    /// header it wrote too. `None` where there is no frame: too few octets
    /// or too many, or an Ethernet header that is still as empty as the
    /// driver made it.
    fn frame(&mut self, slot: u16, octets: u32) -> Option<u16> {
        let length = u16::try_from(octets.checked_sub(HEADER as u32)?).ok()?;
        let mut start = [0; MIN_FRAME as usize];
        let memory = self.device.held().memory;
        memory.copy_out(DATA + usize::from(slot) * SLOT, &mut start);
        let there = start.iter().any(|&o| o != 0);
        (there && (MIN_FRAME..=MAX_FRAME).contains(&length)).then_some(length)
    }

    /// Gives the device the receive slots that the driver has and that hold
    /// no frame, as many as its queue takes.
    fn give(&mut self) -> Result<(), Failed> {
        let mut waits = 0_u64;
        for f in self.came.as_slice() {
            waits |= 1 << f.slot;
        }
        let mut gave = false;
        for n in 0..EACH_WAY {
            if self.slots.get(n) != Some(&Slot::Driver) || waits & 1 << n != 0 {
                continue;
            }
            let memory = self.device.held().memory;
            memory.copy_in(DATA + n * SLOT, &[0; MIN_FRAME as usize]);
            let header = Segment::writable(header(n), HEADER as u32);
            let frame = Segment::writable(DATA + n * SLOT, SLOT as u32);
            if !self.submit(RECEIVE, n, [header, frame])? {
                break;
            }
            gave = true;
        }
        if gave { self.tell(RECEIVE) } else { Ok(()) }
    }

    /// Gives the device a frame to send. Whether its queue took it.
    fn put(&mut self, f: &Frame) -> Result<bool, Failed> {
        let n = usize::from(f.slot);
        let held = self.device.held();
        if way(held.queues, SEND).free() < 2 {
            return Ok(false);
        }
        let mut octets = [0; MAX_FRAME as usize];
        let octets = octets.get_mut(..usize::from(f.length)).unwrap_or_default();
        self.buffer.read(n * SLOT, octets);
        held.memory.copy_in(DATA + n * SLOT, octets);
        held.memory.copy_in(header(n), &[0; HEADER]);
        let header = Segment::readable(header(n), HEADER as u32);
        let frame = Segment::readable(DATA + n * SLOT, f.length.into());
        self.submit(SEND, n, [header, frame])
    }

    /// Whether the queue took it. It didn't when it is full.
    fn submit(&mut self, queue: usize, slot: usize, of: [Segment; 2]) -> Result<bool, Failed> {
        let held = self.device.held();
        match way(held.queues, queue).submit(held.memory, &of, slot as u32) {
            Ok(()) => {
                self.now(slot as u16, Slot::Device);
                let now = self.device.now_ms();
                if let Some(since) = self.since.get_mut(slot) {
                    *since = now;
                }
                Ok(true)
            }
            Err(Refused::Full) => Ok(false),
            Err(e) => Err(Failed::Refused(e)),
        }
    }

    /// Tells the device of what a queue has for it.
    fn tell(&mut self, queue: usize) -> Result<(), Failed> {
        let held = self.device.held();
        let queue = way(held.queues, queue);
        held.transport.notify(held.memory, queue)?;
        Ok(())
    }

    /// Resets the device. Every frame that it or the driver had is lost, and
    /// their slots are the driver's: free to receive, or done with.
    fn reset(&mut self) -> Result<(), Ended> {
        let facts = match restart(&mut self.device) {
            Ok(f) => f,
            Err(e) => {
                self.device.failed(&e);
                return Err(Ended::Fault(e));
            }
        };
        if facts.address != self.facts.address {
            return Err(Ended::Changed);
        }
        self.facts = facts;
        self.came = List::default();
        for s in &mut self.slots {
            if *s == Slot::Device {
                *s = Slot::Driver;
            }
        }
        // What the link did meanwhile nobody knows.
        self.changed(1);
        Ok(())
    }
}

fn way(queues: &mut [Queue; 2], queue: usize) -> &mut Queue {
    let [receive, send] = queues;
    if queue == RECEIVE { receive } else { send }
}

/// Where a slot has its header.
const fn header(slot: usize) -> usize {
    HEADERS + slot * HEADER_ROOM
}

/// Resets the device, lets it work, and says what it is.
fn restart(device: &mut impl Device<2>) -> Result<Facts, Fault> {
    device.settle()?;
    let facts = facts(device.held().transport)?;
    device.run()?;
    Ok(facts)
}

fn facts<R: Registers>(transport: &mut Transport<R>) -> Result<Facts, Fault> {
    // Without the feature the link is taken to be up.
    let tells = transport.features() & feature::STATUS != 0;
    let (generation, (address, up)) = transport.configuration_of(|c| {
        let mut address = [0; 6];
        for (n, octet) in (field::MAC..).zip(&mut address) {
            *octet = c.read8(n)?;
        }
        let up = !tells || c.read16(field::STATUS)? & field::LINK_UP != 0;
        Some((address, up))
    })?;
    Ok(Facts {
        address,
        up,
        generation,
    })
}
