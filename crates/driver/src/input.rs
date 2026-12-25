// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A virtio input device, a keyboard, a mouse or a tablet, as a client of
//! `aspis.input.source` (C86; ADR 0100; VIRTIO 1.4, section 5.8).
//!
//! **A turn** ([`Input::turn`]) takes the events that came, overwrites their
//! buffers and gives them back to the device, and only then calls the server.
//! So the device has all of its buffers while the server thinks.
//!
//! **What is lost is told.** The calls go out in the order of what happened:
//! the events of one call, those that wait behind it, and then, if more came
//! than there is room for, a `lost`. What comes until the `lost` is sent is
//! thrown away, since it covers that. The device drops events without a word,
//! but only if its buffers don't suffice, which [`Room`] sees.
//!
//! **Without a server** the driver goes on taking events, and throws them
//! away. So nothing that was typed then arrives later, or stays in memory. A
//! server that is back gets a new session, which begins with `describe`, and
//! takes that as a loss by itself. The driver asks for the lights once in
//! [`CALM_MS`] if it has nothing else to say, and so notices that a server is
//! gone before the next key is pressed.
//!
//! **Neither the device nor the server is trusted:**
//!
//! - The device can send any event, too many of them, or none, and break its
//!   queues. It is reset then, [`RESETS`] times at most without a calm
//!   minute between. One that comes back as another device ends the driver.
//!   A group whose end doesn't come is lost after [`OPEN_MS`].
//! - The server can answer late, never, or with anything. No wait is longer
//!   than [`CALL_MS`], and no call hands in what was typed more than
//!   [`HELD_MS`] ago, however often the server put off the calls before.
//!
//! **What was typed may be a passphrase.** Each copy of an event is
//! overwritten once it was handed on, and what the device still has when the
//! driver gives up on it. Nothing here logs but by
//! [`Server::tell`] and [`Device::failed`](crate::Device::failed), which get
//! fixed words, and no code, value, count of keys or time (`log_lint` in
//! xtask).

use core::fmt;

use aspis_input::evdev::{EVENT_SIZE, GROUP, Read, Reader};
use aspis_input::evdev::{Meaning, meaning};
use aspis_input::room::{BUFFERS, Room};
use aspis_interfaces::aspis::input::source::v1::{consts, methods::describe, types};
use aspis_virtio::queue::RINGS;
use aspis_virtio::{Broken, Fault, Features, Refused, Registers, Segment, Shared, Transport};
use zeroize::{Zeroize, Zeroizing};

pub use types::{Lights, Reason};

use crate::Device;
use crate::virtio::Shape;

/// The shared memory: a page of rings for each queue, the first for the
/// device's events and the second for what it is to do, and one with a buffer
/// for each event, and after them those for the lights.
const DATA: usize = 2 * RINGS;
const LIGHTS: usize = DATA + BUFFERS * EVENT_SIZE;
/// How many pages all of it takes.
pub const PAGES: u64 = 3;
/// What the driver wants of its device.
pub const SHAPE: Shape<2> = Shape {
    parts: &[2, 1],
    rings: [0, RINGS],
    // QEMU's device counts the octets of each status request.
    counts_reads: [false, true],
    // The device has no features of its own.
    features: Features {
        needed: 0,
        wanted: 0,
    },
    configuration: false,
};

/// The most events in one call.
pub const BATCH: usize = consts::MAX_EVENTS as usize;
// A group goes into a batch whole.
const _: () = assert!(GROUP <= BATCH);

/// The time limit of a call, in milliseconds. A call that wasn't answered is
/// made again with its number, which the server takes once.
pub const CALL_MS: u64 = 2_000;
/// How long events wait for a server that doesn't take them, from when they
/// were taken from the device. Then they are thrown away.
pub const HELD_MS: u64 = 10_000;
/// How long a group may lack its end. A device writes a group at once, and the
/// driver may look in the middle of that.
pub const OPEN_MS: u64 = 1_000;
/// How long the driver says nothing. Then it asks for the lights.
pub const CALM_MS: u64 = 1_000;
/// The most that it waits because the server says so.
pub const PATIENCE_MS: u64 = 1_000;
/// How long it waits before it looks for a server that is gone, and how long
/// at most, since that doubles.
pub const RETRY_MS: u64 = 100;
pub const RETRY_MOST_MS: u64 = 2_000;
/// And how long before it offers its device again to one that refused it.
pub const REFUSED_MS: u64 = 10_000;
/// How often it looks whether the device finished with the lights, if they are
/// to change again.
const LIGHTS_MS: u64 = 50;
/// How many calls a turn makes at most.
const CALLS: usize = 8;

/// How often the device is reset at most, without [`STEADY_MS`] between two of
/// the resets.
pub const RESETS: u32 = 8;
const STEADY_MS: u64 = 60_000;
/// How many lines a run logs about its device, and about its server.
pub const LINES: u32 = 32;

/// The device's configuration (VIRTIO 1.4, section 5.8.4).
pub mod field {
    pub const SELECT: u32 = 0;
    pub const SUBSEL: u32 = 1;
    pub const SIZE: u32 = 2;
    pub const DATA: u32 = 8;
    /// The most octets that an answer has.
    pub const MOST: usize = 128;

    /// What is asked for: the codes of an event type, and the range of an
    /// axis.
    pub const EV_BITS: u8 = 0x11;
    pub const ABS_INFO: u8 = 0x12;
}

/// The event types that the driver needs, by the names that Linux gives them.
/// The rest is [`meaning`]'s.
pub mod kind {
    pub const SYN: u16 = 0x00;
    pub const KEY: u16 = 0x01;
    pub const REL: u16 = 0x02;
    pub const ABS: u16 = 0x03;
    pub const LED: u16 = 0x11;
}
/// The codes of both axes, for [`kind::REL`] and [`kind::ABS`].
const X: u16 = 0;
const Y: u16 = 1;
/// Events are missing: what the [`Reader`] is given in place of one that can't
/// be read.
const DROPPED: [u8; EVENT_SIZE] = [0, 0, 3, 0, 0, 0, 0, 0];

/// The lights, and Linux's code for each.
const LEDS: [(Lights, u16); 3] = [
    (Lights::NUM_LOCK, 0),
    (Lights::CAPS_LOCK, 1),
    (Lights::SCROLL_LOCK, 2),
];

/// Why a call to the server failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum No {
    /// The same call may be made again after so many milliseconds.
    TooFast(u32),
    /// Nobody knows whether the server took it: no answer came in time.
    Late,
    /// The server doesn't take such a device, or no more devices.
    Unfit,
    /// The session is over, or the answer makes no sense.
    Over,
}

/// What the driver has to say about the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum News {
    /// It took the device.
    Taken,
    /// Its session is over. The driver looks for a new one.
    Gone,
    /// It refused the device.
    Refused,
    /// This is the last line of the kind in this run.
    NoMore,
}

/// The server, as the driver has it.
pub trait Server {
    /// The node's count, which goes with the events for measurements.
    fn count(&self) -> u64;
    /// Ends the session, if there is one, and begins another. False if there
    /// is no server now.
    fn connect(&mut self) -> bool;
    fn describe(&mut self, what: &describe::Request<'_>) -> Result<Lights, No>;
    /// The implementation keeps no copy of the events.
    fn submit(&mut self, sequence: u64, at: u64, events: &[types::Event]) -> Result<Lights, No>;
    fn lost(&mut self, sequence: u64, reason: Reason) -> Result<Lights, No>;
    /// Logs it, in fixed words.
    fn tell(&mut self, news: News);
}

/// Why the driver can't go on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    /// The device doesn't start, or doesn't come back from a reset.
    Fault(Fault),
    /// It has no key and no axes, or no room between the ends of an axis: no
    /// device for this driver. Another run would find the same.
    Useless,
    /// Its queue has too few buffers to notice what it drops.
    Small,
    /// After a reset it is another one.
    Changed,
    /// It needs one reset after the other.
    Unsteady,
}

impl Ended {
    /// Whether the driver may stay for good, with nothing to do.
    pub fn is_final(self) -> bool {
        matches!(self, Ended::Useless | Ended::Small)
    }
}

impl fmt::Display for Ended {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Ended::Fault(e) => return write!(f, "the input device doesn't start: {e}"),
            Ended::Useless => "the input device is neither a keyboard nor a pointer",
            Ended::Small => "the input device's queue is too small",
            Ended::Changed => "the input device came back as another one",
            Ended::Unsteady => "the input device needs one reset after the other",
        })
    }
}

/// Why only a reset helps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failed {
    Fault(Fault),
    Broken(Broken),
    Refused(Refused),
}

impl fmt::Display for Failed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Failed::Fault(e) => e.fmt(f),
            Failed::Broken(e) => e.fmt(f),
            Failed::Refused(e) => e.fmt(f),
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

impl From<Refused> for Failed {
    fn from(e: Refused) -> Failed {
        Failed::Refused(e)
    }
}

/// What a device is, as its configuration says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct What {
    pub keyboard: bool,
    pub pointer: bool,
    pub lights: Lights,
    /// The smallest and the largest place on both axes, if it has places.
    pub area: Option<[(i32, i32); 2]>,
}

impl What {
    fn request(&self) -> describe::Request<'static> {
        let range = |(min, max)| types::Range { min, max };
        describe::Request {
            keyboard: self.keyboard,
            pointer: self.pointer,
            lights: self.lights,
            area: self.area.map(|[x, y]| types::Area {
                x: range(x),
                y: range(y),
            }),
            unknown_: Default::default(),
        }
    }
}

/// Events on their way to the server, which are overwritten at its end.
struct Batch {
    events: [types::Event; BATCH],
    len: usize,
    /// The node's count when the first of them was taken.
    at: u64,
    /// The driver's clock then, in milliseconds.
    since: u64,
}

impl Batch {
    const fn new() -> Batch {
        const NONE: types::Event = types::Event {
            page: 0,
            usage: 0,
            value: 0,
        };
        Batch {
            events: [NONE; BATCH],
            len: 0,
            at: 0,
            since: 0,
        }
    }

    fn as_slice(&self) -> &[types::Event] {
        self.events.get(..self.len).unwrap_or_default()
    }

    /// Whether it took all of these: they are a group, and none goes alone.
    fn push(&mut self, group: &[aspis_input::usage::Event], at: u64, now: u64) -> bool {
        let Some(places) = self.events.get_mut(self.len..self.len + group.len()) else {
            return false;
        };
        for (place, event) in places.iter_mut().zip(group) {
            *place = types::Event {
                page: event.usage.page(),
                usage: event.usage.id(),
                value: event.value,
            };
        }
        if self.len == 0 {
            self.at = at;
            self.since = now;
        }
        self.len += group.len();
        true
    }

    fn wipe(&mut self) {
        for event in &mut self.events {
            event.page.zeroize();
            event.usage.zeroize();
            event.value.zeroize();
        }
        self.len.zeroize();
        self.at.zeroize();
        self.since.zeroize();
    }
}

impl Drop for Batch {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// How far the driver is with its server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Session {
    /// There is none. It looks for one at this time, and waits so long if
    /// there is none then.
    None { at: u64, pause: u64 },
    /// The server doesn't know the device yet.
    Fresh,
    /// It does.
    Open,
}

/// The call that is on its way, or that is to be made again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Call {
    /// It has what `sent` has.
    Submit,
    Lost(Reason),
}

/// The device, and its server.
pub struct Input<D, S> {
    pub device: D,
    pub server: S,
    what: What,
    reader: Reader,
    /// Since when the reader has a group whose end didn't come yet.
    open: Option<u64>,
    room: Room,
    session: Session,
    /// The number of the session's last call.
    number: u64,
    /// The call that has no answer yet, and since when: for events, since the
    /// first of them was taken from the device.
    call: Option<(Call, u64)>,
    sent: Batch,
    /// What waits behind it, and what is to be told after that.
    next: Batch,
    missing: Option<Reason>,
    /// No call is made before this time, and how often in a row the server
    /// said so.
    not_before: u64,
    refused: u32,
    /// When the last call was answered.
    answered: u64,
    /// The lights that the server wants, and those that the device was told.
    want: Lights,
    shown: Option<Lights>,
    /// The resets since the last calm, and the last one's time.
    resets: u32,
    reset_at: u64,
    /// Whether the last turn found nothing.
    idle: bool,
    device_lines: u32,
    server_lines: u32,
}

impl<D: Device<2>, S: Server> Input<D, S> {
    /// Resets the device, finds out what it is, and lets it work.
    pub fn start(mut device: D, server: S) -> Result<Input<D, S>, Ended> {
        let what = restart(&mut device).inspect_err(|_| leave(&mut device))?;
        let now = device.now_ms();
        Ok(Input {
            device,
            server,
            what,
            reader: reader(&what),
            open: None,
            room: Room::new(),
            session: Session::None {
                at: now,
                pause: RETRY_MS,
            },
            number: 0,
            call: None,
            sent: Batch::new(),
            next: Batch::new(),
            missing: None,
            not_before: 0,
            refused: 0,
            answered: now,
            want: Lights(0),
            shown: None,
            resets: 0,
            reset_at: now,
            idle: false,
            device_lines: 0,
            server_lines: 0,
        })
    }

    pub fn what(&self) -> &What {
        &self.what
    }

    /// Whether no event is left here, for the tests.
    #[doc(hidden)]
    pub fn is_clean(&self) -> bool {
        let none = |b: &Batch| {
            let mut all = b.events.iter();
            b.len == 0 && all.all(|e| (e.page, e.usage, e.value) == (0, 0, 0))
        };
        none(&self.sent) && none(&self.next) && self.reader.is_empty()
    }

    /// Works for good, or until it can't go on.
    pub fn run(&mut self) -> Ended {
        loop {
            if let Err(e) = self.turn() {
                return e;
            }
            self.wait();
        }
    }

    /// Takes what the device has, and hands it on.
    pub fn turn(&mut self) -> Result<(), Ended> {
        let done = self.poll().and_then(|took| {
            self.idle = took == 0;
            self.talk()?;
            self.shine()
        });
        match done {
            Ok(()) => Ok(()),
            Err(why) => self.reset(&why).inspect_err(|_| leave(&mut self.device)),
        }
    }

    /// Waits for the device, for no longer than there is nothing else to do.
    pub fn wait(&mut self) {
        // So interrupts for nothing, however many, don't keep the core busy.
        if self.idle {
            self.device.pause();
        }
        let now = self.device.now_ms();
        let due = match self.session {
            Session::None { at, .. } => at,
            Session::Fresh => self.not_before,
            Session::Open if self.has_more() => self.not_before,
            Session::Open => self.not_before.max(self.answered + CALM_MS),
        };
        let mut ms = due.saturating_sub(now).clamp(1, CALM_MS);
        if self.dark() {
            ms = ms.min(LIGHTS_MS);
        }
        if let Some(since) = self.open {
            ms = ms.min((since + OPEN_MS).saturating_sub(now).max(1));
        }
        self.device.wait(ms);
    }

    /// Whether something waits for a call.
    fn has_more(&self) -> bool {
        self.call.is_some() || self.next.len > 0 || self.missing.is_some()
    }

    /// Whether the lights aren't what the server wants.
    fn dark(&self) -> bool {
        self.what.lights != Lights(0)
            && self.session == Session::Open
            && self.shown != Some(self.want)
    }

    /// Takes each event that the device wrote, and gives every buffer back.
    /// Then hands the events on, and tells a loss after them. How many buffers
    /// it took.
    fn poll(&mut self) -> Result<usize, Failed> {
        let at = self.server.count();
        let now = self.device.now_ms();
        let mut came = Zeroizing::new([[0_u8; EVENT_SIZE]; BUFFERS]);
        let held = self.device.held();
        let [events, _] = held.queues;
        let done = events.poll(held.memory)?;
        let took = done.as_slice().len();
        if took == 0 {
            if held.transport.needs_reset() {
                return Err(Fault::NeedsReset.into());
            }
        } else {
            for (event, c) in came.iter_mut().zip(done.as_slice()) {
                // The queue gives back only what it was given.
                let buffer = DATA + c.tag as usize * EVENT_SIZE;
                match c.octets as usize {
                    EVENT_SIZE => held.memory.copy_out(buffer, event),
                    _ => *event = DROPPED,
                }
                held.memory.copy_in(buffer, &[0; EVENT_SIZE]);
                let empty = [Segment::writable(buffer, EVENT_SIZE as u32)];
                events.submit(held.memory, &empty, c.tag)?;
            }
            held.transport.notify(held.memory, events)?;
        }
        for event in came.iter().take(took) {
            let read = self.reader.read(event);
            self.open = match read {
                Read::More => self.open.or(Some(now)),
                Read::Group | Read::Lost => None,
            };
            match read {
                Read::More => {}
                Read::Group => self.group(at, now)?,
                Read::Lost => self.miss(Reason::UNREADABLE),
            }
        }
        if self.open.is_some_and(|since| now - since >= OPEN_MS) {
            self.give_up();
            self.miss(Reason::UNREADABLE);
        }
        if self.room.may_have_lost(took) {
            self.miss(Reason::NO_BUFFERS);
        }
        Ok(took)
    }

    /// Forgets a group whose end didn't come. What still comes of it is lost.
    fn give_up(&mut self) {
        self.reader.give_up();
        self.open = None;
    }

    /// Puts the reader's group behind what is to be sent.
    fn group(&mut self, at: u64, now: u64) -> Result<(), Failed> {
        if self.session == Session::Open
            && self.missing.is_none()
            && !self.next.push(self.reader.group(), at, now)
        {
            // The batch is full: it goes out now, if the one before did.
            self.step()?;
            if self.session == Session::Open && !self.next.push(self.reader.group(), at, now) {
                self.miss(match self.refused {
                    0 => Reason::NO_BUFFERS,
                    _ => Reason::TOO_FAST,
                });
            }
        }
        self.reader.wipe();
        Ok(())
    }

    /// Events are missing, after those that wait. A session that isn't open
    /// has lost them all.
    fn miss(&mut self, reason: Reason) {
        if self.session == Session::Open {
            self.missing.get_or_insert(reason);
        }
    }

    /// Calls the server for as long as there is something to say.
    fn talk(&mut self) -> Result<(), Failed> {
        for _ in 0..CALLS {
            if !self.step()? {
                break;
            }
        }
        Ok(())
    }

    /// Makes one call, if there is one to make. Whether it was answered well.
    fn step(&mut self) -> Result<bool, Failed> {
        let now = self.device.now_ms();
        if now < self.not_before {
            return Ok(false);
        }
        match self.session {
            Session::None { at, .. } if now < at => return Ok(false),
            Session::None { pause, .. } => {
                if !self.server.connect() {
                    self.over((pause * 2).min(RETRY_MOST_MS));
                    return Ok(false);
                }
                self.session = Session::Fresh;
            }
            _ => {}
        }
        if self.session == Session::Fresh {
            return self.describe();
        }
        let typed = match self.call {
            Some((Call::Submit, since)) => Some(since),
            None if self.next.len > 0 => Some(self.next.since),
            _ => None,
        };
        if typed.is_some_and(|since| now.saturating_sub(since) >= HELD_MS) {
            self.throw_away(now);
        }
        let (call, since) = match self.call {
            Some(call) => call,
            None => {
                let mut since = now;
                let call = if self.next.len > 0 {
                    core::mem::swap(&mut self.sent, &mut self.next);
                    since = self.sent.since;
                    Call::Submit
                } else if let Some(reason) = self.missing.take() {
                    Call::Lost(reason)
                } else if now.saturating_sub(self.answered) >= CALM_MS {
                    // It has no events, and asks for the lights.
                    self.sent.at = self.server.count();
                    Call::Submit
                } else {
                    return Ok(false);
                };
                self.number += 1;
                *self.call.insert((call, since))
            }
        };
        let answer = match call {
            Call::Submit => {
                let Batch { at, .. } = self.sent;
                self.server.submit(self.number, at, self.sent.as_slice())
            }
            Call::Lost(reason) => self.server.lost(self.number, reason),
        };
        let now = self.device.now_ms();
        // Whether the same call would come too late by then.
        let too_old = |at: u64| at.saturating_sub(since) >= HELD_MS;
        match answer {
            Ok(lights) => {
                self.sent.wipe();
                self.call = None;
                self.refused = 0;
                self.answered = now;
                self.want = Lights(lights.0 & self.what.lights.0);
                return Ok(true);
            }
            Err(No::TooFast(ms)) => {
                self.slow_down(now, ms);
                if too_old(self.not_before) {
                    self.throw_away(now);
                }
            }
            // The same call again, soon: an answer may be so fast.
            Err(No::Late) if !too_old(now + RETRY_MS) => self.not_before = now + RETRY_MS,
            Err(_) => {
                self.tell(News::Gone);
                self.over(RETRY_MS);
            }
        }
        Ok(false)
    }

    /// Throws away what waited, and the next call says so. That has a number of
    /// its own, since an answer to the one before may have been late: then the
    /// server has taken it.
    fn throw_away(&mut self, now: u64) {
        self.sent.wipe();
        self.next.wipe();
        self.missing = None;
        self.number += 1;
        self.call = Some((Call::Lost(Reason::TOO_FAST), now));
    }

    /// Says what the device is. What came before that is thrown away: it was
    /// typed when nobody served. That goes for a group that has only begun, too.
    fn describe(&mut self) -> Result<bool, Failed> {
        self.discard()?;
        self.give_up();
        let answer = self.server.describe(&self.what.request());
        let now = self.device.now_ms();
        match answer {
            Ok(lights) => {
                self.session = Session::Open;
                self.refused = 0;
                self.answered = now;
                self.want = Lights(lights.0 & self.what.lights.0);
                self.shown = None;
                self.tell(News::Taken);
                return Ok(true);
            }
            Err(No::TooFast(ms)) => self.slow_down(now, ms),
            Err(No::Unfit) => {
                self.tell(News::Refused);
                self.over(REFUSED_MS);
            }
            Err(No::Late | No::Over) => self.over(RETRY_MOST_MS),
        }
        Ok(false)
    }

    /// Takes what is there while no session is open, which throws it away.
    fn discard(&mut self) -> Result<(), Failed> {
        for _ in 0..CALLS {
            if self.poll()? == 0 {
                break;
            }
        }
        Ok(())
    }

    /// The server wants no call for so long. A driver that is told so again
    /// and again waits longer each time, whatever the server says.
    fn slow_down(&mut self, now: u64, ms: u32) {
        let least = 1 << self.refused.min(16);
        self.refused = self.refused.saturating_add(1);
        self.not_before = now + u64::from(ms).max(least).min(PATIENCE_MS);
    }

    /// The session is over, and what it had with it. The next one is looked
    /// for after so many milliseconds.
    fn over(&mut self, pause: u64) {
        let at = self.device.now_ms() + pause;
        self.session = Session::None { at, pause };
        self.number = 0;
        self.call = None;
        self.sent.wipe();
        self.next.wipe();
        self.give_up();
        self.missing = None;
        self.not_before = 0;
        self.refused = 0;
    }

    /// Has the device show the lights that the server wants. One change is out
    /// at a time, and the newest is what comes after it.
    fn shine(&mut self) -> Result<(), Failed> {
        let dark = self.dark();
        let held = self.device.held();
        let [_, status] = held.queues;
        if status.out() > 0 {
            status.poll(held.memory)?;
        }
        if !dark || status.out() > 0 {
            return Ok(());
        }
        let has = LEDS.iter().filter(|(l, _)| self.what.lights.0 & l.0 != 0);
        let events = has.map(|(l, code)| (kind::LED, *code, self.want.0 & l.0 != 0));
        for (n, event) in (0..).zip(events.chain([(kind::SYN, 0, false)])) {
            let (kind, code, value) = event;
            let at = LIGHTS + n * EVENT_SIZE;
            let [k0, k1] = kind.to_le_bytes();
            let [c0, c1] = code.to_le_bytes();
            held.memory
                .copy_in(at, &[k0, k1, c0, c1, value.into(), 0, 0, 0]);
            let event = [Segment::readable(at, EVENT_SIZE as u32)];
            status.submit(held.memory, &event, n as u32)?;
        }
        held.transport.notify(held.memory, status)?;
        self.shown = Some(self.want);
        Ok(())
    }

    /// Resets a device that failed, whose events are lost.
    fn reset(&mut self, why: &Failed) -> Result<(), Ended> {
        self.device_lines = self.device_lines.saturating_add(1);
        if self.device_lines <= LINES {
            self.device.failed(why);
        }
        let now = self.device.now_ms();
        if now.saturating_sub(self.reset_at) >= STEADY_MS {
            self.resets = 0;
        }
        self.resets += 1;
        self.reset_at = now;
        if self.resets > RESETS {
            return Err(Ended::Unsteady);
        }
        self.reader.wipe();
        self.open = None;
        if restart(&mut self.device)? != self.what {
            return Err(Ended::Changed);
        }
        self.room = Room::new();
        self.shown = None;
        self.miss(Reason::RESET);
        Ok(())
    }

    /// Tells it, for as long as a run says such things.
    fn tell(&mut self, news: News) {
        self.server_lines = self.server_lines.saturating_add(1);
        match self.server_lines {
            ..LINES => self.server.tell(news),
            LINES => self.server.tell(News::NoMore),
            _ => {}
        }
    }
}

/// For what this device is.
fn reader(what: &What) -> Reader {
    Reader::new(what.area.is_some())
}

/// Resets the device, finds out what it is, gives it all buffers, and lets it
/// work.
///
/// The order matters. Once it works, each question changes its configuration,
/// and what it says with no buffer to put it in is lost.
fn restart(device: &mut impl Device<2>) -> Result<What, Ended> {
    device.settle().map_err(Ended::Fault)?;
    let held = device.held();
    let what = look(held.transport).map_err(Ended::Fault)?;
    let what = what.ok_or(Ended::Useless)?;
    let [events, status] = held.queues;
    // The lights take one buffer each, and one ends them.
    if usize::from(events.size()) < BUFFERS || usize::from(status.size()) <= LEDS.len() {
        return Err(Ended::Small);
    }
    for tag in 0..BUFFERS {
        let empty = [Segment::writable(
            DATA + tag * EVENT_SIZE,
            EVENT_SIZE as u32,
        )];
        let given = events.submit(held.memory, &empty, tag as u32);
        // The queue is new, and has room for them.
        given.map_err(|_| Ended::Small)?;
    }
    device.run().map_err(Ended::Fault)?;
    let held = device.held();
    let [events, _] = held.queues;
    let told = held.transport.notify(held.memory, events);
    told.map_err(Ended::Fault)?;
    Ok(what)
}

/// Overwrites what the device wrote, for a driver that doesn't go on: the
/// memory is the entry's, and stays as it is after the driver. A reset comes
/// first, so that the device writes nothing more there. One that can't be reset
/// has its events overwritten anyway.
fn leave(device: &mut impl Device<2>) {
    let _ = device.settle();
    let memory = device.held().memory;
    memory.copy_in(DATA, &[0; BUFFERS * EVENT_SIZE]);
}

/// What the device is. None if it is nothing for this driver.
fn look<R: Registers>(transport: &mut Transport<R>) -> Result<Option<What>, Fault> {
    let codes = |transport: &mut Transport<R>, of| ask(transport, field::EV_BITS, of);
    let keys = codes(transport, kind::KEY)?;
    let moves = codes(transport, kind::REL)?;
    let places = codes(transport, kind::ABS)?;
    let leds = codes(transport, kind::LED)?;
    let both = |of: &Answer| of.has(X) && of.has(Y);

    let all = 0..(8 * field::MOST) as u16;
    let is_key = |code| matches!(meaning(kind::KEY, code), Meaning::Usage(u) if u.is_key());
    let keyboard = all.into_iter().any(|code| keys.has(code) && is_key(code));
    let area = if both(&places) {
        let mut axis = |code| {
            let range = ask(transport, field::ABS_INFO, code)?;
            Ok(range.number(0).zip(range.number(4)))
        };
        let (x, y) = (axis(X)?, axis(Y)?);
        match (x, y) {
            (Some(x), Some(y)) if x.0 < x.1 && y.0 < y.1 => Some([x, y]),
            _ => return Ok(None),
        }
    } else {
        None
    };
    let pointer = area.is_some() || both(&moves);
    let lights = LEDS.iter().filter(|(_, code)| leds.has(*code));
    Ok((keyboard || pointer).then_some(What {
        keyboard,
        pointer,
        lights: Lights(lights.fold(0, |all, (l, _)| all | l.0)),
        area,
    }))
}

/// What the configuration answered. What it doesn't have is 0.
struct Answer {
    octets: [u8; field::MOST],
    len: usize,
}

impl Answer {
    /// Whether a set of codes has this one.
    fn has(&self, code: u16) -> bool {
        let octet = self.octets.get(usize::from(code / 8));
        octet.is_some_and(|o| o >> (code % 8) & 1 != 0)
    }

    /// The number of 32 bits at `at`.
    fn number(&self, at: usize) -> Option<i32> {
        let octets = self.octets.get(..self.len)?.get(at..at + 4)?;
        octets.try_into().ok().map(i32::from_le_bytes)
    }
}

fn ask<R: Registers>(
    transport: &mut Transport<R>,
    select: u8,
    subsel: u16,
) -> Result<Answer, Fault> {
    transport.configuration(|c| {
        c.write8(field::SELECT, select)?;
        c.write8(field::SUBSEL, u8::try_from(subsel).ok()?)?;
        let len = usize::from(c.read8(field::SIZE)?);
        let mut octets = [0; field::MOST];
        for (n, octet) in (field::DATA..).zip(octets.get_mut(..len)?) {
            *octet = c.read8(n)?;
        }
        Some(Answer { octets, len })
    })
}
