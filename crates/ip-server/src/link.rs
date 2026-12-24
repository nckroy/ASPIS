// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The driver's side: a client of `aspis.net.link/1`.
//!
//! **The driver's memory goes when its run ends,** and a touch then ends the
//! server. So it is touched only after a call that the driver answered, and
//! at most [`TOUCHES`] frames after each. No call can close that gap. It
//! only makes it short.
//!
//! **What the driver says is checked:** each slot must be the driver's to
//! give, and named once, each length must be a frame's, and each count must
//! fit. At the first thing that is wrong, or a call that fails, the session is
//! dropped and the memory unmapped. The worker then tries again after
//! [`FIRST_WAIT_MS`], and doubles the wait up to [`LONGEST_WAIT_MS`]. A
//! driver that behaved for [`BEHAVED_MS`] after an `open` starts at the
//! first wait again.
//!
//! **A call has [`CALL_MS`],** whatever the deadline of the client whose
//! request the worker serves. All the calls that one client's request needs
//! have that time together, and all that one turn of the worker's own needs
//! have [`TURN_MS`]. So a driver that answers each call just in time is lost
//! too. The close of a session that was dropped has a second of its own, and
//! never comes within a request.
//!
//! **Only the calls count,** from just before each to its answer. What the
//! server does in between takes time as well, and more on a slow machine or
//! in a flood, since the server's share of the processor is small. That is
//! no fault of the driver's.
//!
//! **Frames may wait here for the next turn** ([`Link::next_frames`]). They
//! stay in their slots until then, and are looked at only once the driver
//! said how the link is.
//!
//! **A driver may advance its eventcount for nothing,** but not without a
//! gap: an advance comes before a message that waits. One that leaves none
//! is lost ([`crate::worker::FLOOD`]).
//!
//! **No frame waits for a slot.** With none free it is lost and counted, as
//! on any network. So is one that the driver doesn't take.

use core::fmt;

use aspis_interfaces::aspis::net::link::v1::{
    self as link, consts,
    errors::Error,
    methods::{info, open, receive, send, sent},
    types,
};
use aspis_net::{Mac, stack::MTU_MAX};
use aspis_rt::slots::CSlot;
use aspis_session::{Binder, Caller, Kernel, NotBound, Session, Until, Want};
use idl_rt::{
    channel::{CallOptions, Deadline, WithCaps},
    error::{CallError, RpcError},
    view::{Seq, Unknown},
};

use crate::{
    machine::{Machine, Note, Slots},
    small::{Lines, List},
};

/// A slot's octets.
pub const SLOT: usize = consts::SLOT_SIZE as usize;
/// The most slots that one call names.
pub const BATCH: usize = consts::MAX_BATCH as usize;
/// The most slots of a kind that a driver may have. Its own number is 32.
pub const SLOTS_MAX: u16 = 64;
/// The longest frame that the stack takes or sends.
pub const FRAME: usize = 14 + MTU_MAX;
/// The most frames that are copied after one answer of the driver's.
pub const TOUCHES: u8 = 4;
/// The most frames that one turn looks at. The rest of an answer waits for
/// the next turn, so that a client's message comes in between.
pub const ROUND: usize = 8;

/// How long a call may take, in milliseconds.
pub const CALL_MS: u64 = 1_000;
/// How long all calls of one turn of the worker's own may take, a try to
/// reach the driver included. A client may wait that long before its request
/// is looked at, and for the turn's own work. A turn has about 10 calls.
pub const TURN_MS: u64 = 2_000;
/// Both limits, in milliseconds. A program that says nothing has the ones
/// above. Only a boot test divides them, to find a driver that is lost with no
/// fault of its own.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Limits {
    /// For a call.
    pub call_ms: u64,
    /// For all calls of a turn.
    pub turn_ms: u64,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            call_ms: CALL_MS,
            turn_ms: TURN_MS,
        }
    }
}

impl Limits {
    /// No time at all: the next call has no answer in time.
    pub const NONE: Limits = Limits {
        call_ms: 0,
        turn_ms: 0,
    };

    /// So many times shorter, and at least a millisecond.
    pub fn divided_by(self, n: u64) -> Limits {
        let part = |ms: u64| (ms / n.max(1)).max(1);
        Limits {
            call_ms: part(self.call_ms),
            turn_ms: part(self.turn_ms),
        }
    }
}

/// How often the driver is asked how the link is, at least.
pub const INFO_MS: u64 = 2_000;
/// The first wait after a driver was lost, and the longest.
pub const FIRST_WAIT_MS: u64 = 100;
/// The longest wait before the driver is tried again.
pub const LONGEST_WAIT_MS: u64 = 5_000;
/// How long a driver must behave after an `open` for the wait to be the
/// first again.
pub const BEHAVED_MS: u64 = 10_000;
/// The most lines about the driver in a minute.
pub const LINES: usize = 10;

/// The server's name in the driver's log.
const LABEL: &str = "ip-server";

/// Why the driver's session was dropped, or didn't come about.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Why {
    /// It didn't answer this call in time.
    Late(&'static str),
    /// This call failed, with an error of this name if it has one that is
    /// known.
    Failed(&'static str, Option<&'static str>),
    /// The bind gave a session that lacks rights, or speaks an older minor.
    Short,
    /// Another session has the link now.
    TakenOver,
    /// Its memory can't be mapped, or is shorter than its slots, or its
    /// eventcount can't be bound.
    NotAttached,
    /// It broke the rules of its interface.
    Lied(Lie),
}

/// What a driver said that can't be.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Lie {
    /// It has no slots of a kind, or over [`SLOTS_MAX`].
    Slots(u16, u16),
    /// An `open` without its two capabilities.
    NoCapability,
    /// The longest frame is shorter than a header or longer than a slot.
    MaxFrame(u16),
    /// A slot that isn't one of its kind, wasn't the driver's, or came
    /// twice.
    Slot(u16),
    /// A frame shorter than a header, or longer than the longest.
    Length(u16),
    /// It took more frames than it was given.
    Taken(u16),
    /// Its eventcount advanced again and again, with no gap for a message.
    Advances,
}

impl fmt::Display for Why {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Why::Late(what) => write!(f, "{what} had no answer in time"),
            Why::Failed(what, Some(error)) => write!(f, "{what} failed: {error}"),
            Why::Failed(what, None) => write!(f, "{what} failed"),
            Why::Short => f.write_str("its session is too small"),
            Why::TakenOver => f.write_str("another client has the link"),
            Why::NotAttached => f.write_str("its memory can't be used"),
            Why::Lied(Lie::Slots(r, s)) => write!(f, "it says that it has {r} and {s} slots"),
            Why::Lied(Lie::NoCapability) => f.write_str("it gave no memory"),
            Why::Lied(Lie::MaxFrame(n)) => write!(f, "its longest frame is {n} octets"),
            Why::Lied(Lie::Slot(n)) => write!(f, "it gave slot {n}, which it doesn't have"),
            Why::Lied(Lie::Length(n)) => write!(f, "it gave a frame of {n} octets"),
            Why::Lied(Lie::Taken(n)) => write!(f, "it took {n} frames, more than there were"),
            Why::Lied(Lie::Advances) => f.write_str("it says without end that there is news"),
        }
    }
}

impl From<Lie> for Why {
    fn from(lie: Lie) -> Why {
        Why::Lied(lie)
    }
}

/// What was lost at the link. A count stops at its highest value.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct Counts {
    /// Frames to send that had no slot, or no driver, or that it didn't
    /// take.
    pub unsent: u32,
    /// Frames that came and weren't looked at: longer than [`FRAME`], or
    /// from before a change of the link.
    pub skipped: u32,
    /// Sessions that were dropped.
    pub drivers: u32,
    /// Lines over the limit.
    pub lines_held: u32,
}

fn count(n: &mut u32, by: usize) {
    *n = n.saturating_add(u32::try_from(by).unwrap_or(u32::MAX));
}

/// How the link is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Facts {
    pub(crate) up: bool,
    pub(crate) mac: Mac,
    pub(crate) max_frame: usize,
}

/// What the stack must hear.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct News {
    /// The link went down since the last news, however short.
    pub(crate) fell: bool,
    /// How it is now. None: there is no driver.
    pub(crate) now: Option<Facts>,
}

/// A frame in a slot.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub(crate) struct Frame {
    slot: u16,
    length: u16,
}

pub(crate) type Frames = List<Frame, BATCH>;

/// The driver, once it gave its link.
struct Opened<'c, K: Kernel, S> {
    client: link::Client<Session<'c, K>>,
    slots: S,
    /// How many slots there are to receive. Those to send come after them.
    receive: u16,
    send: u16,
    facts: Facts,
    /// `link_changes` at the last look. None before the first.
    changes: Option<u32>,
    /// When the link was opened, and when the next look is due.
    since: u64,
    look_at: u64,
    /// The receive slots that are ours, a bit for each. The others are the
    /// driver's.
    ours: u64,
    /// The send slots that are ours and empty, and those that the driver
    /// has. The rest are in `written`.
    free: u64,
    theirs: u64,
    written: List<Frame, { TOUCHES as usize }>,
    /// Frames of the last answer that nobody has looked at yet. Their slots
    /// are in `ours`.
    waiting: Frames,
    /// How many more frames may be copied before the next call.
    touches: u8,
}

impl<K: Kernel, S> Opened<'_, K, S> {
    /// The bit of a slot to send, by its number.
    fn send_bit(&self, slot: u16) -> Option<u64> {
        let n = slot.checked_sub(self.receive)?;
        (n < self.send).then(|| 1 << n)
    }

    /// Where a slot's octets are.
    fn at(slot: u16) -> usize {
        usize::from(slot) * SLOT
    }
}

/// So many slots, each with its bit.
fn all(slots: u16) -> u64 {
    match slots {
        0 => 0,
        n => u64::MAX >> (64 - n.min(64)),
    }
}

/// How many answers of a driver with so many slots to receive may hold what
/// waits.
fn stale(receive: u16) -> u16 {
    receive.div_ceil(BATCH as u16)
}

/// The numbers of a mask's bits, the lowest first.
fn bits(mask: u64) -> impl Iterator<Item = u16> {
    (0..64).filter(move |n| mask & 1 << n != 0)
}

/// The driver's side of the worker (module docs).
pub(crate) struct Link<'c, K: Kernel, M: Machine> {
    pub(crate) caller: Caller<'c, K>,
    /// The bind grant on the driver.
    grant: CSlot,
    open: Option<Opened<'c, K, M::Slots>>,
    /// A session that was dropped and isn't closed yet. The driver counts it
    /// against us, so nothing is bound before it is.
    old: Option<Session<'c, K>>,
    /// It wasn't asked to close yet, and it answered lately.
    may_close: bool,
    wait: u64,
    try_at: u64,
    pub(crate) limits: Limits,
    /// How long the driver may still take, for all calls of this request or
    /// of this turn.
    left: u64,
    news: Option<News>,
    /// The frames that are there now may be from before a change of the
    /// link. So many times more [`Link::receive`] throws away what it gets.
    stale: u16,
    /// The last `sent` of this wake gave nothing, and the driver got no
    /// frame since.
    dry: bool,
    last: Option<Why>,
    lines: Lines<LINES>,
    pub(crate) counts: Counts,
}

fn unknown() -> Unknown<'static> {
    Unknown::default()
}

fn options(by: u64) -> CallOptions {
    CallOptions {
        deadline: Deadline::Detached(Some(by)),
        again: None,
    }
}

/// Why a call failed, for one that has no errors of its own.
fn failed<E>(what: &'static str, e: &CallError<'_, E>) -> Why {
    match e.rpc() {
        Some(RpcError::DeadlinePassed(_)) => Why::Late(what),
        Some(e) => Why::Failed(what, e.name()),
        None => Why::Failed(what, None),
    }
}

/// The same for one of the link's. It refuses nothing that an honest client
/// asks for.
fn refused(what: &'static str, e: &CallError<'_, Error<'_>>) -> Why {
    match e.app() {
        Some(Error::NotOpen(_)) => Why::TakenOver,
        Some(Error::BadSlot(_)) => Why::Failed(what, Some("bad_slot")),
        Some(Error::BadLength(_)) => Why::Failed(what, Some("bad_length")),
        _ => failed(what, e),
    }
}

impl<'c, K: Kernel, M: Machine> Link<'c, K, M> {
    /// Over a bind grant, which stays the caller's. The first try is due at
    /// once.
    pub(crate) fn new(caller: &Caller<'c, K>, grant: CSlot) -> Self {
        let mut l = Link {
            caller: caller.clone(),
            grant,
            open: None,
            old: None,
            may_close: false,
            wait: 0,
            try_at: 0,
            limits: Limits::default(),
            left: u64::MAX,
            news: None,
            stale: 0,
            dry: false,
            last: None,
            lines: Lines::new(),
            counts: Counts::default(),
        };
        l.wait = l.millis(FIRST_WAIT_MS);
        l
    }

    /// In counts, rounded up.
    fn millis(&self, ms: u64) -> u64 {
        self.caller.timing.counts(ms * 1_000_000)
    }

    fn now(&self) -> u64 {
        self.caller.kernel.now()
    }

    fn after(&self, ms: u64) -> u64 {
        self.now().saturating_add(self.millis(ms))
    }

    /// Whether there is a driver.
    pub(crate) fn is_open(&self) -> bool {
        self.open.is_some()
    }

    /// When it has something to do, whatever comes.
    pub(crate) fn due(&self) -> u64 {
        self.open.as_ref().map_or(self.try_at, |o| o.look_at)
    }

    /// The driver's answers from before now count no more: its memory may
    /// have gone since. `request` says that the calls from here are for one
    /// client's request. Else they are for a turn of the worker's own.
    pub(crate) fn wakes(&mut self, request: bool) {
        self.dry = false;
        let Limits { call_ms, turn_ms } = self.limits;
        self.left = self.millis(if request { call_ms } else { turn_ms });
        if let Some(o) = &mut self.open {
            o.touches = 0;
        }
    }

    /// What the stack must hear, once.
    pub(crate) fn news(&mut self) -> Option<News> {
        self.news.take()
    }

    /// The stack must hear of the link anew: it was down, and is as before.
    /// What waits in the slots is from before that.
    pub(crate) fn again(&mut self) {
        let Some(o) = &self.open else { return };
        let facts = o.facts;
        self.stale = stale(o.receive);
        self.tell(true, Some(facts));
    }

    /// Whether frames that came may be from before a change of the link.
    pub(crate) fn is_stale(&self) -> bool {
        self.stale > 0
    }

    /// So many frames that came aren't looked at.
    pub(crate) fn skips(&mut self, frames: usize) {
        count(&mut self.counts.skipped, frames);
    }

    fn tell(&mut self, fell: bool, now: Option<Facts>) {
        let before = self.news.is_some_and(|n| n.fell);
        self.news = Some(News {
            fell: fell || before,
            now,
        });
    }

    // ---- Its calls -----------------------------------------------------

    /// Makes one call. When it fails, the driver is lost.
    fn call<T>(
        &mut self,
        machine: &mut M,
        f: impl FnOnce(&mut link::Client<Session<'c, K>>, &CallOptions) -> Result<T, Why>,
    ) -> Option<T> {
        let answer = self.timed(|l, by| {
            let o = l.open.as_mut()?;
            Some(f(&mut o.client, &options(by)))
        });
        match answer? {
            Ok(answer) => {
                if let Some(o) = &mut self.open {
                    o.touches = TOUCHES;
                }
                Some(answer)
            }
            Err(why) => {
                self.lose(machine, why);
                None
            }
        }
    }

    /// Has `f` make a call, and says by when that must be answered: never the
    /// deadline of a client's request. What it takes is the driver's time.
    fn timed<T>(&mut self, f: impl FnOnce(&mut Self, u64) -> T) -> T {
        let kernel = self.caller.kernel.clone();
        let _none = kernel.serve(None);
        let began = self.now();
        let by = began.saturating_add(self.millis(self.limits.call_ms).min(self.left));
        let answer = f(self, by);
        let took = self.now().saturating_sub(began);
        self.left = self.left.saturating_sub(took);
        answer
    }

    /// Asks how the link is, and says so when it changed.
    pub(crate) fn info(&mut self, machine: &mut M) {
        let answer = self.call(machine, |c, opts| {
            let r = c.info(
                opts,
                info::Request {
                    unknown_: unknown(),
                },
            );
            let r = r.map_err(|e| refused("info", &e))?;
            let mut mac = [0; 6];
            for (to, from) in mac.iter_mut().zip(r.address.iter()) {
                *to = from;
            }
            Ok((r.open, r.max_frame, r.link_up, r.link_changes, Mac(mac)))
        });
        let Some((open, max_frame, up, changes, mac)) = answer else {
            return;
        };
        if !open {
            return self.lose(machine, Why::TakenOver);
        }
        let longest = usize::from(max_frame);
        if longest < consts::MIN_FRAME as usize || longest > SLOT {
            return self.lose(machine, Lie::MaxFrame(max_frame).into());
        }
        let look_at = self.after(INFO_MS);
        let Some(o) = &mut self.open else { return };
        o.look_at = look_at;
        let facts = Facts {
            up,
            mac,
            max_frame: longest,
        };
        let before = o.changes.replace(changes);
        o.facts = facts;
        // The first look after an `open` finds a device that was reset, so
        // the count says nothing yet. What the last driver's link was is over
        // all the same.
        let fell = before != Some(changes);
        if fell && before.is_some() {
            // One answer may not name all that waits.
            self.stale = stale(o.receive);
        }
        self.tell(fell, Some(facts));
    }

    /// Takes the send slots back that the driver is done with.
    pub(crate) fn sent(&mut self, machine: &mut M) {
        let free = self.call(machine, |c, opts| {
            let r = c.sent(
                opts,
                sent::Request {
                    unknown_: unknown(),
                },
            );
            let r = r.map_err(|e| refused("sent", &e))?;
            Ok(List::<u16, BATCH>::of(r.free.iter()))
        });
        let (Some(free), Some(o)) = (free, &mut self.open) else {
            return;
        };
        for slot in free.as_slice() {
            match o.send_bit(*slot) {
                Some(bit) if o.theirs & bit != 0 => {
                    o.theirs &= !bit;
                    o.free |= bit;
                }
                _ => return self.lose(machine, Lie::Slot(*slot).into()),
            }
        }
        self.dry = free.as_slice().is_empty();
    }

    /// Whether the driver has slots to give back.
    pub(crate) fn has_sent(&self) -> bool {
        self.open.as_ref().is_some_and(|o| o.theirs != 0)
    }

    /// Gives every receive slot back, and takes the frames that came, for
    /// [`Link::next_frames`]. Their slots are ours until the next one. Frames
    /// that still wait then are skipped. None once the driver is lost.
    pub(crate) fn receive(&mut self, machine: &mut M) -> Option<()> {
        let o = self.open.as_mut()?;
        let left = core::mem::replace(&mut o.waiting, Frames::new());
        let back = List::<u16, BATCH>::of(bits(o.ours));
        self.skips(left.as_slice().len());
        let came = self.call(machine, |c, opts| {
            let request = receive::Request {
                give_back: Seq::Slice(back.as_slice()),
                unknown_: unknown(),
            };
            let r = c.receive(opts, request);
            let r = r.map_err(|e| refused("receive", &e))?;
            Ok(Frames::of(r.frames.iter().map(|f| Frame {
                slot: f.slot,
                length: f.length,
            })))
        })?;
        let o = self.open.as_mut()?;
        o.ours = 0;
        for f in came.as_slice() {
            let fits = consts::MIN_FRAME as usize..=o.facts.max_frame;
            let bit = 1_u64.checked_shl(f.slot.into()).unwrap_or(0);
            let lie = if f.slot >= o.receive || o.ours & bit != 0 {
                Lie::Slot(f.slot)
            } else if !fits.contains(&f.length.into()) {
                Lie::Length(f.length)
            } else {
                o.ours |= bit;
                continue;
            };
            self.lose(machine, lie.into());
            return None;
        }
        if self.stale > 0 {
            let all = came.as_slice().len() < BATCH;
            self.stale = if all { 0 } else { self.stale - 1 };
            // Their slots go back with the next one.
            self.skips(came.as_slice().len());
        } else {
            o.waiting = came;
        }
        Some(())
    }

    /// Whether there are frames that nobody has looked at.
    pub(crate) fn has_frames(&self) -> bool {
        let waiting = self.open.as_ref().map(|o| o.waiting.as_slice());
        waiting.is_some_and(|w| !w.is_empty())
    }

    /// Takes the frames that one turn looks at, [`ROUND`] at most.
    pub(crate) fn next_frames(&mut self) -> List<Frame, ROUND> {
        let Some(o) = &mut self.open else {
            return List::new();
        };
        let some = List::of(o.waiting.as_slice().iter().copied());
        o.waiting.take_first(ROUND);
        some
    }

    /// Whether every receive slot is the driver's.
    pub(crate) fn holds_nothing(&self) -> bool {
        self.open.as_ref().is_none_or(|o| o.ours == 0)
    }

    // ---- The memory ----------------------------------------------------

    /// Copies a frame that came, once, and gives its length. None if it is
    /// skipped, or the driver is lost. After [`TOUCHES`] of them the driver
    /// is asked first how the link is.
    pub(crate) fn copy(
        &mut self,
        machine: &mut M,
        frame: &Frame,
        to: &mut [u8; FRAME],
    ) -> Option<usize> {
        if self.open.as_ref()?.touches == 0 {
            self.info(machine);
        }
        let o = self.open.as_mut()?;
        if self.stale > 0 {
            count(&mut self.counts.skipped, 1);
            return None;
        }
        let length = usize::from(frame.length);
        let Some(to) = to.get_mut(..length) else {
            count(&mut self.counts.skipped, 1);
            return None;
        };
        o.touches = o.touches.checked_sub(1)?;
        if !o.slots.read(Opened::<K, M::Slots>::at(frame.slot), to) {
            self.lose(machine, Why::NotAttached);
            return None;
        }
        Some(length)
    }

    /// A send slot for one frame that is written now, with [`Link::put`].
    /// None, and the frame is lost, if there is none.
    pub(crate) fn room(&mut self, machine: &mut M) -> Option<u16> {
        let slot = self.find_room(machine);
        if slot.is_none() {
            count(&mut self.counts.unsent, 1);
        }
        slot
    }

    fn find_room(&mut self, machine: &mut M) -> Option<u16> {
        let o = self.open.as_ref()?;
        // One that was written may be free again at once.
        if (o.touches == 0 || o.free == 0) && !o.written.as_slice().is_empty() {
            self.flush(machine);
        }
        let o = self.open.as_ref()?;
        if o.free == 0 && self.dry {
            return None;
        }
        if o.touches == 0 || o.free == 0 {
            self.sent(machine);
        }
        let o = self.open.as_ref()?;
        let n = u16::try_from(o.free.trailing_zeros()).ok()?;
        (n < o.send).then_some(o.receive + n)
    }

    /// Writes a frame into a slot that [`Link::room`] gave. It goes out with
    /// the next [`Link::flush`].
    pub(crate) fn put(&mut self, machine: &mut M, slot: u16, frame: &[u8]) {
        let Some(o) = &mut self.open else {
            return count(&mut self.counts.unsent, 1);
        };
        let fits = consts::MIN_FRAME as usize..=o.facts.max_frame;
        let may = o.send_bit(slot).filter(|bit| o.free & bit != 0);
        let (Some(bit), Some(touches), Ok(length), true) = (
            may,
            o.touches.checked_sub(1),
            u16::try_from(frame.len()),
            fits.contains(&frame.len()),
        ) else {
            return count(&mut self.counts.unsent, 1);
        };
        o.touches = touches;
        if !o.slots.write(Opened::<K, M::Slots>::at(slot), frame) {
            count(&mut self.counts.unsent, 1);
            return self.lose(machine, Why::NotAttached);
        }
        o.free &= !bit;
        o.written.push(Frame { slot, length });
        if o.written.as_slice().len() == usize::from(TOUCHES) {
            self.flush(machine);
        }
    }

    /// Hands the driver the frames that were written.
    pub(crate) fn flush(&mut self, machine: &mut M) {
        let Some(o) = &self.open else { return };
        let written = o.written;
        let frames = written.as_slice();
        if frames.is_empty() {
            return;
        }
        let taken = self.call(machine, |c, opts| {
            let mut named = [const { types::Frame { slot: 0, length: 0 } }; TOUCHES as usize];
            for (to, f) in named.iter_mut().zip(frames) {
                (to.slot, to.length) = (f.slot, f.length);
            }
            let request = send::Request {
                frames: Seq::Slice(named.get(..frames.len()).unwrap_or_default()),
                unknown_: unknown(),
            };
            let r = c.send(opts, request);
            Ok(r.map_err(|e| refused("send", &e))?.taken)
        });
        let (Some(taken), Some(o)) = (taken, &mut self.open) else {
            return;
        };
        if usize::from(taken) > frames.len() {
            return self.lose(machine, Lie::Taken(taken).into());
        }
        o.written = List::new();
        self.dry = false;
        for (n, f) in frames.iter().enumerate() {
            let bit = o.send_bit(f.slot).unwrap_or(0);
            if n < usize::from(taken) {
                o.theirs |= bit;
            } else {
                o.free |= bit;
                count(&mut self.counts.unsent, 1);
            }
        }
    }

    // ---- Its session ---------------------------------------------------

    /// Binds to the driver, opens its link and looks how that is. Whether
    /// there is a driver then. Never within a client's request.
    pub(crate) fn attempt(&mut self, machine: &mut M) -> bool {
        if !self.close_old() {
            self.fail(machine, Why::Late("close"));
            return false;
        }
        match self.bind(machine) {
            Ok(opened) => {
                self.open = Some(opened);
                self.stale = 0;
                self.info(machine);
            }
            Err(why) => self.fail(machine, why),
        }
        if let Some(o) = &self.open {
            let (receive, send) = (o.receive, o.send);
            self.last = None;
            self.log(machine, Note::Driver { receive, send });
        }
        self.is_open()
    }

    fn bind(&mut self, machine: &mut M) -> Result<Opened<'c, K, M::Slots>, Why> {
        let bound = self.timed(|l, by| {
            let mut binder = Binder::new(&l.caller, l.grant);
            let bound = binder.bind(&Want::all(&link::META, LABEL), Until::At(by));
            bound.map_err(|e| match e {
                NotBound::Call(e) => failed("bind", &e),
                NotBound::Short { .. } => Why::Short,
            })
        });
        let mut client = link::Client { channel: bound? };
        let given = self.take_link(&mut client, machine);
        let (slots, receive, send) = match given {
            Ok(given) => given,
            Err(why) => {
                self.retire(client.channel, &why);
                return Err(why);
            }
        };
        let now = self.now();
        Ok(Opened {
            client,
            slots,
            receive,
            send,
            facts: Facts {
                up: false,
                mac: Mac([0; 6]),
                max_frame: 0,
            },
            changes: None,
            since: now,
            look_at: now,
            ours: 0,
            free: all(send),
            theirs: 0,
            written: List::new(),
            waiting: Frames::new(),
            touches: 0,
        })
    }

    /// Opens the link, and attaches what that gives.
    fn take_link(
        &mut self,
        client: &mut link::Client<Session<'c, K>>,
        machine: &mut M,
    ) -> Result<(M::Slots, u16, u16), Why> {
        let request = open::Request {
            unknown_: unknown(),
        };
        let r = self.timed(|_, by| {
            let r = client.open(&options(by), request);
            r.map_err(|e| refused("open", &e))
        });
        let WithCaps { reply, mut caps } = r?;
        let (receive, send) = (reply.receive_slots, reply.send_slots);
        // From here they are ours, whatever the rest of the answer says.
        let given = [caps.take(reply.frames), caps.take(reply.events)];
        let some = 1..=SLOTS_MAX;
        let why = match given {
            [Some(frames), Some(events)] if some.contains(&receive) && some.contains(&send) => {
                let octets = (usize::from(receive) + usize::from(send)) * SLOT;
                return match machine.attach(frames, events, octets) {
                    Some(slots) => Ok((slots, receive, send)),
                    None => Err(Why::NotAttached),
                };
            }
            [Some(_), Some(_)] => Lie::Slots(receive, send),
            _ => Lie::NoCapability,
        };
        for cap in given.into_iter().flatten() {
            self.caller.space.discard(&self.caller.kernel, cap);
        }
        Err(why.into())
    }

    /// Keeps a session until it is closed.
    fn retire(&mut self, session: Session<'c, K>, why: &Why) {
        self.old = Some(session);
        // One that didn't answer now would take another second.
        self.may_close = !matches!(why, Why::Late(_));
    }

    /// The driver's eventcount advanced again and again, and left no gap for
    /// a message.
    pub(crate) fn floods(&mut self, machine: &mut M) {
        self.lose(machine, Lie::Advances.into());
    }

    /// Lets the driver go. Its memory isn't touched any more.
    fn lose(&mut self, machine: &mut M, why: Why) {
        let Some(o) = self.open.take() else { return };
        machine.detach(o.slots);
        count(&mut self.counts.unsent, o.written.as_slice().len());
        count(&mut self.counts.drivers, 1);
        self.retire(o.client.channel, &why);
        if o.since.saturating_add(self.millis(BEHAVED_MS)) <= self.now() {
            self.wait = self.millis(FIRST_WAIT_MS);
        }
        self.stale = 0;
        self.tell(true, None);
        self.fail(machine, why);
    }

    /// The next try is due after the wait, and the one after that later.
    fn fail(&mut self, machine: &mut M, why: Why) {
        self.try_at = self.now().saturating_add(self.wait);
        let longest = self.millis(LONGEST_WAIT_MS);
        self.wait = self.wait.saturating_mul(2).min(longest);
        if self.last.replace(why) != Some(why) {
            self.log(machine, Note::NoDriver(why));
        }
    }

    fn log(&mut self, machine: &mut M, note: Note) {
        let minute = self.millis(60_000);
        if self.lines.allow(self.now(), minute) {
            machine.log(note);
        } else {
            count(&mut self.counts.lines_held, 1);
        }
    }

    /// Closes the session that was dropped, unless it won't answer. Never
    /// within a client's request.
    pub(crate) fn tidy(&mut self) {
        if core::mem::take(&mut self.may_close) {
            self.close_old();
        }
    }

    /// Whether no session is left to close.
    fn close_old(&mut self) -> bool {
        self.may_close = false;
        let _none = self.caller.kernel.serve(None);
        let closed = self.old.as_mut().is_none_or(Session::close_now);
        if closed && let Some(old) = self.old.take() {
            // It is closed, so nothing is called for it any more.
            let cap = old.into_cap();
            self.caller.space.discard(&self.caller.kernel, cap);
        }
        closed
    }

    /// Whether each slot is in one place, and each count has its bound.
    #[cfg(feature = "testing")]
    pub(crate) fn audit(&self) -> Result<(), &'static str> {
        let Some(o) = &self.open else { return Ok(()) };
        let mut written = 0;
        for f in o.written.as_slice() {
            match o.send_bit(f.slot) {
                Some(bit) if written & bit == 0 => written |= bit,
                _ => return Err("a send slot was written twice"),
            }
        }
        let everywhere = o.free | o.theirs | written;
        let apart = o.free & o.theirs == 0 && (o.free | o.theirs) & written == 0;
        if !apart || everywhere != all(o.send) {
            return Err("a send slot of the driver's isn't in one place");
        }
        if o.ours & !all(o.receive) != 0 {
            return Err("a receive slot that the driver doesn't have");
        }
        let mut waiting = 0;
        for f in o.waiting.as_slice() {
            match 1_u64.checked_shl(f.slot.into()) {
                Some(bit) if o.ours & bit != 0 && waiting & bit == 0 => waiting |= bit,
                _ => return Err("a frame waits in a slot that isn't ours, or twice"),
            }
        }
        Ok(())
    }
}
