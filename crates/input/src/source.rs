// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The server's side of `aspis.input.source`, through which a driver pushes:
//! what is taken, in which order, and how much.
//!
//! **One [`Source`] for each grant**, and so for each device: the server
//! keeps it over the driver's sessions. What the driver spent of its rate
//! stays spent, so a new session is no way around the limit.
//!
//! **The server counts a grant's sessions,** from 1 in the order in which it
//! accepted them, and says with each call of which one it is. It says
//! [`Source::end`] when one ended, at whatever time it hears of it. Then what
//! the device held goes up. The `describe` of a newer session ends the older
//! ones itself. Whatever comes late from a session that is over changes
//! nothing: a call is refused, and an end does nothing.
//!
//! **A driver that is back after a session lost what came in between,**
//! whether it says so or not. So for a keyboard, clients hear of it with the
//! new session's `describe`.
//!
//! **A batch that is lost, doubled or late leaves no key down.** Each `submit`
//! and `lost` has a number. A number that isn't larger than the last one
//! changes nothing. One that skips some means that events are missing: all
//! that the device held goes up, and then the events are taken.
//!
//! **What a driver may bring.** An event costs 1, and each call [`CALL`]
//! more, whatever it does and also if it is refused for another reason. A
//! driver may spend [`BURST`] at once, and earns [`PER_SECOND`] a second. The
//! call that is past that costs nothing, does nothing and is answered with
//! how long to wait. So for each driver, and for any time:
//!
//! - at most [`CALLS_PER_SECOND`] calls a second are looked at, beside
//!   [`BURST`] `/` [`CALL`] at the start. What refusing the others costs is
//!   one comparison each, and the caller's to pay for;
//! - at most [`EVENTS_PER_SECOND`] events a second are taken, beside
//!   [`BURST`] at the start;
//! - and each of them has the cost that [`crate::input`] states.
//!
//! A mouse that moves 1,000 times a second, with a call of three events each
//! time, spends 11,000 a second.
//!
//! **The time is the server's own.** What the driver says of time is looked
//! at by nobody here.

use aspis_interfaces::aspis::input::source::v1::{
    consts,
    errors::{Error, detail},
    methods::{describe, lost, submit},
    types::{self, Lights},
};
use zeroize::Zeroize;

use crate::input::{Device, Input, Output, SourceId};
use crate::layout::Locks;
use crate::pointer::{Moves, Range};
use crate::usage::{Event, Usage};

/// The most events in a batch.
pub const BATCH: usize = consts::MAX_EVENTS as usize;

/// What a call costs beside its events.
pub const CALL: u64 = 8;
/// What a driver may spend at once.
pub const BURST: u64 = 512;
/// What it earns in a second.
pub const PER_SECOND: u64 = 12_500;

/// The most calls a second that a driver can go on making.
pub const CALLS_PER_SECOND: u64 = PER_SECOND / CALL;
/// The most events a second that it can go on bringing: all in full batches.
pub const EVENTS_PER_SECOND: u64 = PER_SECOND * BATCH as u64 / (BATCH as u64 + CALL);

/// How long it takes to earn 1, in nanoseconds.
const EARN: u64 = 1_000_000_000 / PER_SECOND;
const MILLISECOND: u64 = 1_000_000;

/// Why a call is refused. It never says what was in the call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// `describe` has to come first, or the session is over.
    NotDescribed,
    /// It comes once, or the session is over.
    AlreadyDescribed,
    /// There is no such device.
    BadDevice,
    /// All places are taken: [`crate::keys::SOURCES`].
    TooManyDevices,
    /// Past the rate. The same call is taken after this many milliseconds.
    TooFast {
        /// At least 1.
        retry_after_ms: u32,
    },
}

impl From<Refusal> for Error<'_> {
    fn from(refusal: Refusal) -> Self {
        let unknown_ = Default::default();
        match refusal {
            Refusal::NotDescribed => Error::NotDescribed(detail::NotDescribed { unknown_ }),
            Refusal::AlreadyDescribed => {
                Error::AlreadyDescribed(detail::AlreadyDescribed { unknown_ })
            }
            Refusal::BadDevice => Error::BadDevice(detail::BadDevice { unknown_ }),
            Refusal::TooManyDevices => Error::TooManyDevices(detail::TooManyDevices { unknown_ }),
            Refusal::TooFast { retry_after_ms } => Error::TooFast(detail::TooFast {
                retry_after_ms,
                unknown_,
            }),
        }
    }
}

/// What a driver has spent.
#[derive(Debug)]
struct Rate {
    /// When all that was spent will be earned back.
    even: u64,
    /// The latest time that the caller gave.
    now: u64,
}

impl Rate {
    /// Spends this much, or says how many milliseconds to wait for it.
    fn spend(&mut self, now: u64, cost: u64) -> Result<(), u32> {
        self.now = self.now.max(now);
        let even = self
            .even
            .max(self.now)
            .saturating_add(cost.saturating_mul(EARN));
        let ahead = even.saturating_sub(self.now);
        match ahead.saturating_sub(BURST * EARN) {
            0 => {
                self.even = even;
                Ok(())
            }
            wait => Err(u32::try_from(wait.div_ceil(MILLISECOND)).unwrap_or(u32::MAX)),
        }
    }
}

/// What `describe` said.
#[derive(Clone, Copy, Debug)]
struct Open {
    id: SourceId,
    session: u64,
    /// The lights that the device has.
    lights: Lights,
}

/// One grant's device, over the sessions of its driver.
#[derive(Debug)]
pub struct Source {
    /// The session there is now, if it was described.
    open: Option<Open>,
    /// All sessions up to this one are over.
    over: u64,
    /// Which source the device was in the last session that was open and
    /// ended.
    was: Option<SourceId>,
    /// The last number that was taken in the open session, from 1.
    last: u64,
    rate: Rate,
}

impl Source {
    /// No session yet.
    pub const fn new() -> Source {
        Source {
            open: None,
            over: 0,
            was: None,
            last: 0,
            rate: Rate { even: 0, now: 0 },
        }
    }

    /// `describe`. The answer has the lights to turn on.
    pub fn describe(
        &mut self,
        input: &mut Input,
        now: u64,
        session: u64,
        request: &describe::Request<'_>,
        out: &mut impl FnMut(Output),
    ) -> Result<Lights, Refusal> {
        self.spend(now, 0)?;
        let open = self.open.map_or(0, |open| open.session);
        if session <= self.over.max(open) {
            return Err(Refusal::AlreadyDescribed);
        }
        self.end(input, now, session.saturating_sub(1), out);
        let device = device(request).ok_or(Refusal::BadDevice)?;
        let id = match self.was {
            None => input.open(device),
            Some(was) => input.reopen(was, device, now, out),
        }
        .ok_or(Refusal::TooManyDevices)?;
        self.last = 0;
        let open = Open {
            id,
            session,
            lights: request.lights,
        };
        self.open = Some(open);
        Ok(open.on(input))
    }

    /// `submit`. The caller overwrites the message that the events came in.
    pub fn submit(
        &mut self,
        input: &mut Input,
        now: u64,
        session: u64,
        request: &submit::Request<'_>,
        out: &mut impl FnMut(Output),
    ) -> Result<Lights, Refusal> {
        self.spend(now, request.events.len())?;
        let open = self.current(session)?;
        let Some(missing) = self.number(request.sequence) else {
            return Ok(open.on(input));
        };
        let mut events = [Event::NONE; BATCH];
        let mut count = 0;
        for (event, said) in events.iter_mut().zip(request.events.iter()) {
            *event = Event::new(Usage::new(said.page, said.usage), said.value);
            count += 1;
        }
        // The device is open in the `Input` that it was described to. With
        // another one there would be nothing to do.
        let gap = missing.then(|| input.lost(open.id, now, out));
        let taken = input.events(open.id, now, events.get(..count).unwrap_or(&[]), out);
        events.zeroize();
        match gap.unwrap_or(Ok(())).and(taken) {
            Ok(()) => Ok(open.on(input)),
            Err(_) => Err(Refusal::NotDescribed),
        }
    }

    /// `lost`. Its reason is for the caller's log.
    pub fn lost(
        &mut self,
        input: &mut Input,
        now: u64,
        session: u64,
        request: &lost::Request<'_>,
        out: &mut impl FnMut(Output),
    ) -> Result<Lights, Refusal> {
        self.spend(now, 0)?;
        let open = self.current(session)?;
        if self.number(request.sequence).is_some() {
            input
                .lost(open.id, now, out)
                .map_err(|_| Refusal::NotDescribed)?;
        }
        Ok(open.on(input))
    }

    /// This session ended, and with it all before it. All that the device
    /// held in it goes up. If the driver has a newer one already, nothing
    /// happens.
    pub fn end(&mut self, input: &mut Input, now: u64, session: u64, out: &mut impl FnMut(Output)) {
        self.over = self.over.max(session);
        if let Some(open) = self.open.take_if(|open| open.session <= session) {
            // It is open, as in `submit`.
            let _ = input.close(open.id, now, out);
            self.was = Some(open.id);
        }
    }

    /// What `describe` said, if this session is the one that is open.
    fn current(&self, session: u64) -> Result<Open, Refusal> {
        self.open
            .filter(|open| open.session == session)
            .ok_or(Refusal::NotDescribed)
    }

    fn spend(&mut self, now: u64, events: usize) -> Result<(), Refusal> {
        let events = u64::try_from(events).unwrap_or(u64::MAX);
        self.rate
            .spend(now, events.saturating_add(CALL))
            .map_err(|retry_after_ms| Refusal::TooFast { retry_after_ms })
    }

    /// Takes a call's number. None if it was there already. Otherwise whether
    /// some are missing in front of it.
    fn number(&mut self, number: u64) -> Option<bool> {
        let missing = number.checked_sub(self.last)?.checked_sub(1)?;
        self.last = number;
        Some(missing > 0)
    }
}

impl Default for Source {
    fn default() -> Source {
        Source::new()
    }
}

impl Open {
    /// Those of the device's lights that are to be on.
    fn on(self, input: &Input) -> Lights {
        let Locks { caps, num, scroll } = input.locks();
        let lights = [
            (num, Lights::NUM_LOCK),
            (caps, Lights::CAPS_LOCK),
            (scroll, Lights::SCROLL_LOCK),
        ];
        let on = lights.iter().filter(|(on, _)| *on);
        Lights(on.fold(0, |all, (_, light)| all | light.0) & self.lights.0)
    }
}

fn device(request: &describe::Request<'_>) -> Option<Device> {
    let range = |of: &types::Range| Range::new(of.min, of.max);
    let pointer = match (&request.area, request.pointer) {
        (None, false) => None,
        (None, true) => Some(Moves::Relative),
        (Some(area), true) => Some(Moves::Absolute {
            x: range(&area.x)?,
            y: range(&area.y)?,
        }),
        (Some(_), false) => return None,
    };
    let device = Device {
        keyboard: request.keyboard,
        pointer,
    };
    (device.keyboard || device.pointer.is_some()).then_some(device)
}
