// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Step 3: a person's time is confirmed, and stored (ADR 0088). The
//! certificates get their dates from it, so it comes before every key.

use aspis_time::Date;

use super::{
    cx::Cx,
    end::{Awaited, Moment, Service, Stop},
    limits::TRIES,
    look::Looked,
};
use crate::{
    disk::{Area, Body, DiskError},
    questions::{Time, Vouched, without_time},
    world::{ConfirmError, Point, Problem, Shown, World},
};

/// **The proof that somebody vouched for the clock and that it is stored.**
/// Only [`confirm`] makes one.
#[derive(Clone, Copy, Debug)]
pub(super) struct Confirmed {
    /// The person's confirmation, or None if public time servers vouch.
    number: Option<u64>,
}

impl Confirmed {
    /// Checks that it still is so. Public time servers may have agreed once
    /// more meanwhile, as they do every few hours. That is nobody else's
    /// time, and the run waits until it is stored.
    pub fn check<W: World>(&self, cx: &mut Cx<'_, W>) -> Result<(), Stop> {
        let until = cx.until(cx.limits.clock)?;
        let stored = cx.wait(Point::Time, until, |cx| {
            let clock = cx.clock()?;
            if clock.by_person != self.number.unwrap_or(0) {
                return Err(Stop::SomebodyElse);
            }
            if !clock.trusted || clock.problem.is_some() {
                return Err(Stop::NotTrusted(clock.problem));
            }
            let last = self.number.unwrap_or(clock.confirmed);
            let is_stored = last > 0 && clock.durable >= last && clock.trust_stored;
            Ok(is_stored.then_some(()))
        })?;
        stored.ok_or(Stop::Late(Awaited::Stored))
    }
}

/// Step 3.
pub(super) fn confirm<W: World>(
    cx: &mut Cx<'_, W>,
    looked: &Looked,
    time: &Vouched,
) -> Result<Confirmed, Stop> {
    let confirmed = match time {
        Vouched::Servers => {
            let confirmed = Confirmed { number: None };
            confirmed.check(cx)?;
            confirmed
        }
        Vouched::Person(time) => person(cx, looked, time)?,
    };
    let date = cx.date()?;
    cx.log(format_args!("the clock says {}", Moment(date)));
    Ok(confirmed)
}

/// Where the confirmation of a person's time is.
#[derive(Clone, Copy)]
enum At {
    /// It is to be sent. `lost` is the last one's number before the one that
    /// got no answer.
    Send { lost: Option<u64> },
    /// It has this number.
    Sent(u64),
}

fn person<W: World>(cx: &mut Cx<'_, W>, looked: &Looked, time: &Time) -> Result<Confirmed, Stop> {
    let until = cx.until(cx.limits.clock)?;
    if time.is_for_one_use() {
        take_off(cx, looked)?;
    }
    let mut tries = 0;
    let mut at = At::Send { lost: None };
    let mut has_time = false;
    let done = cx.wait(Point::Time, until, |cx| {
        let clock = cx.clock()?;
        has_time |= clock.time.is_some();
        if let At::Send { lost: Some(before) } = at {
            // One more than before is the one whose answer was lost, since
            // nobody else may confirm.
            at = match clock.by_person.checked_sub(before) {
                Some(0) => At::Send { lost: None },
                Some(1) => At::Sent(clock.by_person),
                _ => return Err(Stop::SomebodyElse),
            };
        }
        if let At::Sent(number) = at {
            return match stored(&clock, number)? {
                Stored::Yes => Ok(Some(number)),
                Stored::NotYet => Ok(None),
                Stored::Not(problem) if tries >= TRIES => Err(Stop::NotTrusted(problem)),
                Stored::Not(_) => {
                    at = send(cx, looked, time, &clock, &mut tries)?;
                    Ok(None)
                }
            };
        }
        at = send(cx, looked, time, &clock, &mut tries)?;
        Ok(None)
    })?;
    let number = done.ok_or(match has_time {
        true => Stop::Late(Awaited::Stored),
        false => Stop::NoClock,
    })?;
    Ok(Confirmed {
        number: Some(number),
    })
}

/// Takes the answer off the disk before it is used, since nothing would show
/// that it was.
fn take_off<W: World>(cx: &mut Cx<'_, W>, looked: &Looked) -> Result<(), Stop> {
    let disk = Stop::Silent(Service::Disk);
    // Another disk may be there now, with somebody else's answers.
    let there = match cx.read(Area::Answers)? {
        Err(DiskError::Disk(_)) => return Err(disk),
        there => there.ok().flatten(),
    };
    if there.as_ref().map(Body::octets) != looked.answers.as_ref().map(Body::octets) {
        return Err(Stop::OtherDisk);
    }
    let answers = looked.answers.as_ref().and_then(Body::as_answers);
    let answers = answers.map(|answers| without_time(&answers));
    let body = answers
        .and_then(|answers| Body::of_answers(&answers))
        .ok_or(disk.clone())?;
    cx.write(Area::Answers, &body)?.map_err(|_| disk.clone())?;
    cx.flush()?.map_err(|_| disk)
}

enum Stored {
    Yes,
    NotYet,
    /// The clock isn't trusted, so it must be confirmed again.
    Not(Option<Problem>),
}

fn stored(clock: &Shown, number: u64) -> Result<Stored, Stop> {
    // It is `by_person`, and not `confirmed`, that must stay: public time
    // servers may confirm the same time after a person did.
    if clock.by_person != number {
        return Err(Stop::SomebodyElse);
    }
    match clock.problem {
        // A stored floor turned out to be above the time.
        Some(Problem::BeforeFloor) => Err(Stop::NotTrusted(clock.problem)),
        problem if !clock.trusted || problem.is_some() => Ok(Stored::Not(problem)),
        _ if clock.durable >= number && clock.trust_stored => Ok(Stored::Yes),
        _ => Ok(Stored::NotYet),
    }
}

/// Confirms the time that the clock shows, corrected, if it is in the
/// person's window.
fn send<W: World>(
    cx: &mut Cx<'_, W>,
    looked: &Looked,
    time: &Time,
    clock: &Shown,
    tries: &mut u32,
) -> Result<At, Stop> {
    let again = At::Send { lost: None };
    // The answer is for a clock that was trusted, or that wasn't.
    if clock.trusted != looked.trusted {
        return Err(Stop::SomebodyElse);
    }
    let Some(shown) = clock.time else {
        // It wasn't read yet.
        return Ok(again);
    };
    if *tries >= TRIES {
        return Err(Stop::NotTrusted(clock.problem));
    }
    let date: Date = time
        .moment(shown)
        .map_err(|outside| Stop::Outside(outside.0))?;
    cx.log(format_args!(
        "the clock says {}, and with {} s to add {}",
        Moment(shown),
        time.offset(),
        Moment(date)
    ));
    let until = cx.until(cx.limits.call)?;
    // It isn't sent again without a new look: what the clock shows may have
    // changed by it.
    match cx.w.confirm(date, clock.at, time.may_go_back(), until) {
        Ok(number) => {
            *tries += 1;
            Ok(At::Sent(number))
        }
        Err(ConfirmError::Loading) => Ok(again),
        Err(ConfirmError::BadMoment | ConfirmError::ClockMoved) => {
            *tries += 1;
            Ok(again)
        }
        Err(ConfirmError::NoAnswer) => {
            *tries += 1;
            Ok(At::Send {
                lost: Some(clock.by_person),
            })
        }
        Err(error) => Err(Stop::Confirm(error)),
    }
}
