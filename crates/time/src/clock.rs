// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Clock`], what the time service knows of the date, and how sure it is
//! (ADR 0088).
//!
//! **It is a state machine that calls nothing.** Every moment comes in as
//! nanoseconds of the node's count, so a test runs a year in a moment.
//! Inside, a date is an `i128` of nanoseconds since 1970, which nothing from
//! 1970 to 9999 overflows.
//!
//! **Nothing is believed until somebody has vouched for it:** an
//! administrator ([`Clock::confirm`]), public time servers
//! ([`Clock::agreed`]) or the realm ([`Clock::realm_says`]) in this run, or
//! one of them in an earlier one, through the stored record
//! ([`Clock::take_in`]). What they vouch for is a time, and with it the
//! hardware clock beside it. The clock's uncertainty is measured against
//! that, not against true UTC.
//!
//! **When the servers differ from the date that the clock has,** by over
//! [`DIFFERS`], they win over a stored record and over what they said
//! before. Against a person's word of this run, or outside the limits, they
//! don't, and then nobody can tell who is right. The clock is *in dispute*:
//! there is no date until a person confirms one or the servers' can be
//! taken, and the record on the disk loses its trust in the hardware clock.
//! A person who confirms something else than the servers said in a dispute
//! has *insisted*, and servers that differ change nothing until the next
//! run.
//!
//! **The realm's time wins over more:** over any date that it shares no
//! moment with, and over a clock that has jumped or is in dispute. Not over
//! a person's word of this run, which it can bring into dispute as the
//! servers can. A date from an earlier run that the realm vouched for
//! doesn't raise the floor until somebody has vouched for a time in this
//! one: on an old disk it may be months ahead, and the realm's true time
//! would then be below the floor.
//!
//! **A time of the realm's outside the limits isn't evidence against the
//! node.** Below the floor it changes nothing, or an old key of the founding
//! node's could stop a good clock. Over [`FAR_AHEAD`] above the floor it is a
//! dispute, but the disk keeps the trust. A node that forgot its own date
//! would take any that the realm says after its next start.
//!
//! **A person's word lasts,** also once the servers have agreed with it.
//! What they say later is held against what the person said, moved on by the
//! count, and not against their own last word alone. Otherwise servers that
//! lie could agree once and then name any date, or walk away from the
//! person's in steps that are each too small to differ.
//!
//! **The hardware clock isn't trusted for good at once.** Its offset rests on
//! the reading beside the confirmation, and the machine may have stood still
//! since, or the driver may have lied once. So the trust is *unproven* until
//! a reading that was taken later agrees, and [`Clock::record`] leaves it
//! out until then. If that reading disagrees, the trust is dropped, and
//! there is no date until a person is asked again.
//!
//! **The count stands still when the machine does.** Nothing can say so but
//! the hardware clock. The clock's *line* is what all its readings, trusted
//! or not, have allowed since they last agreed. A reading that misses the
//! line *tears* it, and begins a new one. An answer that speaks of a moment
//! before the line began is refused, since nothing says that the count has
//! kept up since then.
//! **Until the next reading, and without a hardware clock for good, such a
//! time isn't in the uncertainty.**
//!
//! **A hardware clock can't lead the date away.** The clock's *anchor* is
//! the time that the last confirmation gave, or the first reading of this
//! run. A reading must lie wholly in the *window*: [`WINDOW`] on each side
//! of the anchor's line, and [`PPM`] of the time since. Neither a rate nor a
//! number of readings is limited, since none of them moves the window. A
//! reading outside it says that the clock jumped, and then there is no date
//! until a person confirms one, or the clock is back where it was. One
//! inside the window and below the floor is passed over.
//!
//! **The floor** is a date that no answer is below. It rises to the earliest
//! that it can be with every record that is written, and only a confirmation
//! with `go_back` lowers it.

use aspis_interfaces::aspis::time::{
    control::v1::types::{NetworkState, Problem, StoreState},
    v1::types::State,
};

use crate::{
    Date, LONGEST_READ, SECOND, WIDEST_READING,
    record::{FIRST_HAND, FROM_REALM, MILLISECOND, Record, Trust},
};

/// How fast the node's count may drift, in parts per million.
pub const PPM: u64 = 100;
/// An uncertainty up to this is [`State::SYNCHRONIZED`]'s.
pub const SURE: u64 = 5 * SECOND;
/// The largest uncertainty that [`Clock::now`] answers with.
pub const USABLE: u64 = 60 * SECOND;
/// How long after it last agreed a trusted clock still counts as agreeing.
/// A driver reads it every 10 s.
pub const SILENCE: u64 = 35 * SECOND;
/// How old a reading may be when it is submitted.
pub const OLDEST_READING: u64 = 10 * SECOND;
/// The uncertainty of a time that a person gives.
pub const PERSON: u64 = SECOND;
/// How long ago the moment may be that a person speaks of.
pub const LONGEST_ANSWER: u64 = 3600 * SECOND;
/// The largest uncertainty of a time that servers agree on. It is a
/// person's, so that the record they leave can be read again.
pub const WIDEST_AGREED: u64 = SECOND;
/// How long ago the moment may be that they speak of.
pub const OLDEST_AGREED: u64 = 600 * SECOND;
/// The largest uncertainty of the realm's time: what a node that a person
/// dated a week ago still answers with.
pub const WIDEST_FROM_REALM: u64 = USABLE;
/// How long ago the moment may be that it speaks of.
pub const OLDEST_FROM_REALM: u64 = 600 * SECOND;
/// The servers, or the realm, differ from the clock when more than this lies
/// between what they allow and what the estimate does.
pub const DIFFERS: u64 = 60 * SECOND;
/// The window's half width at the anchor, without the count's drift.
pub const WINDOW: u64 = 60 * SECOND;
/// How far above the floor the first reading of a run may be, and a time
/// that servers agree on: 400 days.
pub const FAR_AHEAD: u64 = 400 * 86_400 * SECOND;
/// How long a node that has no date waits for the first reading of a clock
/// that an earlier run trusted, before it takes a time of the realm's that
/// is over [`FAR_AHEAD`] above the floor.
pub const FIRST_READING: u64 = 600 * SECOND;
/// The most that a hardware clock's offset may be wrong by, as a
/// confirmation leaves it.
pub const LARGEST_OFFSET_ERROR: u64 = 2_200 * MILLISECOND;
/// The largest uncertainty right after a reading was taken.
pub const LARGEST_READING: u64 = 3 * SECOND;

/// How many nanoseconds of the count drift by one.
const PER_DRIFT: u64 = 1_000_000 / PPM;
/// Half of the widest reading, with the time that the read took.
const HALF_READING: u64 = (WIDEST_READING + LONGEST_READ) / 2;

// An honest reading leaves a clock that is sure: its own half width, the
// offset's error, and the drift while it was read and waited.
const _: () = assert!(
    HALF_READING
        + LARGEST_OFFSET_ERROR
        + (LONGEST_READ + OLDEST_READING).div_ceil(PER_DRIFT)
        + MILLISECOND
        <= LARGEST_READING
        && LARGEST_READING < SURE
        && SURE < USABLE
        && USABLE <= WINDOW
);
/// The most that a time is uncertain by when it is taken, given how much it
/// was at a moment this long ago.
const fn at_most(uncertainty: u64, ago: u64) -> u64 {
    uncertainty.saturating_add(ago.div_ceil(PER_DRIFT))
}

/// The most that a time may be uncertain by for the hardware clock beside it
/// to be trusted. No person's and no servers' is ever more, and the realm's
/// can be.
pub const LARGEST_TAKEN: u64 = {
    let person = at_most(PERSON, LONGEST_ANSWER);
    let servers = at_most(WIDEST_AGREED, OLDEST_AGREED);
    if person > servers { person } else { servers }
};

// An offset's error is what the time that was taken and the reading beside
// it leave, each with its drift, and two roundings to a millisecond.
const _: () = assert!(
    LARGEST_TAKEN + HALF_READING + (LONGEST_READ + SILENCE).div_ceil(PER_DRIFT) + 2 * MILLISECOND
        <= LARGEST_OFFSET_ERROR
);

/// How far the count may have drifted in this time.
pub(crate) fn drift(time: u64) -> i128 {
    time.div_ceil(PER_DRIFT).into()
}

/// The start of the second.
fn whole_seconds(nanos: i128) -> i128 {
    nanos.saturating_sub(nanos.rem_euclid(SECOND.into()))
}

/// The date, or the nearest one there is.
fn date(nanos: i128) -> Date {
    Date::from_nanos(nanos.clamp(Date::MIN.as_nanos(), Date::MAX.as_nanos())).unwrap_or(Date::MAX)
}

/// The earliest and the latest that it can be at a moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Span {
    earliest: i128,
    latest: i128,
    at: u64,
}

impl Span {
    /// The same at a later moment: both ends move on with the count, and
    /// apart by its drift.
    fn forward(self, now: u64) -> Span {
        let time = now.saturating_sub(self.at);
        Span {
            earliest: self
                .earliest
                .saturating_add(time.into())
                .saturating_sub(drift(time)),
            latest: self
                .latest
                .saturating_add(time.into())
                .saturating_add(drift(time)),
            at: now.max(self.at),
        }
    }

    fn width(self) -> i128 {
        self.latest.saturating_sub(self.earliest)
    }

    fn middle(self) -> i128 {
        self.earliest.saturating_add(self.width().div_euclid(2))
    }

    /// How far the middle may be from either end, rounded up.
    fn uncertainty(self) -> u64 {
        u64::try_from(self.width().saturating_add(1).div_euclid(2)).unwrap_or(u64::MAX)
    }

    /// How much time lies between the two. Zero if they share a moment.
    fn apart(self, other: Span) -> i128 {
        let above = self.earliest.saturating_sub(other.latest);
        let below = other.earliest.saturating_sub(self.latest);
        above.max(below).max(0)
    }

    /// The same with both ends moved.
    fn moved(self, by: i128, apart: u64) -> Span {
        Span {
            earliest: self
                .earliest
                .saturating_add(by)
                .saturating_sub(apart.into()),
            latest: self.latest.saturating_add(by).saturating_add(apart.into()),
            at: self.at,
        }
    }
}

/// The middle of a time that was vouched for, and when.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Anchor {
    time: i128,
    at: u64,
}

impl Anchor {
    /// The window's half width at this moment.
    fn reach(self, now: u64) -> i128 {
        drift(now.saturating_sub(self.at)).saturating_add(WINDOW.into())
    }

    /// Whether the span lies wholly within `reach` of the anchor's line.
    fn holds(self, span: Span, reach: i128) -> bool {
        let line = self
            .time
            .saturating_add(span.at.saturating_sub(self.at).into());
        span.earliest >= line.saturating_sub(reach) && span.latest <= line.saturating_add(reach)
    }
}

/// What kind of source a reading comes from: the role of its grant, never
/// what it says itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Source(pub u32);

impl Source {
    /// A hardware clock on this node, which its administrator vouches for.
    pub const HARDWARE_CLOCK: Source = Source(1);
    // Another node's clock is none. The realm's time isn't a reading: it
    // comes through [`Clock::realm_says`].
}

/// A reading as a source hands it in: at some moment between `before` and
/// `after`, the time was `earliest` or up to `width` later. Both are
/// nanoseconds of the node's count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reading {
    pub earliest: Date,
    pub width: u64,
    pub before: u64,
    pub after: u64,
}

/// Why a reading isn't even looked at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadReading {
    /// This kind of source is unknown.
    NotAClock,
    /// Its counts are out of order, in the future or too old, or it is too
    /// wide or took too long.
    Bad,
}

/// Why a confirmation is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The first try at the stored record isn't over.
    Loading,
    /// The moment is in the future, or over [`LONGEST_ANSWER`] ago.
    BadMoment,
    /// The hardware clock doesn't say that the count has kept up since the
    /// moment. They have moved apart: the machine stood still, or the clock
    /// was set. Or its first reading came later. The person is to be asked
    /// again.
    ClockMoved,
    /// The time is before the service was built, on this date.
    BeforeBuild(Date),
    /// The time is before the floor.
    BeforeFloor(Date),
}

/// Why the time of public servers, or the realm's, isn't taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotAgreed {
    /// The first try at the stored record isn't over. The same time can be
    /// handed in again.
    Loading,
    /// The moment is in the future, or over [`OLDEST_AGREED`] ago, or
    /// [`OLDEST_FROM_REALM`].
    BadMoment,
    /// It is more uncertain than [`WIDEST_AGREED`], or
    /// [`WIDEST_FROM_REALM`].
    TooWide,
    /// As [`Refused::ClockMoved`]. The same are to be asked again.
    ClockMoved,
    /// The time is before the floor.
    BeforeFloor(Date),
    /// The time is over [`FAR_AHEAD`] above the floor.
    FarAhead(Date),
    /// It differs from what a person said in this run.
    PersonDiffers,
}

/// What came of a time of public servers, or of the realm, that wasn't
/// refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Agreed {
    /// Counted with the confirmations. If the realm's time only agreed with
    /// the date, nothing was taken anew, and it is the last one's.
    pub number: u64,
    /// If it differed from the date that there was: by how many nanoseconds
    /// the date moved, for the log. The realm's differs if the two share no
    /// moment.
    pub moved: Option<i128>,
}

/// Who vouched for a time in this run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Voucher {
    Person,
    Servers,
    /// The realm, whose time was taken.
    Realm,
    /// The realm, whose time only agreed with the date. It got no number.
    RealmAgreed,
}

impl Voucher {
    fn hops(self) -> u8 {
        match self {
            Voucher::Person | Voucher::Servers => FIRST_HAND,
            Voucher::Realm | Voucher::RealmAgreed => FROM_REALM,
        }
    }
}

/// The state can't be said by whoever asks: the service sets it itself, or
/// doesn't know it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadState;

/// The date at one moment. What was vouched for is within `uncertainty` of
/// `time`, on either side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer {
    pub time: Date,
    pub uncertainty: u64,
}

/// What `status` of `aspis.time/1` says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub state: State,
    /// The best guess, even when it may not be relied on.
    pub guess: Option<Answer>,
    pub floor: Date,
}

/// What `clock` of `aspis.time.control/1` says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shown {
    /// The middle of the last reading, with the offset if the clock is
    /// trusted. None without a reading, and if that is no date.
    pub time: Option<Date>,
    /// The moment that it holds at. Now, if there is no time.
    pub at: u64,
    pub trusted: bool,
    pub problem: Option<Problem>,
    pub store: StoreState,
    pub confirmed: u64,
    pub durable: u64,
    /// Whether the record on the disk trusts the hardware clock.
    pub trust_stored: bool,
    /// The last confirmation that a person gave.
    pub by_person: u64,
    pub network: NetworkState,
    /// 1 if the time is the realm's, else 0.
    pub hops: u8,
    /// Who vouched for a time last in this run, for the log.
    pub voucher: Option<Voucher>,
}

/// What became of a stored record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Taken {
    /// Nobody had vouched for a time in this run: its floor and its trust are
    /// the clock's.
    Whole,
    /// Somebody had, and that stands. The floor is the later of the two.
    Floor,
    /// Somebody had confirmed a time that can only be below its floor. The
    /// clock has no time any more, and they are to be asked again.
    Overruled,
}

/// The node's clock (module docs).
#[derive(Clone, Debug)]
pub struct Clock {
    /// The image's build date, in whole seconds.
    build: i128,
    /// In whole seconds, as it is stored.
    floor: i128,
    trust: Option<Trust>,
    /// While no reading from after the confirmation has agreed with the
    /// trust: when that was.
    unproven: Option<u64>,
    /// While servers that didn't differ have left an unproven trust: the
    /// last one that was proven, which stays on the disk until then.
    kept: Option<Trust>,
    estimate: Option<Span>,
    /// There is one whenever there is an estimate.
    anchor: Option<Anchor>,
    /// While the clock has jumped: the window's half width at that moment.
    jumped_reach: Option<i128>,
    /// When the trusted clock last agreed.
    last_good: Option<u64>,
    /// The last reading, as it came.
    candidate: Option<Span>,
    /// What all readings since the last tear allow, as they came.
    line: Option<Span>,
    /// When it began: at the first reading of this run, or after a tear.
    began: Option<u64>,
    problem: Option<Problem>,
    /// What a person last confirmed in this run, as it was then. None once
    /// the hardware clock has contradicted it, unless they have insisted.
    person: Option<Span>,
    /// The first reading that is held against a trust from an earlier run may
    /// still come until then.
    first_until: u64,
    /// While the servers or the realm differ, and nobody has settled it:
    /// which of them did last.
    disputed: Option<Problem>,
    /// What they said when they last differed and weren't taken.
    against: Option<Span>,
    /// Whether a person has confirmed a time in a dispute of this run, and
    /// it wasn't theirs.
    insisted: bool,
    network: NetworkState,
    /// Who vouched for the time last, in this run or before, as the record
    /// has it.
    hops: u8,
    /// Who did in this run, if anybody has.
    voucher: Option<Voucher>,
    /// Counts what was vouched for and taken.
    confirmed: u64,
    /// The last of them that was a person's.
    by_person: u64,
    /// The latest that it could be when the last confirmation was given.
    said: i128,
    /// The last confirmation whose record is on the disk.
    pub(crate) durable: u64,
    pub(crate) store: StoreState,
    pub(crate) trust_stored: bool,
}

impl Clock {
    /// The clock of a new run: without a time, and with the build date as
    /// its floor. The build date is the program's, compiled in.
    pub fn new(build: Date) -> Clock {
        let build = whole_seconds(build.as_nanos());
        Clock {
            build,
            floor: build,
            trust: None,
            unproven: None,
            kept: None,
            estimate: None,
            anchor: None,
            jumped_reach: None,
            last_good: None,
            candidate: None,
            line: None,
            began: None,
            problem: None,
            person: None,
            first_until: 0,
            disputed: None,
            against: None,
            insisted: false,
            network: NetworkState::ABSENT,
            hops: FIRST_HAND,
            voucher: None,
            confirmed: 0,
            by_person: 0,
            said: 0,
            durable: 0,
            store: StoreState::LOADING,
            trust_stored: false,
        }
    }

    /// The estimate at this moment, never below the floor.
    fn estimate(&self, now: u64) -> Option<Span> {
        let span = self.estimate?.forward(now);
        Some(Span {
            earliest: span.earliest.max(self.floor),
            ..span
        })
    }

    pub fn state(&self, now: u64) -> State {
        let Some(span) = self.estimate(now) else {
            return State::UNSET;
        };
        let uncertainty = span.uncertainty();
        if self.disputed.is_some() || self.jumped_reach.is_some() || uncertainty > USABLE {
            return State::UNSYNCHRONIZED;
        }
        let agrees = self
            .last_good
            .is_some_and(|at| now.saturating_sub(at) <= SILENCE);
        if agrees && self.trust.is_some() && uncertainty <= SURE {
            State::SYNCHRONIZED
        } else {
            State::HOLDOVER
        }
    }

    /// The date, if it may be relied on. If not, the state that says why.
    ///
    /// The uncertainty doesn't cover time in which the machine stood still,
    /// until a reading has shown it (module docs).
    pub fn now(&self, now: u64) -> Result<Answer, State> {
        let state = self.state(now);
        match self.guess(now) {
            Some(answer) if state == State::SYNCHRONIZED || state == State::HOLDOVER => Ok(answer),
            _ => Err(state),
        }
    }

    fn guess(&self, now: u64) -> Option<Answer> {
        let span = self.estimate(now)?;
        Some(Answer {
            time: date(span.middle()),
            uncertainty: span.uncertainty(),
        })
    }

    pub fn status(&self, now: u64) -> Status {
        Status {
            state: self.state(now),
            guess: self.guess(now),
            floor: date(self.floor),
        }
    }

    /// What to show the administrator.
    pub fn clock(&self, now: u64) -> Shown {
        let offset = self.trust.map_or(0, Trust::offset);
        let shown = self.candidate.and_then(|c| {
            let time = Date::from_nanos(c.middle().saturating_add(offset)).ok()?;
            Some((time, c.at))
        });
        Shown {
            time: shown.map(|(time, _)| time),
            at: shown.map_or(now, |(_, at)| at),
            trusted: self.trust.is_some(),
            problem: self.disputed.or(self.problem),
            store: self.store,
            confirmed: self.confirmed,
            durable: self.durable,
            trust_stored: self.trust_stored,
            by_person: self.by_person,
            network: self.network,
            hops: self.hops,
            voucher: self.voucher,
        }
    }

    /// How far from its source the time is: 1 if it is the realm's, else 0.
    pub fn hops(&self) -> u8 {
        self.hops
    }

    /// The first moment after this one at which the state changes by itself,
    /// if it does: without a reading, a confirmation or a record.
    pub fn next_change(&self, now: u64) -> Option<u64> {
        // Counted from when the estimate was made, as its width is. The
        // floor is never above its earliest end, and narrows nothing.
        let span = self.estimate?;
        // The first moment at which the uncertainty is over this. The width
        // grows by twice the drift.
        let over = |limit: u64| {
            let room = i128::from(limit)
                .saturating_mul(2)
                .saturating_sub(span.width());
            let drifts = u64::try_from(room.div_euclid(2)).unwrap_or(0);
            span.at
                .saturating_add(drifts.saturating_mul(PER_DRIFT))
                .saturating_add(1)
        };
        match self.state(now) {
            State::SYNCHRONIZED => {
                let silent = self.last_good?.saturating_add(SILENCE).saturating_add(1);
                Some(silent.min(over(SURE)))
            }
            State::HOLDOVER => Some(over(USABLE)),
            _ => None,
        }
    }

    /// Takes one reading. An answer without an error doesn't say that the
    /// time was taken: [`Clock::clock`]'s `problem` says why it wasn't.
    pub fn reading(
        &mut self,
        source: Source,
        reading: &Reading,
        now: u64,
    ) -> Result<(), BadReading> {
        if source != Source::HARDWARE_CLOCK {
            return Err(BadReading::NotAClock);
        }
        let took = reading.after.checked_sub(reading.before);
        let age = now.checked_sub(reading.after);
        if took.is_none_or(|t| t > LONGEST_READ)
            || age.is_none_or(|t| t > OLDEST_READING)
            || reading.width > WIDEST_READING
        {
            return Err(BadReading::Bad);
        }
        // The time was read at `before` at the earliest, and that is then
        // the oldest that it can be at `after`.
        let earliest = reading.earliest.as_nanos();
        let read = Span {
            earliest,
            latest: earliest.saturating_add(reading.width.into()),
            at: reading.before,
        };
        let candidate = Span {
            earliest,
            ..read.forward(reading.after)
        };
        self.candidate = Some(candidate);
        let tore = self.follow(candidate);
        if let Some(trust) = self.trust {
            let span = candidate.moved(trust.offset(), trust.error()).forward(now);
            let judged = if tore && self.unproven.is_some() {
                Err(Problem::JUMPED)
            } else {
                self.judge(span, now)
            };
            match judged {
                Ok(taken) => {
                    self.estimate = Some(Span {
                        earliest: taken.earliest.max(self.floor),
                        ..taken
                    });
                    self.last_good = Some(now);
                    self.problem = None;
                    self.jumped_reach = None;
                    if self.unproven.is_some_and(|at| reading.before >= at) {
                        self.unproven = None;
                        self.kept = None;
                    }
                }
                // An honest clock never gets here. Either the offset is
                // wrong, or the time that was given is, and nobody can tell
                // which.
                Err(_) if self.unproven.is_some() => {
                    self.drop_trust();
                    self.jumped_reach = self.anchor.map(|a| a.reach(now));
                    self.problem = Some(Problem::JUMPED);
                    self.contradicted(span, now);
                }
                Err(problem) => self.problem = Some(problem),
            }
        }
        Ok(())
    }

    /// Holds a raw reading against the line, and says whether it tore. A
    /// clock and a count that each keep to their drift never tear it, and
    /// small steps in one direction do as soon as they add up.
    fn follow(&mut self, read: Span) -> bool {
        let line = self.line.unwrap_or(read);
        let at = line.at.max(read.at);
        self.began = self.began.or(Some(at));
        let (line, read) = (line.forward(at), read.forward(at));
        let both = Span {
            earliest: line.earliest.max(read.earliest),
            latest: line.latest.min(read.latest),
            at,
        };
        let tore = both.earliest > both.latest;
        if tore {
            self.began = Some(at);
        }
        self.line = Some(if tore { read } else { both });
        tore
    }

    fn drop_trust(&mut self) {
        self.trust = None;
        self.unproven = None;
        self.kept = None;
        self.last_good = None;
    }

    /// The hardware clock has jumped to this. If that is over [`DIFFERS`]
    /// from what a person said, their word counts no more. So a machine that
    /// was paused gets its date back from the servers. One who has insisted
    /// stays alone.
    ///
    /// It isn't measured from the anchor: servers can move that one by a
    /// minute, and then an honest clock seems to have jumped.
    fn contradicted(&mut self, by: Span, now: u64) {
        let differs = |p: Span| by.apart(p.forward(now)) > DIFFERS.into();
        if !self.insisted && self.person.is_some_and(differs) {
            self.person = None;
        }
    }

    /// What a trusted clock's reading makes of the estimate, or why it is
    /// refused.
    fn judge(&mut self, span: Span, now: u64) -> Result<Span, Problem> {
        let low = span.latest < self.floor;
        let (Some(estimate), Some(anchor)) = (self.estimate(now), self.anchor) else {
            if low {
                return Err(Problem::BEFORE_FLOOR);
            }
            // The first of this run. A clock that is years ahead would take
            // the floor with it.
            if span.latest > self.floor.saturating_add(FAR_AHEAD.into()) {
                return Err(Problem::FAR_AHEAD);
            }
            self.anchor = Some(Anchor {
                time: span.middle(),
                at: now,
            });
            return Ok(span);
        };
        let reach = self.jumped_reach.unwrap_or_else(|| anchor.reach(now));
        if !anchor.holds(span, reach) {
            self.jumped_reach = Some(reach);
            self.contradicted(span, now);
            return Err(Problem::JUMPED);
        }
        if low {
            return Err(Problem::BEFORE_FLOOR);
        }
        let both = Span {
            earliest: span.earliest.max(estimate.earliest),
            latest: span.latest.min(estimate.latest),
            at: now,
        };
        // Without a moment that both allow, as after a short pause of the
        // machine, the clock is right.
        Ok(if both.earliest <= both.latest {
            both
        } else {
            span
        })
    }

    /// An administrator vouches that it was `time` at the moment `at`, and
    /// for the hardware clock if it was read lately. If it wasn't, no clock
    /// is trusted from now on. Answers with the confirmation's number, from 1
    /// in each run.
    ///
    /// If a reading has shown since `at` that the machine stood still, the
    /// time is no longer right, and is refused. So is one from before the
    /// first reading. Without a reading since `at` nobody can know, and the
    /// next one shows it.
    ///
    /// With `go_back`, the time may be below the floor, which it lowers.
    ///
    /// Whoever calls this stores the record too: [`Desk::confirm`] does
    /// both.
    ///
    /// [`Desk::confirm`]: crate::keeper::Desk::confirm
    pub fn confirm(
        &mut self,
        time: Date,
        at: u64,
        go_back: bool,
        now: u64,
    ) -> Result<u64, Refused> {
        if self.store == StoreState::LOADING {
            return Err(Refused::Loading);
        }
        if now.checked_sub(at).is_none_or(|age| age > LONGEST_ANSWER) {
            return Err(Refused::BadMoment);
        }
        if self.began.is_some_and(|began| began > at) {
            return Err(Refused::ClockMoved);
        }
        // Everything below compares times of the same moment.
        let span = Span {
            earliest: time.as_nanos(),
            latest: time.as_nanos(),
            at,
        }
        .moved(0, PERSON)
        .forward(now);
        if span.latest < self.build {
            return Err(Refused::BeforeBuild(date(self.build)));
        }
        if span.latest < self.floor && !go_back {
            return Err(Refused::BeforeFloor(date(self.floor)));
        }
        let least = if go_back { self.build } else { self.floor };
        let span = Span {
            earliest: span.earliest.max(least),
            ..span
        };
        // A person who confirms without a reading ends the trust.
        self.drop_trust();
        // One who confirms in a dispute has insisted, unless it is what the
        // servers or the realm said: then they have put their own slip right.
        // So has one who insisted before.
        if let Some(against) = self
            .against
            .filter(|_| self.disputed.is_some() || self.insisted)
        {
            self.insisted = span.apart(against.forward(now)) > DIFFERS.into();
        }
        let number = self.vouched(Voucher::Person, span, true, now);
        self.person = Some(span);
        self.by_person = number;
        Ok(number)
    }

    /// Trusts the hardware clock from now on, with the span as the time, if
    /// it was read lately. Says whether it was. The caller sees to the
    /// anchor.
    fn trust_beside(&mut self, span: Span, now: u64) -> bool {
        let beside = self
            .candidate
            .filter(|c| now.saturating_sub(c.at) <= SILENCE);
        if let Some(c) = beside {
            let beside = c.forward(now);
            self.trust = Some(Trust::new(
                span.middle().saturating_sub(beside.middle()),
                span.uncertainty().saturating_add(beside.uncertainty()),
            ));
            self.unproven = Some(now);
            self.last_good = Some(c.at);
        }
        beside.is_some()
    }

    /// What every time that is taken ends with: it is the span, already held
    /// against the floor. If it is `sure` enough, the hardware clock is
    /// trusted from now on if it was read lately. Otherwise its trust stays
    /// as the caller left it. Answers with the number.
    fn vouched(&mut self, by: Voucher, span: Span, sure: bool, now: u64) -> u64 {
        if sure {
            self.trust_beside(span, now);
        }
        self.estimate = Some(span);
        self.anchor = Some(Anchor {
            time: span.middle(),
            at: now,
        });
        // At least the old floor, but with `go_back`: what the span was held
        // against is a whole second.
        self.floor = whole_seconds(span.earliest);
        self.said = span.latest;
        self.problem = None;
        self.jumped_reach = None;
        self.disputed = None;
        (self.hops, self.voucher) = (by.hops(), Some(by));
        self.confirmed = self.confirmed.saturating_add(1);
        self.confirmed
    }

    /// Public servers agree that it was `time` at the moment `at`, give or
    /// take `uncertainty`. If it is taken, this does what
    /// [`Clock::confirm`] does, with a number of the same counter. It never
    /// lowers the floor.
    ///
    /// | The date so far | The servers' | |
    /// |---|---|---|
    /// | None | Within the limits | Taken |
    /// | None | Outside them | Refused |
    /// | Any | Doesn't differ, and isn't below the floor | Taken |
    /// | Any | Doesn't differ, and is below the floor | Refused. The clock is a little ahead |
    /// | Any | Differs from the date alone, not from what a person said, and is within the limits | Taken |
    /// | Of a person who has insisted | Differs | Refused |
    /// | Any | Differs, and is outside the limits | Refused, and in dispute |
    /// | Of a person, in this run | Differs | Refused, and in dispute |
    ///
    /// The first row that fits counts. The limits are the floor and
    /// [`FAR_AHEAD`] above it. **A time differs if it is over [`DIFFERS`]
    /// from the date, or from what a person said in this run.** Without a
    /// person's word, the servers win over the date, whether it is a
    /// record's or their own.
    ///
    /// **A person's word stays one when the servers agree with it.** It ends
    /// when the hardware clock is over [`DIFFERS`] from it, when a late
    /// record overrules it, and with the run.
    ///
    /// **Without a reading at hand, the trust in the hardware clock stays**
    /// if the servers don't differ and the clock hasn't jumped. While a new
    /// trust is unproven, [`Clock::record`] then gives the last proven one,
    /// so that the disk isn't without it each time that the servers are
    /// asked.
    ///
    /// Whoever calls this stores the record too:
    /// [`Desk::agreed`](crate::keeper::Desk::agreed) does both.
    pub fn agreed(
        &mut self,
        time: Date,
        uncertainty: u64,
        at: u64,
        now: u64,
    ) -> Result<Agreed, NotAgreed> {
        let most = (WIDEST_AGREED, OLDEST_AGREED);
        let span = self.heard(time, uncertainty, at, most, now)?;
        let taken = self.weigh(span, now);
        // The refusals before this one are over soon, and say nothing about
        // the time.
        if taken.is_err() {
            self.network = NetworkState::REFUSED;
        }
        let moved = taken?;
        let span = self.above_floor(span);
        let number = self.vouched(Voucher::Servers, span, true, now);
        self.network = NetworkState::AGREED;
        Ok(Agreed { number, moved })
    }

    /// The time that somebody else than a person hands in, as it is now, or
    /// why it isn't even weighed. `most` is how uncertain and how old it may
    /// be.
    fn heard(
        &self,
        time: Date,
        uncertainty: u64,
        at: u64,
        most: (u64, u64),
        now: u64,
    ) -> Result<Span, NotAgreed> {
        let (widest, oldest) = most;
        if self.store == StoreState::LOADING {
            return Err(NotAgreed::Loading);
        }
        if uncertainty > widest {
            return Err(NotAgreed::TooWide);
        }
        if now.checked_sub(at).is_none_or(|age| age > oldest) {
            return Err(NotAgreed::BadMoment);
        }
        if self.began.is_some_and(|began| began > at) {
            return Err(NotAgreed::ClockMoved);
        }
        let time = time.as_nanos();
        let span = Span {
            earliest: time,
            latest: time,
            at,
        };
        Ok(span.moved(0, uncertainty).forward(now))
    }

    /// Whether the span reaches the floor, and isn't over [`FAR_AHEAD`] above
    /// it.
    fn limits(&self, span: Span) -> Result<(), NotAgreed> {
        if span.latest < self.floor {
            Err(NotAgreed::BeforeFloor(date(self.floor)))
        } else if self.far_ahead(span) {
            Err(NotAgreed::FarAhead(date(self.floor)))
        } else {
            Ok(())
        }
    }

    fn far_ahead(&self, span: Span) -> bool {
        span.latest > self.floor.saturating_add(FAR_AHEAD.into())
    }

    /// The part of it that isn't below the floor, which it reaches.
    fn above_floor(&self, span: Span) -> Span {
        Span {
            earliest: span.earliest.max(self.floor),
            ..span
        }
    }

    /// The realm says that it was `time` at the moment `at`, give or take
    /// `uncertainty`. Whoever calls this has checked that it comes from the
    /// node that the realm asks, and that the time lies within the lives of
    /// that node's certificates.
    ///
    /// | | The date so far | The realm's time | |
    /// |---|---|---|---|
    /// | 1 | Any | Is below the floor | Refused, and nothing changes |
    /// | 2 | None, but a clock that an earlier run trusted may still give one | Is over the limit | The same |
    /// | 3 | None | Any other | Taken, however far above the floor |
    /// | 4 | Of a person, in this run | Differs from what they said | Refused, and in dispute, unless they have insisted |
    /// | 5 | Has jumped, or is in dispute | Is within the limit | Taken |
    /// | 6 | The same | Is over it | Refused, and it stays as it is |
    /// | 7 | Any | Shares a moment with it | The narrower of the two stays |
    /// | 8 | Any | Shares none, and is within the limit | Taken |
    /// | 9 | Any | Shares none, and is over the limit | Refused. If it differs, in dispute, unless a person has insisted |
    ///
    /// The first row that fits counts. The limit is [`FAR_AHEAD`] above the
    /// floor. To differ is to be over [`DIFFERS`] apart.
    ///
    /// **Row 1 has no dispute.** Whoever has an old key of the founding
    /// node's can answer with a time at which its certificate was good, and
    /// would stop a good clock. *The price:* if it is the node's own floor
    /// that is wrong, the node goes on with its date, and only the caller's
    /// log says so.
    ///
    /// **Row 3 has no limit,** or a node that was off for longer than
    /// that could never have a date again. The certificates' lives are one.
    /// Row 2 keeps it for a node whose own clock hasn't been read yet in this
    /// run, for [`FIRST_READING`] at most.
    ///
    /// **The limit is for each answer, and not for a series.** One that is
    /// taken raises the floor, and the next has as much room again. So it
    /// stops a slip, and not a founding node that lies on purpose. Against
    /// that there is a person's word of this run, and the end of the CA's
    /// certificate.
    ///
    /// **Row 4 comes before row 7,** or the realm could walk away from a
    /// person's word, a little with each answer. And after a jump the estimate
    /// still runs on by the count, so by row 7 the clock would go on refusing.
    ///
    /// **In rows 5 and 8 the old trust in the hardware clock goes.** In row
    /// 3 it goes if a reading was refused, and in row 7 a trust that there
    /// is stays. A new one begins only beside an answer that is sure to
    /// [`LARGEST_TAKEN`] by now.
    ///
    /// Whoever calls this stores the record too:
    /// [`Desk::realm_says`](crate::keeper::Desk::realm_says) does both.
    pub fn realm_says(
        &mut self,
        time: Date,
        uncertainty: u64,
        at: u64,
        now: u64,
    ) -> Result<Agreed, NotAgreed> {
        let most = (WIDEST_FROM_REALM, OLDEST_FROM_REALM);
        let span = self.heard(time, uncertainty, at, most, now)?;
        let limits = self.limits(span);
        if let Err(e @ NotAgreed::BeforeFloor(_)) = limits {
            return Err(e);
        }
        let Some(estimate) = self.estimate(now) else {
            // Only a record's trust is there without a date.
            if self.trust.is_some() && self.problem.is_none() && now < self.first_until {
                limits?;
            }
            if self.problem.is_some() {
                // The first readings were refused, so the offset is wrong.
                self.drop_trust();
            }
            return Ok(self.take_realm(span, None, now));
        };
        let differs = |from: Span| span.apart(from) > DIFFERS.into();
        if self.person.is_some_and(|p| differs(p.forward(now))) {
            self.realm_differs(span);
            return Err(NotAgreed::PersonDiffers);
        }
        let astray = self.jumped_reach.is_some() || self.disputed.is_some();
        if !astray && span.apart(estimate) == 0 {
            return Ok(self.realm_agrees(span, estimate, now));
        }
        if let Err(e) = limits {
            if self.disputed.is_some() {
                // It goes on, and this is what a person is held against.
                self.against = Some(span);
            } else if !astray && differs(estimate) {
                self.realm_differs(span);
            }
            return Err(e);
        }
        // The old offset is what was wrong, or nobody vouched for where the
        // clock is.
        self.drop_trust();
        Ok(self.take_realm(span, Some(estimate), now))
    }

    /// It differs, and isn't taken. A person who has insisted is left alone.
    fn realm_differs(&mut self, span: Span) {
        self.against = Some(span);
        if !self.insisted {
            self.disputed = Some(Problem::REALM_DIFFERS);
        }
    }

    /// The realm's time takes the place of the estimate, if there is one.
    fn take_realm(&mut self, span: Span, estimate: Option<Span>, now: u64) -> Agreed {
        // As it was said, and not as the floor cuts it.
        let sure = span.uncertainty() <= LARGEST_TAKEN;
        let span = self.above_floor(span);
        let moved = estimate
            .filter(|e| span.apart(*e) > 0)
            .map(|e| span.middle().saturating_sub(e.middle()));
        let number = self.vouched(Voucher::Realm, span, sure, now);
        Agreed { number, moved }
    }

    /// The realm's time shares a moment with the estimate. Nothing is taken
    /// anew, and nobody gets a number.
    fn realm_agrees(&mut self, span: Span, estimate: Span, now: u64) -> Agreed {
        let sure = span.uncertainty() <= LARGEST_TAKEN;
        let narrower = span.width() < estimate.width();
        let stays = if narrower {
            self.above_floor(span)
        } else {
            estimate
        };
        if narrower {
            self.estimate = Some(stays);
            self.said = stays.latest;
        }
        let trusted = sure && self.trust.is_none() && self.trust_beside(stays, now);
        // A record's trust was held against nothing yet, and is to be held
        // against the surest there is.
        let unread = narrower && self.trust.is_some() && self.last_good.is_none();
        if trusted || unread {
            self.anchor = Some(Anchor {
                time: stays.middle(),
                at: now,
            });
        }
        if trusted {
            self.problem = None;
        }
        self.hops = FROM_REALM;
        if self.voucher != Some(Voucher::Realm) {
            self.voucher = Some(Voucher::RealmAgreed);
        }
        Agreed {
            number: self.confirmed,
            moved: None,
        }
    }

    /// The table of [`Clock::agreed`]: whether the servers' time is taken,
    /// and if it differed, by how much the date moves. It sees to the
    /// dispute, and to the old trust in the hardware clock.
    fn weigh(&mut self, span: Span, now: u64) -> Result<Option<i128>, NotAgreed> {
        let limits = self.limits(span);
        let Some(estimate) = self.estimate(now) else {
            limits?;
            if self.candidate.is_some() {
                // The first readings were refused, so the offset is wrong.
                self.drop_trust();
            }
            return Ok(None);
        };
        let differs = |from: Span| span.apart(from) > DIFFERS.into();
        let from_person = self.person.is_some_and(|p| differs(p.forward(now)));
        if !from_person && !differs(estimate) {
            if let Err(e @ NotAgreed::BeforeFloor(_)) = limits {
                return Err(e);
            }
            if self.jumped_reach.is_some() {
                // The clock is where nobody vouched for it.
                self.drop_trust();
            } else if self.unproven.is_none() {
                self.kept = self.trust;
            }
            return Ok(None);
        }
        if limits.is_ok() && !from_person {
            // The old offset is what was wrong.
            self.drop_trust();
            return Ok(Some(span.middle().saturating_sub(estimate.middle())));
        }
        self.against = Some(span);
        if self.insisted {
            return Err(NotAgreed::PersonDiffers);
        }
        self.disputed = Some(Problem::NETWORK_DIFFERS);
        limits?;
        Err(NotAgreed::PersonDiffers)
    }

    /// Whoever asks the servers says how that goes, for [`Clock::clock`].
    pub fn trying(&mut self, what: NetworkState) -> Result<(), BadState> {
        match what {
            NetworkState::OFF
            | NetworkState::TRYING
            | NetworkState::NO_ADDRESS
            | NetworkState::NO_NAME_SERVER
            | NetworkState::NO_ANSWER
            | NetworkState::DISAGREE
            | NetworkState::REALM => {
                self.network = what;
                Ok(())
            }
            _ => Err(BadState),
        }
    }

    /// Takes in the record of an earlier run, whenever it is found.
    ///
    /// After a confirmation, it does what that would have done with the
    /// record there. **So the floor is held against the time as it was
    /// confirmed, and not against the estimate of now.** The record is older
    /// than this run, so an honest floor is no later than that time. The
    /// estimate may have grown by minutes since. A floor somewhere in it
    /// would cut off its lower part, and leave a date that is sure of itself
    /// and ahead of the trusted clock.
    pub fn take_in(&mut self, record: &Record, now: u64) -> Taken {
        let floor = i128::from(record.floor).saturating_mul(SECOND.into());
        self.floor = self.floor.max(floor);
        if self.confirmed == 0 {
            // It was proven before it was stored.
            (self.trust, self.hops) = (record.trust, record.hops);
            self.unproven = None;
            self.first_until = now.saturating_add(FIRST_READING);
            return Taken::Whole;
        }
        // With the floor in it already. Only a clock that went astray since
        // the confirmation has led it below the floor altogether.
        match self.estimate(now) {
            Some(span) if floor <= self.said && span.earliest <= span.latest => {
                self.estimate = Some(span);
                Taken::Floor
            }
            _ => {
                self.drop_trust();
                self.estimate = None;
                self.anchor = None;
                self.jumped_reach = None;
                self.problem = Some(Problem::BEFORE_FLOOR);
                // Nobody's word stands, so there is nothing to differ from.
                (self.person, self.against) = (None, None);
                (self.disputed, self.insisted) = (None, false);
                Taken::Overruled
            }
        }
    }

    /// Whether the date may raise the floor: if it may be relied on, and if
    /// it doesn't rest on an earlier run's word of the realm alone (module
    /// docs).
    pub fn may_raise_floor(&self, now: u64) -> bool {
        self.now(now).is_ok() && (self.hops == FIRST_HAND || self.voucher.is_some())
    }

    /// Raises the floor to the earliest that it can be, if the date may do
    /// that, and says whether it may.
    pub fn raise_floor(&mut self, now: u64) -> bool {
        let may = self.may_raise_floor(now);
        if let Some(span) = self.estimate(now).filter(|_| may) {
            self.floor = self.floor.max(whole_seconds(span.earliest));
        }
        may
    }

    /// What to store: the trust only once it is proven, and none in a
    /// dispute. Otherwise each start would give the disputed date again. It
    /// stays if the realm's time is what is too far ahead (module docs): then
    /// each start is to give the node's own date again.
    pub fn record(&self) -> Record {
        let proven = if self.unproven.is_none() {
            self.trust
        } else {
            self.kept
        };
        let far = self.disputed == Some(Problem::REALM_DIFFERS)
            && self.against.is_some_and(|a| self.far_ahead(a));
        Record {
            // It is a date's whole seconds.
            floor: date(self.floor).seconds(),
            trust: proven.filter(|_| self.disputed.is_none() || far),
            hops: self.hops,
        }
    }

    /// The number of the last confirmation or agreement, or of the last time
    /// that was the realm's, 0 before the first.
    pub fn confirmed(&self) -> u64 {
        self.confirmed
    }
}
