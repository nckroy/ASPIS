// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`TimeService`], what the time service's main thread serves: all of
//! `aspis.time/1` and `aspis.time.control/1` over one [`Clock`] and one
//! [`Desk`]. [`Whole`] is the same with `aspis.lifecycle/1`, for the root
//! server alone.
//!
//! The program receives, and after each message, and whenever
//! [`TimeService::due`] has come, it calls [`TimeService::look`]. Between
//! two waits it also tells the root server what changed
//! ([`reports`](crate::reports)), and lets the [`Keeper`] have its turn.
//!
//! **What kind of clock a caller is follows from its grant's role** (ADR
//! 0088, rule 3), which the runtime puts in the session. What a caller says
//! of itself is never asked for.
//!
//! **A message's counts are the node's**, and the clock's moments are
//! nanoseconds of them. A count always becomes the same moment, so a
//! reading's `after` is never later than now. [`Shown::at`] goes back to the
//! count that it came from.
//!
//! **A date that is none**, with 10^9 nanoseconds or outside 1970 to 9999,
//! breaks the date's type, which can't say so itself. A reading with one is
//! a `bad_reading`. The other methods refuse it as `malformed`.
//!
//! [`Keeper`]: crate::keeper::Keeper
//! [`Shown::at`]: crate::clock::Shown::at

use aspis_call::{
    authorize::{Bootstrap, Objects},
    limits::{Bound, Limits, Served, Table, Timing},
    server::{Host, Service},
    session::Object,
    stream::BatchWriter,
    streams::{self, Pulled},
};
use aspis_interfaces::aspis::{
    lifecycle::v1 as lifecycle,
    time::{
        control::v1 as control,
        v1::{self as time, types::State},
    },
};
use aspis_rt::slots::CSlot;
use aspis_session::{Server, lifecycle as answers, server::RUNTIME_SLOTS};
use idl_rt::{
    cap::CapArg,
    channel::{Ctx, Fail, Request, Responder},
    error::RpcError,
    rpc::v1::errors::detail::Malformed,
    view::Unknown,
};

use crate::{
    Date,
    clock::{BadReading, Clock, NotAgreed, Reading, Refused, Shown, Source, Status, Taken},
    keeper::{Desk, Job, Report},
    kept::Unwritten,
    record::MILLISECOND,
};

/// The endpoint that it serves on, as the boot manifest names it.
pub const ENDPOINT: &str = "time";

/// The interfaces that it serves, by their places in [`SERVED`].
const CONTROL: u8 = 1;
const LIFECYCLE: u8 = 2;

/// What it serves. Only the root server has a session of the last (ADR 0082,
/// rule 7).
pub static SERVED: [Served; 3] = [
    Served {
        meta: &time::META,
        highest_minor: time::MINOR,
    },
    Served {
        meta: &control::META,
        highest_minor: control::MINOR,
    },
    Served {
        meta: &lifecycle::META,
        highest_minor: lifecycle::MINOR,
    },
];

/// Clients, each with a grant of its own: as many as a manifest lets one
/// manager have.
pub const GRANTS: usize = 16;
/// One for each, the root server's, and the server's own.
const ACCOUNTS: usize = GRANTS + 2;
/// Sessions kept for each client, and the most that it has at once. A client
/// that lost its answer may bind again before its old session is gone.
const KEPT: usize = 2;
const SESSIONS: u8 = 4;
/// What is left for a third and a fourth: [`LIMITS`]' slots without the
/// runtime's, a badge for each grant, and the sessions of each grant and of the
/// root server.
const SPARE: usize = SLOTS as usize - RUNTIME_SLOTS as usize - GRANTS - KEPT * (GRANTS + 1);
/// The rows of the table of sessions.
const BADGES: usize = ACCOUNTS * KEPT + SPARE;
/// Answers to repeat. A driver's or a person's is forgotten with their next
/// call, so few are kept at once. `now`, `status`, `wait_points` and `clock`
/// have none: such a call can run twice.
const CELLS: usize = 36;
const MARKS: usize = ACCOUNTS;

/// The slots that [`LIMITS`] ask for.
const SLOTS: u16 = 64;

/// The server's limits. No answer that is kept holds a capability, although
/// `wait_points` gives one.
pub const LIMITS: Limits = Limits {
    slots: SLOTS,
    runtime_slots: RUNTIME_SLOTS,
    grants: GRANTS as u8,
    issued: 1,
    badges: Bound {
        floor: KEPT as u8,
        max: SESSIONS,
    },
    held: Bound { floor: 0, max: 0 },
    streams: Bound { floor: 0, max: 0 },
    cells: Table {
        total: CELLS as u16,
        floor: 1,
        max: 10,
    },
    marks: Table {
        total: MARKS as u16,
        floor: 1,
        max: 1,
    },
    badges_per_session: SESSIONS,
    cells_per_badge: 10,
    marks_per_badge: 1,
    streams_per_session: 0,
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 4,
};

/// The server with the tables that [`LIMITS`] needs.
pub type Tables<'s, K> = Server<'s, K, Bootstrap, GRANTS, ACCOUNTS, BADGES, 0, CELLS, MARKS>;

/// The date that a build has from its `SOURCE_DATE_EPOCH`: whole seconds
/// since 1970, in decimal. None for anything else, and for 0, which a build
/// says that doesn't know its date.
pub const fn build_date(epoch: &str) -> Option<Date> {
    let mut rest = epoch.as_bytes();
    let mut seconds = 0i64;
    while let [digit, more @ ..] = rest {
        if !digit.is_ascii_digit() {
            return None;
        }
        // Nothing overflows: a number past the year 9999 has at most one
        // digit more than one before it.
        seconds = seconds
            .saturating_mul(10)
            .saturating_add(digit.saturating_sub(b'0') as i64);
        if seconds > Date::MAX.seconds() {
            return None;
        }
        rest = more;
    }
    match Date::new(seconds, 0) {
        Ok(date) if seconds > 0 => Some(date),
        _ => None,
    }
}

/// The longest that a `stop` waits for the disk, in nanoseconds. Its entry has
/// a second more, for the turn under way.
pub const LAST: u64 = 4 * crate::SECOND;
/// What it leaves of its call's deadline for the answer.
const ANSWER: u64 = crate::SECOND / 4;

/// What the service has outside of itself.
pub trait Outside {
    /// The node's count now.
    fn count(&self) -> u64;
    /// Advances the eventcount that `wait_points` gives.
    fn changed(&mut self);
}

/// What `changed` tells of: another value of any of these advances it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Seen {
    state: State,
    trusted: bool,
    store: control::types::StoreState,
    confirmed: u64,
    durable: u64,
    trust_stored: bool,
}

impl Seen {
    fn of(clock: &Clock, now: u64) -> Seen {
        let c = clock.clock(now);
        Seen {
            state: clock.state(now),
            trusted: c.trusted,
            store: c.store,
            confirmed: c.confirmed,
            durable: c.durable,
            trust_stored: c.trust_stored,
        }
    }
}

/// The time service's state (module docs).
#[derive(Debug)]
pub struct TimeService<O> {
    clock: Clock,
    desk: Desk,
    pub out: O,
    timing: Timing,
    /// The eventcount, for clients to read.
    changed: CSlot,
    /// The role of the grant whose request is being served.
    role: Option<u32>,
    seen: Seen,
    #[cfg(feature = "hook")]
    pub(crate) hook: crate::hook::Hook,
}

impl<O: Outside> TimeService<O> {
    /// The service of a new run, whose image was built on this date.
    /// `changed` is the eventcount that [`Outside::changed`] advances, with
    /// the right to read alone.
    pub fn new(build: Date, timing: Timing, changed: CSlot, out: O) -> TimeService<O> {
        let now = timing.nanoseconds(out.count());
        let clock = Clock::new(build);
        TimeService {
            seen: Seen::of(&clock, now),
            desk: Desk::new(now),
            clock,
            out,
            timing,
            changed,
            role: None,
            #[cfg(feature = "hook")]
            hook: crate::hook::Hook::default(),
        }
    }

    /// The moment, as the clock has it.
    pub fn moment(&self) -> u64 {
        self.timing.nanoseconds(self.out.count())
    }

    /// The count that this moment came from. It comes back as it was, up to a
    /// counter of 1 GHz, which is the fastest there is.
    fn count_at(&self, moment: u64) -> u64 {
        let counts = u128::from(moment).saturating_mul(self.timing.hz.into());
        u64::try_from(counts.div_euclid(crate::SECOND.into())).unwrap_or(u64::MAX)
    }

    /// Does what is due, and tells the waiters if anything changed. It comes
    /// after each message, and when [`TimeService::due`] has come.
    pub fn look(&mut self) {
        let now = self.moment();
        #[cfg(feature = "hook")]
        self.hook.vouch(&mut self.clock, now);
        self.desk.look(&mut self.clock, now);
        let seen = Seen::of(&self.clock, now);
        if seen != self.seen {
            self.seen = seen;
            self.out.changed();
        }
    }

    /// The count at which [`TimeService::look`] has something to do. None if
    /// that takes a message first.
    pub fn due(&self) -> Option<u64> {
        let now = self.moment();
        let changes = self.clock.next_change(now);
        let due = [self.desk.due(&self.clock, now), changes]
            .into_iter()
            .flatten()
            .min();
        due.map(|at| self.count_of(at))
    }

    /// The first count that is no earlier than this moment.
    pub fn count_of(&self, moment: u64) -> u64 {
        self.timing.counts(moment)
    }

    /// The record to write, for a keeper that has none ([`Desk::job`]).
    pub fn job(&mut self) -> Option<Job> {
        self.desk.job()
    }

    /// Takes the keeper's report ([`Desk::report`]). [`TimeService::look`]
    /// comes after it.
    pub fn report(&mut self, report: &Report) -> Option<Taken> {
        let now = self.moment();
        self.desk.report(&mut self.clock, report, now)
    }

    /// Whether the keeper has something to report ([`Desk::expects`]).
    pub fn expects(&self) -> bool {
        self.desk.expects()
    }

    /// Has the record written a last time, if there is a date ([`Desk::last`]).
    pub fn last(&mut self) {
        let now = self.moment();
        self.desk.last(&mut self.clock, now);
    }

    /// Whether anything is still to be written ([`Desk::unwritten`]).
    pub fn unwritten(&self) -> bool {
        self.desk.unwritten()
    }

    /// What there is to tell people.
    pub fn shown(&self) -> (Status, Shown) {
        let now = self.moment();
        (self.clock.status(now), self.clock.clock(now))
    }

    /// A date as the service answers with it. The hook of test builds makes
    /// it wrong.
    fn told(&self, date: Date, now: u64) -> Date {
        #[cfg(feature = "hook")]
        let date = self.hook.skewed(date, now);
        #[cfg(not(feature = "hook"))]
        let _ = now;
        date
    }
}

/// The service is one object, which has no ID.
struct Itself;

impl Objects for Itself {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        object.is_none().then_some(Object::Unnamed)
    }
}

/// Who keeps the record, as the end of a run needs it.
pub trait Keeps<O> {
    /// Has everything written that is to be ([`Kept::last`]), by this count.
    ///
    /// [`Kept::last`]: crate::kept::Kept::last
    fn last(&mut self, service: &mut TimeService<O>, until: u64) -> Result<(), Unwritten>;
}

/// The service and whoever keeps its record, which is all that the main thread
/// serves.
#[derive(Debug)]
pub struct Whole<'a, O, K> {
    pub service: &'a mut TimeService<O>,
    pub keeps: &'a mut K,
}

/// It has no streams.
impl<O, K> streams::Source for Whole<'_, O, K> {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        Pulled::Batch
    }

    fn ended(&mut self, _: u64) {}
}

impl<O: Outside, K: Keeps<O>> Service<CSlot> for Whole<'_, O, K> {
    fn objects(&self) -> &dyn Objects {
        &Itself
    }

    fn dispatch(
        &mut self,
        host: &mut dyn Host<CSlot>,
        served: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        self.service.role = host.session().role;
        match served {
            CONTROL => control::dispatch(self.service, req, resp),
            LIFECYCLE => lifecycle::dispatch(self, req, resp),
            _ => time::dispatch(self.service, req, resp),
        }
    }
}

impl<O: Outside, K: Keeps<O>> lifecycle::Server for Whole<'_, O, K> {
    type Cap = CSlot;

    /// Has the record written, so that the next run's floor is the date of
    /// this one's end and not of an hour before. It waits for the disk, and
    /// clients wait meanwhile.
    fn stop<'a>(
        &'a mut self,
        ctx: &Ctx<'a, CSlot>,
        _: lifecycle::methods::stop::Request<'a>,
    ) -> Result<lifecycle::methods::stop::Reply<'a>, Fail<'a, lifecycle::errors::Error<'a>>> {
        use lifecycle::errors::{Error, detail};
        let service = &mut *self.service;
        let last = service.count_of(service.moment().saturating_add(LAST));
        let answer = service.count_of(ANSWER);
        let until = ctx
            .deadline
            .map_or(last, |by| last.min(by.saturating_sub(answer)));
        match self.keeps.last(service, until) {
            Ok(()) => answers::stop(),
            Err(why) => Err(Fail::app(Error::Unfinished(detail::Unfinished {
                detail: match why {
                    Unwritten::Failing => 1,
                    Unwritten::Late => 2,
                },
                unknown_: unknown(),
            }))),
        }
    }

    /// The main thread answers, and for itself alone. The keeper's may wait a
    /// minute for the disk and hang no more than that.
    fn alive<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: lifecycle::methods::alive::Request<'a>,
    ) -> Result<lifecycle::methods::alive::Reply<'a>, Fail<'a, lifecycle::errors::Error<'a>>> {
        answers::alive()
    }
}

fn unknown() -> Unknown<'static> {
    Unknown::default()
}

/// What a date that is none gets.
fn malformed<E>() -> Fail<'static, E> {
    Fail::rpc(RpcError::Malformed(Malformed {
        unknown_: unknown(),
    }))
}

type TimeFail<'a> = Fail<'a, time::errors::Error<'a>>;
type ControlFail<'a> = Fail<'a, control::errors::Error<'a>>;

impl<O: Outside> time::Server for TimeService<O> {
    type Cap = CSlot;

    fn now<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: time::methods::now::Request<'a>,
    ) -> Result<time::methods::now::Reply<'a>, TimeFail<'a>> {
        let now = self.moment();
        match self.clock.now(now) {
            Ok(a) => Ok(time::methods::now::Reply {
                time: self.told(a.time, now).into(),
                uncertainty: a.uncertainty,
                hops: self.clock.hops(),
                unknown_: unknown(),
            }),
            Err(state) => Err(Fail::app(time::errors::Error::NoTime(
                time::errors::detail::NoTime {
                    state,
                    unknown_: unknown(),
                },
            ))),
        }
    }

    fn status<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: time::methods::status::Request<'a>,
    ) -> Result<time::methods::status::Reply<'a>, TimeFail<'a>> {
        let now = self.moment();
        let s = self.clock.status(now);
        Ok(time::methods::status::Reply {
            state: s.state,
            time: s.guess.map(|g| self.told(g.time, now).into()),
            uncertainty: s.guess.map(|g| g.uncertainty),
            floor: s.floor.into(),
            unknown_: unknown(),
        })
    }

    fn wait_points<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: time::methods::wait_points::Request<'a>,
    ) -> Result<time::methods::wait_points::Reply<'a, CapArg<'a, CSlot>>, TimeFail<'a>> {
        Ok(time::methods::wait_points::Reply {
            changed: CapArg::Share(&self.changed),
            unknown_: unknown(),
        })
    }
}

use control::{
    errors::{Error, detail},
    methods as m,
};

fn bad_reading(e: BadReading) -> ControlFail<'static> {
    let unknown_ = unknown();
    Fail::app(match e {
        BadReading::NotAClock => Error::NotAClock(detail::NotAClock { unknown_ }),
        BadReading::Bad => Error::BadReading(detail::BadReading { unknown_ }),
    })
}

fn refused(e: Refused) -> ControlFail<'static> {
    let unknown_ = unknown();
    Fail::app(match e {
        Refused::Loading => Error::Loading(detail::Loading { unknown_ }),
        Refused::BadMoment => Error::BadMoment(detail::BadMoment { unknown_ }),
        Refused::ClockMoved => Error::ClockMoved(detail::ClockMoved { unknown_ }),
        Refused::BeforeBuild(build) => Error::BeforeBuild(detail::BeforeBuild {
            build: build.into(),
            unknown_,
        }),
        Refused::BeforeFloor(floor) => Error::BeforeFloor(detail::BeforeFloor {
            floor: floor.into(),
            unknown_,
        }),
    })
}

fn not_agreed(e: NotAgreed) -> ControlFail<'static> {
    let unknown_ = unknown();
    Fail::app(match e {
        NotAgreed::Loading => Error::Loading(detail::Loading { unknown_ }),
        NotAgreed::BadMoment => Error::BadMoment(detail::BadMoment { unknown_ }),
        NotAgreed::TooWide => Error::TooWide(detail::TooWide { unknown_ }),
        NotAgreed::ClockMoved => Error::ClockMoved(detail::ClockMoved { unknown_ }),
        NotAgreed::BeforeFloor(floor) => Error::BeforeFloor(detail::BeforeFloor {
            floor: floor.into(),
            unknown_,
        }),
        NotAgreed::FarAhead(floor) => Error::FarAheadOfFloor(detail::FarAheadOfFloor {
            floor: floor.into(),
            unknown_,
        }),
        NotAgreed::PersonDiffers => Error::PersonDiffers(detail::PersonDiffers { unknown_ }),
    })
}

impl<O: Outside> control::Server for TimeService<O> {
    type Cap = CSlot;

    fn submit<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::submit::Request<'a>,
    ) -> Result<m::submit::Reply<'a>, ControlFail<'a>> {
        // No role is 0, so a grant without one is no kind of clock.
        let source = Source(self.role.unwrap_or(0));
        let earliest = Date::try_from(req.earliest);
        // A caller that is no clock hears that first, whatever it sent.
        let earliest = match earliest {
            Err(_) if source == Source::HARDWARE_CLOCK => {
                return Err(bad_reading(BadReading::Bad));
            }
            date => date.unwrap_or(Date::MIN),
        };
        let reading = Reading {
            earliest,
            width: req.width,
            before: self.timing.nanoseconds(req.before),
            after: self.timing.nanoseconds(req.after),
        };
        let now = self.moment();
        match self.clock.reading(source, &reading, now) {
            Ok(()) => Ok(m::submit::Reply {
                unknown_: unknown(),
            }),
            Err(e) => Err(bad_reading(e)),
        }
    }

    fn clock<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::clock::Request<'a>,
    ) -> Result<m::clock::Reply<'a>, ControlFail<'a>> {
        let c = self.clock.clock(self.moment());
        Ok(m::clock::Reply {
            time: c.time.map(Into::into),
            at: self.count_at(c.at),
            trusted: c.trusted,
            problem: c.problem,
            store: c.store,
            confirmed: c.confirmed,
            durable: c.durable,
            trust_stored: c.trust_stored,
            by_person: c.by_person,
            network: c.network,
            hops: c.hops,
            unknown_: unknown(),
        })
    }

    fn confirm<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::confirm::Request<'a>,
    ) -> Result<m::confirm::Reply<'a>, ControlFail<'a>> {
        let time = Date::try_from(req.time).map_err(|_| malformed())?;
        let at = self.timing.nanoseconds(req.at);
        let now = self.moment();
        let done = self
            .desk
            .confirm(&mut self.clock, time, at, req.go_back, now);
        match done {
            Ok(number) => Ok(m::confirm::Reply {
                number,
                unknown_: unknown(),
            }),
            Err(e) => Err(refused(e)),
        }
    }

    fn agreed<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::agreed::Request<'a>,
    ) -> Result<m::agreed::Reply<'a>, ControlFail<'a>> {
        let time = Date::try_from(req.time).map_err(|_| malformed())?;
        let at = self.timing.nanoseconds(req.at);
        let now = self.moment();
        let done = self
            .desk
            .agreed(&mut self.clock, time, req.uncertainty, at, now);
        match done {
            Ok(a) => Ok(m::agreed::Reply {
                number: a.number,
                unknown_: unknown(),
            }),
            Err(e) => Err(not_agreed(e)),
        }
    }

    fn realm_says<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::realm_says::Request<'a>,
    ) -> Result<m::realm_says::Reply<'a>, ControlFail<'a>> {
        let time = Date::try_from(req.time).map_err(|_| malformed())?;
        let at = self.timing.nanoseconds(req.at);
        let now = self.moment();
        let done = self
            .desk
            .realm_says(&mut self.clock, time, req.uncertainty, at, now);
        match done {
            Ok(a) => Ok(m::realm_says::Reply {
                number: a.number,
                // Two dates are never so far apart that it doesn't fit.
                moved_ms: a
                    .moved
                    .and_then(|ns| ns.checked_div(MILLISECOND.into())?.try_into().ok()),
                unknown_: unknown(),
            }),
            Err(e) => Err(not_agreed(e)),
        }
    }

    fn trying<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::trying::Request<'a>,
    ) -> Result<m::trying::Reply<'a>, ControlFail<'a>> {
        match self.clock.trying(req.what) {
            Ok(()) => Ok(m::trying::Reply {
                unknown_: unknown(),
            }),
            Err(_) => Err(Fail::app(Error::BadState(detail::BadState {
                unknown_: unknown(),
            }))),
        }
    }
}
