// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A time service on the fake kernel: C34a's clock behind the two
//! interfaces, with a true time that its tests compare with.

use aspis_call::authorize::Objects;
use aspis_call::limits::Served;
use aspis_call::server::{Host, Service as Serves};
use aspis_call::stream::BatchWriter;
use aspis_call::streams::{Pulled, Source};
use aspis_interfaces::aspis::time::control::v1::{
    self as control, errors as refusals, methods as c, types::NetworkState,
};
use aspis_interfaces::aspis::time::v1::{self as time, errors, methods as t};
use aspis_rt::slots::CSlot;
use aspis_session::Kernel;
use aspis_session::testing::{Node, Thread};
use aspis_time::Date;
use aspis_time::clock::{Clock, NotAgreed};
use aspis_time::keeper::Desk;
use idl_rt::cap::CapArg;
use idl_rt::channel::{Ctx, Fail, Request, Responder};

use super::clocks::{BUILD, DAY, MS, S, build, ready};
use super::host::{Hosted, Itself, OWN, renew, u};

static SERVED: [Served; 2] = [
    Served {
        meta: &time::META,
        highest_minor: 0,
    },
    Served {
        meta: &control::META,
        highest_minor: 0,
    },
];

/// The true time at a count, in nanoseconds since 1970: a day after the
/// build date at count 0.
pub fn truth(count: u64) -> i128 {
    i128::from(BUILD) * i128::from(S) + i128::from(DAY) + i128::from(count * MS)
}

pub struct Keeper {
    k: Thread,
    changed: CSlot,
    pub clock: Clock,
    desk: Desk,
    /// What was handed in: how far from the true time it was, and what came
    /// of it.
    pub handed: Vec<(i128, Result<u64, NotAgreed>)>,
    pub said: Vec<NetworkState>,
}

impl Keeper {
    /// The date now, less the true time, if there is one.
    pub fn off(&self) -> Option<i128> {
        let count = self.k.now();
        let answer = self.clock.now(count * MS).ok()?;
        Some(answer.time.as_nanos() - truth(count))
    }

    /// A person says that the date is this far off.
    pub fn confirm(&mut self, off: i128) {
        let count = self.k.now();
        let time = Date::from_nanos(truth(count) + off).unwrap();
        let now = count * MS;
        let done = self.desk.confirm(&mut self.clock, time, now, true, now);
        done.expect("it is taken");
        assert!(self.k.advance(self.changed));
    }
}

/// The service, whose first look at its stored record is over.
pub fn start(node: &Node) -> Hosted<Keeper> {
    Hosted::new(node, &SERVED, |p| {
        let changed = p.k.slot(OWN);
        p.k.eventcount(changed);
        let (clock, desk) = ready();
        Keeper {
            k: p.k.clone(),
            changed,
            clock,
            desk,
            handed: Vec::new(),
            said: Vec::new(),
        }
    })
}

/// The service starts again: it has no date and no sessions, and its
/// eventcount is another. With `loading` it still looks for its record.
pub fn restart(hosted: &Hosted<Keeper>, loading: bool) {
    hosted.end_sessions();
    let mut keeper = hosted.service.borrow_mut();
    renew(&hosted.process.k, keeper.changed);
    if loading {
        (keeper.clock, keeper.desk) = (Clock::new(build()), Desk::new(0));
    } else {
        (keeper.clock, keeper.desk) = ready();
    }
}

/// It has its record at last.
pub fn loaded(hosted: &Hosted<Keeper>) {
    let mut keeper = hosted.service.borrow_mut();
    (keeper.clock, keeper.desk) = ready();
    assert!(hosted.process.k.advance(keeper.changed));
}

impl Source for Keeper {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        Pulled::Batch
    }

    fn ended(&mut self, _: u64) {}
}

impl Serves<CSlot> for Keeper {
    fn objects(&self) -> &dyn Objects {
        &Itself
    }

    fn dispatch(
        &mut self,
        _: &mut dyn Host<CSlot>,
        served: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        if served == 1 {
            control::dispatch(self, req, resp);
        } else {
            time::dispatch(self, req, resp);
        }
    }
}

type Reads<'a, T> = Result<T, Fail<'a, errors::Error<'a>>>;
type Sets<'a, T> = Result<T, Fail<'a, refusals::Error<'a>>>;

impl time::Server for Keeper {
    type Cap = CSlot;

    fn now<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: t::now::Request<'a>,
    ) -> Reads<'a, t::now::Reply<'a>> {
        panic!("the program never asks for the date")
    }

    fn status<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: t::status::Request<'a>,
    ) -> Reads<'a, t::status::Reply<'a>> {
        let status = self.clock.status(self.k.now() * MS);
        Ok(t::status::Reply {
            state: status.state,
            time: status.guess.map(|g| g.time.into()),
            uncertainty: status.guess.map(|g| g.uncertainty),
            floor: status.floor.into(),
            unknown_: u(),
        })
    }

    fn wait_points<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: t::wait_points::Request<'a>,
    ) -> Reads<'a, t::wait_points::Reply<'a, CapArg<'a, CSlot>>> {
        Ok(t::wait_points::Reply {
            changed: CapArg::Share(&self.changed),
            unknown_: u(),
        })
    }
}

/// What the interface says of a refusal.
fn refusal(why: NotAgreed) -> refusals::Error<'static> {
    use refusals::{Error as E, detail as d};
    let unknown_ = u();
    match why {
        NotAgreed::Loading => E::Loading(d::Loading { unknown_ }),
        NotAgreed::BadMoment => E::BadMoment(d::BadMoment { unknown_ }),
        NotAgreed::TooWide => E::TooWide(d::TooWide { unknown_ }),
        NotAgreed::ClockMoved => E::ClockMoved(d::ClockMoved { unknown_ }),
        NotAgreed::PersonDiffers => E::PersonDiffers(d::PersonDiffers { unknown_ }),
        NotAgreed::BeforeFloor(floor) => E::BeforeFloor(d::BeforeFloor {
            floor: floor.into(),
            unknown_,
        }),
        NotAgreed::FarAhead(floor) => E::FarAheadOfFloor(d::FarAheadOfFloor {
            floor: floor.into(),
            unknown_,
        }),
    }
}

impl control::Server for Keeper {
    type Cap = CSlot;

    fn submit<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: c::submit::Request<'a>,
    ) -> Sets<'a, c::submit::Reply<'a>> {
        panic!("the program has no clock")
    }

    fn clock<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: c::clock::Request<'a>,
    ) -> Sets<'a, c::clock::Reply<'a>> {
        panic!("the program is no person")
    }

    fn confirm<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: c::confirm::Request<'a>,
    ) -> Sets<'a, c::confirm::Reply<'a>> {
        panic!("the program is no person")
    }

    fn agreed<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: c::agreed::Request<'a>,
    ) -> Sets<'a, c::agreed::Reply<'a>> {
        let now = self.k.now() * MS;
        // The interface has the node's count, and the clock nanoseconds.
        assert!(req.at <= self.k.now(), "a moment to come");
        let time = Date::try_from(req.time).expect("a date");
        let wrong = time.as_nanos() - truth(req.at);
        let (uncertainty, at) = (req.uncertainty, req.at * MS);
        let done = self
            .desk
            .agreed(&mut self.clock, time, uncertainty, at, now);
        let done = done.map(|a| a.number);
        self.handed.push((wrong, done));
        let number = done.map_err(|e| Fail::app(refusal(e)))?;
        assert!(self.k.advance(self.changed));
        Ok(c::agreed::Reply {
            number,
            unknown_: u(),
        })
    }

    fn realm_says<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: c::realm_says::Request<'a>,
    ) -> Sets<'a, c::realm_says::Reply<'a>> {
        panic!("the program asks public servers, and no realm")
    }

    fn trying<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: c::trying::Request<'a>,
    ) -> Sets<'a, c::trying::Reply<'a>> {
        self.said.push(req.what);
        let bad = |_| {
            Fail::app(refusals::Error::BadState(refusals::detail::BadState {
                unknown_: u(),
            }))
        };
        self.clock.trying(req.what).map_err(bad)?;
        Ok(c::trying::Reply { unknown_: u() })
    }
}
