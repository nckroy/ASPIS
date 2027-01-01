// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `aspis.pad.programs/1`: how many programs dm wants for whoever is logged in,
//! and the places that the process manager starts them in (ADR 0113, proposed).
//!
//! # A place
//!
//! It is a grant that dm minted itself ([`PadServer::mint_places`]), for
//! `aspis.pad/1`, and stays for good. So a program in one is the same to dm as
//! one with a grant of the root server's: the account of its grant. Beside that:
//!
//! - **It gets a pad only while its place was given for this login.** A program
//!   of an older login may still run for a moment, and it has the bind
//!   capability. All that it gets with it is a session that every method
//!   refuses.
//! - **It has ended when the process manager says so,** and not when its sessions
//!   are over. The next one starts in the time that the process manager names.
//!
//! # A logout waits for nobody
//!
//! dm ends the sessions of all places at once ([`PadServer::settles`]), and says
//! nothing more of their programs, in no pad. A place is free again once the
//! process manager has said that its program runs no more. What that program had
//! still asked for is canceled then, so it takes nothing of the next one's.
//!
//! # The process manager's own end
//!
//! Its programs end with it. Once its session is over, or its next run calls
//! `begin`, dm takes all of them to have ended. The pads stay, with all that is
//! written in them, and wait for the next shells.

use aspis_call::{
    accounts::Payer,
    authorize::Authorizer,
    grants::{Allowed, Groups, NotAllowed, NotMinted},
    port::Port,
    server::Core,
};
use aspis_interfaces::aspis::pad::{
    programs::v1::{self as programs, consts, errors::Error, errors::detail, methods, types},
    v1 as pad,
};
use idl_rt::{
    cap::CapArg,
    channel::{Ctx, Fail},
    view::{Seq, Unknown},
};

use crate::{
    limits::PROGRAMS,
    pads::{By, Program},
    serve::{Around, On, PAD, PadServer},
};

/// The interface, by its place in [`SERVED`](crate::serve::SERVED).
pub const PLACES_AT: u8 = 1;

/// How many places there are.
pub const PLACES: usize = consts::MAX_PROGRAMS as usize;

/// The place of the process manager's eventcount, behind those of the programs
/// with a pad ([`Around::copy`]).
pub const MANAGER: usize = PROGRAMS;

/// What dm wants of the process manager.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wishes {
    /// The number of the login, if somebody is logged in.
    pub login: Option<u64>,
    /// How many pads are there for a shell.
    pub wanted: usize,
    /// The places whose program lost its pad.
    pub closed: [bool; PLACES],
}

/// How a place stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Now {
    Free,
    /// This run was given for the login that there is.
    Given(u64),
    /// This run was given for an older one, and nobody has said that it ended.
    Left(u64),
    /// It has ended, and its sessions have to.
    Ended {
        /// What a pad is told, or None for nothing at all.
        says: Option<Says>,
    },
}

/// What a pad is told of an end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Says {
    first: Option<&'static str>,
    /// In how many nanoseconds the next one starts at most.
    next: Option<u64>,
}

#[derive(Debug)]
struct Place<C> {
    program: Program,
    /// Its grant's.
    number: u32,
    grant: C,
    now: Now,
}

/// The places, and the process manager's session.
#[derive(Debug)]
pub(crate) struct Places<C> {
    all: [Option<Place<C>>; PLACES],
    by: Option<(By, Payer)>,
    /// The login whose programs may have a pad.
    login: u64,
    /// What the process manager was told last, or rung for.
    told: Option<Wishes>,
}

impl<C> Places<C> {
    pub(crate) fn new() -> Self {
        Places {
            all: [const { None }; PLACES],
            by: None,
            login: 0,
            told: None,
        }
    }

    fn of(&self, program: Program) -> Option<&Place<C>> {
        self.all.iter().flatten().find(|p| p.program == program)
    }

    /// Whether the process manager says when this program has ended.
    pub(crate) fn has(&self, program: Program) -> bool {
        self.of(program).is_some()
    }

    /// Whether a program may have a pad now.
    pub(crate) fn may_open(&self, program: Program) -> bool {
        let place = self.of(program);
        place.is_none_or(|p| matches!(p.now, Now::Given(_)))
    }

    /// The process manager that there is now, or none, has nothing to do with any
    /// program that there was. A program of an older login isn't spoken of. A free
    /// place is cleared too: its last program may have run on for a moment after the
    /// end of its process manager, and bound again.
    fn all_ended(&mut self) {
        for place in self.all.iter_mut().flatten() {
            let says = match place.now {
                Now::Ended { .. } => continue,
                Now::Given(_) => Some(Says {
                    first: None,
                    next: None,
                }),
                Now::Left(_) | Now::Free => None,
            };
            place.now = Now::Ended { says };
        }
    }
}

impl<C: Clone + PartialEq + 'static, Q, A: Around<C>> PadServer<'_, C, Q, A> {
    /// Mints the grants of the places, with these numbers, which the root server
    /// never uses. Once, before anybody is served. Without it there is no place,
    /// and every shell has a grant of the root server's.
    pub fn mint_places<
        P: Port<Cap = C>,
        U: Authorizer,
        const GRANTS: usize,
        const ACCOUNTS: usize,
        const N: usize,
        const S: usize,
        const CELLS: usize,
        const MARKS: usize,
    >(
        &mut self,
        core: &mut Core<C, U, GRANTS, ACCOUNTS, N, S, CELLS, MARKS>,
        port: &P,
        numbers: impl IntoIterator<Item = u32>,
    ) -> Result<(), NotMinted> {
        let groups = Groups::named(&pad::META, ["program", "shell"]);
        let allowed = Allowed {
            served: PAD,
            groups: groups.unwrap_or(Groups::Some(0)),
        };
        for (place, number) in self.places.all.iter_mut().zip(numbers) {
            let grant = core.mint_own(number, "a program", &[allowed], port)?;
            let registry = core.registry();
            let id = registry.grant_of(number);
            let id = id.ok_or(NotMinted::Allows(NotAllowed::NoSuchGrant))?;
            *place = Some(Place {
                program: registry.payer_of(id).number(),
                number,
                grant,
                now: Now::Free,
            });
        }
        Ok(())
    }

    /// What dm wants now.
    pub fn wishes(&self) -> Wishes {
        let login = self.errands.login();
        let mut wishes = Wishes {
            login: self.errands.is_logged_in().then_some(login),
            wanted: 0,
            closed: [false; PLACES],
        };
        if wishes.login.is_none() {
            return wishes;
        }
        let places = &self.places;
        let for_places = self.pads.for_shells(|program| places.has(program));
        wishes.wanted = for_places.min(PLACES);
        for (closed, place) in wishes.closed.iter_mut().zip(&places.all) {
            if let Some(place) = place
                && matches!(place.now, Now::Given(_))
            {
                let mut without = self.pads.without_window();
                *closed = without.any(|program| program == place.program);
            }
        }
        wishes
    }

    /// Ends what has to end: after a logout, after the process manager's own end,
    /// and after that of a program. To be called once each message is answered,
    /// and after whatever else may have been a logout. It waits for nobody.
    pub fn settles<
        P: Port<Cap = C>,
        U: Authorizer,
        const GRANTS: usize,
        const ACCOUNTS: usize,
        const N: usize,
        const S: usize,
        const CELLS: usize,
        const MARKS: usize,
    >(
        &mut self,
        core: &mut Core<C, U, GRANTS, ACCOUNTS, N, S, CELLS, MARKS>,
        port: &P,
    ) {
        let login = self.errands.login();
        let is_new = self.places.login != login;
        self.places.login = login;
        if let Some((_, payer)) = self.places.by
            && !core.registry().has_session(payer, PLACES_AT)
        {
            self.places.by = None;
            self.places.told = None;
            self.places.all_ended();
        }
        let now = self.around.now();
        for nth in 0..PLACES {
            let Some(Some(place)) = self.places.all.get_mut(nth) else {
                continue;
            };
            let (says, runs_no_more) = match place.now {
                Now::Given(run) if is_new => {
                    place.now = Now::Left(run);
                    (None, false)
                }
                Now::Ended { says } => {
                    place.now = Now::Free;
                    (says.filter(|_| !is_new), true)
                }
                _ => continue,
            };
            let (number, program) = (place.number, place.program);
            if runs_no_more {
                core.clear_grant(number, self, port);
            } else {
                core.end_grant(number, self, port);
            }
            self.errands.forget(program);
            match says {
                Some(Says { first, next }) => self.pads.program_ended(now, program, first, next),
                None => self.pads.forget_program(now, program),
            }
        }
    }

    /// Rings for the process manager if dm wants something else than it was told.
    pub(crate) fn ring_manager(&mut self) {
        if self.places.by.is_none() {
            return;
        }
        let wishes = self.wishes();
        if self.places.told != Some(wishes) {
            self.places.told = Some(wishes);
            self.around.ring(MANAGER);
        }
    }
}

type Answer<'a, R> = Result<R, Fail<'a, Error<'a>>>;

fn u() -> Unknown<'static> {
    Unknown::default()
}

fn not_current<'a>() -> Fail<'a, Error<'a>> {
    Fail::app(Error::NotCurrent(detail::NotCurrent { unknown_: u() }))
}

fn no_such_place<'a>() -> Fail<'a, Error<'a>> {
    Fail::app(Error::NoSuchPlace(detail::NoSuchPlace { unknown_: u() }))
}

impl<C: Clone + PartialEq + 'static, Q, A: Around<C>> On<'_, '_, C, Q, A> {
    fn is_manager<'a>(&self) -> Answer<'a, ()> {
        let by = self.by();
        let current = self.server.places.by;
        match current.is_some_and(|(is, _)| is == by) {
            true => Ok(()),
            false => Err(not_current()),
        }
    }
}

impl<C: Clone + PartialEq + 'static, Q, A: Around<C>> programs::Server for On<'_, '_, C, Q, A> {
    type Cap = C;

    fn begin<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        _: methods::begin::Request<'a>,
    ) -> Answer<'a, methods::begin::Reply<'a>> {
        let (by, payer) = (self.by(), self.host.session().payer);
        let places = &mut self.server.places;
        match places.by {
            Some((is, _)) if is == by => {}
            Some((is, _)) if is.session > by.session => return Err(not_current()),
            _ => {
                places.by = Some((by, payer));
                places.told = None;
                places.all_ended();
            }
        }
        Ok(methods::begin::Reply { unknown_: u() })
    }

    fn wait_points<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        _: methods::wait_points::Request<'a>,
    ) -> Answer<'a, methods::wait_points::Reply<'a, CapArg<'a, C>>> {
        self.is_manager()?;
        let copy = self.server.around.copy(MANAGER);
        Ok(methods::wait_points::Reply {
            changed: CapArg::Move(copy.map_err(|e| Fail::rpc(e.error))?),
            unknown_: u(),
        })
    }

    fn wishes<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        _: methods::wishes::Request<'a>,
    ) -> Answer<'a, methods::wishes::Reply<'a>> {
        self.is_manager()?;
        let wishes = self.server.wishes();
        self.server.places.told = Some(wishes);
        let closed = wishes.closed.iter().enumerate();
        let closed = closed.filter_map(|(nth, closed)| closed.then_some(nth as u8));
        Ok(methods::wishes::Reply {
            login: wishes.login,
            wanted: wishes.wanted as u8,
            closed: Seq::Owned(closed.collect()),
            unknown_: u(),
        })
    }

    fn place<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        req: methods::place::Request<'a>,
    ) -> Answer<'a, methods::place::Reply<'a, CapArg<'a, C>>> {
        self.is_manager()?;
        let login = self.server.errands.login();
        if !self.server.errands.is_logged_in() || req.login != login {
            return Err(Fail::app(Error::OtherLogin(detail::OtherLogin {
                unknown_: u(),
            })));
        }
        let place = self.server.places.all.get_mut(usize::from(req.place));
        let Some(Some(place)) = place else {
            return Err(no_such_place());
        };
        if place.now != Now::Free && place.now != Now::Given(req.run) {
            return Err(Fail::app(Error::Occupied(detail::Occupied {
                unknown_: u(),
            })));
        }
        let copy = self.server.around.second(&place.grant);
        let copy = copy.map_err(|e| Fail::rpc(e.error))?;
        place.now = Now::Given(req.run);
        Ok(methods::place::Reply {
            pad: CapArg::Move(copy),
            unknown_: u(),
        })
    }

    fn ended<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        req: methods::ended::Request<'a>,
    ) -> Answer<'a, methods::ended::Reply<'a>> {
        self.is_manager()?;
        let place = self.server.places.all.get_mut(usize::from(req.place));
        let Some(Some(place)) = place else {
            return Err(no_such_place());
        };
        let says = match place.now {
            Now::Given(run) if run == req.run => Some(Says {
                first: match req.how {
                    types::How::HUNG => Some("The shell said nothing for too long."),
                    types::How::NOT_STARTED => Some("The shell couldn't start."),
                    _ => None,
                },
                next: req.next_nanoseconds,
            }),
            Now::Left(run) if run == req.run => None,
            // The same again, or of a run that dm knows nothing of.
            _ => return Ok(methods::ended::Reply { unknown_: u() }),
        };
        place.now = Now::Ended { says };
        Ok(methods::ended::Reply { unknown_: u() })
    }
}
