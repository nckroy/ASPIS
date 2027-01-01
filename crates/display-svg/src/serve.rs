// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `aspis.screen/1` and `aspis.surface/1` over the call runtime, on the thread
//! that has the [`Desk`]. The program (step D3) has the kernel, the clock and
//! the other thread. It gives what of them is needed here as [`Around`].
//!
//! # What a session is on
//!
//! - **The screen:** the server itself ([`Object::Unnamed`]), which the window
//!   manager binds with its grant.
//! - **A surface,** by its number ([`Object::Local`]). `create_surface` makes
//!   its one session. No bind can name a surface, so nobody gets to one but by
//!   the window manager's hand.
//!
//! # After each message
//!
//! A server isn't told that a session ended, and a method can't end another
//! session. So the program calls [`Screen::after`] once each message is
//! answered, and before it takes the next. It also calls it after what
//! the other thread says.
//!
//! # Whose account
//!
//! All sessions of surfaces are the window manager's to pay for, whoever holds
//! them. So a client could spend what the window manager needs. [`limits`] has
//! room for every surface with all the badges and streams that its session may
//! have, and for the window manager beside them. No method of `aspis.surface`
//! takes a place among the answers that are kept.
//!
//! **Each driver of an input device has a grant too.** The runtime has one
//! maximum for every account, so a driver could take as much as the window
//! manager from what all share. So [`limits`] counts the drivers, and there is
//! room for each at that maximum beside everything else. That is 203 slots for
//! each, which cost nothing but their places in the program's table.

use aspis_call::{
    authorize::{Authorizer, Objects},
    grants::Groups,
    limits::{Bound, Limits, Served, Table},
    port::Port,
    server::{Core, Host, Issue, Service},
    session::{Limit, NotMade, Object},
    stream::BatchWriter,
    streams::{Pulled, Source},
};
use aspis_interfaces::aspis::{
    screen::v1::{self as screen, methods as managing},
    surface::v1::{self as surface, methods, types},
};
use idl_rt::{
    cap::CapArg,
    channel::{Ctx, Fail, Request, Responder},
    error::{LocalError, RpcError},
    rpc::v1::errors::detail as rpc,
    wire::Opened,
};

use crate::{
    batch,
    desk::{Bell, Desk, Listening, Owner, Whose},
    document::{Cursor, Font, Size},
    kind::Kind,
    limits::{CHANGES, MADE, MEASURES, OCTETS, Rate},
    refusal::{NotDone, Refusal},
};

/// The interfaces, by their places in [`SERVED`]. A program that serves more
/// puts them behind these.
pub const SCREEN: u8 = 0;
pub const SURFACE: u8 = 1;

pub static SERVED: [Served; 2] = [
    Served {
        meta: &screen::META,
        highest_minor: screen::MINOR,
    },
    Served {
        meta: &surface::META,
        highest_minor: surface::MINOR,
    },
];

/// The badges of a session: its holder's, and copies for whom it hands it to.
const BADGES: u8 = 4;
/// The one that has the events, and one that hasn't heard yet that it is over.
const STREAMS: u8 = 2;
/// Sessions on the window manager's account: each surface's, its own, and that
/// of its run before.
const SESSIONS: u8 = MADE as u8 + 2;
/// Capabilities that answers hold, until the window manager has them.
const HELD: u8 = 4;

/// Cells of answers that one account may have, and those that are kept for it.
const CELLS: u8 = 16;
const OWN_CELLS: u8 = 4;

/// The server's limits (module docs), for the window manager's grant, one for
/// each of so many input devices' drivers, and one account for the root server.
pub const fn limits(inputs: u8) -> Limits {
    let badges = Bound {
        floor: 2,
        max: SESSIONS * BADGES,
    };
    let held = Bound {
        floor: 1,
        max: HELD,
    };
    let streams = Bound {
        floor: 1,
        max: SESSIONS * STREAMS,
    };
    let whole = badges.max as u16 + held.max as u16 + streams.max as u16;
    let floors = floors(badges, held, streams);
    let runtime = 16;
    let grants = 1 + inputs;
    Limits {
        // Whoever has a grant may have its whole, and the root server's account
        // as many badges as its one session.
        slots: runtime + grants as u16 * (1 + whole) + floors + BADGES as u16,
        runtime_slots: runtime,
        grants,
        issued: 1,
        badges,
        held,
        streams,
        cells: Table {
            // The same for the cells, and what is kept for the root server and
            // the server itself.
            total: grants as u16 * CELLS as u16 + 2 * OWN_CELLS as u16,
            floor: OWN_CELLS,
            max: CELLS,
        },
        marks: Table {
            total: 0,
            floor: 0,
            max: 0,
        },
        badges_per_session: BADGES,
        cells_per_badge: 12,
        marks_per_badge: 0,
        streams_per_session: STREAMS,
        spilled_per_account: 0,
        spare_replies: 0,
        expiry_per_message: 4,
    }
}

const fn floors(badges: Bound, held: Bound, streams: Bound) -> u16 {
    badges.floor as u16 + held.floor as u16 + streams.floor as u16
}

/// How many badges and streams there can be at one time under such limits: the
/// lengths of the runtime's tables (`aspis_call::limits::Tables::for_limits`,
/// which a constant can't use).
pub const fn rows(l: &Limits) -> (usize, usize) {
    let accounts = 1 + l.grants as usize + l.issued as usize;
    let floors = floors(l.badges, l.held, l.streams) as usize;
    // The server's own account is within its own slots.
    let kept = l.runtime_slots as usize + l.grants as usize + (accounts - 1) * floors;
    let shared = l.slots as usize - kept;
    (
        least(
            accounts * l.badges.max as usize,
            accounts * l.badges.floor as usize + shared,
        ),
        least(
            accounts * l.streams.max as usize,
            accounts * l.streams.floor as usize + shared,
        ),
    )
}

const fn least(a: usize, b: usize) -> usize {
    if a < b { a } else { b }
}

/// What the program does for the interfaces. Its copies are `C`.
pub trait Around<C> {
    /// The time in nanoseconds, which never goes back.
    fn now(&self) -> u64;

    /// A copy of the bell's eventcount for a stream to keep. It can be read and
    /// copied.
    fn copy(&self, bell: Bell) -> Result<C, LocalError>;

    /// The runtime didn't take this copy.
    fn discard(&self, copy: C);

    /// Advances the bell's eventcount.
    fn ring(&self, bell: Bell);

    /// Takes back every copy of the bell that anybody has. A new surface gets
    /// it now, and whoever read the events of the last one at that place would
    /// hear when somebody types.
    fn renew(&self, bell: Bell);
}

/// The surfaces, as the call runtime serves them (module docs). The desk tells
/// one grant from another by the number of its account.
pub struct Screen<'d, A> {
    pub desk: &'d mut Desk<u16>,
    around: A,
}

impl<'d, A> Screen<'d, A> {
    pub fn new(desk: &'d mut Desk<u16>, around: A) -> Self {
        Screen { desk, around }
    }

    pub fn around(&self) -> &A {
        &self.around
    }

    /// Ends what nobody holds, and the sessions of the surfaces that ended, and
    /// rings for whoever has something to read (module docs).
    pub fn after<
        C: Clone + PartialEq + 'static,
        U: Authorizer,
        P: Port<Cap = C>,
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
    ) where
        A: Around<C>,
    {
        let of = |surface| Object::Local(surface);
        self.desk.settle(
            |badge| core.knows(badge),
            |s| core.registry().has_session_on(&of(s), SURFACE),
        );
        while let Some(s) = self.desk.next_ended() {
            core.end_sessions_on(&of(s), SURFACE, self, port);
        }
        self.ring();
    }

    /// Rings for whoever has something to read. After a key this is enough.
    pub fn ring<C>(&mut self)
    where
        A: Around<C>,
    {
        while let Some(bell) = self.desk.next_bell() {
            self.around.ring(bell);
        }
    }
}

impl<A> Source for Screen<'_, A> {
    fn pull(&mut self, cookie: u64, after: u64, out: &mut BatchWriter<'_>) -> Pulled {
        self.desk.pull(cookie, after, out)
    }

    fn ended(&mut self, cookie: u64) {
        self.desk.ended(cookie);
    }
}

impl<A> Objects for Screen<'_, A> {
    /// The screen alone. It has no ID of its own.
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        match object {
            None => Some(Object::Unnamed),
            Some(_) => None,
        }
    }
}

impl<C: Clone + 'static, A: Around<C>> Service<C> for Screen<'_, A> {
    fn objects(&self) -> &dyn Objects {
        self
    }

    fn dispatch(
        &mut self,
        host: &mut dyn Host<C>,
        served: u8,
        req: Request<'_, C>,
        resp: &mut dyn Responder<Cap = C>,
    ) {
        let mut on = On { screen: self, host };
        // A session is of one of these two, or the program's own.
        match served {
            SCREEN => screen::dispatch(&mut on, req, resp),
            _ => surface::dispatch(&mut on, req, resp),
        }
    }
}

/// One request.
struct On<'v, 'd, A, C> {
    screen: &'v mut Screen<'d, A>,
    host: &'v mut dyn Host<C>,
}

type ScreenAnswer<'a, R> = Result<R, Fail<'a, screen::errors::Error<'a>>>;
type SurfaceAnswer<'a, R> = Result<R, Fail<'a, surface::errors::Error<'a>>>;

fn not_done<'a>(n: NotDone) -> Fail<'a, screen::errors::Error<'a>> {
    Fail::app(n.into())
}

fn refused<'a>(r: Refusal) -> Fail<'a, surface::errors::Error<'a>> {
    match r {
        Refusal::Later { after } if after > 0 => Fail::app(r.into()).after(after),
        r => Fail::app(r.into()),
    }
}

fn internal() -> RpcError<'static> {
    RpcError::Internal(rpc::Internal {
        unknown_: Default::default(),
    })
}

fn rate(r: Rate) -> types::Rate {
    types::Rate {
        per_second: r.per_second,
        burst: r.burst,
    }
}

impl<C: Clone + 'static, A: Around<C>> On<'_, '_, A, C> {
    /// The surface of this session. 0 is no surface's.
    fn surface(&self) -> u64 {
        match self.host.session().object {
            Object::Local(n) => n,
            Object::Id(_) | Object::Unnamed => 0,
        }
    }

    /// Opens a stream for whom it was offered, and returns its number and where
    /// it starts.
    fn open<E>(
        &mut self,
        whose: Whose,
        l: Listening,
        after: Option<u64>,
    ) -> Result<(u32, u64), Fail<'static, E>> {
        if let Some(before) = l.close {
            self.host.close_stream(before);
        }
        let around = &self.screen.around;
        let bell = around.copy(l.bell).map_err(|e| Fail::rpc(e.error))?;
        let opened = self.host.open_stream(l.cookie, bell.clone());
        let id = opened.map_err(|e: Limit| {
            around.discard(bell);
            Fail::rpc(e.error())
        })?;
        Ok((id, self.screen.desk.listening(whose, l, id, after)))
    }
}

impl<C: Clone + 'static, A: Around<C>> screen::Server for On<'_, '_, A, C> {
    type Cap = C;

    fn open<'a>(
        &'a mut self,
        cx: &Ctx<'a, C>,
        _: managing::open::Request<'a>,
    ) -> ScreenAnswer<'a, managing::open::Reply<'a>> {
        let s = self.host.session();
        let by = Owner {
            badge: cx.badge,
            session: s.number,
            grant: s.payer.number(),
        };
        let desk = &mut *self.screen.desk;
        desk.open(by).map_err(not_done)?;
        let Size { width, height } = desk.screen();
        Ok(managing::open::Reply {
            width,
            height,
            console: desk.console(),
            unknown_: Default::default(),
        })
    }

    fn create_surface<'a>(
        &'a mut self,
        cx: &Ctx<'a, C>,
        req: managing::create_surface::Request<'a>,
    ) -> ScreenAnswer<'a, managing::create_surface::Reply<'a, CapArg<'a, C>>> {
        let desk = &mut *self.screen.desk;
        let kind = Kind::of(types::SurfaceKind(req.kind.0));
        let size = Size {
            width: req.width,
            height: req.height,
        };
        let made = desk.create(cx.badge, req.client, kind, size);
        let surface = made.map_err(not_done)?;
        if let Some(bell) = desk.bell(surface) {
            self.screen.around.renew(bell);
        }
        let session = self.host.issue(Issue {
            served: SURFACE,
            groups: Groups::All,
            object: Object::Local(surface),
            label: "surface",
        });
        let cap = session.map_err(|e| {
            desk.unmade(surface);
            match e {
                // The sessions of surfaces that ended may be what is in the
                // way.
                NotMade::Limit(_) => {
                    desk.hurry();
                    not_done(NotDone::Later)
                }
                NotMade::Port(e) => Fail::rpc(e.error),
                NotMade::NotLive | NotMade::NotServed | NotMade::TooMany => Fail::rpc(internal()),
            }
        })?;
        Ok(managing::create_surface::Reply {
            surface,
            session: CapArg::Move(cap),
            unknown_: Default::default(),
        })
    }

    fn close_surface<'a>(
        &'a mut self,
        cx: &Ctx<'a, C>,
        req: managing::close_surface::Request<'a>,
    ) -> ScreenAnswer<'a, managing::close_surface::Reply<'a>> {
        let done = self.screen.desk.close(cx.badge, req.surface);
        done.map_err(not_done)?;
        Ok(managing::close_surface::Reply {
            unknown_: Default::default(),
        })
    }

    fn resize_surface<'a>(
        &'a mut self,
        cx: &Ctx<'a, C>,
        req: managing::resize_surface::Request<'a>,
    ) -> ScreenAnswer<'a, managing::resize_surface::Reply<'a>> {
        let size = Size {
            width: req.width,
            height: req.height,
        };
        let done = self.screen.desk.resize(cx.badge, req.surface, size);
        done.map_err(not_done)?;
        Ok(managing::resize_surface::Reply {
            unknown_: Default::default(),
        })
    }

    fn focus<'a>(
        &'a mut self,
        cx: &Ctx<'a, C>,
        req: managing::focus::Request<'a>,
    ) -> ScreenAnswer<'a, managing::focus::Reply<'a>> {
        let done = self.screen.desk.focus(cx.badge, req.surface);
        done.map_err(not_done)?;
        Ok(managing::focus::Reply {
            unknown_: Default::default(),
        })
    }

    fn lock<'a>(
        &'a mut self,
        cx: &Ctx<'a, C>,
        _: managing::lock::Request<'a>,
    ) -> ScreenAnswer<'a, managing::lock::Reply<'a>> {
        self.screen.desk.lock(cx.badge).map_err(not_done)?;
        Ok(managing::lock::Reply {
            unknown_: Default::default(),
        })
    }

    fn reserve<'a>(
        &'a mut self,
        cx: &Ctx<'a, C>,
        req: managing::reserve::Request<'a>,
    ) -> ScreenAnswer<'a, managing::reserve::Reply<'a>> {
        let done = self.screen.desk.reserve(cx.badge, req.chords.iter());
        done.map_err(not_done)?;
        Ok(managing::reserve::Reply {
            unknown_: Default::default(),
        })
    }

    fn set_layout<'a>(
        &'a mut self,
        cx: &Ctx<'a, C>,
        req: managing::set_layout::Request<'a>,
    ) -> ScreenAnswer<'a, managing::set_layout::Reply<'a>> {
        let done = self.screen.desk.set_layout(cx.badge, req.layout);
        done.map_err(not_done)?;
        Ok(managing::set_layout::Reply {
            unknown_: Default::default(),
        })
    }

    fn events<'a>(
        &'a mut self,
        cx: &Ctx<'a, C>,
        req: managing::events::Request<'a>,
    ) -> ScreenAnswer<'a, Opened<managing::events::Reply<'a>>> {
        let l = self.screen.desk.listen_screen(cx.badge);
        let whose = Whose::Manager(cx.badge);
        let (id, start) = self.open(whose, l.map_err(not_done)?, req.after)?;
        Ok(Opened {
            id,
            start,
            reply: managing::events::Reply {
                unknown_: Default::default(),
            },
        })
    }
}

impl<C: Clone + 'static, A: Around<C>> surface::Server for On<'_, '_, A, C> {
    type Cap = C;

    fn describe<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        _: methods::describe::Request<'a>,
    ) -> SurfaceAnswer<'a, methods::describe::Reply<'a>> {
        let described = self.screen.desk.describe(self.surface());
        let d = described.map_err(refused)?;
        Ok(methods::describe::Reply {
            kind: d.kind.into(),
            width: d.size.width,
            height: d.size.height,
            last_change: d.last_change,
            last_measure: d.last_measure,
            bounds: types::Bounds {
                client_memory: d.client_memory as u32,
                budget: d.budget,
                changes: rate(CHANGES),
                octets: rate(OCTETS),
                measures: rate(MEASURES),
                unknown_: Default::default(),
            },
            unknown_: Default::default(),
        })
    }

    fn change<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        req: methods::change::Request<'a>,
    ) -> SurfaceAnswer<'a, methods::change::Reply<'a>> {
        let (surface, now) = (self.surface(), self.screen.around.now());
        let desk = &mut *self.screen.desk;
        desk.change(now, surface, req.number, &req.operations)
            .map_err(refused)?;
        Ok(methods::change::Reply {
            unknown_: Default::default(),
        })
    }

    fn measure<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        req: methods::measure::Request<'a>,
    ) -> SurfaceAnswer<'a, methods::measure::Reply<'a>> {
        let (surface, now) = (self.surface(), self.screen.around.now());
        let font = Font {
            family: batch::family(req.font.family),
            size: req.font.size,
            weight: req.font.weight,
        };
        let desk = &mut *self.screen.desk;
        let answer = desk.measure(now, surface, req.number, font, &req.text, req.at);
        let w = answer.map_err(refused)?;
        Ok(methods::measure::Reply {
            width: w.width,
            letter: w.letter,
            monospaced: w.monospaced,
            ascent: w.ascent,
            descent: w.descent,
            unknown_: Default::default(),
        })
    }

    fn events<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        req: methods::events::Request<'a>,
    ) -> SurfaceAnswer<'a, Opened<methods::events::Reply<'a>>> {
        let surface = self.surface();
        let l = self.screen.desk.listen(surface).map_err(refused)?;
        let (id, start) = self.open(Whose::Surface(surface), l, req.after)?;
        Ok(Opened {
            id,
            start,
            reply: methods::events::Reply {
                unknown_: Default::default(),
            },
        })
    }

    fn set_cursor<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        req: methods::set_cursor::Request<'a>,
    ) -> SurfaceAnswer<'a, methods::set_cursor::Reply<'a>> {
        let cursor = req.cursor.map(|c| Cursor {
            x: c.x,
            y: c.y,
            width: c.width,
            height: c.height,
        });
        let (surface, now) = (self.surface(), self.screen.around.now());
        let done = self.screen.desk.set_cursor(now, surface, cursor);
        done.map_err(refused)?;
        Ok(methods::set_cursor::Reply {
            unknown_: Default::default(),
        })
    }
}
