// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `aspis.pad/1` over the call runtime, on dm's first thread. The program has
//! the kernel and the clock, and gives what of them is needed here as
//! [`Around`]. The second thread takes its jobs from [`Errands`].
//!
//! # Which program calls
//!
//! A program is the account of its grant, whatever sessions it has. The groups
//! of a grant say whether it is a shell: a session that lacks the group `shell`
//! can't call that group's methods at all, which the runtime sees to.
//!
//! # After each message
//!
//! A server isn't told that a session ended. So the program calls
//! [`PadServer::after`] once each message is answered, and after whatever else
//! it did with pads or errands. A program whose sessions are all gone has ended.
//! One that was killed is known to have ended once the root server ends its
//! sessions, or the process manager says so, or its next run calls `open`.

use alloc::vec::Vec;

use aspis_call::{
    accounts::Payer,
    authorize::{Authorizer, Objects},
    limits::{Bound, Limits, Served, Table},
    server::{Core, Host, Service},
    session::{MethodSet, Object},
    stream::BatchWriter,
    streams::{Pulled, Source},
};
use aspis_interfaces::aspis::pad::{
    programs::v1 as programs,
    v1::{self as pad, errors::Error, errors::detail, methods, types},
};
use aspis_pad::transcript::{Kind, NotReplaced, Span};
use idl_rt::{
    cap::CapArg,
    channel::{Ctx, Fail, Request, Responder},
    error::{LocalError, RpcError},
    rpc::v1::errors::detail as rpc,
    view::{Seq, Unknown},
};

use crate::{
    errands::{Cause, Errands, Groups, Job, NotYet, Wanted},
    limits::{DRAWS, KEYS_AT_ONCE, PROGRAMS, WRITES},
    pads::{By, Mode, Pads, Refusal},
    programs::{MANAGER, PLACES_AT, Places},
    typed::{Action, Typed},
};

/// The interface, by its place in [`SERVED`]. A program that serves more puts
/// them behind it.
pub const PAD: u8 = 0;

pub static SERVED: [Served; 2] = [
    Served {
        meta: &pad::META,
        highest_minor: pad::MINOR,
    },
    Served {
        meta: &programs::META,
        highest_minor: programs::MINOR,
    },
];
const _: () = assert!(PAD == 0 && PLACES_AT == 1);

/// Badges of a session: the program's threads have one each.
const BADGES: u8 = 4;

/// Those who have a grant: the programs, and the process manager.
const CLIENTS: u16 = PROGRAMS as u16 + 1;

/// The server's limits, for a grant for each program and the process manager's. The answers that are kept
/// are those of `write`, `replace`, `session`, `changing` and `complete`, of
/// which only `session`'s holds a capability.
pub const LIMITS: Limits = {
    let accounts = CLIENTS + 1;
    // A run's session, and the one of the run before it.
    let badges = Bound {
        floor: 2,
        max: 2 * BADGES,
    };
    let held = Bound { floor: 1, max: 2 };
    let none = Bound { floor: 0, max: 0 };
    let runtime = 16;
    let floors = (badges.floor + held.floor) as u16;
    Limits {
        // Half of the programs may have all their badges at once.
        slots: runtime
            + CLIENTS * (1 + floors)
            + PROGRAMS as u16 / 2 * (badges.max - badges.floor) as u16,
        runtime_slots: runtime,
        grants: CLIENTS as u8,
        issued: 0,
        badges,
        held,
        streams: none,
        cells: Table {
            total: accounts * 4 + 64,
            floor: 4,
            max: 16,
        },
        marks: Table {
            total: 0,
            floor: 0,
            max: 0,
        },
        badges_per_session: BADGES,
        cells_per_badge: 12,
        marks_per_badge: 0,
        streams_per_session: 1,
        spilled_per_account: 0,
        spare_replies: 0,
        expiry_per_message: 4,
    }
};

/// The same for a server that also gives the root server a session of
/// `aspis.lifecycle/1`, for which it has one account more.
pub const LIMITS_WITH_OFFER: Limits = {
    let floors = 1 + (LIMITS.badges.floor + LIMITS.held.floor) as u16;
    Limits {
        slots: LIMITS.slots + floors,
        issued: 1,
        cells: Table {
            total: LIMITS.cells.total + 4,
            ..LIMITS.cells
        },
        ..LIMITS
    }
};

/// Octets of the longest request, `replace`'s, and of the longest answer,
/// `read`'s, as bodies. The program gives the runtime room for one request, and
/// for an answer for each program and two more ([`ANSWERS`]). A turn's own memory
/// takes such an answer too, with its header.
pub const LONGEST_REQUEST: u64 = longest(false);
pub const LONGEST_ANSWER: u64 = longest(true);
pub const ANSWERS: Table = Table {
    total: PROGRAMS as u16 + 2,
    floor: 1,
    max: 2,
};

const fn longest(answers: bool) -> u64 {
    let mut most = 0;
    let mut rest: &[idl_rt::meta::MethodMeta] = pad::META.methods;
    while let [method, others @ ..] = rest {
        let max = match &method.reply {
            Some(reply) if answers => reply.max,
            _ if answers => 0,
            _ => method.request.max,
        };
        if max > most {
            most = max;
        }
        rest = others;
    }
    most
}

/// How many eventcounts there are: one for each program with a pad, and the
/// process manager's ([`MANAGER`]).
pub const POINTS: usize = MANAGER + 1;

/// What the program does for the interface. Its capabilities are `C`.
pub trait Around<C> {
    /// The time in nanoseconds, which never goes back.
    fn now(&self) -> u64;

    /// A copy of the eventcount at this place, for a program to keep. It can
    /// only be read. There are [`POINTS`], and the last is the process
    /// manager's.
    fn copy(&self, place: usize) -> Result<C, LocalError>;

    /// A second capability for a copy of a session: the program gets it, and dm
    /// keeps the first ([`Errands::lend`]). Or for the grant of a place, which
    /// the process manager gets.
    fn second(&self, copy: &C) -> Result<C, LocalError>;

    /// Advances it.
    fn ring(&self, place: usize);

    /// Takes back every copy that anybody has: another run is at this place now.
    fn renew(&self, place: usize);
}

/// The pads, as the call runtime serves them (module docs). `Q` is what dm
/// itself asks.
pub struct PadServer<'d, C, Q, A> {
    pub pads: &'d mut Pads,
    pub errands: &'d mut Errands<C, Q>,
    pub(crate) around: A,
    pub(crate) places: Places<C>,
    /// The accounts of the programs, by place.
    payers: [Option<Payer>; PROGRAMS],
    /// A shell has ended the login, in this pad.
    log_out: Option<u32>,
}

impl<'d, C: Clone + PartialEq + 'static, Q, A: Around<C>> PadServer<'d, C, Q, A> {
    pub fn new(pads: &'d mut Pads, errands: &'d mut Errands<C, Q>, around: A) -> Self {
        PadServer {
            pads,
            errands,
            around,
            places: Places::new(),
            payers: [None; PROGRAMS],
            log_out: None,
        }
    }

    pub fn around(&self) -> &A {
        &self.around
    }

    /// The pad whose shell asked for the end of the login since this was asked
    /// last. dm ends it now, since the shell has its answer.
    pub fn takes_log_out(&mut self) -> Option<u32> {
        self.log_out.take()
    }

    /// Ends the login: its questions, its sessions and all pads.
    pub fn log_out(&mut self) {
        self.log_out = None;
        self.errands.log_out();
        self.pads.close_all();
        self.ring();
    }

    /// Finds the programs that have ended, and rings for those that have
    /// something to ask for (module docs).
    pub fn after<
        U: Authorizer,
        const GRANTS: usize,
        const ACCOUNTS: usize,
        const N: usize,
        const S: usize,
        const CELLS: usize,
        const MARKS: usize,
    >(
        &mut self,
        core: &Core<C, U, GRANTS, ACCOUNTS, N, S, CELLS, MARKS>,
    ) {
        let now = self.around.now();
        for (place, program) in self.pads.programs().into_iter().enumerate() {
            let payer = self.payers.get(place).copied().flatten();
            if let (Some(program), Some(payer)) = (program, payer)
                // Of these the process manager says it.
                && !self.places.has(program)
                && !core.registry().has_session(payer, PAD)
            {
                self.pads.ended(now, program);
                self.errands.forget(program);
            }
        }
        self.ring();
    }

    /// The next thing for the second thread ([`Errands::next_job`]).
    ///
    /// A program whose pad was closed loses its sessions first, and its question. It
    /// was told to end, but one that hangs doesn't, and nobody would see any more what
    /// it does as this person. A change that it was making may be cut off: dm has
    /// said then that nobody knows how it ended.
    pub fn next_job(&mut self, now: u64) -> Option<Job<C, Q>> {
        for program in self.pads.without_window() {
            self.errands.forget(program);
        }
        self.errands.next_job(now)
    }

    /// Rings for the programs that have something to ask for. After a key this
    /// is enough.
    pub fn ring(&mut self) {
        while let Some(program) = self.errands.next_answered() {
            self.pads.answered(program);
        }
        while let Some(place) = self.pads.next_wake() {
            self.around.ring(place);
        }
        self.ring_manager();
    }
}

/// It has no streams.
impl<C, Q, A> Source for PadServer<'_, C, Q, A> {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        Pulled::Batch
    }

    fn ended(&mut self, _: u64) {}
}

impl<C, Q, A> Objects for PadServer<'_, C, Q, A> {
    /// dm alone. It has no ID of its own.
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        match object {
            None => Some(Object::Unnamed),
            Some(_) => None,
        }
    }
}

impl<C: Clone + PartialEq + 'static, Q, A: Around<C>> Service<C> for PadServer<'_, C, Q, A> {
    fn objects(&self) -> &dyn Objects {
        self
    }

    fn dispatch(
        &mut self,
        host: &mut dyn Host<C>,
        which: u8,
        req: Request<'_, C>,
        resp: &mut dyn Responder<Cap = C>,
    ) {
        let on = &mut On { server: self, host };
        match which {
            PLACES_AT => programs::dispatch(on, req, resp),
            _ => pad::dispatch(on, req, resp),
        }
    }
}

/// One request.
pub(crate) struct On<'v, 'd, C, Q, A> {
    pub(crate) server: &'v mut PadServer<'d, C, Q, A>,
    pub(crate) host: &'v mut dyn Host<C>,
}

type Answer<'a, R> = Result<R, Fail<'a, Error<'a>>>;

fn u() -> Unknown<'static> {
    Unknown::default()
}

fn no_memory<'a>() -> Fail<'a, Error<'a>> {
    Fail::rpc(RpcError::NoMemory(rpc::NoMemory { unknown_: u() }))
}

fn refused<'a>(refusal: Refusal) -> Fail<'a, Error<'a>> {
    Fail::app(match refusal {
        Refusal::NotCurrent => Error::NotCurrent(detail::NotCurrent { unknown_: u() }),
        Refusal::NoPad => Error::NoPad(detail::NoPad { unknown_: u() }),
        Refusal::Closed => Error::Closed(detail::Closed { unknown_: u() }),
        Refusal::HeldBack { after } => {
            return Fail::app(Error::HeldBack(detail::HeldBack {
                after_nanoseconds: after,
                unknown_: u(),
            }))
            .after(after);
        }
        Refusal::NotReplaced(why) => Error::CannotReplace(detail::CannotReplace {
            problem: match why {
                NotReplaced::Gone => types::ReplaceProblem::GONE,
                NotReplaced::NotThere => types::ReplaceProblem::NOT_THERE,
                NotReplaced::NotIts => types::ReplaceProblem::NOT_YOURS,
                NotReplaced::Middle => types::ReplaceProblem::MIDDLE,
            },
            unknown_: u(),
        }),
        Refusal::WrongNumber { last } => Error::WrongNumber(detail::WrongNumber {
            last,
            unknown_: u(),
        }),
        Refusal::InputChanged => Error::InputChanged(detail::InputChanged { unknown_: u() }),
        Refusal::BadCompletion => Error::BadCompletion(detail::BadCompletion { unknown_: u() }),
        Refusal::ChangeIsOpen { number } => Error::ChangeIsOpen(detail::ChangeIsOpen {
            number,
            unknown_: u(),
        }),
        Refusal::NoSuchChange => Error::NoSuchChange(detail::NoSuchChange { unknown_: u() }),
        // There is a place for each grant, so the second never comes.
        Refusal::NoMemory | Refusal::TooManyPrograms => return no_memory(),
    })
}

fn not_yet<'a>(why: NotYet) -> Fail<'a, Error<'a>> {
    Fail::app(match why {
        NotYet::Later { after } => {
            return Fail::app(Error::Later(detail::Later {
                after_nanoseconds: after,
                unknown_: u(),
            }))
            .after(after);
        }
        NotYet::NobodyIsLoggedIn => {
            Error::NobodyIsLoggedIn(detail::NobodyIsLoggedIn { unknown_: u() })
        }
        NotYet::TooManyWait => Error::TooManyWait(detail::TooManyWait { unknown_: u() }),
        NotYet::Refused(cause) => match cause {
            Cause::Denied => Error::Denied(detail::Denied { unknown_: u() }),
            Cause::NoSuchObject => Error::NoSuchObject(detail::NoSuchObject { unknown_: u() }),
            Cause::NotServed => Error::NotServed(detail::NotServed { unknown_: u() }),
            Cause::NoAnswer => Error::NoAnswer(detail::NoAnswer { unknown_: u() }),
            Cause::Failed => Error::ManagerFailed(detail::ManagerFailed { unknown_: u() }),
        },
    })
}

/// What a program means by a part of a line. One that dm doesn't know is plain.
pub fn kind(meaning: types::Meaning) -> Kind {
    match meaning {
        types::Meaning::DIM => Kind::Dim,
        types::Meaning::STRONG => Kind::Strong,
        types::Meaning::HEADING => Kind::Heading,
        types::Meaning::WARNING => Kind::Warning,
        types::Meaning::ERROR => Kind::Error,
        types::Meaning::COMMAND => Kind::Command,
        types::Meaning::PATH => Kind::Path,
        types::Meaning::OBJECT => Kind::Object,
        _ => Kind::Plain,
    }
}

/// Why lines can't be written.
enum Bad {
    NoMemory,
    Entry {
        nth: usize,
        problem: types::EntryProblem,
    },
}

fn bad<'a>(why: Bad) -> Fail<'a, Error<'a>> {
    match why {
        Bad::NoMemory => no_memory(),
        Bad::Entry { nth, problem } => Fail::app(Error::BadEntry(detail::BadEntry {
            entry: nth as u32,
            problem,
            unknown_: u(),
        })),
    }
}

/// The lines of a call as the transcript takes them: all parts one after
/// another, and where each line's end.
struct Lines<'a> {
    parts: Vec<Span<'a>>,
    ends: Vec<usize>,
}

impl<'a> Lines<'a> {
    fn of(entries: &'a [types::Entry<'_>]) -> Result<Lines<'a>, Bad> {
        let mut lines = Lines {
            parts: Vec::new(),
            ends: Vec::new(),
        };
        let parts = entries.iter().map(|e| match e {
            types::Entry::Line(line) => line.spans.len() + 1,
            types::Entry::Unknown_ { .. } => 0,
        });
        let reserved = lines.parts.try_reserve_exact(parts.sum());
        reserved.map_err(|_| Bad::NoMemory)?;
        let reserved = lines.ends.try_reserve_exact(entries.len());
        reserved.map_err(|_| Bad::NoMemory)?;
        for (nth, entry) in entries.iter().enumerate() {
            let bad = |problem| Bad::Entry { nth, problem };
            let types::Entry::Line(line) = entry else {
                return Err(bad(types::EntryProblem::UNKNOWN));
            };
            let (mut text, mut names): (&[u8], &[u8]) = (&line.text, &line.names);
            for span in line.spans.iter() {
                let its = text.split_at_checked(span.octets as usize);
                let named = names.split_at_checked(span.names as usize);
                let (Some((its, text_after)), Some((named, names_after))) = (its, named) else {
                    return Err(bad(types::EntryProblem::SPANS));
                };
                (text, names) = (text_after, names_after);
                lines.parts.push(Span {
                    text: its,
                    kind: kind(span.meaning),
                    names: (!named.is_empty()).then_some(named),
                });
            }
            lines.parts.push(Span::plain(text));
            lines.ends.push(lines.parts.len());
        }
        Ok(lines)
    }

    fn all(&self) -> Result<Vec<&[Span<'a>]>, Bad> {
        let mut all = Vec::new();
        let reserved = all.try_reserve_exact(self.ends.len());
        reserved.map_err(|_| Bad::NoMemory)?;
        let mut from = 0;
        for end in &self.ends {
            all.push(self.parts.get(from..*end).unwrap_or(&[]));
            from = *end;
        }
        Ok(all)
    }
}

/// The entries themselves, which the lines borrow from.
fn entries<'a>(all: &Seq<'a, types::Entry<'a>>) -> Result<Vec<types::Entry<'a>>, Bad> {
    let mut entries = Vec::new();
    let reserved = entries.try_reserve_exact(all.len());
    reserved.map_err(|_| Bad::NoMemory)?;
    entries.extend(all.iter());
    Ok(entries)
}

/// Whether a session has the methods of a shell.
fn is_shell(granted: &MethodSet) -> bool {
    let number = methods::session::NUMBER;
    let place = pad::META.methods.iter().position(|m| m.number == number);
    place.is_some_and(|place| granted.contains(place))
}

impl<C: Clone + PartialEq + 'static, Q, A: Around<C>> On<'_, '_, C, Q, A> {
    pub(crate) fn by(&self) -> By {
        let session = self.host.session();
        By {
            program: session.payer.number(),
            session: session.number,
        }
    }
}

impl<C: Clone + PartialEq + 'static, Q, A: Around<C>> pad::Server for On<'_, '_, C, Q, A> {
    type Cap = C;

    fn open<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        _: methods::open::Request<'a>,
    ) -> Answer<'a, methods::open::Reply<'a>> {
        let (by, session) = (self.by(), self.host.session());
        let shell = is_shell(&session.granted);
        if !self.server.places.may_open(by.program) {
            return Err(refused(Refusal::NotCurrent));
        }
        let now = self.server.around.now();
        let new = self.server.pads.open(now, by, shell).map_err(refused)?;
        if let Some(place) = new {
            // Nobody else hears of this run, and it isn't asked about what the
            // run before it wanted.
            self.server.around.renew(place);
            self.server.errands.forget(by.program);
            if let Some(payer) = self.server.payers.get_mut(place) {
                *payer = Some(session.payer);
            }
        }
        Ok(methods::open::Reply {
            burst: WRITES.burst,
            per_second: WRITES.per_second,
            draws: DRAWS,
            unknown_: u(),
        })
    }

    fn state<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        _: methods::state::Request<'a>,
    ) -> Answer<'a, methods::state::Reply<'a>> {
        let state = self.server.pads.state(self.by()).map_err(refused)?;
        Ok(methods::state::Reply {
            pad: state.map(|s| types::PadState {
                number: s.number,
                columns: s.columns as u32,
                rows: s.rows as u32,
                closed: s.closed,
                mode: match s.mode {
                    Mode::Line => types::Mode::LINE,
                    Mode::Keys => types::Mode::KEYS,
                },
                modes: Seq::Slice(&[types::Mode::LINE, types::Mode::KEYS]),
                stops: s.stops,
                tabs: s.tabs,
                waiting: s.waiting as u32,
                unknown_: u(),
            }),
            unknown_: u(),
        })
    }

    fn wait_points<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        _: methods::wait_points::Request<'a>,
    ) -> Answer<'a, methods::wait_points::Reply<'a, CapArg<'a, C>>> {
        let by = self.by();
        self.server.pads.is_current(by).map_err(refused)?;
        let place = self.server.pads.place_of(by.program);
        let place = place.ok_or_else(|| refused(Refusal::NotCurrent))?;
        let copy = self.server.around.copy(place);
        Ok(methods::wait_points::Reply {
            changed: CapArg::Move(copy.map_err(|e| Fail::rpc(e.error))?),
            unknown_: u(),
        })
    }

    fn write<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        req: methods::write::Request<'a>,
    ) -> Answer<'a, methods::write::Reply<'a>> {
        let (by, now) = (self.by(), self.server.around.now());
        self.server.pads.has_pad(by).map_err(refused)?;
        let entries = entries(&req.entries).map_err(bad)?;
        let first = {
            let lines = Lines::of(&entries).map_err(bad)?;
            self.server.pads.write(now, by, &lines.all().map_err(bad)?)
        };
        Ok(methods::write::Reply {
            first: first.map_err(refused)?,
            unknown_: u(),
        })
    }

    fn replace<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        req: methods::replace::Request<'a>,
    ) -> Answer<'a, methods::replace::Reply<'a>> {
        let (by, now) = (self.by(), self.server.around.now());
        self.server.pads.has_pad(by).map_err(refused)?;
        let entries = entries(&req.entries).map_err(bad)?;
        let done = {
            let lines = Lines::of(&entries).map_err(bad)?;
            self.server
                .pads
                .replace(now, by, req.first, &lines.all().map_err(bad)?)
        };
        done.map_err(refused)?;
        Ok(methods::replace::Reply { unknown_: u() })
    }

    fn prompt<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        req: methods::prompt::Request<'a>,
    ) -> Answer<'a, methods::prompt::Reply<'a>> {
        let set = self.server.pads.set_prompt(self.by(), &req.text);
        set.map_err(refused)?;
        Ok(methods::prompt::Reply { unknown_: u() })
    }

    fn title<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        req: methods::title::Request<'a>,
    ) -> Answer<'a, methods::title::Reply<'a>> {
        let set = self.server.pads.set_title(self.by(), &req.text);
        set.map_err(refused)?;
        Ok(methods::title::Reply { unknown_: u() })
    }

    fn read<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        req: methods::read::Request<'a>,
    ) -> Answer<'a, methods::read::Reply<'a>> {
        let by = self.by();
        let (number, line) = self.server.pads.read(by, req.after).map_err(refused)?;
        Ok(methods::read::Reply {
            number,
            line: line.map(Into::into),
            unknown_: u(),
        })
    }

    fn mode<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        req: methods::mode::Request<'a>,
    ) -> Answer<'a, methods::mode::Reply<'a>> {
        let mode = match req.mode {
            types::Mode::LINE => Mode::Line,
            types::Mode::KEYS => Mode::Keys,
            _ => {
                return Err(Fail::app(Error::NoSuchMode(detail::NoSuchMode {
                    unknown_: u(),
                })));
            }
        };
        let set = self.server.pads.set_mode(self.by(), mode);
        set.map_err(refused)?;
        Ok(methods::mode::Reply { unknown_: u() })
    }

    fn keys<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        req: methods::keys::Request<'a>,
    ) -> Answer<'a, methods::keys::Reply<'a>> {
        let by = self.by();
        let (number, typed) = self.server.pads.keys(by, req.after).map_err(refused)?;
        let mut keys = Vec::new();
        keys.try_reserve_exact(KEYS_AT_ONCE)
            .map_err(|_| no_memory())?;
        // Each text is borrowed from where it waits. The numbers of the keys
        // are copied, and are in the answer as well.
        keys.extend(typed.map(|typed| match typed {
            Typed::AllUp { lost } => types::Typed::AllUp(types::AllUp {
                lost: *lost,
                unknown_: u(),
            }),
            Typed::Key(key) => types::Typed::Key(types::Key {
                usage: key.usage,
                action: match key.action {
                    Action::Down => types::u1::KeyAction::DOWN,
                    Action::Up => types::u1::KeyAction::UP,
                    Action::Repeat => types::u1::KeyAction::REPEAT,
                },

                modifiers: types::u1::Modifiers(key.modifiers),
                text: key.text().into(),
                unknown_: u(),
            }),
        }));
        Ok(methods::keys::Reply {
            number,
            keys: Seq::Owned(keys),
            unknown_: u(),
        })
    }

    fn session<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        req: methods::session::Request<'a>,
    ) -> Answer<'a, methods::session::Reply<'a, CapArg<'a, C>>> {
        let (by, now) = (self.by(), self.server.around.now());
        self.server.pads.has_pad(by).map_err(refused)?;
        let groups = match &req.groups {
            None => None,
            Some(names) => {
                let names: Vec<_> = names.iter().collect();
                // The interface's bounds are those of `Groups`.
                let groups = Groups::new(names.iter().map(|name| &**name));
                Some(groups.ok_or_else(no_memory)?)
            }
        };
        let wanted = Wanted {
            object: req.object,
            interface: req.interface,
            major: req.major,
            minimum_minor: req.minimum_minor,
            groups,
        };
        let asked = self.server.errands.ask(now, by.program, &wanted);
        let (copy, minor) = asked.map_err(not_yet)?;
        let session = match self.server.around.second(&copy) {
            Ok(second) => second,
            Err(_) => {
                self.server.errands.give_back(copy);
                return Err(no_memory());
            }
        };
        self.server.errands.lend(by.program, copy);
        Ok(methods::session::Reply {
            session: CapArg::Move(session),
            minor,
            unknown_: u(),
        })
    }

    fn stopped<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        req: methods::stopped::Request<'a>,
    ) -> Answer<'a, methods::stopped::Reply<'a>> {
        let done = self.server.pads.stopped(self.by(), req.stops);
        done.map_err(refused)?;
        Ok(methods::stopped::Reply { unknown_: u() })
    }

    fn changing<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        req: methods::changing::Request<'a>,
    ) -> Answer<'a, methods::changing::Reply<'a>> {
        let number = self.server.pads.changing(self.by(), &req.text);
        Ok(methods::changing::Reply {
            number: number.map_err(refused)?,
            unknown_: u(),
        })
    }

    fn changed<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        req: methods::changed::Request<'a>,
    ) -> Answer<'a, methods::changed::Reply<'a>> {
        let done = self.server.pads.changed(self.by(), req.number);
        done.map_err(refused)?;
        Ok(methods::changed::Reply { unknown_: u() })
    }

    fn input<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        _: methods::input::Request<'a>,
    ) -> Answer<'a, methods::input::Reply<'a>> {
        let by = self.by();
        let (number, text, cursor) = self.server.pads.input(by).map_err(refused)?;
        Ok(methods::input::Reply {
            number,
            text: text.into(),
            cursor: cursor as u32,
            unknown_: u(),
        })
    }

    fn complete<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        req: methods::complete::Request<'a>,
    ) -> Answer<'a, methods::complete::Reply<'a>> {
        let range = req.from as usize..req.to as usize;
        let (by, cursor) = (self.by(), req.cursor as usize);
        let pads = &mut *self.server.pads;
        let done = pads.complete(by, req.number, range, &req.text, cursor);
        done.map_err(refused)?;
        Ok(methods::complete::Reply { unknown_: u() })
    }

    fn log_out<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        _: methods::log_out::Request<'a>,
    ) -> Answer<'a, methods::log_out::Reply<'a>> {
        // A shell without a pad has no part in the login that there is now. It
        // may be left from an earlier one.
        self.server.pads.has_pad(self.by()).map_err(refused)?;
        if !self.server.errands.is_logged_in() {
            return Err(not_yet(NotYet::NobodyIsLoggedIn));
        }
        let state = self.server.pads.state(self.by()).map_err(refused)?;
        self.server.log_out = state.map(|state| state.number);
        Ok(methods::log_out::Reply { unknown_: u() })
    }
}
