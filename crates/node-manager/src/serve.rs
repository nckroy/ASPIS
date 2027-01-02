// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What people call: `aspis.node/1`, over [`Others`] and the kernel's log ring.
//!
//! **Nothing here asks who may do what.** The call runtime lets a request
//! through only if its session has the method's group, and the check of
//! `aspis-enforce` gives a session only the groups that the policy decision
//! point allowed the person.

use alloc::{rc::Rc, string::String, vec::Vec};
use core::{cell::Cell, fmt};

use aspis_authzen::{Entity, Resource};
use aspis_call::{
    authorize::Objects,
    limits::{Bound, Limits, Served, Table, Timing},
    server::{Host, Service},
    session::Object,
    stream::{BatchWriter, EndReason},
    streams::{Pulled, Source},
};
use aspis_enforce::{Bounds, Things, limits};
use aspis_interfaces::aspis::{
    lifecycle::v1 as lifecycle,
    node::v1::{
        self as node, consts::MAX_SERVERS, errors::Error, errors::detail as e, methods as m,
        types as t,
    },
};
use aspis_object_id::ObjectId;
use aspis_rt::slots::CSlot;
use aspis_session::{Kernel, lifecycle::Idle};
use aspis_time::Date;
use idl_rt::{
    channel::{Ctx, Fail, Request, Responder},
    error::RpcError,
    rpc::v1::errors::detail::Malformed,
    view::{Str, Unknown},
};

use crate::{
    behind::{
        Dated, Entry, FontWish, NoAnswer, NotBegun, NotSet, NotShut, Others, TOGETHER, date, list,
    },
    logs::{Names, Page, Ring, Search, Unreadable},
};

/// The place of the first program in the list of the servers, behind every place
/// that the root server gives.
pub const PROGRAMS_AT: u16 = 1 << 15;

/// What the node manager serves: people's interface, and the root server's
/// question whether it still takes calls (ADR 0082, rule 7), at [`LIFECYCLE`].
pub static SERVED: [Served; 2] = [
    Served {
        meta: &node::META,
        highest_minor: node::MINOR,
    },
    Served {
        meta: &lifecycle::META,
        highest_minor: lifecycle::MINOR,
    },
];
/// The place of `aspis.lifecycle`. **Its one session is the root server's,**
/// which the program gives out itself, so the check has to be told
/// (`aspis_enforce::Enforcer::keep`).
pub const LIFECYCLE: u8 = 1;

/// Its limits, for two grants: the shell's, and one to spare. Everybody at the
/// node comes through the shell, with up to 16 sessions at once.
pub const LIMITS: Limits = Limits {
    slots: 80,
    runtime_slots: 16,
    grants: 2,
    issued: 1,
    badges: Bound { floor: 2, max: 16 },
    held: Bound { floor: 1, max: 4 },
    streams: Bound { floor: 0, max: 0 },
    cells: Table {
        total: 24,
        floor: 2,
        max: 12,
    },
    // No method is one-way.
    marks: Table {
        total: 0,
        floor: 0,
        max: 0,
    },
    badges_per_session: 5,
    cells_per_badge: 6,
    marks_per_badge: 0,
    streams_per_session: 0,
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 4,
};

/// Its bounds of the check, at which one person has a few of the places of
/// [`LIMITS`], one for each command that they run, and never all of them.
pub const BOUNDS: Bounds = Bounds {
    sessions_of_one: 6,
    ..Bounds::DEFAULT
};
const _: () = assert!(2 * BOUNDS.sessions_of_one < LIMITS.badges.max as usize);

/// The longest that it may be away from its endpoint in one turn, in
/// nanoseconds: the check of a bind, or that of a use and what the request then
/// asks of other servers, with a second for its own work.
pub const LONGEST_TURN: u64 = {
    let bind = limits::BIND + limits::CALL;
    let using = limits::USE + limits::CALL + TOGETHER;
    let longer = if bind > using { bind } else { using };
    longer + limits::SECOND
};
/// In how long it must answer that it still takes calls (ADR 0082, rule 7), in
/// milliseconds: more than two such turns, with what the check has due after
/// each.
pub const LIVENESS_MS: u32 = 60_000;
const _: () =
    assert!(2 * (LONGEST_TURN + limits::CALL) < LIVENESS_MS as u64 * (limits::SECOND / 1_000));

/// The call runtime's server, with the tables that [`LIMITS`] needs.
pub type Sessions<'s, U, K = aspis_session::Rt> =
    aspis_session::Server<'s, K, U, 2, 4, 64, 0, 24, 0>;

/// The buffers for long answers: how many there are, how many each client
/// keeps, and the most that one may have.
pub const SHARES: Table = Table {
    total: 4,
    floor: 1,
    max: 3,
};
/// The octets of each buffer, and of the memory that an answer is written in
/// first: 32 of the longest lines are the longest answer.
pub const BUFFER: usize = 36_864;

/// The octets of the longest answer, without its header.
const fn longest() -> u64 {
    let methods = node::META.methods;
    let (mut most, mut i) = (0, 0);
    while i < methods.len() {
        if let Some(reply) = methods[i].reply
            && reply.max > most
        {
            most = reply.max;
        }
        i += 1;
    }
    most
}
// With room for the header.
const _: () = assert!(longest() + 256 <= BUFFER as u64);

/// The object type that policies name.
pub const NODE: &str = "aspis.node";

/// Who made the request that is served now, as the check says it.
pub type Who = Rc<Cell<Option<ObjectId>>>;

/// This node, as the policy decision point hears of it: it is nobody's, and in
/// nothing.
struct Itself(ObjectId);

impl Resource for Itself {
    fn kind(&self) -> &str {
        NODE
    }

    fn id(&self) -> ObjectId {
        self.0
    }

    fn parents(&self) -> &[Entity<'_>] {
        &[]
    }
}

/// The one object that the node manager has, for the check. It never changes.
pub struct Own {
    pub node: ObjectId,
    pub who: Who,
}

impl Things for Own {
    fn show(&mut self, object: &ObjectId, see: &mut dyn FnMut(&dyn Resource)) -> bool {
        let is_there = *object == self.node;
        if is_there {
            see(&Itself(self.node));
        }
        is_there
    }

    fn changed(&mut self) -> Option<ObjectId> {
        None
    }

    fn uses(&mut self, subject: Option<&ObjectId>) {
        self.who.set(subject.copied());
    }
}

/// What a person did, for the node manager's log.
#[derive(Clone, Debug, PartialEq)]
pub enum Did {
    Shutdown(t::Kind, Result<(), NotShut>),
    SetTime {
        time: t::Date,
        go_back: bool,
        done: Result<u64, NotSet>,
    },
    /// The task's number at the font service, whose own log says how it ended.
    Fonts(FontWish, Result<u32, NotBegun>),
}

/// A line of the log: what somebody did, and who. A person's name isn't in it,
/// since a name may change and the log is shown to others: the object ID says
/// for good who it was.
#[derive(Clone, Debug, PartialEq)]
pub struct Told {
    pub who: Option<ObjectId>,
    pub did: Did,
}

impl fmt::Display for Told {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.who {
            Some(who) => write!(f, "{who} asks ")?,
            None => f.write_str("a program without a token asks ")?,
        }
        match &self.did {
            Did::Shutdown(kind, done) => {
                f.write_str(match kind {
                    t::Kind::Off => "to turn the node off: ",
                    t::Kind::Reset => "to start the node again: ",
                })?;
                f.write_str(match done {
                    Ok(()) => "it begins",
                    Err(NotShut::UnderWay(..)) => "a shutdown runs already",
                    Err(NotShut::NoAnswer) => "no answer",
                })
            }
            Did::Fonts(wish, done) => {
                // The names are quoted: a person typed them, or a font's maker.
                match wish {
                    FontWish::Load(file) => write!(f, "to load the font {file:?}: ")?,
                    FontWish::Remove(family) => write!(f, "to take the font {family:?} away: ")?,
                    FontWish::Choose(Some(family)) => {
                        write!(f, "for the font {family:?} in windows: ")?;
                    }
                    FontWish::Choose(None) => f.write_str("for the system's font in windows: ")?,
                }
                match done {
                    Ok(task) => write!(f, "task {task} begins"),
                    Err(NotBegun::Busy) => f.write_str("another one runs"),
                    Err(NotBegun::NoAnswer) => f.write_str("no answer"),
                }
            }
            Did::SetTime {
                time,
                go_back,
                done,
            } => {
                let back = if *go_back { ", back if need be" } else { "" };
                write!(f, "to set the clock to {} s{back}: ", time.seconds)?;
                match done {
                    Ok(number) => write!(f, "it is set, number {number}"),
                    Err(NotSet::BeforeBuild(d)) => {
                        write!(f, "that is before this version was built, {} s", d.seconds)
                    }
                    Err(NotSet::BeforeFloor(d)) => {
                        write!(f, "that is before the clock's floor, {} s", d.seconds)
                    }
                    Err(NotSet::BadMoment) => f.write_str("said at a bad moment"),
                    Err(NotSet::Loading) => f.write_str("the time service still starts"),
                    Err(NotSet::ClockMoved) => f.write_str("the clock moved meanwhile"),
                    Err(NotSet::NoAnswer) => f.write_str("no answer"),
                }
            }
        }
    }
}

/// The program, outside of this library.
pub trait Outside: Ring {
    /// Writes a line into the node manager's log.
    fn tell(&mut self, told: &Told);
}

/// Answers `aspis.node/1`.
pub struct Desk<'a, K: Kernel, O> {
    node: ObjectId,
    others: Others<'a, K>,
    outside: O,
    /// The servers' names, once somebody read the log. They stay the same as
    /// long as the node runs.
    names: Vec<String>,
    /// The place of the next page of them. None once all are known.
    unnamed: Option<u16>,
    who: Who,
}

type Answer<'a, T> = Result<T, Fail<'a, Error<'a>>>;

impl<'a, K: Kernel, O: Outside> Desk<'a, K, O> {
    /// `own` is what the check has.
    pub fn new(own: &Own, others: Others<'a, K>, outside: O) -> Self {
        Desk {
            node: own.node,
            others,
            outside,
            names: Vec::new(),
            unnamed: Some(0),
            who: own.who.clone(),
        }
    }

    /// The program, for what only it does.
    pub fn outside(&mut self) -> &mut O {
        &mut self.outside
    }

    fn tell(&mut self, did: Did) {
        let who = self.who.get();
        self.outside.tell(&Told { who, did });
    }

    /// The servers from this place on, and behind the last of them the programs.
    /// Nobody waits twice for a process manager that doesn't answer: its programs
    /// are left out, and its own entry among the servers says how it does.
    fn page(&mut self, from: u16) -> Result<(Vec<Entry>, Option<u16>), NoAnswer> {
        let Some(place) = from.checked_sub(PROGRAMS_AT) else {
            let (entries, next) = self.others.entries(from)?;
            let next = next.filter(|next| (from..PROGRAMS_AT).contains(next));
            return Ok((entries, Some(next.unwrap_or(PROGRAMS_AT))));
        };
        let (entries, next) = self.others.programs(place).unwrap_or_default();
        Ok((entries, next.and_then(|n| n.checked_add(PROGRAMS_AT))))
    }

    /// Every entry's name, by its place. **What was learned stays,** so if a
    /// request's time is too short for all, the next one goes on from there.
    fn learn_names(&mut self) -> Result<(), NoAnswer> {
        while let Some(at) = self.unnamed {
            let (entries, next) = self.others.entries(at)?;
            self.names.extend(entries.into_iter().map(|e| e.name));
            // Each page goes on behind the last.
            self.unnamed = next.filter(|next| *next > at);
        }
        Ok(())
    }
}

fn u() -> Unknown<'static> {
    Unknown::default()
}

/// The date at a count, as far as the node knows it.
fn date_at(timing: &Timing, dated: Option<&Dated>, count: u64) -> Option<t::Date> {
    let dated = dated?;
    let now = dated.time.as_ref()?;
    let now = Date::new(now.seconds, now.nanos).ok()?.as_nanos();
    let ns = |counts| i128::from(timing.nanoseconds(counts));
    let nanos = match count.checked_sub(dated.at) {
        Some(later) => now.saturating_add(ns(later)),
        None => now.saturating_sub(ns(dated.at.saturating_sub(count))),
    };
    let then = Date::from_nanos(nanos).ok()?;
    Some(date(then.seconds(), then.nanos()))
}

fn no_answer<'a>() -> Fail<'a, Error<'a>> {
    Fail::app(Error::NoAnswer(e::NoAnswer { unknown_: u() }))
}

impl From<NoAnswer> for Fail<'_, Error<'_>> {
    fn from(_: NoAnswer) -> Self {
        no_answer()
    }
}

/// Why a time wasn't set, in `aspis.node`'s words.
fn not_set<'a>(why: NotSet) -> Fail<'a, Error<'a>> {
    let unknown_ = u();
    Fail::app(match why {
        NotSet::BeforeBuild(build) => Error::BeforeBuild(e::BeforeBuild { build, unknown_ }),
        NotSet::BeforeFloor(floor) => Error::BeforeFloor(e::BeforeFloor { floor, unknown_ }),
        NotSet::BadMoment => Error::BadMoment(e::BadMoment { unknown_ }),
        NotSet::Loading => Error::Loading(e::Loading { unknown_ }),
        NotSet::ClockMoved => Error::ClockMoved(e::ClockMoved { unknown_ }),
        NotSet::NoAnswer => return no_answer(),
    })
}

fn malformed<'a>() -> Fail<'a, Error<'a>> {
    Fail::rpc(RpcError::Malformed(Malformed { unknown_: u() }))
}

impl<K: Kernel, O: Outside> node::Server for Desk<'_, K, O> {
    type Cap = CSlot;

    fn time<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::time::Request<'a>,
    ) -> Answer<'a, m::time::Reply<'a>> {
        let is = self.others.time().map_err(|NoAnswer| no_answer())?;
        Ok(m::time::Reply {
            state: is.state,
            time: is.time,
            uncertainty: is.uncertainty,
            floor: is.floor,
            unknown_: u(),
        })
    }

    fn clock<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::clock::Request<'a>,
    ) -> Answer<'a, m::clock::Reply<'a>> {
        self.others.clock().map_err(|NoAnswer| no_answer())
    }

    fn set_time<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::set_time::Request<'a>,
    ) -> Answer<'a, m::set_time::Reply<'a>> {
        let (time, go_back) = (req.time, req.go_back);
        let is = Date::new(time.seconds, time.nanos).map_err(|_| malformed())?;
        let done = self.others.confirm(is, req.at, go_back);
        self.tell(Did::SetTime {
            time,
            go_back,
            done: done.clone(),
        });
        let number = done.map_err(not_set)?;
        Ok(m::set_time::Reply {
            number,
            unknown_: u(),
        })
    }

    fn network<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::network::Request<'a>,
    ) -> Answer<'a, m::network::Reply<'a>> {
        let is = self.others.network().map_err(|NoAnswer| no_answer())?;
        Ok(m::network::Reply {
            link_up: is.link_up,
            addresses: list(is.addresses),
            dns: list(is.dns),
            unknown_: u(),
        })
    }

    fn servers<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::servers::Request<'a>,
    ) -> Answer<'a, m::servers::Reply<'a>> {
        // Without the time service there is no date, and still an answer.
        let dated = self.others.time().ok();
        let timing = self.others.caller.timing;
        let (mut servers, mut next) = (Vec::new(), Some(req.from));
        let most = MAX_SERVERS as usize;
        while let Some(from) = next {
            let (entries, then) = match self.page(from) {
                Ok(page) => page,
                // Whoever asks has what there is, and goes on from there.
                Err(NoAnswer) if !servers.is_empty() => break,
                Err(NoAnswer) => return Err(no_answer()),
            };
            let more = then.filter(|then| *then > from);
            // Whole pages of the root server's, so that its places are these.
            if servers.len().saturating_add(entries.len()) > most {
                break;
            }
            servers.extend(entries.into_iter().map(|e: Entry| t::Server {
                name: Str::Owned(e.name),
                kind: e.kind,
                state: e.state,
                since: e.since.and_then(|c| date_at(&timing, dated.as_ref(), c)),
                note: e.note.map(Str::Owned),
                run: e.run,
                restarts: e.restarts,
                ended: e.ended.map(Str::Owned),
                unknown_: u(),
            }));
            next = more;
        }
        Ok(m::servers::Reply {
            servers: list(servers),
            next,
            unknown_: u(),
        })
    }

    fn logs<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::logs::Request<'a>,
    ) -> Answer<'a, m::logs::Reply<'a>> {
        self.learn_names().map_err(|NoAnswer| no_answer())?;
        let dated = self.others.time().ok();
        if req.since.is_some() && !dated.as_ref().is_some_and(|d| d.time.is_some()) {
            let why = e::NoDate { unknown_: u() };
            return Err(Fail::app(Error::NoDate(why)));
        }
        let timing = self.others.caller.timing;
        let search = Search {
            writer: req.writer.as_deref(),
            level: req.level,
            since: req.since,
            names: Names(&self.names),
            date: &|count| date_at(&timing, dated.as_ref(), count),
        };
        let found = match &req.from {
            None => search.newest(&mut self.outside, req.last),
            Some(place) => search.from(&mut self.outside, place),
        };
        let Page { lines, next, lost } = found.map_err(|Unreadable| no_answer())?;
        Ok(m::logs::Reply {
            lines: list(lines),
            next,
            lost,
            unknown_: u(),
        })
    }

    fn shutdown<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::shutdown::Request<'a>,
    ) -> Answer<'a, m::shutdown::Reply<'a>> {
        let done = self.others.shutdown(req.kind);
        self.tell(Did::Shutdown(req.kind, done));
        match done {
            Ok(()) => Ok(m::shutdown::Reply { unknown_: u() }),
            Err(NotShut::UnderWay(kind, reason)) => {
                let why = e::UnderWay {
                    kind,
                    reason,
                    unknown_: u(),
                };
                Err(Fail::app(Error::UnderWay(why)))
            }
            Err(NotShut::NoAnswer) => Err(no_answer()),
        }
    }

    fn fonts<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::fonts::Request<'a>,
    ) -> Answer<'a, m::fonts::Reply<'a>> {
        let page = self.others.fonts(req.from)?;
        Ok(m::fonts::Reply {
            fonts: list(page.fonts),
            next: page.next,
            windows: Str::Owned(page.windows),
            chosen: page.chosen.map(Str::Owned),
            refused: page.refused,
            checking: page.checking,
            unknown_: u(),
        })
    }

    fn font_disk<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::font_disk::Request<'a>,
    ) -> Answer<'a, m::font_disk::Reply<'a>> {
        let page = self.others.font_disk(req.from)?;
        Ok(m::font_disk::Reply {
            disk: page.state,
            files: list(page.files),
            more: page.more,
            unknown_: u(),
        })
    }

    fn load_font<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::load_font::Request<'a>,
    ) -> Answer<'a, m::load_font::Reply<'a>> {
        let task = self.change_fonts(FontWish::Load(String::from(&*req.file)))?;
        Ok(m::load_font::Reply {
            task,
            unknown_: u(),
        })
    }

    fn remove_font<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::remove_font::Request<'a>,
    ) -> Answer<'a, m::remove_font::Reply<'a>> {
        let task = self.change_fonts(FontWish::Remove(String::from(&*req.family)))?;
        Ok(m::remove_font::Reply {
            task,
            unknown_: u(),
        })
    }

    fn choose_font<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::choose_font::Request<'a>,
    ) -> Answer<'a, m::choose_font::Reply<'a>> {
        let family = req.family.as_deref().map(String::from);
        let task = self.change_fonts(FontWish::Choose(family))?;
        Ok(m::choose_font::Reply {
            task,
            unknown_: u(),
        })
    }

    fn font_task<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::font_task::Request<'a>,
    ) -> Answer<'a, m::font_task::Reply<'a>> {
        let task = self.others.font_task(req.task)?;
        let task =
            task.ok_or_else(|| Fail::app(Error::NoFontTask(e::NoFontTask { unknown_: u() })))?;
        Ok(m::font_task::Reply {
            progress: task.progress,
            problem: task.problem,
            family: task.family.map(Str::Owned),
            unknown_: u(),
        })
    }
}

impl<K: Kernel, O: Outside> Desk<'_, K, O> {
    fn change_fonts<'a>(&mut self, wish: FontWish) -> Answer<'a, u32> {
        let by = self.who.get().map(|who| who.octets());
        let begun = self.others.change_fonts(&wish, by);
        self.tell(Did::Fonts(wish, begun));
        begun.map_err(|why| match why {
            NotBegun::Busy => Fail::app(Error::FontsBusy(e::FontsBusy { unknown_: u() })),
            NotBegun::NoAnswer => no_answer(),
        })
    }
}

impl<K: Kernel, O> Objects for Desk<'_, K, O> {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        let id = object.filter(|id| ObjectId::from_octets(**id) == self.node)?;
        Some(Object::Id(*id))
    }
}

/// No method opens a stream.
impl<K: Kernel, O> Source for Desk<'_, K, O> {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        Pulled::End(EndReason::CLOSED)
    }

    fn ended(&mut self, _: u64) {}
}

impl<K: Kernel, O: Outside> Service<CSlot> for Desk<'_, K, O> {
    /// The desktop manager lends a person's sessions to programs.
    fn copies_are_loans(&self) -> bool {
        true
    }

    fn objects(&self) -> &dyn Objects {
        self
    }

    fn dispatch(
        &mut self,
        _: &mut dyn Host<CSlot>,
        served: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        if served == LIFECYCLE {
            // A shutdown loses nothing of it.
            return lifecycle::dispatch(&mut Idle, req, resp);
        }
        self.others.begin();
        node::dispatch(self, req, resp);
    }
}
