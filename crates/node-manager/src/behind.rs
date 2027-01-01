// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The servers that the node manager asks: [`Others`] has a session of each,
//! and turns every answer into what `aspis.node` says.
//!
//! **Every call ends.** It has [`WITHIN`], or less if the person's request
//! ends sooner. All calls for one request have [`TOGETHER`], since everybody
//! else waits meanwhile. A server that doesn't answer in time costs an answer
//! of `no_answer`, and the next request tries again.
//!
//! **A session that is gone is bound anew once,** as after a restart of the
//! time service. The two of the root server's came with the start, and nothing
//! gives them again: the root server never ends while the node runs.
//!
//! **Nobody waits for a server that says to come again later,** such as the time
//! service while it starts: the person hears it, and the others get their
//! turn.
//!
//! **What changes something isn't asked for twice.** Only a server that says
//! that the session was gone before the call did nothing for certain. The call
//! runtime may send a shutdown again as the same request, and the root server
//! does that once.

use alloc::{string::String, vec::Vec};

use aspis_interfaces::aspis::{
    font::v1 as font,
    net::udp::v1 as udp,
    node::v1::{self as node, types as t},
    root::v1 as root,
    status::v1 as status,
    time::{control::v1 as control, v1 as time},
};
use aspis_rt::slots::CSlot;
use aspis_session::{Binder, Caller, Kernel, Session, Until, Want};
use aspis_time::{Date, SECOND};
use idl_rt::{
    channel::CallOptions,
    error::{CallError, RpcError},
    meta::InterfaceMeta,
    rpc::v1::types::IndeterminateCause,
    view::{Seq, Str, Unknown},
};

/// How long another server may take for one call, with a new bind before it,
/// in nanoseconds.
pub const WITHIN: u64 = 3 * SECOND;
/// The same for all calls of one request. The log needs the names of all
/// servers, a page at a time, and the date.
pub const TOGETHER: u64 = 10 * SECOND;

/// How often a list of fonts is begun that changes while it is read.
const CHANGES: u32 = 4;

/// The name of the grant on the process manager, which a node without one doesn't
/// give.
pub const PROGRAMS: &str = "programs";

/// The node manager's name in the other servers' logs.
const LABEL: &str = "node";

/// How a call ended, if not with an answer.
enum Ended<X> {
    /// With one of the interface's errors.
    Said(X),
    /// The session was gone, and nothing was done.
    Gone,
    /// Nobody knows, or it was refused.
    Silent,
}

impl<X> Ended<X> {
    /// `is_read` says that the method changes nothing, so that it does no harm
    /// to ask twice.
    fn of<E>(e: &CallError<'_, E>, is_read: bool, said: impl FnOnce(&E) -> Option<X>) -> Ended<X> {
        if let Some(app) = e.app() {
            return said(app).map_or(Ended::Silent, Ended::Said);
        }
        match e.rpc() {
            Some(RpcError::SessionEnded(_)) => Ended::Gone,
            Some(RpcError::Indeterminate(d))
                if is_read && d.cause == IndeterminateCause::SERVER_EXITED =>
            {
                Ended::Gone
            }
            _ => Ended::Silent,
        }
    }
}

/// The server gave no answer that says how it went (`no_answer`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoAnswer;

/// A session of another server, and the grant that gives the next one.
struct Held<'a, K: Kernel> {
    /// None for a session that came with the start.
    grant: Option<CSlot>,
    meta: &'static InterfaceMeta,
    /// All that it is for.
    group: &'static str,
    session: Option<Session<'a, K>>,
}

impl<'a, K: Kernel> Held<'a, K> {
    fn bound(grant: CSlot, meta: &'static InterfaceMeta, group: &'static str) -> Self {
        Held::new(Some(grant), meta, group)
    }

    /// Without a grant nobody ever answers.
    fn new(grant: Option<CSlot>, meta: &'static InterfaceMeta, group: &'static str) -> Self {
        Held {
            grant,
            meta,
            group,
            session: None,
        }
    }

    fn given(session: Session<'a, K>, meta: &'static InterfaceMeta, group: &'static str) -> Self {
        Held {
            grant: None,
            meta,
            group,
            session: Some(session),
        }
    }

    fn bind(&self, caller: &Caller<'a, K>, by: u64) -> Option<Session<'a, K>> {
        let groups = [self.group.into()];
        let want = Want {
            groups: Some(&groups),
            ..Want::all(self.meta, LABEL)
        };
        let mut binder = Binder::new(caller, self.grant?);
        let mut session = binder.bind(&want, Until::At(by)).ok()?;
        // One that says to come again later is asked again by whoever asked
        // here: nobody else waits for it meanwhile.
        session.set_auto_retries(0);
        Some(session)
    }

    /// One call, with a new bind if there is no session, or if it turns out to
    /// be gone. `call` gives the session back.
    fn call<T, X>(
        &mut self,
        caller: &Caller<'a, K>,
        until: u64,
        mut call: impl FnMut(Session<'a, K>, &CallOptions) -> (Session<'a, K>, Result<T, Ended<X>>),
    ) -> Result<T, Option<X>> {
        let now = caller.kernel.now();
        if now >= until {
            return Err(None);
        }
        let by = now.saturating_add(caller.timing.counts(WITHIN)).min(until);
        let options = CallOptions::new(Until::At(by).deadline());
        for _ in 0..2 {
            let (session, was_there) = match self.session.take() {
                Some(session) => (session, true),
                None => (self.bind(caller, by).ok_or(None)?, false),
            };
            let (session, got) = call(session, &options);
            match got {
                Err(Ended::Gone) if self.grant.is_some() => {
                    drop(session);
                    if !was_there {
                        break;
                    }
                }
                got => {
                    self.session = Some(session);
                    return got.map_err(|e| match e {
                        Ended::Said(said) => Some(said),
                        Ended::Gone | Ended::Silent => None,
                    });
                }
            }
        }
        Err(None)
    }
}

/// `$held.call` with this method, which is asked as `$request`. `$got` turns
/// the reply into something that lasts, and `$said` an error of the interface's.
macro_rules! ask {
    ($self:ident.$held:ident, $($rest:tt)*) => {
        ask!($self, $self.$held, $($rest)*)
    };
    ($self:ident, $held:expr, $of:ident.$method:ident($request:expr), is_read: $is_read:expr,
     $got:expr, $said:expr) => {
        $held
            .call(&$self.caller, $self.until, |channel, options| {
                let mut client = $of::Client { channel };
                let got = match client.$method(options, $request) {
                    Ok(reply) => Ok($got(reply)),
                    Err(e) => Err(Ended::of(&e, $is_read, $said)),
                };
                (client.channel, got)
            })
    };
}

fn from_place(from: u16) -> status::methods::entries::Request<'static> {
    status::methods::entries::Request {
        from,
        unknown_: u(),
    }
}

fn page(r: status::methods::entries::Reply<'_>) -> (Vec<Entry>, Option<u16>) {
    let own = |s: idl_rt::view::Str<'_>| String::from(&*s);
    let entry = |e: status::types::Entry<'_>| Entry {
        name: own(e.name),
        kind: t::ServerKind(e.kind.0),
        state: t::ServerState(e.state.0),
        since: e.since,
        note: e.note.map(own),
        run: e.run,
        restarts: e.restarts,
        ended: e.ended.map(own),
    };
    (r.entries.iter().map(entry).collect(), r.next)
}

/// For a method without errors of its own.
fn none<E>(_: &E) -> Option<NoAnswer> {
    None
}

fn silent<X>(_: Option<X>) -> NoAnswer {
    NoAnswer
}

fn u() -> Unknown<'static> {
    Unknown::default()
}

/// How sure the node is of the date.
#[derive(Clone, Debug, PartialEq)]
pub struct Dated {
    pub state: t::State,
    pub time: Option<t::Date>,
    pub uncertainty: Option<u64>,
    pub floor: t::Date,
    /// The count when the answer came.
    pub at: u64,
}

/// Why a time wasn't set.
#[derive(Clone, Debug, PartialEq)]
pub enum NotSet {
    BeforeBuild(t::Date),
    BeforeFloor(t::Date),
    BadMoment,
    Loading,
    ClockMoved,
    NoAnswer,
}

/// Where the node is on the network.
#[derive(Clone, Debug, PartialEq)]
pub struct Network {
    pub link_up: bool,
    pub addresses: Vec<t::OwnAddress<'static>>,
    pub dns: Vec<t::Ip<'static>>,
}

/// One of the node's servers, as the root server says it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub kind: t::ServerKind,
    pub state: t::ServerState,
    /// A count.
    pub since: Option<u64>,
    pub note: Option<String>,
    pub run: u16,
    pub restarts: u16,
    pub ended: Option<String>,
}

/// Why no shutdown began.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotShut {
    /// Another runs already.
    UnderWay(t::Kind, t::Reason),
    NoAnswer,
}

/// A page of the node's fonts.
#[derive(Clone, Debug, PartialEq)]
pub struct Fonts {
    pub fonts: Vec<t::Font<'static>>,
    pub next: Option<u8>,
    pub windows: String,
    pub chosen: Option<String>,
    pub refused: u8,
    pub checking: bool,
}

/// A page of the files on the font disk.
#[derive(Clone, Debug, PartialEq)]
pub struct FontDisk {
    pub state: t::DiskState,
    pub files: Vec<t::Offer<'static>>,
    pub more: bool,
}

/// What a person wants of the node's fonts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FontWish {
    Load(String),
    Remove(String),
    /// Without a name it is the system's own.
    Choose(Option<String>),
}

/// Why none of that began.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotBegun {
    Busy,
    NoAnswer,
}

/// How it goes.
#[derive(Clone, Debug, PartialEq)]
pub struct FontTask {
    pub progress: t::Progress,
    pub problem: Option<t::FontProblem>,
    pub family: Option<String>,
}

/// The font service has other fonts by now.
struct Changed;
struct NoSuchTask;

/// What the node manager holds of the others: no person ever gets it.
pub struct Given<'a, K: Kernel> {
    /// Bind grants on the time service, for the groups `read` of `aspis.time`
    /// and `confirm` of `aspis.time.control`, and on the IP server, for
    /// `observe` of `aspis.net.udp`.
    pub time: CSlot,
    pub control: CSlot,
    pub network: CSlot,
    /// A bind grant on the font service, for the groups `read` and `change` of
    /// `aspis.font`. None on a node without one.
    pub fonts: Option<CSlot>,
    /// Sessions of the root server's: of `aspis.status`, and of `aspis.root`
    /// with the group `shutdown`.
    pub status: Session<'a, K>,
    pub root: Session<'a, K>,
    /// A bind grant on the process manager, for the group `read` of
    /// `aspis.status`, if the node has one.
    pub programs: Option<CSlot>,
}

/// The other servers (module docs).
pub struct Others<'a, K: Kernel> {
    pub caller: Caller<'a, K>,
    /// The count at which the time of the request that is served is over.
    until: u64,
    time: Held<'a, K>,
    control: Held<'a, K>,
    network: Held<'a, K>,
    /// The font service: what everybody may see there, and what changes it.
    fonts: Held<'a, K>,
    changes: Held<'a, K>,
    status: Held<'a, K>,
    root: Held<'a, K>,
    programs: Option<Held<'a, K>>,
}

impl<'a, K: Kernel> Others<'a, K> {
    /// Nobody is called yet.
    pub fn new(caller: &Caller<'a, K>, given: Given<'a, K>) -> Self {
        Others {
            caller: caller.clone(),
            until: 0,
            time: Held::bound(given.time, &time::META, "read"),
            control: Held::bound(given.control, &control::META, "confirm"),
            network: Held::bound(given.network, &udp::META, "observe"),
            fonts: Held::new(given.fonts, &font::META, "read"),
            changes: Held::new(given.fonts, &font::META, "change"),
            status: Held::given(given.status, &status::META, "read"),
            root: Held::given(given.root, &root::META, "shutdown"),
            programs: (given.programs).map(|grant| Held::bound(grant, &status::META, "read")),
        }
    }

    /// A request begins, whose calls have [`TOGETHER`]. Before the first nobody
    /// is asked anything.
    pub fn begin(&mut self) {
        let now = self.caller.kernel.now();
        self.until = now.saturating_add(self.caller.timing.counts(TOGETHER));
    }

    pub fn time(&mut self) -> Result<Dated, NoAnswer> {
        let request = time::methods::status::Request { unknown_: u() };
        let got = |r: time::methods::status::Reply<'_>| Dated {
            state: t::State(r.state.0),
            time: r.time.map(|d| date(d.seconds, d.nanos)),
            uncertainty: r.uncertainty,
            floor: date(r.floor.seconds, r.floor.nanos),
            at: 0,
        };
        let dated = ask!(self.time, time.status(request.clone()), is_read: true, got, none);
        let dated = dated.map_err(silent)?;
        let at = self.caller.kernel.now();
        Ok(Dated { at, ..dated })
    }

    /// The reply as `aspis.node` has it.
    pub fn clock(&mut self) -> Result<node::methods::clock::Reply<'static>, NoAnswer> {
        let request = control::methods::clock::Request { unknown_: u() };
        let got = |r: control::methods::clock::Reply<'_>| node::methods::clock::Reply {
            time: r.time.map(|d| date(d.seconds, d.nanos)),
            at: r.at,
            trusted: r.trusted,
            problem: r.problem.map(|p| t::Problem(p.0)),
            store: t::StoreState(r.store.0),
            confirmed: r.confirmed,
            durable: r.durable,
            unknown_: u(),
        };
        ask!(self.control, control.clock(request.clone()), is_read: true, got, none).map_err(silent)
    }

    /// Vouches for a time. The answer is its number.
    pub fn confirm(&mut self, time: Date, at: u64, go_back: bool) -> Result<u64, NotSet> {
        use control::errors::Error;

        let request = control::methods::confirm::Request {
            time: time.into(),
            at,
            go_back,
            unknown_: u(),
        };
        let said = |e: &Error<'_>| match e {
            Error::BeforeBuild(d) => {
                let d = &d.build;
                Some(NotSet::BeforeBuild(date(d.seconds, d.nanos)))
            }
            Error::BeforeFloor(d) => {
                let d = &d.floor;
                Some(NotSet::BeforeFloor(date(d.seconds, d.nanos)))
            }
            Error::BadMoment(_) => Some(NotSet::BadMoment),
            Error::Loading(_) => Some(NotSet::Loading),
            Error::ClockMoved(_) => Some(NotSet::ClockMoved),
            _ => None,
        };
        let got = |r: control::methods::confirm::Reply<'_>| r.number;
        ask!(self.control, control.confirm(request.clone()), is_read: false, got, said)
            .map_err(|e| e.unwrap_or(NotSet::NoAnswer))
    }

    pub fn network(&mut self) -> Result<Network, NoAnswer> {
        let request = udp::methods::state::Request { unknown_: u() };
        let got = |r: udp::methods::state::Reply<'_>| Network {
            link_up: r.link_up,
            addresses: (r.addresses.iter())
                .map(|a| t::OwnAddress {
                    address: ip(&a.address),
                    state: t::u3::AddressState(a.state.0),
                })
                .collect(),
            dns: r.dns.iter().map(|a| ip(&a)).collect(),
        };
        ask!(self.network, udp.state(request.clone()), is_read: true, got, none).map_err(silent)
    }

    /// The servers from this place on, as many as one answer has, and the place
    /// to go on from.
    pub fn entries(&mut self, from: u16) -> Result<(Vec<Entry>, Option<u16>), NoAnswer> {
        let request = from_place(from);
        ask!(self.status, status.entries(request.clone()), is_read: true, page, none)
            .map_err(silent)
    }

    /// The same of the programs that the process manager started. A node without
    /// one has none.
    pub fn programs(&mut self, from: u16) -> Result<(Vec<Entry>, Option<u16>), NoAnswer> {
        let Some(held) = &mut self.programs else {
            return Ok((Vec::new(), None));
        };
        let request = from_place(from);
        ask!(self, held, status.entries(request.clone()), is_read: true, page, none).map_err(silent)
    }

    /// The node's fonts from this place on, as many as one answer has. **All are
    /// of one moment:** if they change meanwhile, it begins again, a few times.
    pub fn fonts(&mut self, from: u8) -> Result<Fonts, NoAnswer> {
        for _ in 0..CHANGES {
            if let Some(fonts) = self.fonts_now(from)? {
                return Ok(fonts);
            }
        }
        Err(NoAnswer)
    }

    /// The same, or none if they changed meanwhile.
    fn fonts_now(&mut self, from: u8) -> Result<Option<Fonts>, NoAnswer> {
        let own = |s: Str<'_>| String::from(&*s);
        let request = font::methods::state::Request { unknown_: u() };
        let got = |r: font::methods::state::Reply<'_>| {
            let page = Fonts {
                fonts: Vec::new(),
                next: None,
                windows: own(r.mono),
                chosen: r.chosen.map(own),
                refused: r.refused,
                checking: r.checking,
            };
            (page, r.generation)
        };
        let state = ask!(self.fonts, font.state(request.clone()), is_read: true, got, none);
        let (mut page, generation) = state.map_err(silent)?;
        let mut at = from;
        loop {
            let request = font::methods::list::Request {
                generation,
                from: at,
                unknown_: u(),
            };
            let got = |r: font::methods::list::Reply<'_>| {
                let font = |f: font::types::Font<'_>| t::Font {
                    family: Str::Owned(own(f.family)),
                    weight: f.weight,
                    italic: f.italic,
                    monospaced: f.monospaced,
                    shipped: f.shipped,
                    unknown_: u(),
                };
                let fonts: Vec<_> = r.fonts.iter().map(font).collect();
                (fonts, r.more)
            };
            let said = |e: &font::errors::Error<'_>| match e {
                font::errors::Error::Changed(_) => Some(Changed),
                _ => None,
            };
            let list = ask!(self.fonts, font.list(request.clone()), is_read: true, got, said);
            let (fonts, more) = match list {
                Ok(got) => got,
                Err(Some(Changed)) => return Ok(None),
                Err(None) => return Err(NoAnswer),
            };
            let here = fonts.len();
            // Whole pages of the font service's, so that its places are these.
            if page.fonts.len().saturating_add(here) > node::consts::MAX_FONTS as usize {
                page.next = Some(at);
                return Ok(Some(page));
            }
            page.fonts.extend(fonts);
            let next = u8::try_from(here).ok().and_then(|n| at.checked_add(n));
            match next {
                Some(next) if more && next > at => at = next,
                _ => return Ok(Some(page)),
            }
        }
    }

    /// The files on the font disk from this place on.
    pub fn font_disk(&mut self, from: u8) -> Result<FontDisk, NoAnswer> {
        let request = font::methods::offers::Request {
            from,
            unknown_: u(),
        };
        let got = |r: font::methods::offers::Reply<'_>| FontDisk {
            state: t::DiskState(r.disk.0),
            files: (r.files.iter())
                .map(|f| t::Offer {
                    file: Str::Owned(String::from(&*f.file)),
                    octets: f.octets,
                    is_loaded: f.is_loaded,
                    unknown_: u(),
                })
                .collect(),
            more: r.more,
        };
        // At the most the disk is read once more.
        ask!(self.changes, font.offers(request.clone()), is_read: true, got, none).map_err(silent)
    }

    /// Has the font service begin what `by` wants, and answers the task's number.
    pub fn change_fonts(&mut self, wish: &FontWish, by: Option<[u8; 32]>) -> Result<u32, NotBegun> {
        use font::{errors::Error, methods as m};

        let said = |e: &Error<'_>| match e {
            Error::Busy(_) => Some(NotBegun::Busy),
            _ => None,
        };
        let begun = match wish {
            FontWish::Load(file) => {
                // Without the time service there is no date, and still a font.
                let at = self.time().ok().and_then(|now| now.time);
                let request = m::load::Request {
                    file: Str::Borrowed(file),
                    by,
                    at: at.map(|at| at.seconds),
                    unknown_: u(),
                };
                let got = |r: m::load::Reply<'_>| r.task;
                ask!(self.changes, font.load(request.clone()), is_read: false, got, said)
            }
            FontWish::Remove(family) => {
                let request = m::remove::Request {
                    family: Str::Borrowed(family),
                    unknown_: u(),
                };
                let got = |r: m::remove::Reply<'_>| r.task;
                ask!(self.changes, font.remove(request.clone()), is_read: false, got, said)
            }
            FontWish::Choose(family) => {
                let request = m::choose::Request {
                    family: family.as_deref().map(Str::Borrowed),
                    unknown_: u(),
                };
                let got = |r: m::choose::Reply<'_>| r.task;
                ask!(self.changes, font.choose(request.clone()), is_read: false, got, said)
            }
        };
        begun.map_err(|e| e.unwrap_or(NotBegun::NoAnswer))
    }

    /// How a task goes. None if the font service knows nothing of it.
    pub fn font_task(&mut self, task: u32) -> Result<Option<FontTask>, NoAnswer> {
        let request = font::methods::task::Request {
            task,
            unknown_: u(),
        };
        let got = |r: font::methods::task::Reply<'_>| FontTask {
            progress: t::Progress(r.progress.0),
            problem: r.problem.map(|p| t::FontProblem(p.0)),
            family: r.family.map(|f| String::from(&*f)),
        };
        let said = |e: &font::errors::Error<'_>| match e {
            font::errors::Error::NoTask(_) => Some(NoSuchTask),
            _ => None,
        };
        let task = ask!(self.changes, font.task(request.clone()), is_read: true, got, said);
        match task {
            Ok(task) => Ok(Some(task)),
            Err(Some(NoSuchTask)) => Ok(None),
            Err(None) => Err(NoAnswer),
        }
    }

    /// Shuts the node down, because a person asked.
    pub fn shutdown(&mut self, kind: t::Kind) -> Result<(), NotShut> {
        use root::errors::Error;

        let request = root::methods::shutdown::Request {
            kind: match kind {
                t::Kind::Off => root::types::Kind::Off,
                t::Kind::Reset => root::types::Kind::Reset,
            },
            reason: root::types::Reason::OPERATOR,
            within_ms: None,
            unknown_: u(),
        };
        let said = |e: &Error<'_>| match e {
            Error::UnderWay(d) => {
                let kind = match d.kind {
                    root::types::Kind::Off => t::Kind::Off,
                    root::types::Kind::Reset => t::Kind::Reset,
                };
                Some(NotShut::UnderWay(kind, t::Reason(d.reason.0)))
            }
            _ => None,
        };
        let got = |_: root::methods::shutdown::Reply<'_>| ();
        ask!(self.root, root.shutdown(request.clone()), is_read: false, got, said)
            .map_err(|e| e.unwrap_or(NotShut::NoAnswer))
    }
}

/// `aspis.node`'s copy of the type.
pub(crate) fn date(seconds: i64, nanos: u32) -> t::Date {
    t::Date { seconds, nanos }
}

fn ip(a: &idl_rt::view::Array<'_, u8, 16>) -> t::Ip<'static> {
    idl_rt::view::IntoOwned::into_owned(a.clone())
}

/// A list of an answer's.
pub(crate) fn list<T>(all: Vec<T>) -> Seq<'static, T> {
    Seq::Owned(all)
}
