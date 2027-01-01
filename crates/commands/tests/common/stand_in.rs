// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One server that stands in for two: `aspis.node/1` and `aspis.people/1`, with
//! fixed answers in small pages. It allocates nothing and needs no `std`, so the
//! programs of the in-QEMU tests include this same file.
//!
//! What it says is made up: the people, the addresses and the lines of a log.
//! Every answer fits a kernel message.

use core::array::from_fn;

use aspis_call::{
    authorize::Objects,
    limits::{Bound, Limits, Served, Table},
    server::{Host, Service},
    session::Object,
    stream::BatchWriter,
    streams::{Pulled, Source},
};
use aspis_interfaces::aspis::{
    node::v1::{
        self as node,
        errors::{Error, detail},
        methods as m,
        types::{
            Date, DiskState, Font, FontProblem, Ip, Kind, Level, Line, Offer, OwnAddress, Place,
            Progress, Reason, Server, ServerKind, ServerState, State, u3::AddressState,
        },
    },
    people::v1::{
        self as people,
        errors::Error as PeopleError,
        methods as p,
        types::{Account, AccountState, OpenLogin, OwnLogin},
    },
};
use aspis_rt::slots::CSlot;
use idl_rt::{
    channel::{Ctx, Fail, Request, Responder},
    error::RpcError,
    rpc::v1::errors::detail::{Internal, MethodNotGranted},
    view::{Array, Seq, Str, Unknown},
};

/// What it serves. A session of the first is one of the node, and of the second
/// one of the realm's people.
pub static SERVED: [Served; 2] = [
    Served {
        meta: &node::META,
        highest_minor: node::MINOR,
    },
    Served {
        meta: &people::META,
        highest_minor: people::MINOR,
    },
];
const PEOPLE: u8 = 1;

/// Its limits, for three grants. **Whoever serves these for a whole session of
/// dm's needs so many sessions for one client:** dm keeps one for each set of
/// groups that a command asks for, and hands a copy to each line that runs.
pub const LIMITS: Limits = Limits {
    slots: 128,
    runtime_slots: 16,
    grants: 3,
    issued: 1,
    badges: Bound { floor: 2, max: 24 },
    held: Bound { floor: 0, max: 0 },
    streams: Bound { floor: 0, max: 0 },
    cells: Table {
        total: 64,
        floor: 2,
        max: 32,
    },
    marks: Table {
        total: 0,
        floor: 0,
        max: 0,
    },
    badges_per_session: 4,
    cells_per_badge: 6,
    marks_per_badge: 0,
    streams_per_session: 0,
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 4,
};
/// The runtime's tables for these: the grants, the accounts, and the badges and
/// cells of all of them.
pub const GRANTS: usize = LIMITS.grants as usize;
pub const ACCOUNTS: usize = 1 + GRANTS + LIMITS.issued as usize;
pub const BADGES: usize = ACCOUNTS * LIMITS.badges.max as usize;
pub const CELLS: usize = LIMITS.cells.total as usize;

/// 2026-12-24 14:02:11 UTC.
pub const NOW: i64 = 1_798_120_931;
/// 09:00:00 of the day before.
pub const FLOOR: i64 = 1_798_016_400;

#[allow(dead_code, reason = "not every program that has this file uses each")]
/// What it does with a call instead of what the interface says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Instead {
    /// The caller may not do that.
    Forbids,
    /// It fails, and nobody knows how far it came.
    Fails,
    /// Its pages lead back to themselves.
    Circles,
    /// The node does what it is asked, and says that the server behind it gave
    /// no answer.
    NoAnswer,
}

/// The server (module docs). A test sets what it is to say.
pub struct StandIn {
    pub instead: Option<Instead>,
    pub state: State,
    /// The date, if it has one.
    pub now: Option<i64>,
    pub floor: i64,
    /// How many lines of the log are lost on each page.
    pub lost: u64,
    /// A shutdown runs already.
    pub under_way: bool,
    /// The last time that somebody vouched for, with its count.
    pub set: Option<(i64, u64)>,
    pub shut: Option<Kind>,
    pub fonts: Fonts,
    // The answer that is out, since a reply only borrows its lists.
    servers: [Server<'static>; PAGE],
    lines: [Line<'static>; PAGE],
    addresses: [OwnAddress<'static>; 3],
    dns: [Ip<'static>; 1],
    logins: [OpenLogin<'static>; PAGE],
    own: [OwnLogin<'static>; 2],
    accounts: [Account<'static>; PAGE],
    shown: [Font<'static>; PAGE],
    files: [Offer<'static>; PAGE],
}

/// What it says of the node's fonts. One can be loaded.
#[derive(Clone, Copy, Debug)]
pub struct Fonts {
    pub loaded: bool,
    /// Somebody chose that one for windows.
    pub chosen: bool,
    pub refused: u8,
    pub checking: bool,
    pub disk: DiskState,
    /// How often it says that the disk is being read, and that a task runs.
    pub waits: u8,
    /// Another task runs.
    pub busy: bool,
    /// It knows nothing of its task.
    pub forgets: bool,
    /// The next task ends with this, whatever it is.
    pub fails: Option<FontProblem>,
    /// Of the task that runs: how often it still says so, and its end.
    task: (u8, Option<FontProblem>),
}

#[allow(dead_code, reason = "not every program that has this file types lines")]
impl Fonts {
    /// What `typed.txt` says of them after `! fonts `, in its words. False if one
    /// of them means nothing.
    pub fn arrange(&mut self, words: &str) -> bool {
        words.split(' ').all(|word| {
            match word {
                "no-disk" => self.disk = DiskState::NONE,
                "bad-disk" => self.disk = DiskState::UNREADABLE,
                "quick" => self.waits = 0,
                "busy" => self.busy = true,
                "forgets" => self.forgets = true,
                "refused" => self.refused = 1,
                "checking" => self.checking = true,
                "right" => self.fails = None,
                number => match number.parse() {
                    Ok(number) => self.fails = Some(FontProblem(number)),
                    Err(_) => return false,
                },
            }
            true
        })
    }
}

const LOADED: &str = "Courier Prime";
const SYSTEMS: [(&str, bool); 2] = [("Noto Sans", false), ("Noto Sans Mono", true)];
static FILES: [(&str, u32); 3] = [
    ("courier.ttf", 74_012),
    ("letter.ttf", 900),
    ("story.ttf", 41),
];

fn font(n: usize) -> Font<'static> {
    let system = SYSTEMS.get(n);
    let (family, monospaced) = system.copied().unwrap_or((LOADED, true));
    Font {
        family: family.into(),
        weight: 400,
        italic: false,
        monospaced,
        shipped: system.is_some(),
        unknown_: u(),
    }
}

fn file(n: usize, loaded: bool) -> Offer<'static> {
    let (file, octets) = FILES[n % FILES.len()];
    Offer {
        file: file.into(),
        octets,
        is_loaded: n == 0 && loaded,
        unknown_: u(),
    }
}

/// How many are on a page.
const PAGE: usize = 2;

fn u() -> Unknown<'static> {
    Unknown::default()
}

fn date(seconds: i64) -> Date {
    Date { seconds, nanos: 0 }
}

/// A server's name, its kind, its state, when that began before now, its note,
/// its run, how often it was started again, and how it ended.
type Row = (
    &'static str,
    ServerKind,
    ServerState,
    Option<i64>,
    Option<&'static str>,
    u16,
    Option<&'static str>,
);
static SERVERS: [Row; 5] = [
    (
        "storage",
        ServerKind::SERVER,
        ServerState::RUNNING,
        Some(249),
        None,
        1,
        None,
    ),
    (
        "names",
        ServerKind::SERVER,
        ServerState::RUNNING,
        Some(248),
        None,
        2,
        Some("it no longer answered"),
    ),
    (
        "network-time",
        ServerKind::SERVER,
        ServerState::WAITING,
        Some(0),
        Some("network"),
        1,
        None,
    ),
    (
        "clock-face",
        ServerKind::PROGRAM,
        ServerState::RUNNING,
        Some(100_000),
        None,
        1,
        None,
    ),
    (
        "printer",
        ServerKind::SERVER,
        ServerState::NOT_STARTED,
        None,
        None,
        0,
        None,
    ),
];

/// When it was written before now, how bad it is, who wrote it, and what it
/// says.
type Said = (Option<i64>, Level, &'static str, &'static str);
static LOG: [Said; 6] = [
    (None, Level::INFO, "kernel", "4 cores are up"),
    (Some(249), Level::NOTICE, "storage", "the store is open"),
    (
        Some(200),
        Level::ERROR,
        "names",
        "a tab\tand a turn \u{202e}",
    ),
    (
        Some(60),
        Level::WARNING,
        "network-time",
        "no answer from the network",
    ),
    (Some(30), Level::DEBUG, "storage", "a storage running well"),
    (
        Some(0),
        Level::WARNING,
        "network-time",
        "no answer from the network",
    ),
];

const FIRST: [u8; 16] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0x4c, 0xde, 0x8f, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
];
const SECOND: [u8; 16] = [
    0x77, 0x23, 0x45, 0x67, 0x89, 0xab, 0x4c, 0xde, 0x8f, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
];

/// A person's ID: a principal of the first node's.
pub const fn person(n: u8) -> [u8; 32] {
    let mut id = [0; 32];
    let mut i = 0;
    while i < 16 {
        id[i] = FIRST[i];
        i += 1;
    }
    id[17] = 3;
    id[23] = n;
    id[31] = n;
    id
}

static PERSONS: [([u8; 32], Option<&str>, AccountState); 3] = [
    (person(1), Some("ada"), AccountState::ACTIVE),
    (person(2), Some("ben"), AccountState::SUSPENDED),
    (person(3), None, AccountState::WAITING),
];
/// Who is logged in, where, and since when before now.
static LOGINS: [(usize, [u8; 16], Option<i64>); 3] = [
    (0, FIRST, Some(151)),
    (2, FIRST, None),
    (0, SECOND, Some(100_000)),
];

fn server(n: usize, now: Option<i64>) -> Server<'static> {
    let (name, kind, state, before, note, run, ended) = SERVERS[n % SERVERS.len()];
    Server {
        name: name.into(),
        kind,
        state,
        since: now.zip(before).map(|(now, before)| date(now - before)),
        note: note.map(Into::into),
        run,
        restarts: run.saturating_sub(1),
        ended: ended.map(Into::into),
        unknown_: u(),
    }
}

fn line(n: usize) -> Line<'static> {
    let (before, level, writer, text) = LOG[n % LOG.len()];
    Line {
        time: before.map(|before| date(NOW - before)),
        level,
        writer: writer.into(),
        text: text.into(),
        unknown_: u(),
    }
}

fn login(n: usize) -> OpenLogin<'static> {
    let (who, node, before) = LOGINS[n % LOGINS.len()];
    let (person, name, _) = PERSONS[who];
    OpenLogin {
        person,
        name: name.map(Into::into),
        node,
        since: before.map(|before| people::types::Date {
            seconds: NOW - before,
            nanos: 0,
        }),
        unknown_: u(),
    }
}

fn account(n: usize) -> Account<'static> {
    let (person, name, state) = PERSONS[n % PERSONS.len()];
    Account {
        person,
        name: name.map(Into::into),
        state,
        unknown_: u(),
    }
}

const fn ip(first: [u8; 2], last: [u8; 6]) -> [u8; 16] {
    let mut all = [0; 16];
    all[0] = first[0];
    all[1] = first[1];
    if first[0] == 0x20 {
        all[2] = 0x0d;
        all[3] = 0xb8;
    }
    let mut i = 0;
    while i < 6 {
        all[10 + i] = last[i];
        i += 1;
    }
    all
}
static ADDRESSES: [([u8; 16], AddressState); 3] = [
    (
        ip([0x20, 0x01], [0, 0, 0, 0, 0, 0x52]),
        AddressState::PREFERRED,
    ),
    (
        ip([0xfe, 0x80], [0, 0, 0, 0, 0, 0x52]),
        AddressState::TENTATIVE,
    ),
    // An IPv4 address, as IPv6 writes it.
    (ip([0, 0], [0xff, 0xff, 192, 0, 2, 7]), AddressState(9)),
];

static DNS: [u8; 16] = ip([0x20, 0x01], [0, 0, 0, 0, 0, 1]);

impl StandIn {
    pub fn new() -> StandIn {
        StandIn {
            instead: None,
            state: State::SYNCHRONIZED,
            now: Some(NOW),
            floor: FLOOR,
            lost: 0,
            under_way: false,
            set: None,
            shut: None,
            fonts: Fonts {
                loaded: false,
                chosen: false,
                refused: 0,
                checking: false,
                disk: DiskState::READY,
                waits: 1,
                busy: false,
                forgets: false,
                fails: None,
                task: (0, None),
            },
            servers: from_fn(|n| server(n, None)),
            lines: from_fn(line),
            addresses: from_fn(|n| OwnAddress {
                address: Array(Seq::Slice(&ADDRESSES[n].0)),
                state: ADDRESSES[n].1,
            }),
            dns: [Array(Seq::Slice(&DNS))],
            logins: from_fn(login),
            own: from_fn(|n| OwnLogin {
                node: LOGINS[2 * n].1,
                since: login(2 * n).since,
                unknown_: u(),
            }),
            accounts: from_fn(account),
            shown: from_fn(font),
            files: from_fn(|n| file(n, false)),
        }
    }

    /// A change of the fonts begins. It is done at once if nothing is wrong, and
    /// the task says so later.
    fn begins<'a>(
        &mut self,
        wrong: Option<FontProblem>,
        what: impl FnOnce(&mut Fonts),
    ) -> Answer<'a, u32> {
        self.answers()?;
        if self.fonts.busy {
            return Err(Fail::app(Error::FontsBusy(detail::FontsBusy {
                unknown_: u(),
            })));
        }
        let wrong = self.fonts.fails.or(wrong);
        if wrong.is_none() {
            what(&mut self.fonts);
        }
        self.fonts.task = (self.fonts.waits, wrong);
        self.is_answered()?;
        Ok(7)
    }

    /// Before each call: what it does instead, if that is no answer.
    fn answers<'a, E>(&self) -> Result<(), Fail<'a, E>> {
        Err(Fail::rpc(match self.instead {
            Some(Instead::Forbids) => {
                RpcError::MethodNotGranted(MethodNotGranted { unknown_: u() })
            }
            Some(Instead::Fails) => RpcError::Internal(Internal { unknown_: u() }),
            Some(Instead::Circles | Instead::NoAnswer) | None => return Ok(()),
        }))
    }

    /// At the end of each of the node's methods.
    fn is_answered<'a>(&self) -> Result<(), Fail<'a, Error<'a>>> {
        match self.instead {
            Some(Instead::NoAnswer) => Err(Fail::app(Error::NoAnswer(detail::NoAnswer {
                unknown_: u(),
            }))),
            _ => Ok(()),
        }
    }

    fn circles(&self) -> bool {
        self.instead == Some(Instead::Circles)
    }
}

impl Source for StandIn {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        Pulled::Batch
    }

    fn ended(&mut self, _: u64) {}
}

/// The one object of both interfaces, which has no ID.
struct Itself;

impl Objects for Itself {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        object.is_none().then_some(Object::Unnamed)
    }
}

impl Service<CSlot> for StandIn {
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
        if served == PEOPLE {
            people::dispatch(self, req, resp);
        } else {
            node::dispatch(self, req, resp);
        }
    }
}

type Answer<'a, T> = Result<T, Fail<'a, Error<'a>>>;

impl node::Server for StandIn {
    type Cap = CSlot;

    fn time<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::time::Request<'a>,
    ) -> Answer<'a, m::time::Reply<'a>> {
        self.answers()?;
        self.is_answered()?;
        Ok(m::time::Reply {
            state: self.state,
            time: self.now.map(date),
            uncertainty: self.now.map(|_| 119_000_001),
            floor: date(self.floor),
            unknown_: u(),
        })
    }

    /// No command asks for this one.
    fn clock<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::clock::Request<'a>,
    ) -> Answer<'a, m::clock::Reply<'a>> {
        Err(Fail::rpc(RpcError::Internal(Internal { unknown_: u() })))
    }

    fn set_time<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::set_time::Request<'a>,
    ) -> Answer<'a, m::set_time::Reply<'a>> {
        self.answers()?;
        if req.time.seconds < self.floor && !req.go_back {
            return Err(Fail::app(Error::BeforeFloor(detail::BeforeFloor {
                floor: date(self.floor),
                unknown_: u(),
            })));
        }
        self.set = Some((req.time.seconds, req.at));
        self.is_answered()?;
        Ok(m::set_time::Reply {
            number: 1,
            unknown_: u(),
        })
    }

    fn network<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::network::Request<'a>,
    ) -> Answer<'a, m::network::Reply<'a>> {
        self.answers()?;
        self.is_answered()?;
        Ok(m::network::Reply {
            link_up: true,
            addresses: Seq::Slice(&self.addresses),
            dns: Seq::Slice(&self.dns),
            unknown_: u(),
        })
    }

    fn servers<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::servers::Request<'a>,
    ) -> Answer<'a, m::servers::Reply<'a>> {
        self.answers()?;
        self.is_answered()?;
        let from = usize::from(req.from).min(SERVERS.len());
        let now = self.now;
        self.servers = from_fn(|n| server(from + n, now));
        let to = (from + PAGE).min(SERVERS.len());
        let next = (to < SERVERS.len()).then_some(to as u16);
        Ok(m::servers::Reply {
            servers: Seq::Slice(&self.servers[..to - from]),
            next: if self.circles() { Some(0) } else { next },
            unknown_: u(),
        })
    }

    fn logs<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::logs::Request<'a>,
    ) -> Answer<'a, m::logs::Reply<'a>> {
        self.answers()?;
        self.is_answered()?;
        if req.since.is_some() && self.now.is_none() {
            return Err(Fail::app(Error::NoDate(detail::NoDate { unknown_: u() })));
        }
        let since = req.since.map(|since| since.seconds);
        let fits = |n: &usize| {
            let (before, level, writer, _) = LOG[*n];
            req.writer.as_deref().is_none_or(|w| w == writer)
                && req.level.is_none_or(|least| level.0 >= least.0)
                && since.is_none_or(|t| before.is_some_and(|before| NOW - before >= t))
        };
        let from = match req.from {
            Some(place) => place.after as usize,
            None => {
                let mut all = (0..LOG.len()).rev().filter(fits);
                let last = usize::from(req.last).saturating_sub(1);
                // With fewer than that, the first that there is.
                all.nth(last).unwrap_or(0)
            }
        };
        let mut next = None;
        let mut len = 0;
        for n in (from..LOG.len()).filter(fits) {
            match self.lines.get_mut(len) {
                Some(to) => *to = line(n),
                None => {
                    next = Some(n);
                    break;
                }
            }
            len += 1;
        }
        let next = if self.circles() { Some(0) } else { next };
        Ok(m::logs::Reply {
            lines: Seq::Slice(&self.lines[..len]),
            next: next.map(|next| Place {
                after: next as u64,
                line: next as u64,
                until: LOG.len() as u64,
            }),
            lost: self.lost,
            unknown_: u(),
        })
    }

    fn shutdown<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::shutdown::Request<'a>,
    ) -> Answer<'a, m::shutdown::Reply<'a>> {
        self.answers()?;
        if self.under_way {
            return Err(Fail::app(Error::UnderWay(detail::UnderWay {
                kind: Kind::Off,
                reason: Reason::POWER_KEY,
                unknown_: u(),
            })));
        }
        self.shut = Some(req.kind);
        self.is_answered()?;
        Ok(m::shutdown::Reply { unknown_: u() })
    }

    fn fonts<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::fonts::Request<'a>,
    ) -> Answer<'a, m::fonts::Reply<'a>> {
        self.answers()?;
        self.is_answered()?;
        let Fonts { loaded, chosen, .. } = self.fonts;
        let all = SYSTEMS.len() + usize::from(loaded);
        let from = usize::from(req.from).min(all);
        self.shown = from_fn(|n| font(from + n));
        let to = (from + PAGE).min(all);
        let next = (to < all).then_some(to as u8);
        let is_used = loaded && chosen;
        Ok(m::fonts::Reply {
            fonts: Seq::Slice(&self.shown[..to - from]),
            next: if self.circles() { Some(0) } else { next },
            windows: if is_used { LOADED } else { SYSTEMS[1].0 }.into(),
            chosen: chosen.then(|| Str::from(LOADED)),
            refused: self.fonts.refused,
            checking: self.fonts.checking,
            unknown_: u(),
        })
    }

    fn font_disk<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::font_disk::Request<'a>,
    ) -> Answer<'a, m::font_disk::Reply<'a>> {
        self.answers()?;
        self.is_answered()?;
        let is_read = self.fonts.disk == DiskState::READY;
        let from = usize::from(req.from).min(FILES.len());
        let to = (from + PAGE).min(FILES.len());
        let (mut disk, mut count) = (self.fonts.disk, to - from);
        if is_read && self.fonts.waits > 0 {
            self.fonts.waits -= 1;
            disk = DiskState::LOOKING;
        }
        if disk != DiskState::READY || self.circles() {
            count = 0;
        }
        let loaded = self.fonts.loaded;
        self.files = from_fn(|n| file(from + n, loaded));
        Ok(m::font_disk::Reply {
            disk,
            files: Seq::Slice(&self.files[..count]),
            more: to < FILES.len() || self.circles(),
            unknown_: u(),
        })
    }

    fn load_font<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::load_font::Request<'a>,
    ) -> Answer<'a, m::load_font::Reply<'a>> {
        let wrong = match &*req.file {
            "courier.ttf" if self.fonts.loaded => Some(FontProblem::THERE_ALREADY),
            "courier.ttf" => None,
            "letter.ttf" => Some(FontProblem::LETTER),
            "story.ttf" => Some(FontProblem::NO_FONT),
            _ => Some(FontProblem::NO_FILE),
        };
        Ok(m::load_font::Reply {
            task: self.begins(wrong, |fonts| fonts.loaded = true)?,
            unknown_: u(),
        })
    }

    fn remove_font<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::remove_font::Request<'a>,
    ) -> Answer<'a, m::remove_font::Reply<'a>> {
        let wrong = match &*req.family {
            LOADED if self.fonts.loaded => None,
            name if SYSTEMS.iter().any(|(of, _)| *of == name) => Some(FontProblem::SHIPPED),
            _ => Some(FontProblem::NO_FAMILY),
        };
        Ok(m::remove_font::Reply {
            task: self.begins(wrong, |fonts| fonts.loaded = false)?,
            unknown_: u(),
        })
    }

    fn choose_font<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::choose_font::Request<'a>,
    ) -> Answer<'a, m::choose_font::Reply<'a>> {
        let family = req.family.as_deref();
        let wrong = match family {
            None => None,
            Some(LOADED) if self.fonts.loaded => None,
            Some("Noto Sans") => Some(FontProblem::NOT_MONOSPACED),
            Some(_) => Some(FontProblem::NO_FAMILY),
        };
        let chosen = family.is_some();
        Ok(m::choose_font::Reply {
            task: self.begins(wrong, |fonts| fonts.chosen = chosen)?,
            unknown_: u(),
        })
    }

    fn font_task<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::font_task::Request<'a>,
    ) -> Answer<'a, m::font_task::Reply<'a>> {
        self.answers()?;
        self.is_answered()?;
        if self.fonts.forgets || req.task != 7 {
            return Err(Fail::app(Error::NoFontTask(detail::NoFontTask {
                unknown_: u(),
            })));
        }
        let (waits, problem) = &mut self.fonts.task;
        let progress = match (*waits, *problem) {
            (1.., _) => Progress::RUNNING,
            (0, None) => Progress::DONE,
            (0, Some(_)) => Progress::FAILED,
        };
        let problem = problem.filter(|_| *waits == 0);
        *waits = waits.saturating_sub(1);
        Ok(m::font_task::Reply {
            progress: if self.instead == Some(Instead::Circles) {
                Progress(9)
            } else {
                progress
            },
            problem,
            family: Some(LOADED.into()),
            unknown_: u(),
        })
    }
}

type Told<'a, T> = Result<T, Fail<'a, PeopleError<'a>>>;

impl people::Server for StandIn {
    type Cap = CSlot;

    fn logins<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: p::logins::Request<'a>,
    ) -> Told<'a, p::logins::Reply<'a>> {
        self.answers()?;
        let from = (req.after as usize).min(LOGINS.len());
        self.logins = from_fn(|n| login(from + n));
        let to = (from + PAGE).min(LOGINS.len());
        let more = (to < LOGINS.len()).then_some(to as u64);
        Ok(p::logins::Reply {
            logins: Seq::Slice(&self.logins[..to - from]),
            more: if self.circles() { Some(0) } else { more },
            unknown_: u(),
        })
    }

    fn accounts<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: p::accounts::Request<'a>,
    ) -> Told<'a, p::accounts::Reply<'a>> {
        self.answers()?;
        let after = req.after.filter(|_| !self.circles());
        let mut all = PERSONS.iter();
        let from = all.position(|one| after.is_none_or(|after| one.0 > after));
        let from = from.unwrap_or(PERSONS.len());
        self.accounts = from_fn(|n| account(from + n));
        let to = (from + PAGE).min(PERSONS.len());
        Ok(p::accounts::Reply {
            accounts: Seq::Slice(&self.accounts[..to - from]),
            more: self.circles() || to < PERSONS.len(),
            unknown_: u(),
        })
    }

    fn me<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: p::me::Request<'a>,
    ) -> Told<'a, p::me::Reply<'a>> {
        self.answers()?;
        Ok(p::me::Reply {
            person: PERSONS[0].0,
            name: PERSONS[0].1.map(Into::into),
            logins: Seq::Slice(&self.own),
            groups: Seq::Slice(&[]),
            more: false,
            unknown_: u(),
        })
    }
}
