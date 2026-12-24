// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The process as a service. The order of its start is fixed:
//!
//! 1. The server, with its long messages. The root server gets its grant minter
//!    and a session of `aspis.lifecycle`, and hears that it is ready. **There is
//!    no tree yet,** and there may be none for long: a start that waited for one
//!    would fail with the authorization service.
//! 2. The node's copy of the tree, whose client binds nothing before its first
//!    step.
//! 3. Rounds, until something ends the server ([`Ended`]).
//!
//! **It takes the authorization service at its word about whom to trust**
//! ([`Roots::on_this_node`]), which only a program on the founding node may.
//! No other node has the realm's root certificate from elsewhere before C36.
//!
//! **Its log says nothing that a caller causes:** its start and its end, that
//! the tree got too old and that it is good again, what is wrong with its
//! service when that changes, and its counts from time to time. It never waits
//! for the log while it serves.

use aspis_call::{
    MAX_INLINE,
    grants::Groups,
    limits::{Bound, Limits, Table},
    loans::Loan,
    server::Issue,
    session::Object,
};
use aspis_interfaces::aspis::{lifecycle::v1 as lifecycle, pdp::v1 as pdp};
use aspis_pdp::{
    Pdp,
    cost::DATE_KEPT,
    life::Life,
    serve::{ByRole, Counts, Ended, LIFECYCLE, Newest, Node, SERVED, State, Trees},
};
use aspis_policy::{grants::Moment, roles::Roles};
use aspis_policy_load::tree::BOUNDS;
use aspis_rt::{
    interfaces::{
        eventcount::v1::Calls as _,
        log_ring::v1::{Calls as _, types::Level},
    },
    kernel::{Eventcount, LogRing, Memory},
    slots::CSlot,
    untyped::Object as Kind,
    window::{Area, Copier, Rw},
};
use aspis_session::{Buffer, Caller, Kernel as _, LongParts, Manager, Parts, Rt, Server, Until};
use aspis_time::{SECOND, client};
use aspis_tree_replica::{
    Next, Problem, Replica, Roots, Stale, Time,
    client::{Client, ROOM, Trouble},
    source::{Both, Clock},
};
use idl_rt::{
    cap::CapArg,
    kernel::Slot,
    meta::{InterfaceMeta, MethodMeta},
};
use std::{
    cell::Cell,
    fmt,
    hash::{BuildHasher as _, RandomState},
    time::Duration,
};

use crate::entropy::{Here, Process, RESTORED};

/// The endpoint that it serves on, by its name in the boot manifest.
const ENDPOINT: &str = "pdp";
/// Its grants on the authorization service and on the time service.
const TREE: &str = "tree";
const TIME: &str = "time";

const PAGE: usize = 4_096;

/// The status for [`Ended::Damaged`].
const DAMAGED: u64 = 3;
/// The status for [`Ended::Stopped`].
const STOPPED: u64 = 0;

/// The longest body of one side of the interface's methods.
const fn longest(meta: &InterfaceMeta, of_request: bool) -> usize {
    let mut most = 0;
    let mut rest: &[MethodMeta] = meta.methods;
    while let [method, more @ ..] = rest {
        let body = match &method.reply {
            _ if of_request => method.request.max,
            Some(reply) => reply.max,
            None => 0,
        };
        if body > most {
            most = body;
        }
        rest = more;
    }
    most as usize
}

/// The longest question, and the longest answer.
const ASKS: usize = longest(&pdp::META, true);
const GETS: usize = longest(&pdp::META, false);

/// The object managers of a node, each with a grant of its own.
const GRANTS: usize = 8;
/// One for each, the root server's and the server's own.
const ACCOUNTS: usize = GRANTS + 2;
const BADGES: usize = 57;
const CELLS: usize = 28;
const MARKS: usize = 24;

const LIMITS: Limits = Limits {
    // The buffers, the grants and the process's own objects have the rest of
    // its 128.
    slots: 88,
    runtime_slots: 16,
    grants: GRANTS as u8,
    // The root server's session.
    issued: 1,
    badges: Bound { floor: 2, max: 8 },
    held: Bound { floor: 1, max: 4 },
    streams: Bound { floor: 0, max: 0 },
    cells: Table {
        total: CELLS as u16,
        floor: 2,
        max: 8,
    },
    marks: Table {
        total: MARKS as u16,
        floor: 2,
        max: 8,
    },
    badges_per_session: 5,
    cells_per_badge: 6,
    marks_per_badge: 5,
    streams_per_session: 0,
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 4,
};
/// The buffers of long answers. A caller has one back as soon as it has read
/// its answer, so one is kept for each, and a few are for whoever has two
/// threads.
const SHARES: Table = Table {
    total: 14,
    floor: 1,
    max: 2,
};

type Tables<'s> = Server<'s, Rt, ByRole<'s>, GRANTS, ACCOUNTS, BADGES, 0, CELLS, MARKS>;

/// The number of the offer that an entry with `lifecycle` makes
/// (`aspis_boot::check::LIFECYCLE_OFFER`).
const LIFECYCLE_OFFER: u16 = 0;
/// How long a call to the root server may take.
const LIMIT: u64 = 20 * SECOND;
/// How often the counts go to the log, if they changed.
const COUNTED: Duration = Duration::from_secs(600);

// ---- The log ----------------------------------------------------------------

struct Log(LogRing);

impl Log {
    /// Whether the log took the line.
    fn try_say(&self, what: fmt::Arguments<'_>) -> bool {
        self.0.write(Level::INFO, &format!("pdp: {what}")).is_ok()
    }

    /// Waits for the log, up to a second: only at the start and at the end.
    fn say(&self, what: fmt::Arguments<'_>) {
        for _ in 0..50 {
            if self.try_say(what) {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

// ---- The date ---------------------------------------------------------------

/// Nanoseconds since the node began to count.
fn passed(caller: &Caller<'_, Rt>) -> u64 {
    caller.timing.nanoseconds(caller.kernel.now())
}

/// The last answer of the time service, in nanoseconds since 1970, and when it
/// came.
type LastDate = Cell<Option<(i128, u64)>>;

struct Date<'p> {
    caller: &'p Caller<'p, Rt>,
    time: client::Time<'p, Rt>,
    last: &'p LastDate,
}

impl Node for Date<'_> {
    fn date(&mut self) -> Option<Moment> {
        let by = self.caller.kernel.now() + self.caller.timing.counts(SECOND);
        let now = self.time.now(by).ok()?;
        let count = self.caller.timing.nanoseconds(now.at);
        self.last.set(Some((now.time.as_nanos(), count)));
        // The latest that it can be.
        let latest = now.time.plus(now.uncertainty).ok()?.as_nanos();
        Some(Moment {
            seconds: latest.div_euclid(i128::from(SECOND)).try_into().ok()?,
            nanos: latest.rem_euclid(i128::from(SECOND)).try_into().ok()?,
        })
    }
}

/// The date that the replica checks a certificate with: the server's last one,
/// so that a step of the replica's is one call.
struct LastKnown<'p> {
    caller: &'p Caller<'p, Rt>,
    last: &'p LastDate,
}

impl Clock for LastKnown<'_> {
    fn date(&mut self) -> Option<i64> {
        let (date, at) = self.last.get()?;
        let since = passed(self.caller).saturating_sub(at);
        if Duration::from_nanos(since) > DATE_KEPT {
            return None;
        }
        let now = date.saturating_add(since.into());
        now.div_euclid(i128::from(SECOND)).try_into().ok()
    }
}

// ---- The tree ---------------------------------------------------------------

type World<'p, F> = Both<Client<'p, Rt, F>, LastKnown<'p>>;

/// How often the service's eventcount is looked at. A thread can hear of an
/// advance while it waits for a message, but only if somebody with the right to
/// write to the thread binds the eventcount to it, and no process has that right
/// to its main thread (kernel specification, K63).
const LOOK: u64 = SECOND / 5;

/// The eventcount that the service's last session came with, and its count
/// when it was last looked at.
type Bell = Cell<Option<(CSlot, u64)>>;

/// The count of an eventcount. 0 if there is none any more: the replica then
/// hears from its session what is wrong.
fn count(bell: CSlot) -> u64 {
    Eventcount::from(Slot(bell.address)).read().unwrap_or(0)
}

/// The node's copy of the tree, which says in the log how it is doing.
struct Followed<'p, F> {
    replica: Replica<World<'p, F>>,
    bell: &'p Bell,
    log: &'p Log,
    /// What the log has of its troubles.
    said: (Option<Problem>, Option<Trouble>),
}

impl<F: FnMut(CSlot)> Trees for Followed<'_, F> {
    fn newest(&self, now: Time) -> Result<Newest<'_>, Stale> {
        Trees::newest(&self.replica, now)
    }

    fn changed(&mut self) {
        self.replica.changed();
    }

    fn next(&self, now: Time) -> Next {
        let next = self.replica.next(now);
        match self.bell.get() {
            Some((bell, seen)) if count(bell) != seen => Next::Now,
            Some(_) => next.min(Next::At(Time(now.0.saturating_add(LOOK)))),
            None => next,
        }
    }

    fn step(&mut self, now: Time) {
        if let Some((bell, seen)) = self.bell.get() {
            let count = count(bell);
            self.bell.set(Some((bell, count)));
            if count != seen {
                self.replica.changed();
            }
        }
        Trees::step(&mut self.replica, now);
        let problem = self.replica.problem();
        let trouble = self.replica.roots_mut().world().source.trouble();
        if self.said != (problem, trouble)
            && (self.log).try_say(format_args!("the tree: {problem:?}, {trouble:?}"))
        {
            self.said = (problem, trouble);
        }
    }
}

/// Whether questions are decided, for the log.
#[derive(Default, PartialEq, Eq)]
enum Doing {
    /// There is no tree that may be decided from, and never was.
    #[default]
    Waits,
    Decides,
    /// The tree got too old.
    Stale,
    /// Everything is denied, since a policy or a schema can't be read.
    Denies(String),
}

/// What the log has of the server.
#[derive(Default)]
struct Diary {
    doing: Doing,
    counts: Counts,
    at: Duration,
}

impl Diary {
    /// Says what has changed. The log may refuse, and then this comes again
    /// after the next round.
    fn writes<N, F>(&mut self, pdp: &Pdp<'_, Rt, N, Followed<'_, F>, Here<'_>>, log: &Log, now: u64)
    where
        N: Node,
        F: FnMut(CSlot),
    {
        let newest = pdp.trees().newest(Time(now));
        let (doing, line) = match (&newest, pdp.state()) {
            (Ok(tree), State::Ready) => {
                let line = format!("decides, from epoch {} on", tree.epoch);
                (Doing::Decides, line)
            }
            (Ok(_), State::Stopped(why)) => {
                let line = format!("denies everything: {why:?}");
                (Doing::Denies(line.clone()), line)
            }
            // It is being read.
            (Ok(_), _) => return,
            (Err(_), _) if self.doing == Doing::Waits => (Doing::Waits, String::new()),
            (Err(_), _) => (Doing::Stale, "its tree is too old".to_owned()),
        };
        if doing != self.doing && log.try_say(format_args!("{line}")) {
            self.doing = doing;
        }
        let now = Duration::from_nanos(now);
        let counts = pdp.counts();
        if now.saturating_sub(self.at) >= COUNTED && counts != self.counts {
            self.at = now;
            log.try_say(format_args!("since its start: {counts:?}"));
            self.counts = counts;
        }
    }
}

// ---- The process ------------------------------------------------------------

/// Addresses for windows, one piece after another.
struct Views(Option<Area>);

impl Views {
    fn take(&mut self, pages: usize) -> Area {
        let area = self.0.take().expect("the free addresses");
        let (piece, rest) = area.split(pages as u64).expect("addresses");
        self.0 = rest;
        piece
    }
}

fn named(p: &Process<'_, '_>, name: &str) -> CSlot {
    let slot = p.start.cap(name).and_then(|a| p.start.slot(a));
    slot.unwrap_or_else(|| panic!("CAPS names no {name}"))
}

/// Makes an object from the process's own memory.
fn make(p: &mut Process<'_, '_>, what: Kind) -> CSlot {
    let slot = p.caller.space.alloc().expect("a free slot");
    let made = p.start.untyped.retype(what, 1, &slot);
    made.expect("memory for an object");
    slot
}

/// A buffer for one long answer.
fn buffer<'p>(p: &mut Process<'p, '_>, views: &mut Views) -> Buffer<'p, Rt> {
    let pages = GETS.div_ceil(PAGE);
    let object = p.caller.space.alloc().expect("a free slot");
    let made = p.start.untyped.make_memory(pages as u64, &object);
    made.expect("memory for a buffer");
    let memory = Memory::from(Slot(object.address));
    let window = Rw::map_in(views.take(pages), memory, 0);
    let window = window.map_err(|(_, e)| e).expect("a window onto a buffer");
    Buffer::new(&p.caller.kernel, p.caller.space, object, window).expect("a buffer")
}

fn limit(caller: &Caller<'_, Rt>) -> Until {
    Until::At(caller.kernel.now() + caller.timing.counts(LIMIT))
}

/// Which run of its entry this is.
fn run_number(environment: &'static [u8]) -> Option<u16> {
    let mut each = environment.split(|&octet| octet == 0);
    let run = each.find_map(|entry| entry.strip_prefix(b"ASPIS_RUN="))?;
    let digits = run.iter().map(|octet| octet.wrapping_sub(b'0'));
    digits.into_iter().try_fold(0u16, |n, digit| {
        let n = n.checked_mul(10)?.checked_add(digit.into())?;
        (digit < 10).then_some(n)
    })
}

/// Gives the root server the server's grant minter, and a session on which it
/// asks whether the server still takes calls (ADR 0082, rule 7).
fn announce(p: &Process<'_, '_>, server: &mut Tables<'_>) {
    let (core, port) = server.split();
    let minter: CSlot = core.issue_minter(port).expect("a grant minter").cap;
    let payer = core.open_account().expect("the root server's account");
    let issue = Issue {
        served: LIFECYCLE,
        groups: Groups::All,
        object: Object::Unnamed,
        label: "root server",
    };
    let session = core.issue(payer, issue, port);
    let session: CSlot = session.expect("the root server's session").cap;
    let mut manager = Manager::of(p.start, p.caller).expect("no manager session");
    let announced = manager.announce(CapArg::Move(minter), limit(p.caller));
    announced.expect("announce");
    let (offer, until) = (CapArg::Move(session), limit(p.caller));
    let offered = manager.offer(LIFECYCLE_OFFER, &lifecycle::META, offer, until);
    offered.expect("offer");
}

/// The roles that callers can have, and the enterprise number.
#[cfg(not(feature = "test-realm"))]
fn known() -> (Roles<'static>, Option<aspis_x509::EnterpriseNumber>) {
    // ASPIS has no number (ADR 0083, rule 9).
    (aspis_policy::roles::SHIPPED, None)
}

#[cfg(feature = "test-realm")]
fn known() -> (Roles<'static>, Option<aspis_x509::EnterpriseNumber>) {
    (crate::realm::roles(), crate::realm::number())
}

/// Serves until something ends it, and returns the process's status.
pub fn run(life: Life<Here<'_>>, mut p: Process<'_, '_>, area: Area) -> u64 {
    let mut views = Views(Some(area));
    let caller = p.caller;
    let log = Log(LogRing::from(Slot(p.start.cap("log").expect("no log"))));
    #[cfg(feature = "test-realm")]
    log.say(format_args!(
        "its key makes {:016x} of a fixed text",
        RandomState::new().hash_one("which key is this?")
    ));
    let epoch = run_number(p.start.environment()).expect("no run number");
    let (roles, number) = known();

    // The server. What is large is on the heap.
    let mut buffers: Vec<_> = (0..SHARES.total)
        .map(|_| buffer(&mut p, &mut views))
        .collect();
    let mut loans = vec![Loan::Free; buffers.len()];
    let mut room = vec![0; ASKS];
    let long = LongParts {
        copier: Copier::new(views.take(ASKS.div_ceil(PAGE) + 1)),
        room: &mut room,
        buffers: &mut buffers,
        loans: &mut loans,
        shares: SHARES,
    };
    let parts = Parts {
        endpoint: named(&p, ENDPOINT),
        reply: make(&mut p, Kind::Reply),
        limits: LIMITS,
        epoch,
        served: &SERVED,
        long: Some(long),
    };
    let server = Server::start(parts, caller, ByRole(roles));
    let mut server: Box<Tables<'_>> = Box::new(server.expect("the server"));
    announce(&p, &mut server);

    // The node's copy of the tree.
    let bell = Bell::default();
    // The client asks for the newest root after this.
    let tell = |changed: CSlot| bell.set(Some((changed, count(changed))));
    let mut answer = vec![0; ROOM];
    let copier = Copier::new(views.take(ROOM.div_ceil(PAGE) + 1));
    let source = Client::new(caller, named(&p, TREE), copier, &mut answer, tell);
    let last = LastDate::default();
    let clock = LastKnown {
        caller,
        last: &last,
    };
    // Only these two spread their waits by it.
    let seed = || RandomState::new().hash_one(epoch);
    let roots = Roots::on_this_node(Both { source, clock }, number, seed());
    let followed = Followed {
        replica: Replica::new(roots, BOUNDS, seed()),
        bell: &bell,
        log: &log,
        said: (None, None),
    };
    let date = Date {
        caller,
        time: client::Time::new(caller, named(&p, TIME)),
        last: &last,
    };

    let mut pdp = Pdp::new(caller.kernel, caller.timing, date, followed, life, roles);
    #[cfg(feature = "fixed-key")]
    {
        *pdp.parents_mut() = crate::times::folders();
    }
    let mut buf = vec![0; GETS + MAX_INLINE];
    let mut diary = Diary::default();
    let mut manager = Manager::of(p.start, caller).expect("no manager session");
    manager.ready(limit(caller)).expect("ready");
    log.say(format_args!("run {epoch} is ready"));
    #[cfg(feature = "fixed-key")]
    let mut peaks = crate::peaks::Peaks::default();
    let ended = loop {
        if let Some(ended) = pdp.round(&mut server, &mut buf) {
            break ended;
        }
        diary.writes(&pdp, &log, passed(caller));
        #[cfg(feature = "fixed-key")]
        peaks.look(
            &pdp.counts(),
            Duration::from_nanos(passed(caller)),
            |line| log.try_say(line),
        );
    };
    match ended {
        Ended::Restored => {
            log.say(format_args!(
                "the machine was restored, or nobody can say: no more answers"
            ));
            RESTORED
        }
        Ended::Damaged => {
            let line = "pdp: the tree in memory isn't what it was: no more answers";
            let _ = log.0.write(Level::ERROR, line);
            DAMAGED
        }
        Ended::Stopped(stop) => {
            log.say(format_args!("the server stopped: {stop:?}"));
            STOPPED
        }
    }
}
