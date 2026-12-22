// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! S: `aspis.manager`, the session that every process has with whoever
//! started it (ADR 0072, rule 5).
//!
//! B has S make a session for each run ([`Work::Issue`]), and end it
//! ([`Work::End`]). An entry has one account for its sessions, opened once
//! and kept across its runs, so S knows who asks by the account.
//!
//! **What a run hands over goes into its entry's row** ([`Place::Minter`],
//! [`Place::Offers`]). S takes one minter, and one session for each offer
//! that a route of the manifest names, and refuses every other before it moves the
//! capability, which the runtime then deletes. It never gives one out: B
//! calls on it where it is, and S deletes it when B says that the run has
//! ended. So S deletes nothing that B may be calling on.

use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering::Acquire, Ordering::Release};

use aspis_boot::ENTRIES;
use aspis_boot::badge::Run;
use aspis_boot::cells::{Conditions, Expected, Mark, Offers, Report, Row, Work};
use aspis_boot::check::{MAX_OFFERS, ROOT_SHARES};
use aspis_boot::manifest::consts::MAX_CONDITIONS;
use aspis_boot::manifest::types::Manifest;
use aspis_call::accounts::Payer;
use aspis_call::authorize::Objects;
use aspis_call::grants::Groups;
use aspis_call::limits::{Bound, Limits, Served, Table};
use aspis_call::port::Port;
use aspis_call::server::{Host, Issue, Service};
use aspis_call::session::Object;
use aspis_call::stream::BatchWriter;
use aspis_call::streams::{Pulled, Source};
use aspis_interfaces::aspis::manager::v1::{
    self as manager,
    errors::{Error, detail},
    methods,
    types::{Status, WaitingFor},
};
use aspis_rt::handoff::Handoff;
use aspis_rt::interfaces::sched_control::v1::{self as sched_control, errors::Error as Refusal};
use aspis_rt::slots::CSlot;
use aspis_session::{Kernel, Rt};
use idl_rt::cap::{CapIn, CapRef};
use idl_rt::channel::{Ctx, Fail, Request, Responder};
use idl_rt::error::RpcError;
use idl_rt::kernel::Slot;
use idl_rt::rpc::v1::errors::detail::MethodNotGranted;
use idl_rt::view::Unknown;

use crate::cells;
use crate::cores::Controls;
use crate::entry::{Names, names, text};
use crate::log::{self, Level};
use crate::serve::{self, Desked, Tables};
use crate::slots::{Place, Rows, delete};
use crate::threads::{HIGH, Seat, Spec};

/// What S starts with.
pub struct Start {
    pub seat: Seat,
    pub rows: Rows,
    /// The scheduling control of each core online.
    pub controls: Controls,
}

/// Where B leaves it.
pub static START: Handoff<Start> = Handoff::new();

/// S.
pub const SPEC: Spec = Spec {
    name: "serve",
    stack: serve::STACK,
    priority: HIGH,
    share: ROOT_SHARES[1],
    entry,
};

static SERVED: [Served; 1] = [Served {
    meta: &manager::META,
    highest_minor: manager::MINOR,
}];

/// 32 entries, each with an account of its own for its run's session, and
/// one duplicate of it.
const LIMITS: Limits = Limits {
    slots: 128,
    runtime_slots: 32,
    grants: 0,
    issued: 33,
    badges: Bound { floor: 1, max: 2 },
    held: Bound { floor: 0, max: 0 },
    streams: Bound { floor: 0, max: 0 },
    cells: Table {
        total: 128,
        floor: 2,
        max: 8,
    },
    marks: Table {
        total: 0,
        floor: 0,
        max: 0,
    },
    badges_per_session: 2,
    cells_per_badge: 8,
    marks_per_badge: 0,
    streams_per_session: 0,
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 4,
};

/// What S has to know of the manifest.
#[derive(Clone, Copy)]
pub struct Known {
    names: Names,
    conditions: Conditions,
    condition_names: [&'static str; MAX_CONDITIONS as usize],
    expected: [Expected; ENTRIES],
    offers: [Offers; ENTRIES],
}

static KNOWN: Handoff<Known> = Handoff::new();

/// B: tells S what the manifest says, before S gets any work for an entry.
pub fn know(m: &Manifest<'static>) {
    let mut known = Known {
        names: names(m),
        conditions: Conditions::of(m),
        condition_names: [""; MAX_CONDITIONS as usize],
        expected: [Expected::default(); ENTRIES],
        offers: [Offers::default(); ENTRIES],
    };
    let of = known.expected.iter_mut().zip(&mut known.offers);
    for (name, (expected, offers)) in known.names.iter().zip(of) {
        *expected = Expected::of(m, name);
        *offers = Offers::of(m, name);
    }
    for (c, name) in m.conditions.iter().zip(&mut known.condition_names) {
        *name = text(c.name);
    }
    if KNOWN.put(known).is_err() {
        panic!("S was told the manifest twice");
    }
}

/// The address of the session of each entry's run, or 0.
static SESSIONS: [AtomicU64; ENTRIES] = [const { AtomicU64::new(0) }; ENTRIES];

/// B: the manager session of the entry's run, once S has made it
/// ([`Work::Issue`]), and until S has ended it ([`Work::End`]). It is in a
/// slot of S's: B only names it, for the spawn engine to copy.
pub fn session(entry: usize) -> Option<u64> {
    let address = SESSIONS.get(entry)?.load(Acquire);
    (address != 0).then_some(address)
}

extern "C" fn entry(_: u64) -> ! {
    let (Some(start), Some(kernel)) = (START.take(), Rt::new()) else {
        panic!("the manager thread starts with nothing");
    };
    let Start {
        seat,
        rows,
        controls,
    } = start;
    let service = Manager {
        kernel,
        rows,
        controls,
        known: None,
        lives: [const { Live::NEW }; ENTRIES],
        asks: None,
        #[cfg(aspis_test_build)]
        slots: None,
    };
    serve::run(seat, &SERVED, LIMITS, service, &cells::SERVE)
}

/// The lines about one run's calls that S logs. A process can call as often
/// as it likes, and all of the root server's lines share one rate limit.
const LINES: u8 = 16;

/// What S keeps of an entry.
struct Live {
    /// Whose account pays for its sessions: one for all its runs.
    payer: Option<Payer>,
    /// The run that has a session now, or 0.
    run: u16,
    /// The session's capability.
    session: Option<CSlot>,
    /// The lines logged about the run.
    lines: u8,
}

impl Live {
    const NEW: Live = Live {
        payer: None,
        run: 0,
        session: None,
        lines: 0,
    };
}

/// A report, for the log.
struct Said<'r>(&'r Report);

impl fmt::Display for Said<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Report {
            status,
            detail,
            waiting_for,
        } = self.0;
        match *status {
            Status::RUNNING => f.write_str("running")?,
            Status::DEGRADED => f.write_str("degraded")?,
            Status::FAILED => f.write_str("failed")?,
            Status::WAITING => f.write_str("waiting")?,
            Status(n) => write!(f, "status {n}")?,
        }
        write!(f, ", detail {detail}")?;
        match *waiting_for {
            None => Ok(()),
            Some(WaitingFor::ENTROPY) => f.write_str(", for entropy"),
            Some(WaitingFor::STORAGE) => f.write_str(", for storage"),
            Some(WaitingFor::IDENTITY) => f.write_str(", for its identity"),
            Some(WaitingFor::TIME) => f.write_str(", for the time"),
            Some(WaitingFor::NETWORK) => f.write_str(", for the network"),
            Some(WaitingFor::SERVER) => f.write_str(", for a server"),
            Some(WaitingFor::OPERATOR) => f.write_str(", for an operator"),
            Some(WaitingFor(n)) => write!(f, ", for {n}"),
        }
    }
}

/// The service.
struct Manager {
    kernel: Rt,
    rows: Rows,
    controls: Controls,
    known: Option<Known>,
    lives: [Live; ENTRIES],
    /// Whose request is being answered.
    asks: Option<usize>,
    /// S's free slots, and those of the sessions that it made: the same
    /// number for good.
    #[cfg(aspis_test_build)]
    slots: Option<u64>,
}

/// The slots that S has for each session: the server's copy of it, and the
/// one that B names.
#[cfg(aspis_test_build)]
const PER_SESSION: u64 = 2;

/// Who asks: the entry, its run, its name, its cells, and what it must hand
/// over before it is ready.
#[derive(Clone, Copy)]
struct Who {
    entry: usize,
    run: u16,
    name: &'static str,
    row: &'static Row,
    expected: Expected,
}

impl Manager {
    /// Opens the run, and makes its session.
    fn issue(&mut self, server: &mut Tables<'_>, run: Run) -> bool {
        self.known = self.known.or_else(|| KNOWN.take());
        let known = self.known.as_ref();
        let (Some(live), Some(row), Some(to), Some(name)) = (
            self.lives.get_mut(run.entry),
            cells::TABLE.row(run.entry),
            SESSIONS.get(run.entry),
            known.and_then(|k| k.names.get(run.entry)),
        ) else {
            return false;
        };
        let (core, port) = server.split();
        let Some(payer) = live.payer.or_else(|| core.open_account()) else {
            log!(ERROR, "no account for the sessions of {name}");
            return false;
        };
        live.payer = Some(payer);
        // Before there is a session, so the run can say nothing earlier.
        row.open(run.run);
        let issue = Issue {
            served: 0,
            groups: Groups::All,
            object: Object::Unnamed,
            label: name,
        };
        match core.issue(payer, issue, port) {
            Ok(s) => {
                to.store(s.cap.address, Release);
                (live.run, live.session, live.lines) = (run.run, Some(s.cap), 0);
                true
            }
            Err(e) => {
                log!(ERROR, "no manager session for {name}: {e:?}");
                false
            }
        }
    }

    /// Ends a run's sessions.
    fn end(&mut self, server: &mut Tables<'_>, run: Run) {
        let Some(live) = self.lives.get_mut(run.entry).filter(|l| l.run == run.run) else {
            return;
        };
        live.run = 0;
        if let Some(to) = SESSIONS.get(run.entry) {
            to.store(0, Release);
        }
        let (core, port) = server.split();
        if let Some(payer) = live.payer {
            core.end_sessions_of(payer, self, port);
        }
        // The end emptied its slot, which is still S's to give back.
        let session = self.lives.get_mut(run.entry).and_then(|l| l.session.take());
        if let Some(s) = session {
            port.delete(s);
        }
        // The run can hand over nothing more.
        delete(&self.rows.slot(run.entry, Place::Minter));
        for n in 0..MAX_OFFERS {
            delete(&self.rows.offer(run.entry, n));
        }
    }

    /// Who asks.
    fn who<'a>(&self) -> Result<Who, Fail<'a, Error<'a>>> {
        let who = || {
            let entry = self.asks?;
            let known = self.known.as_ref()?;
            Some(Who {
                entry,
                run: self.lives.get(entry)?.run,
                name: known.names.get(entry)?,
                row: cells::TABLE.row(entry)?,
                expected: *known.expected.get(entry)?,
            })
        };
        who().ok_or_else(refused)
    }

    /// Logs a line about a call of the run's, unless it had its [`LINES`].
    fn say(&mut self, who: &Who, level: Level, what: fmt::Arguments<'_>) {
        let Some(live) = self.lives.get_mut(who.entry) else {
            return;
        };
        if live.lines >= LINES {
            return;
        }
        live.lines += 1;
        let (name, run) = (who.name, who.run);
        log::line(level, format_args!("{name} run {run} {what}"));
        if live.lines == LINES {
            log!(
                NOTICE,
                "{name} run {run} says much: that was the last line of it"
            );
        }
    }

    /// Takes the capability `at` that the run hands over as `mark`, and puts
    /// it in the entry's slot `to`. Refuses it before it is moved, if the
    /// run can't hand it over now.
    fn keep<'a>(
        &mut self,
        cx: &Ctx<'a, CSlot>,
        at: CapRef,
        (mark, to): (Mark, CSlot),
        what: fmt::Arguments<'_>,
    ) -> Result<(), Fail<'a, Error<'a>>> {
        let kernel = self.kernel;
        let who = self.who()?;
        let mut refuse = |why: &dyn fmt::Debug| {
            self.say(
                &who,
                Level::WARNING,
                format_args!("hands over {what}: refused, {why:?}"),
            );
            Err(refused())
        };
        if let Err(why) = who.row.may(who.run, mark, who.expected) {
            return refuse(&why);
        }
        // A session of S's own came back to it, and isn't one of these.
        let Some(CapIn::Slot(from)) = cx.cap(at) else {
            return refuse(&"it is the root server's own");
        };
        if let Err(e) = kernel.move_to(*from, to) {
            return refuse(&e);
        }
        who.row.latch(who.run, mark);
        cells::news();
        Ok(())
    }
}

impl Desked for Manager {
    fn work(&mut self, server: &mut Tables<'_>, work: Work, run: Run) -> bool {
        match work {
            Work::Issue => self.issue(server, run),
            Work::End => {
                self.end(server, run);
                true
            }
            // K's.
            Work::Adopt | Work::Drop => false,
        }
    }

    /// Nothing that the ended run sent S may still take a slot of it.
    #[cfg(aspis_test_build)]
    fn count(&mut self, work: Work, run: Run, free: u64) {
        let sessions = self.lives.iter().filter(|l| l.session.is_some()).count();
        let now = free + PER_SESSION * sessions as u64;
        let had = *self.slots.get_or_insert(now);
        let name = self.known.as_ref().and_then(|k| k.names.get(run.entry));
        match name {
            _ if now != had => log!(
                ERROR,
                "the manager thread has now {now} slots, after {work:?} of {run:?}, and had {had}"
            ),
            Some(name) if work == Work::End && run.run != 0 => log!(
                INFO,
                "the manager thread has its {had} slots after {name} run {}",
                run.run
            ),
            _ => {}
        }
    }
}

impl Objects for Manager {
    fn resolve(&self, _: Option<&[u8; 32]>) -> Option<Object> {
        // No grant is ever made, so nothing binds.
        None
    }
}

impl Source for Manager {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        Pulled::Batch
    }

    fn ended(&mut self, _: u64) {}
}

impl Service<CSlot> for Manager {
    fn objects(&self) -> &dyn Objects {
        self
    }

    fn dispatch(
        &mut self,
        host: &mut dyn Host<CSlot>,
        _: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        // By the account, and not by the badge: a process may make a
        // duplicate of its session.
        let payer = host.session().payer;
        self.asks = self.lives.iter().position(|l| l.payer == Some(payer));
        manager::dispatch(self, req, resp);
    }
}

/// The refusal of a call that comes at the wrong time. `aspis.manager`
/// declares no error of its own for it, and no system error says "not now".
fn refused<'a>() -> Fail<'a, Error<'a>> {
    let unknown_ = Unknown::default();
    Fail::rpc(RpcError::MethodNotGranted(MethodNotGranted { unknown_ }))
}

/// What a refusal of the kernel's to configure a context is to its owner.
fn not_configured<'a>(why: Option<&Refusal<'_>>) -> Error<'a> {
    let unknown_ = Unknown::default();
    match why {
        Some(Refusal::AtLimit(_)) => Error::OverShare(detail::OverShare { unknown_ }),
        Some(Refusal::Busy(_)) => Error::Busy(detail::Busy { unknown_ }),
        _ => Error::InvalidArgument(detail::InvalidArgument { unknown_ }),
    }
}

impl manager::Server for Manager {
    type Cap = CSlot;

    fn ready<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: methods::ready::Request<'a>,
    ) -> Result<methods::ready::Reply<'a>, Fail<'a, Error<'a>>> {
        let who = self.who()?;
        if let Err(why) = who.row.may(who.run, Mark::Ready, who.expected) {
            self.say(
                &who,
                Level::WARNING,
                format_args!("says it is ready: refused, {why:?}"),
            );
            return Err(refused());
        }
        who.row.latch(who.run, Mark::Ready);
        cells::news();
        let unknown_ = Unknown::default();
        Ok(methods::ready::Reply { unknown_ })
    }

    fn announce<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: methods::announce::Request<'a>,
    ) -> Result<methods::announce::Reply<'a>, Fail<'a, Error<'a>>> {
        let to = self.rows.slot(self.who()?.entry, Place::Minter);
        let what = format_args!("its grant minter");
        self.keep(cx, req.grant_minter, (Mark::Announced, to), what)?;
        let unknown_ = Unknown::default();
        Ok(methods::announce::Reply { unknown_ })
    }

    fn report<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: methods::report::Request<'a>,
    ) -> Result<methods::report::Reply<'a>, Fail<'a, Error<'a>>> {
        let who = self.who()?;
        let report = Report {
            status: req.status,
            detail: req.detail,
            waiting_for: req.waiting_for,
        };
        self.say(&who, Level::INFO, format_args!("reports {}", Said(&report)));
        let known = self.known.as_ref().ok_or_else(refused)?;
        let conditions = &known.conditions;
        let met = conditions.met(who.entry, report.status, report.detail);
        // Before B can act on it, so the line comes before what follows.
        for (n, name) in known.condition_names.iter().enumerate() {
            let held = who.row.latched(who.run).is_some_and(|l| l.met(n));
            if met >> n & 1 != 0 && !held {
                log!(INFO, "the condition {name} holds");
            }
        }
        who.row.report(who.run, report);
        who.row.meet(who.run, met);
        cells::news();
        let unknown_ = Unknown::default();
        Ok(methods::report::Reply { unknown_ })
    }

    fn configure<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: methods::configure::Request<'a>,
    ) -> Result<methods::configure::Reply<'a>, Fail<'a, Error<'a>>> {
        let who = self.who()?;
        // The context stays where it arrived, and the runtime deletes it.
        let Some(CapIn::Slot(context)) = cx.cap(req.context) else {
            return Err(refused());
        };
        let done = match self.controls.list().get(usize::from(req.core)) {
            Some(control) => sched_control::Calls::configure(
                control,
                Slot(context.address),
                req.budget,
                req.period,
                req.extra_refills,
                req.badge,
                0,
            )
            .map_err(|e| not_configured(e.app())),
            None => Err(not_configured(None)),
        };
        if let Err(why) = done {
            let methods::configure::Request {
                core,
                budget,
                period,
                ..
            } = req;
            self.say(
                &who,
                Level::WARNING,
                format_args!(
                    "asks for {budget} us in {period} us on core {core}: refused, {}",
                    why.name().unwrap_or("?")
                ),
            );
            return Err(Fail::app(why));
        }
        let unknown_ = Unknown::default();
        Ok(methods::configure::Reply { unknown_ })
    }

    fn offer<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: methods::offer::Request<'a>,
    ) -> Result<methods::offer::Reply<'a>, Fail<'a, Error<'a>>> {
        let who = self.who()?;
        let offers = self.known.as_ref().and_then(|k| k.offers.get(who.entry));
        let place = offers.and_then(|o| o.place(req.number, &req.interface, req.major));
        let what = format_args!("the offer {}", req.number);
        let Some(n) = place else {
            self.say(
                &who,
                Level::WARNING,
                format_args!("hands over {what}: refused, no route names it"),
            );
            return Err(refused());
        };
        let to = self.rows.offer(who.entry, n.into());
        self.keep(cx, req.session, (Mark::Offer(n), to), what)?;
        let unknown_ = Unknown::default();
        Ok(methods::offer::Reply { unknown_ })
    }
}
