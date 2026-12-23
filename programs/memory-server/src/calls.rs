// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! C: serves the jobs, on an endpoint of their own.
//!
//! **It decides nothing about memory.** It finds out whose a call is, and
//! whether that job has processor time left ([`aspis_memory::account`]),
//! asks S, and sends S's answer. While S looks for it, C waits, and so do
//! the other jobs' calls. S never does, so nothing that a job does here
//! holds up the kernel's requests.
//!
//! **It has every session.** Each row's two are made before a job needs
//! them ([`aspis_memory::rows`]). When a row's job has ended, C ends its
//! sessions, gives their badges to E, and makes the next two at once.

use aspis_call::MAX_INLINE;
use aspis_call::accounts::Payer;
use aspis_call::authorize::{Bootstrap, Objects};
use aspis_call::grants::Groups;
use aspis_call::limits::{Bound, Limits, Served, Table as Rows, Timing};
use aspis_call::server::{Host, Issue, Service};
use aspis_call::session::Object;
use aspis_call::stream::BatchWriter;
use aspis_call::streams::{Pulled, Source};
use aspis_interfaces::aspis::memory::pager::v1 as pager;
use aspis_interfaces::aspis::memory::v1 as memory;
use aspis_memory::account::{Calls, Meter, Verdict};
use aspis_memory::rows::{Number, Part};
use aspis_memory::server::{Call, Level, Reply};
use aspis_memory::settings::ROWS;
use aspis_rt::handoff::Handoff;
use aspis_rt::interfaces::sched_context::v1::Calls as _;
use aspis_rt::kernel::SchedContext;
use aspis_rt::slots::{CSlot, Slots};
use aspis_rt::{id, time};
use aspis_session::kernel::WaitError;
use aspis_session::{Caller, Kernel, Parts, Releases, Rt, Space, Turn};
use idl_rt::cap::{CapArg, CapIn};
use idl_rt::channel::{Ctx, Fail, Request, Responder};
use idl_rt::error::RpcError;
use idl_rt::rpc::v1::errors::detail as rpc;
use idl_rt::view::Unknown;
use memory::errors as mem;
use pager::errors as pag;

use crate::release::{BOUNDS, WAITING};
use crate::state::advance;
use crate::table::{self, SESSIONS, Table};
use crate::{Bells, SHARED, counts, ms};

pub const STACK: u64 = 1 << 20;

/// C's own slots: those of [`LIMITS`], and one for each badge that E may
/// still have.
pub const SLOTS: u64 = LIMITS.slots as u64 + WAITING as u64;

/// An account for each row, and the server's own.
const ACCOUNTS: usize = ROWS + 1;
/// What a job may have: a badge for the runtime's session, one for the
/// pagers', and one for `registration`.
const OF_JOB: usize = 3;
/// All badges.
pub const BADGES: usize = ACCOUNTS * OF_JOB;
const CELLS: usize = 128;

const LIMITS: Limits = Limits {
    slots: 16 + (ACCOUNTS * OF_JOB) as u16,
    runtime_slots: 16,
    grants: 0,
    issued: ROWS as u8,
    badges: Bound {
        floor: OF_JOB as u8,
        max: OF_JOB as u8,
    },
    held: Bound { floor: 0, max: 0 },
    streams: Bound { floor: 0, max: 0 },
    cells: Rows {
        total: CELLS as u16,
        floor: 2,
        max: 8,
    },
    marks: Rows {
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

type Port<'s> = aspis_session::Server<'s, Rt, Bootstrap, 0, ACCOUNTS, BADGES, 0, CELLS, 0>;

/// The places of the two interfaces in [`SERVED`], and of a row's two
/// sessions.
const MEMORY: u8 = 0;
const PAGER: u8 = 1;

static SERVED: [Served; SESSIONS] = [
    Served {
        meta: &memory::META,
        highest_minor: memory::MINOR,
    },
    Served {
        meta: &pager::META,
        highest_minor: pager::MINOR,
    },
];

/// How long C waits before it tries again to make a session that E's work
/// holds up.
const RETRY_MS: u64 = 10;
/// How long that may take before C says so.
const LATE_MS: u64 = 10_000;
/// When a job may ask again for a session that it can't have yet, in
/// nanoseconds. E has the time for a badge that nobody copied by then.
const SESSION_NS: u64 = 100_000_000;
/// How often C says that it waits for S.
const SAY_MS: u64 = 5_000;

/// What C starts with.
pub struct Start {
    /// The jobs' endpoint.
    pub endpoint: CSlot,
    pub reply: CSlot,
    pub slots: Slots,
    pub table: Table,
    pub bells: Bells,
    /// C's own scheduling context.
    pub context: SchedContext,
    /// The way to E.
    pub releases: Releases<'static>,
}

/// Where W leaves it.
pub static START: Handoff<Start> = Handoff::new();

pub extern "C" fn entry(_: u64) -> ! {
    let (Some(start), Some(kernel), Ok(hz)) = (START.take(), Rt::new(), time::frequency()) else {
        panic!("the calls' thread starts with nothing");
    };
    let Start {
        endpoint,
        reply,
        mut slots,
        table,
        bells,
        context,
        releases,
    } = start;
    let space = Space::new(&mut slots);
    let caller = Caller {
        kernel,
        space: &space,
        prefix: id::request_prefix,
        timing: Timing::at(hz),
    };
    let parts = Parts {
        endpoint,
        reply,
        limits: LIMITS,
        // The endpoint ends with the node, as this server does.
        epoch: 0,
        served: &SERVED,
        long: None,
    };
    let started = Port::start(parts, &caller, Bootstrap);
    let mut port = match started.and_then(|mut p| p.hand_releases(releases, BOUNDS).map(|()| p)) {
        Ok(p) => p,
        Err(e) => panic!("the calls' server doesn't start: {e:?}"),
    };
    let mut jobs = Jobs {
        kernel,
        space: &space,
        table,
        bells,
        hz,
        calls: Calls::new(),
        payers: core::array::from_fn(|_| port.split().0.open_account()),
        renewals: [Renewal::default(); ROWS],
        counted: false,
        cut: None,
        by_state: 0,
    };
    let mut meter = Meter::new(|| context.consumed().unwrap_or(0));
    meter.for_nobody(|| jobs.renew(&mut port));
    advance(&kernel, &bells.helper);
    let mut buf = [0; MAX_INLINE];
    let mut again = None;
    loop {
        match port.turn_until(&mut jobs, &mut buf, again) {
            Turn::Message => {
                let payer = port.last_payer();
                jobs.charge(payer, meter.message());
            }
            Turn::Advance(_) | Turn::TimedOut => {}
            Turn::Stop(why) => panic!("the calls' thread stopped: {why:?}"),
        }
        again = meter.for_nobody(|| {
            jobs.cut_off(&mut port);
            jobs.renew(&mut port)
        });
        // S may have asked whether this thread goes on.
        SHARED.pulse.take();
    }
}

/// How far C is with the new sessions of a row whose job has ended.
#[derive(Clone, Copy, Default)]
struct Renewal {
    /// The old ones have ended.
    ended: bool,
    /// How many of the new ones are there.
    made: usize,
    /// Since when a session can't be made, and whether C said so.
    since: Option<u64>,
    said: bool,
}

/// C's state.
struct Jobs<'s> {
    kernel: Rt,
    space: &'s Space,
    table: Table,
    bells: Bells,
    hz: u64,
    calls: Calls,
    /// Whose account each row's sessions are on, for all its jobs.
    payers: [Option<Payer>; ROWS],
    renewals: [Renewal; ROWS],
    /// The message of this turn was counted as a call.
    counted: bool,
    /// The row whose sessions end after this turn.
    cut: Option<(usize, Number)>,
    /// What S used of its processor time for this turn's call, in counts.
    by_state: u64,
}

fn unknown() -> Unknown<'static> {
    Unknown::default()
}

fn internal<E>() -> Fail<'static, E> {
    Fail::rpc(RpcError::Internal(rpc::Internal {
        unknown_: unknown(),
    }))
}

impl Jobs<'_> {
    fn now(&self) -> u64 {
        ms(self.kernel.now(), self.hz)
    }

    fn row_of(&self, payer: Payer) -> Option<usize> {
        self.payers.iter().position(|&p| p == Some(payer))
    }

    /// A message of this job came. What becomes of it.
    fn arrives(&mut self, row: usize, job: Number) -> Verdict {
        self.counted = true;
        let verdict = self.calls.arrives(job, self.now());
        if verdict == Verdict::CutOff {
            self.cut = Some((row, job));
        }
        verdict
    }

    /// Charges the last message to the job that sent it: what C took for it,
    /// in counts, and S.
    fn charge(&mut self, payer: Option<Payer>, took: u64) {
        let took = took.saturating_add(core::mem::take(&mut self.by_state));
        let counted = core::mem::take(&mut self.counted);
        let Some(row) = payer.and_then(|p| self.row_of(p)) else {
            return;
        };
        // A job that has ended pays for nothing more.
        let Some(job) = SHARED.words.number(row) else {
            return;
        };
        if !counted {
            // One of the protocol's own methods, which has been answered.
            self.arrives(row, job);
        }
        let us = took.saturating_mul(1_000_000) / self.hz.max(1);
        self.calls.took(job, us, self.now());
    }

    /// Ends the sessions of a job whose calls came too early too often.
    fn cut_off(&mut self, port: &mut Port<'_>) {
        let Some((row, job)) = self.cut.take() else {
            return;
        };
        log!(
            WARNING,
            "the job {} calls again and again before it may: its sessions end",
            job.0
        );
        self.end_sessions(port, row);
        SHARED.cut_off.put(job);
        advance(&self.kernel, &self.bells.helper);
    }

    fn end_sessions(&mut self, port: &mut Port<'_>, row: usize) {
        if let Some(payer) = self.payers.get(row).copied().flatten() {
            let (core, port) = port.split();
            core.end_sessions_of(payer, self, port);
            // Nobody can ask for a new one here before the row's next job,
            // which has nothing to do with what this one leaves to E.
            port.forget_releases(payer);
        }
    }

    /// Makes new sessions for the rows whose jobs have ended. When C should
    /// try again, if it couldn't make one.
    fn renew(&mut self, port: &mut Port<'_>) -> Option<u64> {
        let mut again = None;
        for row in SHARED.words.to_renew() {
            let mut r = self.renewals.get(row).copied().unwrap_or_default();
            if self.renew_row(port, row, &mut r) {
                r = Renewal::default();
                if let Some(w) = SHARED.words.get(row) {
                    w.finish(Part::Sessions);
                }
                // W deletes the row's other capabilities only after this.
                advance(&self.kernel, &self.bells.state);
            } else {
                again = Some(self.kernel.now() + counts(RETRY_MS, self.hz));
            }
            if let Some(to) = self.renewals.get_mut(row) {
                *to = r;
            }
        }
        again
    }

    /// Whether the row has its two new sessions.
    fn renew_row(&mut self, port: &mut Port<'_>, row: usize, r: &mut Renewal) -> bool {
        if !r.ended {
            self.end_sessions(port, row);
            for which in 0..SESSIONS {
                self.empty(&self.table.session(row, which));
            }
            r.ended = true;
        }
        let Some(payer) = self.payers.get(row).copied().flatten() else {
            panic!("no account for the row {row}");
        };
        let (core, port) = port.split();
        while r.made < SESSIONS {
            let issue = Issue {
                served: if r.made == 0 { MEMORY } else { PAGER },
                groups: Groups::All,
                object: Object::Unnamed,
                label: "job",
            };
            let made = match core.issue(payer, issue, port) {
                Ok(o) => o.cap,
                Err(e) => {
                    let now = self.now();
                    let since = *r.since.get_or_insert(now);
                    if now >= since + LATE_MS && !r.said {
                        r.said = true;
                        let waiting = port.releases_waiting().unwrap_or(0);
                        log!(
                            WARNING,
                            "no new session for the row {row}: {e:?}, and {waiting} old ones still end"
                        );
                    }
                    return false;
                }
            };
            let to = self.table.session(row, r.made);
            if self.kernel.move_to(made, to).is_err() {
                panic!("a session of the row {row} can't be moved");
            }
            self.space.free(made);
            r.made += 1;
        }
        true
    }

    /// Empties one of C's fixed slots.
    fn empty(&self, s: &CSlot) {
        if !table::delete(s) {
            log!(ERROR, "a slot can't be emptied: a bug");
        }
    }

    /// Asks S, and waits for its answer, however slow the machine is.
    fn ask(&mut self, job: Number, call: Call) -> Reply {
        if SHARED.calls.ask((job, call)).is_err() {
            panic!("two calls at once");
        }
        advance(&self.kernel, &self.bells.state);
        loop {
            // Read first, so an answer that comes after the look ends the
            // wait at once.
            let seen = self.kernel.count(self.bells.answer);
            if let Some(a) = SHARED.calls.answered() {
                self.by_state = self.by_state.saturating_add(a.took);
                return a.reply;
            }
            let next = seen.unwrap_or(0).saturating_add(1);
            let until = self.kernel.now() + counts(SAY_MS, self.hz);
            match self.kernel.wait_count(self.bells.answer, next, Some(until)) {
                Ok(_) => {}
                Err(WaitError::TimedOut) => {
                    log!(WARNING, "the call {call:?} of the job {} waits", job.0);
                }
                Err(e) => panic!("the wait for an answer failed: {e:?}"),
            }
        }
    }
}

impl Source for Jobs<'_> {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        Pulled::Batch
    }

    fn ended(&mut self, _: u64) {}
}

impl Objects for Jobs<'_> {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        object.is_none().then_some(Object::Unnamed)
    }
}

impl Service<CSlot> for Jobs<'_> {
    fn objects(&self) -> &dyn Objects {
        self
    }

    fn dispatch(
        &mut self,
        host: &mut dyn Host<CSlot>,
        served: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        let row = self.row_of(host.session().payer);
        let job = row.and_then(|r| Some((r, SHARED.words.number(r)?)));
        let verdict = match job {
            Some((row, job)) => self.arrives(row, job),
            // Its job has ended, and the session is about to.
            None => Verdict::Gone,
        };
        let mut one = One {
            job: job.map(|(_, n)| n),
            verdict,
            copy: self.table.jobs_copy(),
            has_copy: false,
            jobs: self,
            host,
        };
        match served {
            MEMORY => memory::dispatch(&mut one, req, resp),
            _ => pager::dispatch(&mut one, req, resp),
        }
        // The answer has a copy of its own by now. While the server has one
        // too, the piece isn't certainly empty.
        if one.has_copy {
            let copy = one.copy;
            self.empty(&copy);
        }
    }
}

/// One call of a job's.
struct One<'c, 's> {
    jobs: &'c mut Jobs<'s>,
    host: &'c mut dyn Host<CSlot>,
    job: Option<Number>,
    verdict: Verdict,
    /// Where the job's copy of a piece is, and whether it is.
    copy: CSlot,
    has_copy: bool,
}

/// The errors that the two interfaces have in common, each its own.
trait Common: Sized {
    fn exhausted(retry_after_ms: u32) -> Self;
    fn not_registered() -> Self;
    /// What else S may answer. None for an answer that isn't an error of the
    /// interface.
    fn of(reply: Reply) -> Option<Self>;
}

impl Common for mem::Error<'static> {
    fn exhausted(retry_after_ms: u32) -> Self {
        mem::Error::Exhausted(mem::detail::Exhausted {
            retry_after_ms,
            unknown_: unknown(),
        })
    }

    fn not_registered() -> Self {
        let unknown_ = unknown();
        mem::Error::NotRegistered(mem::detail::NotRegistered { unknown_ })
    }

    fn of(reply: Reply) -> Option<Self> {
        let unknown_ = unknown();
        Some(match reply {
            Reply::AtLimit { up } => mem::Error::AtLimit(mem::detail::AtLimit { up, unknown_ }),
            Reply::TooLarge => mem::Error::TooLarge(mem::detail::TooLarge { unknown_ }),
            Reply::PieceInUse => mem::Error::PieceInUse(mem::detail::PieceInUse { unknown_ }),
            Reply::NoSuchPiece => mem::Error::NoSuchPiece(mem::detail::NoSuchPiece { unknown_ }),
            _ => return None,
        })
    }
}

impl Common for pag::Error<'static> {
    fn exhausted(retry_after_ms: u32) -> Self {
        pag::Error::Exhausted(pag::detail::Exhausted {
            retry_after_ms,
            unknown_: unknown(),
        })
    }

    fn not_registered() -> Self {
        let unknown_ = unknown();
        pag::Error::NotRegistered(pag::detail::NotRegistered { unknown_ })
    }

    fn of(reply: Reply) -> Option<Self> {
        let unknown_ = unknown();
        Some(match reply {
            Reply::Full => pag::Error::Full(pag::detail::Full { unknown_ }),
            Reply::NoSuchPager => pag::Error::NoSuchPager(pag::detail::NoSuchPager { unknown_ }),
            _ => return None,
        })
    }
}

/// `exhausted`, with the time in the envelope too, for a client that only
/// reads that.
fn exhausted<E: Common>(retry_after_ms: u32) -> Fail<'static, E> {
    Fail::app(E::exhausted(retry_after_ms)).after(u64::from(retry_after_ms) * 1_000_000)
}

impl One<'_, '_> {
    /// Whether the job may ask anything now.
    fn may<E: Common>(&self) -> Result<Number, Fail<'static, E>> {
        match (self.verdict, self.job) {
            (Verdict::Serve, Some(job)) => Ok(job),
            (Verdict::Exhausted { retry_after_ms }, _) => Err(exhausted(retry_after_ms)),
            // Its sessions end now, or have.
            _ => Err(Fail::app(E::not_registered())),
        }
    }

    /// Asks S. The answer, unless it is an error.
    fn ask<E: Common>(&mut self, call: Call) -> Result<Reply, Fail<'static, E>> {
        let job = self.may()?;
        let reply = self.jobs.ask(job, call);
        match reply {
            Reply::Exhausted { retry_after_ms } => Err(exhausted(retry_after_ms)),
            Reply::NotRegistered => Err(Fail::app(E::not_registered())),
            other => match E::of(other) {
                Some(e) => Err(Fail::app(e)),
                None => Ok(other),
            },
        }
    }
}

impl memory::Server for One<'_, '_> {
    type Cap = CSlot;

    fn pages<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: memory::methods::pages::Request<'a>,
    ) -> Result<memory::methods::pages::Reply<'a>, Fail<'a, mem::Error<'a>>> {
        match self.ask::<mem::Error<'static>>(Call::Pages { count: req.count })? {
            Reply::Lent(n) => Ok(memory::methods::pages::Reply {
                lent: u32::try_from(n).unwrap_or(u32::MAX),
                unknown_: unknown(),
            }),
            _ => Err(internal()),
        }
    }

    fn piece<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: memory::methods::piece::Request<'a>,
    ) -> Result<memory::methods::piece::Reply<'a, CapArg<'a, CSlot>>, Fail<'a, mem::Error<'a>>>
    {
        let call = Call::Piece {
            number: req.number,
            bits: req.size_bits,
        };
        match self.ask::<mem::Error<'static>>(call)? {
            Reply::Piece(_) => {
                self.has_copy = true;
                Ok(memory::methods::piece::Reply {
                    piece: CapArg::Share(&self.copy),
                    unknown_: unknown(),
                })
            }
            _ => Err(internal()),
        }
    }

    fn release<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: memory::methods::release::Request<'a>,
    ) -> Result<memory::methods::release::Reply<'a>, Fail<'a, mem::Error<'a>>> {
        let call = Call::Release { number: req.number };
        match self.ask::<mem::Error<'static>>(call)? {
            Reply::Released => Ok(memory::methods::release::Reply {
                unknown_: unknown(),
            }),
            _ => Err(internal()),
        }
    }

    fn info<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: memory::methods::info::Request<'a>,
    ) -> Result<memory::methods::info::Reply<'a>, Fail<'a, mem::Error<'a>>> {
        let Reply::Info(is, level) = self.ask::<mem::Error<'static>>(Call::Info)? else {
            return Err(internal());
        };
        Ok(memory::methods::info::Reply {
            reserved: is.reserved,
            borrowed: is.borrowed,
            free: is.free,
            limit: is.limit,
            subtree: is.subtree,
            level: match level {
                Level::Normal => memory::types::Level::NORMAL,
                Level::Warning => memory::types::Level::WARNING,
                Level::Critical => memory::types::Level::CRITICAL,
            },
            unknown_: unknown(),
        })
    }

    fn pressure<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: memory::methods::pressure::Request<'a>,
    ) -> Result<memory::methods::pressure::Reply<'a, CapArg<'a, CSlot>>, Fail<'a, mem::Error<'a>>>
    {
        self.may::<mem::Error<'static>>()?;
        // It goes out as a copy with the read right alone.
        Ok(memory::methods::pressure::Reply {
            eventcount: CapArg::Share(&self.jobs.bells.pressure),
            unknown_: unknown(),
        })
    }

    fn registration<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: memory::methods::registration::Request<'a>,
    ) -> Result<memory::methods::registration::Reply<'a, CapArg<'a, CSlot>>, Fail<'a, mem::Error<'a>>>
    {
        self.may::<mem::Error<'static>>()?;
        let issue = Issue {
            served: PAGER,
            groups: Groups::All,
            object: Object::Unnamed,
            label: "job",
        };
        // The job has one such at a time, which it closes to get another. It
        // waits for that while E has too many of its old ones.
        let made = self.host.issue(issue).map_err(|_| {
            let unknown_ = unknown();
            Fail::rpc(RpcError::Overloaded(rpc::Overloaded { unknown_ })).after(SESSION_NS)
        })?;
        Ok(memory::methods::registration::Reply {
            registration: CapArg::Move(made),
            unknown_: unknown(),
        })
    }
}

impl pager::Server for One<'_, '_> {
    type Cap = CSlot;

    fn register<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: pager::methods::register::Request<'a>,
    ) -> Result<pager::methods::register::Reply<'a>, Fail<'a, pag::Error<'a>>> {
        let job = self.may::<pag::Error<'static>>()?;
        let Some(CapIn::Slot(endpoint)) = cx.cap(req.endpoint) else {
            // It named the server's own endpoint, which is no pager's.
            return Err(Fail::rpc(RpcError::Malformed(rpc::Malformed {
                unknown_: unknown(),
            })));
        };
        let Reply::Pager { place, number } = self.ask::<pag::Error<'static>>(Call::AddPager)?
        else {
            return Err(internal());
        };
        let to = self.jobs.table.pager(job.row(), place);
        if self.jobs.kernel.move_to(*endpoint, to).is_err() {
            log!(ERROR, "a pager of the job {} has no slot: a bug", job.0);
            let _ = self.jobs.ask(job, Call::RemovePager { pager: number });
            return Err(internal());
        }
        Ok(pager::methods::register::Reply {
            number,
            unknown_: unknown(),
        })
    }

    fn done<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: pager::methods::done::Request<'a>,
    ) -> Result<pager::methods::done::Reply<'a>, Fail<'a, pag::Error<'a>>> {
        match self.ask::<pag::Error<'static>>(Call::Done { ask: req.ask })? {
            Reply::Noted => Ok(pager::methods::done::Reply {
                unknown_: unknown(),
            }),
            _ => Err(internal()),
        }
    }

    fn unregister<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: pager::methods::unregister::Request<'a>,
    ) -> Result<pager::methods::unregister::Reply<'a>, Fail<'a, pag::Error<'a>>> {
        let call = Call::RemovePager { pager: req.number };
        match self.ask::<pag::Error<'static>>(call)? {
            Reply::Removed => Ok(pager::methods::unregister::Reply {
                unknown_: unknown(),
            }),
            _ => Err(internal()),
        }
    }
}
