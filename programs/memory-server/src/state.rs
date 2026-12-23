// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! S: has all that the server knows of the memory, and does what
//! [`aspis_memory::server`] says.
//!
//! Each round it receives until nothing waits, takes what C and W left, and
//! then does one action after another. It waits for nobody but in the first
//! receive of a round. A pager gets its request only if it is receiving at
//! that moment.

use aspis_boot::check::{LIFECYCLE_OFFER, MANAGE_OFFER};
use aspis_call::MAX_INLINE;
use aspis_call::authorize::{Bootstrap, Objects};
use aspis_call::badge::Badge;
use aspis_call::grants::Groups;
use aspis_call::limits::{Bound, Limits, Served, Table as Rows, Timing};
use aspis_call::port::ALL_RIGHTS;
use aspis_call::server::{Host, Issue, Service};
use aspis_call::session::Object;
use aspis_call::stream::BatchWriter;
use aspis_call::streams::{Pulled, Source};
use aspis_interfaces::aspis::lifecycle::v1 as lifecycle;
use aspis_interfaces::aspis::memory::manage::v1::errors::{Error, detail};
use aspis_interfaces::aspis::memory::manage::v1::{self as manage, methods};
use aspis_interfaces::aspis::memory::reclaim::v1::{self as reclaim, types as asks};
use aspis_memory::handover::Handover;
use aspis_memory::pieces::{Original, Step};
use aspis_memory::reclaim::Phase;
use aspis_memory::rows::{NotEnded, NotRegistered, Number, PAGERS};
use aspis_memory::server::{Action, Answer, Evict, Listed, Outcome, Request, Server, Snapshot};
use aspis_memory::settings::ROWS;
use aspis_memory::shared::{Answered, News, Watch};
use aspis_rt::handoff::Handoff;
use aspis_rt::interfaces::job_memory::v1::{
    Calls as _, errors::Error as Refused, plain::JobDetails, types::Answer as Told, types::Unit,
};
use aspis_rt::interfaces::memory_request::v1 as memory_request;
use aspis_rt::interfaces::sched_context::v1::Calls as _;
use aspis_rt::kernel::{JobMemory, SchedContext};
use aspis_rt::slots::{CSlot, Slots};
use aspis_rt::{id, time};
use aspis_session::kernel::AT_ONCE;
use aspis_session::lifecycle as alive;
use aspis_session::{Caller, Kernel, Parts, Rt, Session, Space, Turn};
use idl_rt::cap::{CapArg, CapIn};
use idl_rt::channel::{CallOptions, Ctx, Deadline, Fail, Request as Asked, Responder};
use idl_rt::error::{CallError, RpcError};
use idl_rt::kernel::Slot;
use idl_rt::meta::InterfaceMeta;
use idl_rt::rpc::v1::errors::detail as rpc;
use idl_rt::view::Unknown;

use crate::table::{self, Keep, Table};
use crate::{Bells, SHARED, counts, ms, us};

pub const STACK: u64 = 256 << 10;

/// S's own slots: those of [`LIMITS`], and three for `register`'s answer,
/// one for the give of an original, and the offered sessions.
pub const SLOTS: u64 = LIMITS.slots as u64 + 4 + ISSUED as u64;

/// The accounts of sessions that no bind made: the root server's two.
const ISSUED: usize = OFFERS.len();
const ACCOUNTS: usize = ISSUED + 1;
const BADGES: usize = ACCOUNTS * 2;
const CELLS: usize = 16;

/// `register` hands over three capabilities, which its kept answer holds
/// until the caller has it.
const LIMITS: Limits = Limits {
    slots: 16 + (ACCOUNTS * 4) as u16,
    runtime_slots: 16,
    grants: 0,
    issued: ISSUED as u8,
    badges: Bound { floor: 1, max: 2 },
    held: Bound { floor: 3, max: 3 },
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

/// The offers' numbers, as the root server expects them. Each is a session of
/// the interface at its place in [`SERVED`].
pub const OFFERS: [u16; 2] = [LIFECYCLE_OFFER.0, MANAGE_OFFER.0];
const LIFECYCLE: u8 = 0;

pub static SERVED: [Served; OFFERS.len()] = [
    Served {
        meta: &lifecycle::META,
        highest_minor: lifecycle::MINOR,
    },
    Served {
        meta: &manage::META,
        highest_minor: manage::MINOR,
    },
];

/// The most messages that can wait at once: one for each job, and the root
/// server's. More than twice as many is a bug, and S goes on with its round.
const MESSAGES: usize = 2 * (ROWS + 1);

/// What S starts with.
pub struct Start {
    /// Of `aspis.memory.manage` and the kernel's requests, which no job has.
    pub endpoint: CSlot,
    pub reply: CSlot,
    pub slots: Slots,
    pub table: Table,
    pub bells: Bells,
    /// S's own scheduling context.
    pub context: SchedContext,
    /// The root job's memory.
    pub pool: JobMemory,
    pub keep: Keep,
    pub handover: Handover,
}

/// Where W leaves it.
pub static START: Handoff<Start> = Handoff::new();

/// The sessions that the root server gets, for W to hand over.
pub static OFFER: Handoff<[CSlot; OFFERS.len()]> = Handoff::new();

pub extern "C" fn entry(_: u64) -> ! {
    let (Some(start), Some(kernel), Ok(hz)) = (START.take(), Rt::new(), time::frequency()) else {
        panic!("the memory thread starts with nothing");
    };
    let Start {
        endpoint,
        reply,
        mut slots,
        table,
        bells,
        context,
        pool,
        keep,
        handover,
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
    let mut port = match Port::start(parts, &caller, Bootstrap) {
        Ok(p) => p,
        Err(e) => panic!("the memory thread's server doesn't start: {e:?}"),
    };
    let Some(giving) = space.alloc() else {
        panic!("the memory thread has too few slots");
    };
    let mut me = Memory {
        is: Server::new(handover.settings, &SHARED.words),
        news: News::default(),
        watch: Watch::default(),
        caller,
        endpoint,
        giving,
        table,
        bells,
        context,
        pool,
        keep,
        hz,
        measured: Measured::default(),
    };
    for (place, o) in handover.originals().iter().enumerate() {
        if !me.is.add_original(place, o.base, o.bits, o.used) {
            panic!("the original {place} doesn't fit");
        }
    }
    offer(&mut port);
    advance(&me.caller.kernel, &bells.helper);
    // The start is no round's.
    me.used();
    me.measured.took = 0;
    let mut buf = [0; MAX_INLINE];
    loop {
        me.receive(&mut port, &mut buf);
        me.round();
    }
}

/// Makes the root server's sessions.
fn offer(port: &mut Port<'_>) {
    let (core, port) = port.split();
    let mut served = 0..;
    let made = [(); OFFERS.len()].map(|()| {
        let issue = Issue {
            served: served.next().unwrap_or(u8::MAX),
            groups: Groups::All,
            object: Object::Unnamed,
            label: "manager",
        };
        let made = match core.open_account() {
            Some(payer) => core.issue(payer, issue, port),
            None => panic!("no account for the manager's session"),
        };
        match made {
            Ok(s) => s.cap,
            Err(e) => panic!("no session for the manager: {e:?}"),
        }
    });
    if OFFER.put(made).is_err() {
        panic!("the manager's sessions have no place");
    }
}

pub fn advance(kernel: &Rt, bell: &CSlot) {
    if !kernel.advance(*bell) {
        panic!("a thread can't be woken");
    }
}

fn unknown() -> Unknown<'static> {
    Unknown::default()
}

fn internal<E>() -> Fail<'static, E> {
    Fail::rpc(RpcError::Internal(rpc::Internal {
        unknown_: unknown(),
    }))
}

/// A job's accounts, from the kernel's.
fn snapshot(d: &JobDetails) -> Snapshot {
    const DYING: u64 = 1;
    const ENDED: u64 = 1 << 1;
    Snapshot {
        free: d.free,
        reserved: d.reserved,
        borrowed: d.borrowed,
        piece_reserved: d.piece_reserved,
        piece_borrowed: d.piece_borrowed,
        limit: d.limit,
        subtree: d.subtree,
        dying: d.flags & DYING != 0,
        ended: d.flags & ENDED != 0,
    }
}

/// The accounts of a job. None when the capability is dead.
pub fn accounts(of: &JobMemory) -> Option<Snapshot> {
    of.info().ok().map(|i| snapshot(&i.details))
}

/// A piece as the kernel lists it.
fn listed(base: u64, shape: u64) -> Listed {
    const BORROWED: u64 = 2;
    Listed {
        base,
        is_borrowed: shape >> 8 & 0xff == BORROWED,
        is_empty: shape >> 16 & 1 != 0,
    }
}

/// The pieces of a job from this address on, and where the list goes on, or
/// 0.
pub fn pieces(of: &JobMemory, from: u64) -> Option<([Listed; 16], usize, u64)> {
    let l = of.list_pieces(from).ok()?;
    let mut all = [Listed {
        base: 0,
        is_borrowed: false,
        is_empty: false,
    }; 16];
    let found = l.pieces.as_slice();
    for (to, p) in all.iter_mut().zip(found) {
        *to = listed(p.base, p.shape);
    }
    Some((all, found.len(), l.next))
}

/// What came of a lend.
fn lent(r: Result<u64, CallError<'_, Refused<'_>>>) -> Outcome<'static> {
    match r {
        Ok(_) => Outcome::Done,
        Err(e) if matches!(e.app(), Some(Refused::AtLimit(_))) => Outcome::AtLimit,
        Err(_) => Outcome::Failed,
    }
}

fn done(ok: bool) -> Outcome<'static> {
    if ok { Outcome::Done } else { Outcome::Failed }
}

/// S's state.
struct Memory<'s> {
    is: Server<'static>,
    news: News,
    watch: Watch,
    caller: Caller<'s, Rt>,
    endpoint: CSlot,
    /// Empty but while S gives an original away.
    giving: CSlot,
    table: Table,
    bells: Bells,
    context: SchedContext,
    pool: JobMemory,
    keep: Keep,
    hz: u64,
    measured: Measured,
}

/// What a test build tells of, in counts of the clock.
#[derive(Default)]
struct Measured {
    /// What this round has taken S so far.
    took: u64,
    longest: u64,
    /// When each row's memory request came, and when an original went to the
    /// store last.
    asked: [u64; ROWS],
    gave: u64,
    /// The longest that a request waited for its answer, without a give
    /// meanwhile and with one.
    waited: [u64; 2],
}

/// Whether to tell of `new`: when it is a quarter more than what was told of
/// last.
fn is_news(told: &mut u64, new: u64) -> bool {
    let is = new > *told + *told / 4;
    if is {
        *told = new;
    }
    is
}

impl Memory<'_> {
    fn now(&self) -> u64 {
        ms(self.caller.kernel.now(), self.hz)
    }

    /// Takes everything that waits. The first message may take until the next
    /// round is due.
    fn receive(&mut self, port: &mut Port<'_>, buf: &mut [u8]) {
        let due = self.is.due().map(|in_ms| match in_ms {
            0 => AT_ONCE,
            n => self.caller.kernel.now() + counts(n, self.hz),
        });
        let mut deadline = due;
        for _ in 0..MESSAGES {
            match port.turn_until(self, buf, deadline) {
                Turn::Message | Turn::Advance(_) => deadline = Some(AT_ONCE),
                Turn::TimedOut => return,
                Turn::Stop(why) => panic!("the memory thread stopped: {why:?}"),
            }
        }
        log!(WARNING, "{MESSAGES} messages came at once: a bug");
    }

    /// The processor time that S used since it last asked.
    fn used(&mut self) -> u64 {
        let n = self.context.consumed().unwrap_or(0);
        self.measured.took = self.measured.took.saturating_add(n);
        n
    }

    /// Tells of the longest round.
    fn measure(&mut self) {
        self.used();
        let took = core::mem::take(&mut self.measured.took);
        if is_news(&mut self.measured.longest, took) {
            let took = us(0, took);
            log!(INFO, "a round took {took} us of processor time");
        }
    }

    /// Tells of the longest waits for an answer.
    fn answered(&mut self, row: usize) {
        let (now, m) = (self.caller.kernel.now(), &mut self.measured);
        let since = m.asked.get(row).copied().unwrap_or(now);
        let with = usize::from(m.gave >= since);
        let took = now.saturating_sub(since);
        if m.waited
            .get_mut(with)
            .is_some_and(|told| is_news(told, took))
        {
            let how = ["without", "with"].get(with).unwrap_or(&"");
            let took = us(0, took);
            log!(INFO, "a request was answered after {took} us, {how} a give");
        }
    }

    fn round(&mut self) {
        if cfg!(aspis_test_build) {
            // The messages before it are the round's too.
            self.measure();
        } else {
            self.used();
        }
        if let Some((job, call)) = SHARED.calls.asked() {
            self.is.call(job, call);
        }
        if let Some(how) = SHARED.work.answered() {
            self.is.worked(how);
        }
        self.is.begin(self.now());
        while let Some(action) = self.is.next_action() {
            self.act(action);
        }
        if self.news.is_there(&SHARED.words) {
            advance(&self.caller.kernel, &self.bells.calls);
        }
    }

    /// Does one action, and says what came of it.
    fn act(&mut self, action: Action) {
        let outcome = match action {
            Action::ReadPool => match accounts(&self.pool) {
                Some(is) => Outcome::Pool(is.free),
                None => panic!("the pool can't be read"),
            },
            Action::ReadJob { row } => match accounts(&self.table.job(row)) {
                Some(is) => Outcome::Job(is),
                None => {
                    log!(ERROR, "the capability to the job of row {row} is dead");
                    Outcome::Failed
                }
            },
            Action::ListPieces { row, from } => {
                return match pieces(&self.table.job(row), from) {
                    Some((all, n, next)) => {
                        let all = all.get(..n).unwrap_or(&[]);
                        self.is.did(Outcome::Pieces(all, next));
                    }
                    None => self.is.did(Outcome::Failed),
                };
            }
            Action::Lend { row, pages } => {
                let to = Slot(self.table.job_slot(row).address);
                lent(self.pool.lend_memory(to, Unit::PAGES, pages, 0))
            }
            Action::TakeBack { row, pages } => {
                match self.table.job(row).take_back(Unit::PAGES, pages) {
                    Ok(n) => Outcome::Taken(n),
                    Err(_) => Outcome::Failed,
                }
            }
            Action::Piece { row, step } => self.piece(row, step),
            Action::Give(original) => {
                let ok = self.give(original);
                self.measured.gave = self.caller.kernel.now();
                done(ok)
            }
            Action::Answer { row, seq, answer } => {
                if cfg!(aspis_test_build) {
                    self.answered(row);
                }
                let answer = match answer {
                    Answer::Lent => Told::LENT,
                    Answer::Freed => Told::FREED,
                    Answer::Refused => Told::REFUSED,
                };
                // A request that is over needs none.
                let _ = self.table.job(row).answer(seq.into(), answer);
                Outcome::Done
            }
            Action::Evict(e) => done(self.evict(&e)),
            Action::Pressure => {
                advance(&self.caller.kernel, &self.bells.pressure);
                Outcome::Done
            }
            Action::Work(task) => {
                if SHARED.work.ask(task).is_err() {
                    panic!("the helper has two tasks");
                }
                advance(&self.caller.kernel, &self.bells.helper);
                Outcome::Done
            }
            Action::Reply(reply) => {
                let took = self.used();
                if SHARED.calls.answer(Answered { reply, took }).is_err() {
                    panic!("a call has two answers");
                }
                advance(&self.caller.kernel, &self.bells.answer);
                Outcome::Done
            }
        };
        self.is.did(outcome);
    }

    fn piece(&self, row: usize, step: Step) -> Outcome<'static> {
        match step {
            Step::Out { original, to } => {
                let ok = self.keep.take(original, &self.table.piece(to));
                if !ok {
                    log!(ERROR, "{original:?} can't be moved out");
                }
                done(ok)
            }
            Step::Carve { from, bits, to } => {
                let (from, to) = (self.table.piece(from), self.table.piece(to));
                let ok = table::carve(&from, bits, &to);
                if !ok {
                    log!(ERROR, "no piece of 2^{bits} octets could be made");
                }
                done(ok)
            }
            Step::Lend { piece } => {
                let to = Slot(self.table.job_slot(row).address);
                let giver = self.table.piece(piece).address;
                let copy = self.table.jobs_copy().address;
                lent(self.pool.lend_memory(to, Unit::PIECE, giver, copy))
            }
        }
    }

    /// Gives a clean original to the store.
    fn give(&self, original: Original) -> bool {
        if !self.keep.take(original, &self.giving) {
            log!(ERROR, "{original:?} can't be moved out to be given");
            return false;
        }
        let began = self.caller.kernel.now();
        match self.pool.give_root(Slot(self.giving.address)) {
            Ok(()) => {
                let took = us(began, self.caller.kernel.now());
                log!(INFO, "gave the store {original:?} in {took} us");
                true
            }
            Err(e) => {
                log!(ERROR, "the store took {original:?} not: {e:?}");
                if !self.keep.put(original, &self.giving) {
                    panic!("{original:?} can't be put back");
                }
                false
            }
        }
    }

    /// Asks a pager for pages, if it is receiving.
    fn evict(&self, e: &Evict) -> bool {
        let to = self.table.pager(e.row, e.place % PAGERS);
        let mut session: Session<'_, Rt> = Session::borrowed(&self.caller, to, reclaim::MINOR);
        session.set_at_once(true);
        let mut pager = reclaim::Client { channel: session };
        let until = self.caller.kernel.now() + counts(e.within_ms.into(), self.hz);
        let req = reclaim::methods::evict::Request {
            job: e.job.0,
            ask: e.ask,
            pages: e.pages,
            phase: match e.phase {
                Phase::Clean => asks::Phase::CLEAN,
                Phase::Dirty => asks::Phase::DIRTY,
            },
            unknown_: unknown(),
        };
        pager
            .evict(&CallOptions::new(Deadline::At(until)), req)
            .is_ok()
    }

    /// Copies one of the row's sessions, or mints the kernel's badge, into a
    /// slot for the answer to move.
    fn fill(&self, how: impl FnOnce(&Rt, CSlot) -> bool) -> Option<CSlot> {
        let to = self.caller.space.alloc()?;
        if how(&self.caller.kernel, to) {
            return Some(to);
        }
        self.caller.space.free(to);
        None
    }

    /// The three capabilities of a job just registered.
    fn hand_out(&self, n: Number) -> Option<[CSlot; 3]> {
        let badge = Badge::kernel(n.0.into())?;
        let row = n.row();
        let copy = |which| {
            let from = self.table.session(row, which);
            self.fill(|k, to| k.copy(from, to, ALL_RIGHTS).is_ok())
        };
        let made = [
            self.fill(|_, to| table::mint(&self.endpoint, &to, badge.0)),
            copy(0),
            copy(1),
        ];
        if let [Some(a), Some(b), Some(c)] = made {
            return Some([a, b, c]);
        }
        for s in made.into_iter().flatten() {
            self.caller.space.discard(&self.caller.kernel, s);
        }
        None
    }
}

impl Source for Memory<'_> {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        Pulled::Batch
    }

    fn ended(&mut self, _: u64) {}
}

impl Objects for Memory<'_> {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        object.is_none().then_some(Object::Unnamed)
    }
}

impl Service<CSlot> for Memory<'_> {
    fn objects(&self) -> &dyn Objects {
        self
    }

    fn dispatch(
        &mut self,
        _: &mut dyn Host<CSlot>,
        served: u8,
        req: Asked<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        if served == LIFECYCLE {
            lifecycle::dispatch(self, req, resp);
        } else {
            manage::dispatch(self, req, resp);
        }
    }

    /// Every badge of the kernel's names a job, registered or not any more.
    fn kernel_interface(&self, _: u64) -> Option<&'static InterfaceMeta> {
        Some(&memory_request::META)
    }

    fn kernel(&mut self, _: u64, req: Asked<'_, CSlot>, resp: &mut dyn Responder<Cap = CSlot>) {
        memory_request::dispatch(self, req, resp);
    }
}

impl lifecycle::Server for Memory<'_> {
    type Cap = CSlot;

    /// Its end is the node's, and loses nothing that the node keeps.
    fn stop<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: lifecycle::methods::stop::Request<'a>,
    ) -> Result<lifecycle::methods::stop::Reply<'a>, Fail<'a, lifecycle::errors::Error<'a>>> {
        alive::stop()
    }

    /// S answers for itself and for C, and waits for neither.
    fn alive<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: lifecycle::methods::alive::Request<'a>,
    ) -> Result<lifecycle::methods::alive::Reply<'a>, Fail<'a, lifecycle::errors::Error<'a>>> {
        let now = self.now();
        let goes_on = self.watch.goes_on(&SHARED.pulse, now);
        advance(&self.caller.kernel, &self.bells.calls);
        if goes_on {
            alive::alive()
        } else {
            log!(ERROR, "the thread that serves the jobs is stuck in a call");
            alive::hangs()
        }
    }
}

/// The job that a badge of the kernel's names.
fn named(badge: u64) -> Option<Number> {
    use aspis_call::badge::BadgeKind::Kernel;
    match Badge(badge).kind() {
        Some(Kernel(n)) => u32::try_from(n).ok().map(Number),
        _ => None,
    }
}

impl memory_request::Server for Memory<'_> {
    type Cap = CSlot;

    fn memory_request<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: memory_request::methods::memory_request::Request<'a>,
    ) {
        let Some(job) = named(cx.badge) else {
            return;
        };
        let up = req.limit_up;
        let request = Request {
            job,
            seq: req.seq,
            pages: req.pages,
            limit_up: (up != memory_request::consts::NO_LIMIT).then_some(up),
            limit_job: named(req.limit_badge),
        };
        let row = self.is.rows().find(job);
        if let Some(asked) = row.and_then(|r| self.measured.asked.get_mut(r)) {
            *asked = self.caller.kernel.now();
        }
        // One of a job that isn't registered any more is over with its job.
        self.is.request(request, self.now());
    }
}

impl manage::Server for Memory<'_> {
    type Cap = CSlot;

    fn register<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: methods::register::Request<'a>,
    ) -> Result<methods::register::Reply<'a, CapArg<'a, CSlot>>, Fail<'a, Error<'a>>> {
        let Some(CapIn::Slot(job)) = cx.cap(req.job) else {
            return Err(internal());
        };
        let n = self.is.register(req.within).map_err(|why| {
            let unknown_ = unknown();
            Fail::app(match why {
                NotRegistered::Full => Error::Full(detail::Full { unknown_ }),
                NotRegistered::NoSuchJob => Error::NoSuchJob(detail::NoSuchJob { unknown_ }),
            })
        })?;
        let to = self.table.job_slot(n.row());
        let kept = self.caller.kernel.move_to(*job, to).is_ok();
        let made = self.hand_out(n).filter(|_| kept);
        let Some([kernel, runtime, pagers]) = made else {
            log!(ERROR, "the job {} can't be registered: a bug", n.0);
            // Nothing was lent, so nothing is lost with it.
            let _ = self.is.unregister(n.0, true);
            return Err(internal());
        };
        Ok(methods::register::Reply {
            kernel: CapArg::Move(kernel),
            runtime: CapArg::Move(runtime),
            pagers: CapArg::Move(pagers),
            number: n.0,
            unknown_: unknown(),
        })
    }

    fn unregister<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: methods::unregister::Request<'a>,
    ) -> Result<methods::unregister::Reply<'a>, Fail<'a, Error<'a>>> {
        let n = req.number;
        let is = self.is.rows().find(Number(n));
        let is = is.map(|row| accounts(&self.table.job(row)));
        let r = match is {
            None => Err(NotEnded::NoSuchJob),
            Some(Some(is)) => self.is.unregister(n, is.ended),
            Some(None) => self.is.lost(n),
        };
        let unknown_ = unknown();
        match r {
            Ok(()) => Ok(methods::unregister::Reply { unknown_ }),
            Err(why) => Err(Fail::app(match why {
                NotEnded::NoSuchJob => Error::NoSuchJob(detail::NoSuchJob { unknown_ }),
                NotEnded::JobRunning => Error::JobRunning(detail::JobRunning { unknown_ }),
            })),
        }
    }
}
