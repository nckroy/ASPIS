// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A passive server with its guardian, and the clients that trouble it (C21;
//! ADR 0051, rule 3; ADR 0054, rule 2).
//!
//! The server's main thread is the guardian, and its second thread the
//! worker, which has the spare context for its start. A client troubles it in
//! the ways that one may: its deadline ends while a method waits, or its
//! budget runs out while a method works.
//!
//! **Nothing here depends on a fast host.** Work is counted in time that the
//! thread ran ([`work`]), and every wait has a deadline of
//! [`LIMIT_NS`]. A slow host makes more rescues, never fewer. A client's
//! budget may then end in one call more often than the runtime sends it
//! again, so the clients go on with the same request ([`again`]), which runs
//! once however often it is sent. And the emulator's timer may be late, so a
//! budget of 1 ms lasts 1.5 ms or more: a check of how often the spare ran
//! out asks for much less than the work divided by the budget.

use core::sync::atomic::{AtomicU64, Ordering};

use aspis_call::{
    MAX_INLINE,
    authorize::{Bootstrap, Objects},
    limits::{Limits, Served, Timing},
    server::{Host, Service},
    stream::BatchWriter,
    streams::{Pulled, Source},
};
use aspis_interfaces::aspis::manager::v1::types::Status;
use aspis_rt::{
    handoff::Handoff,
    interfaces::{
        endpoint::v1 as endpoint, sched_context::v1 as sched_context, thread::v1 as thread,
    },
    kernel::{Endpoint, SchedContext, Untyped},
    slots::{CSlot, Slots},
    start::Start,
    thread::Builder,
    time,
    untyped::Object as Obj,
};
use aspis_session::{
    Binder, Caller, Guardian, Kernel, NotBound, NotServing, Parts, Passive, Rt, Server, Session,
    Space, Until, Want,
    guardian::{self, Charge, FAULTS, STARTED},
    kernel::WaitError,
    manager::Configure,
};
use idl_rt::{
    cap::{CapArg, Rights},
    channel::{CallOptions, Ctx, Fail, Request, Responder},
    error::{CallError, ErrorKind, Outcome, RpcError},
    kernel::Slot,
    view::Unknown,
};

use crate::{
    Calls,
    interfaces::org::example::{
        calls::v2 as calls_v2,
        passive::{v1, v2},
    },
    make, manager, named, passes, prefix,
    server::{self, Itself},
};

/// How long anything may take: a call, a wait or the server's start.
const LIMIT_NS: u64 = 10_000_000_000;

fn limit() -> Until {
    match time::Deadline::after(LIMIT_NS) {
        Ok(d) => Until::At(d.counts()),
        Err(e) => panic!("no clock: {e:?}"),
    }
}

/// [`limit`], as a count.
fn by() -> u64 {
    match limit() {
        Until::At(by) => by,
        _ => panic!("a limit without a count"),
    }
}

fn opts() -> CallOptions {
    CallOptions::new(limit().deadline())
}

fn unknown() -> Unknown<'static> {
    Unknown::default()
}

/// The counts in this many microseconds.
fn counts_in(caller: &Calls<'_>, us: u64) -> u64 {
    us * caller.timing.hz / 1_000_000
}

fn microseconds(caller: &Calls<'_>, counts: u64) -> u64 {
    counts * 1_000_000 / caller.timing.hz
}

/// Runs for this many microseconds of processor time. No call says how long
/// a thread ran, so it adds up what passes between two looks at the clock,
/// and takes a longer gap, when it didn't run, for 100.
fn work(caller: &Calls<'_>, us: u32) {
    let gap = counts_in(caller, 100);
    let mut left = counts_in(caller, us.into());
    let mut last = caller.kernel.now();
    while left > 0 {
        let now = caller.kernel.now();
        left = left.saturating_sub((now - last).min(gap));
        last = now;
    }
}

// ---- The server -------------------------------------------------------------

static SERVED: [Served; 1] = [Served {
    meta: &v1::META,
    highest_minor: v1::MINOR,
}];

const LIMITS: Limits = Limits {
    slots: 48,
    ..server::LIMITS
};

/// The tables that [`LIMITS`] needs.
type Small<'s> = Passive<'s, Rt, Bootstrap, 3, 4, 32, 4, 24, 8>;

/// The worker's slots, with some to spare.
const WORKER_SLOTS: u64 = 56;
/// Its server's tables are on it: as much as a main thread has.
const WORKER_STACK: u64 = 256 << 10;
/// The guardian, the main thread, has the process's highest priority, 100.
const WORKER_PRIORITY: u8 = 90;

/// The spare's budget and period, in microseconds: small, so that a method
/// takes several refills, and often, so that the steps take little time.
const SPARE_BUDGET: u64 = 1_000;
const SPARE_PERIOD: u64 = 20_000;

/// The guardian's count of rescues.
static RESCUES: AtomicU64 = AtomicU64::new(0);
/// What the worker starts with.
static WORK: Handoff<Work> = Handoff::new();

struct Work {
    endpoint: CSlot,
    reply: CSlot,
    started: CSlot,
    spare: SchedContext,
    slots: Slots,
    /// An empty slot of the main thread's, for the grant minter.
    minter: CSlot,
    epoch: u16,
    /// How long it works before its first receive.
    burn_us: u32,
    timing: Timing,
}

/// The service, on the worker.
struct Shop<'c, 'a> {
    caller: &'c Calls<'a>,
    spare: SchedContext,
    runs: u32,
    /// The count of rescues at the last request.
    rescues: u64,
    /// The requests since the one that found the last rescue.
    since: u32,
    settled: u32,
    late: u32,
}

impl Shop<'_, '_> {
    /// Looks at the spare as a request comes. A rescue that this request finds
    /// came during the last one, or since the last receive, before this. So
    /// the spare may be used until the end of this one, and the next finds
    /// that too. No later one may: the worker gave the spare up at its
    /// receives.
    fn look(&mut self) {
        let used = match sched_context::Calls::consumed(&self.spare) {
            Ok(n) => n,
            Err(e) => panic!("the spare's use: {e:?}"),
        };
        let rescues = RESCUES.load(Ordering::Acquire);
        if rescues == self.rescues {
            self.since = self.since.saturating_add(1);
        } else {
            (self.rescues, self.since) = (rescues, 0);
        }
        // The first two after the start may find what that used.
        match (self.since, used) {
            (0 | 1, _) => {}
            (_, 0) => self.settled += u32::from(rescues > 0),
            _ => self.late += 1,
        }
    }
}

impl v1::Server for Shop<'_, '_> {
    type Cap = CSlot;

    fn run<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: v1::methods::run::Request<'a>,
    ) -> Result<v1::methods::run::Reply<'a>, Fail<'a, v1::errors::Error<'a>>> {
        self.runs += 1;
        let from = self.caller.kernel.now();
        work(self.caller, req.work);
        Ok(v1::methods::run::Reply {
            runs: self.runs,
            took: microseconds(self.caller, self.caller.kernel.now() - from),
            unknown_: unknown(),
        })
    }

    fn hold<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: v1::methods::hold::Request<'a>,
    ) -> Result<v1::methods::hold::Reply<'a>, Fail<'a, v1::errors::Error<'a>>> {
        self.runs += 1;
        let (gate, by) = (server::slot(cx, req.gate), by());
        loop {
            match self.caller.kernel.wait_count(gate, 1, Some(by)) {
                Ok(_) => break,
                // The kernel ends the wait when it takes the caller's
                // context back.
                Err(WaitError::Canceled) => {}
                Err(e) => panic!("a wait at the gate: {e:?}"),
            }
        }
        Ok(v1::methods::hold::Reply {
            runs: self.runs,
            unknown_: unknown(),
        })
    }

    fn counts<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: v1::methods::counts::Request<'a>,
    ) -> Result<v1::methods::counts::Reply<'a>, Fail<'a, v1::errors::Error<'a>>> {
        Ok(v1::methods::counts::Reply {
            runs: self.runs,
            rescues: self.rescues,
            settled: self.settled,
            late: self.late,
            unknown_: unknown(),
        })
    }
}

/// It has no streams.
impl Source for Shop<'_, '_> {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        Pulled::Batch
    }

    fn ended(&mut self, _: u64) {}
}

impl Service<CSlot> for Shop<'_, '_> {
    fn objects(&self) -> &dyn Objects {
        &Itself
    }

    fn dispatch(
        &mut self,
        _: &mut dyn Host<CSlot>,
        _: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        self.look();
        v1::dispatch(self, req, resp);
    }
}

/// The worker. It has nothing but the spare until its first receive.
extern "C" fn worker(_: u64) -> ! {
    let Some(mut w) = WORK.take() else {
        panic!("the worker was given nothing");
    };
    let Some(kernel) = Rt::new() else {
        panic!("the worker can't make calls");
    };
    let space = Space::new(&mut w.slots);
    let caller = Caller {
        kernel,
        space: &space,
        prefix,
        timing: w.timing,
    };
    let parts = Parts {
        endpoint: w.endpoint,
        reply: w.reply,
        limits: LIMITS,
        epoch: w.epoch,
        served: &SERVED,
        long: None,
    };
    let mut server: Small<'_> = match Server::start_passive(parts, &caller, Bootstrap, w.started) {
        Ok(s) => s,
        Err(e) => panic!("the passive server doesn't start: {e:?}"),
    };
    let (core, port) = server.split();
    let minter = match core.issue_minter(port) {
        Ok(m) => m.cap,
        Err(e) => panic!("no grant minter: {e:?}"),
    };
    if let Err(e) = kernel.move_to(minter, w.minter) {
        panic!("can't hand the grant minter over: {e:?}");
    }
    space.free(minter);
    work(&caller, w.burn_us);
    let mut shop = Shop {
        caller: &caller,
        spare: w.spare,
        runs: 0,
        rescues: 0,
        since: 0,
        settled: 0,
        late: 0,
    };
    let stop = server.run(&mut shop, &mut [0; MAX_INLINE]);
    panic!("the passive server stopped: {stop:?}")
}

/// Marks an endpoint calls-only.
fn mark(endpoint: CSlot) {
    let on = Endpoint::from(Slot(endpoint.address));
    if let Err(e) = endpoint::Calls::set_calls_only(&on) {
        panic!("can't mark the endpoint: {e:?}");
    }
}

/// An empty slot.
fn slot(caller: &Calls<'_>) -> CSlot {
    match caller.space.alloc() {
        Some(s) => s,
        None => panic!("no free slot"),
    }
}

/// Serves for good (`mode::PASSIVE`): starts the worker, which works for
/// `burn_ms` milliseconds before its first receive, and guards it.
#[allow(
    clippy::result_large_err,
    reason = "the closure returns the builder's error as it comes"
)]
#[inline(never)]
pub fn serve(start: &mut Start<'_>, caller: &Calls<'_>, epoch: u16, burn_ms: u8) -> ! {
    let k = caller.kernel;
    // Marked while this is its one capability.
    let endpoint = make(start.untyped, caller.space, Obj::Endpoint);
    mark(endpoint);

    // The timeout endpoint's two copies can send, and take no capability.
    let timeouts = make(start.untyped, caller.space, Obj::Endpoint);
    let sends = slot(caller);
    if let Err(e) = k.copy(timeouts, sends, Rights::WRITE.union(Rights::GRANT_REPLY)) {
        panic!("can't copy the timeout endpoint: {e:?}");
    }
    let [faults, started] = [FAULTS, STARTED].map(|badge| {
        let to = slot(caller);
        if let Err(e) = k.mint(sends, to, badge) {
            panic!("no badge {badge} on the timeout endpoint: {e:?}");
        }
        to
    });

    // The worker's reply object has a piece of its own, the smallest.
    let (piece, worker_reply) = (slot(caller), slot(caller));
    if let Err(e) = start.untyped.carve(12, &piece) {
        panic!("no piece for the reply object: {e:?}");
    }
    let piece = Untyped::from(Slot(piece.address));
    let made = guardian::Guards::make_reply(&k, piece, worker_reply);
    assert!(made, "no reply object");

    let Some(area) = start.area() else {
        panic!("no addresses for a thread");
    };
    let b = Builder::new(start.block.self_, 0)
        .stack(WORKER_STACK)
        .priority(WORKER_PRIORITY, WORKER_PRIORITY);
    let made = caller
        .space
        .with(|slots| b.make_in(area, start.untyped, slots, worker, 0));
    let made = match made {
        Ok(m) => m,
        Err(e) => panic!("can't make the worker: {e:?}"),
    };
    let role = thread::types::EndpointRole::TIMEOUT;
    if let Err(e) = thread::Calls::set_endpoint(&made.thread, role, Some(Slot(faults.address))) {
        panic!("can't set the worker's timeout endpoint: {e:?}");
    }

    let mut manager = manager(start, caller);
    let Some(spare) = start.slot(made.sc.address()) else {
        panic!("the spare is in no slot");
    };
    let c = Configure {
        core: 0,
        budget: SPARE_BUDGET,
        period: SPARE_PERIOD,
        extra_refills: 0,
        badge: 0,
    };
    if let Err(e) = manager.configure(&spare, c, limit()) {
        panic!("configure: {e:?}");
    }

    let Some(slots) = caller.space.with(|s| s.split_off(WORKER_SLOTS)) else {
        panic!("no slots for the worker, of {}", caller.space.available());
    };
    let minter = slot(caller);
    let w = Work {
        endpoint,
        reply: worker_reply,
        started,
        spare: made.sc,
        slots,
        minter,
        epoch,
        burn_us: u32::from(burn_ms) * 1_000,
        timing: caller.timing,
    };
    assert!(WORK.put(w).is_ok(), "a second worker");
    let mut guardian = Guardian::new(
        k,
        Charge {
            endpoint: timeouts,
            reply: make(start.untyped, caller.space, Obj::Reply),
            worker: made.thread,
            spare: made.sc,
            worker_reply,
            piece,
            rescues: &RESCUES,
        },
    );
    let (from, by) = (k.now(), by());
    if let Err(e) = made.bind_and_resume() {
        panic!("can't start the worker: {e:?}");
    }
    if let Err(e) = guardian.run_until_started(by) {
        panic!("the worker didn't start: {e:?}");
    }
    // Four budgets and more take three refills at the least, however late
    // the timer is.
    if u64::from(burn_ms) * 1_000 >= 4 * SPARE_BUDGET {
        let least = counts_in(caller, 2 * SPARE_PERIOD);
        let took = k.now() - from;
        assert!(took >= least, "the spare gave more than it has: {took}");
    }

    // Nobody calls the worker before this, so no fault waits meanwhile.
    if let Err(e) = manager.announce(CapArg::Move(minter), limit()) {
        panic!("announce: {e:?}");
    }
    if let Err(e) = manager.ready(limit()) {
        panic!("ready: {e:?}");
    }
    panic!("the guardian stopped: {:?}", guardian.run())
}

/// P6: a passive server doesn't start on an endpoint that isn't marked, with
/// a one-way method, or with an answer that may be longer than a message.
#[inline(never)]
pub fn refuses(start: &mut Start<'_>, caller: &Calls<'_>) {
    static ONE_WAY: [Served; 1] = [Served {
        meta: &calls_v2::META,
        highest_minor: calls_v2::MINOR,
    }];
    static LONG: [Served; 1] = [Served {
        meta: &v2::META,
        highest_minor: v2::MINOR,
    }];
    let endpoint = make(start.untyped, caller.space, Obj::Endpoint);
    let reply = make(start.untyped, caller.space, Obj::Reply);
    let why = |served| {
        let parts = Parts {
            endpoint,
            reply,
            limits: LIMITS,
            epoch: 1,
            served,
            long: None,
        };
        // It never gets to say that it starts.
        let r: Result<Small<'_>, _> = Server::start_passive(parts, caller, Bootstrap, endpoint);
        r.err()
    };
    assert_eq!(why(&SERVED), Some(NotServing::NotCallsOnly));
    mark(endpoint);
    assert_eq!(why(&SERVED), None);
    match why(&ONE_WAY) {
        Some(NotServing::OneWay {
            interface: "org.example.calls",
            major: 2,
            method: calls_v2::methods::note::NUMBER,
        }) => {}
        e => panic!("with a one-way method: {e:?}"),
    }
    match why(&LONG) {
        Some(NotServing::NoRoom {
            interface: "org.example.passive",
            major: 2,
            method: v2::methods::dump::NUMBER,
            ..
        }) => {}
        e => panic!("with a long answer: {e:?}"),
    }
    for s in [reply, endpoint] {
        caller.space.discard(&caller.kernel, s);
    }
}

// ---- The clients ------------------------------------------------------------

type Client<'a> = v1::Client<Session<'a, Rt>>;

/// Whether the client's budget ended once too often for the runtime.
fn cut<E>(e: &CallError<'_, E>) -> bool {
    matches!(e.kind, ErrorKind::Rpc(RpcError::Indeterminate(_)))
}

/// The options to send a request again whose budget ended once too often. Its
/// deadline stays, so this ends. Any other error fails the test.
fn again<E: core::fmt::Debug>(e: &CallError<'_, E>) -> CallOptions {
    match e.sent {
        Some(sent) if cut(e) => CallOptions::again(sent),
        _ => panic!("a call: {e:?}"),
    }
}

fn bound<'a>(start: &Start<'_>, caller: &Calls<'a>) -> Client<'a> {
    let (mut b, by) = (Binder::new(caller, named(start, "grant")), by());
    loop {
        match b.bind(&Want::all(&v1::META, "test-call"), Until::At(by)) {
            Ok(channel) => return v1::Client { channel },
            // A session that nobody got ends with the server.
            Err(NotBound::Call(e)) if cut(&e) && caller.kernel.now() < by => {}
            Err(e) => panic!("bind: {e:?}"),
        }
    }
}

/// Calls `run`, and returns the runs and what the method took.
fn run(c: &mut Client<'_>, work: u32) -> (u32, u64) {
    let mut o = opts();
    loop {
        let unknown_ = unknown();
        o = match c.run(&o, v1::methods::run::Request { work, unknown_ }) {
            Ok(r) => return (r.runs, r.took),
            Err(e) => again(&e),
        };
    }
}

/// What the server has seen.
#[derive(Clone, Copy, Debug)]
struct Counts {
    runs: u32,
    rescues: u64,
    settled: u32,
    late: u32,
}

fn counts_by(c: &mut Client<'_>, mut o: CallOptions) -> Counts {
    loop {
        let unknown_ = unknown();
        o = match c.counts(&o, v1::methods::counts::Request { unknown_ }) {
            Ok(r) => {
                return Counts {
                    runs: r.runs,
                    rescues: r.rescues,
                    settled: r.settled,
                    late: r.late,
                };
            }
            Err(e) => again(&e),
        };
    }
}

fn counts(c: &mut Client<'_>) -> Counts {
    counts_by(c, opts())
}

/// P2: the client's deadline ends while the method waits. The next call is
/// served within a second.
#[inline(never)]
pub fn holds(start: &mut Start<'_>, caller: &Calls<'_>) {
    let mut c = bound(start, caller);
    let first = counts(&mut c);
    let gate = make(start.untyped, caller.space, Obj::Eventcount);
    let (k, hz) = (&caller.kernel, caller.timing.hz);
    let mut soon = CallOptions::new(Until::At(k.now() + hz / 5).deadline());
    loop {
        let req = v1::methods::hold::Request {
            gate: CapArg::Share(&gate),
            unknown_: unknown(),
        };
        soon = match c.hold(&soon, req) {
            Err(e) if matches!(e.kind, ErrorKind::Rpc(RpcError::DeadlinePassed(_))) => {
                assert_eq!(e.outcome, Outcome::Indeterminate);
                break;
            }
            Err(e) => again(&e),
            Ok(r) => panic!("a call that outlasts its deadline gave {r:?}"),
        };
    }
    assert!(k.advance(gate), "no gate");
    let second = CallOptions::new(Until::At(k.now() + hz).deadline());
    let then = counts_by(&mut c, second);
    assert_eq!(then.runs, 1);
    assert!(then.rescues > first.rescues, "{first:?}, then {then:?}");
    // And it goes on.
    assert_eq!(run(&mut c, 0).0, 2);
    caller.space.discard(k, gate);
}

/// What the client of P3 and P8 gets of a processor before its long call: 1
/// ms in each second, or in each fifth of one.
const LITTLE: u64 = 1_000;

/// The client asks for five times its budget. The kernel takes its context
/// back in the middle of the method, and the runtime sends the call again at
/// the next refill, which gets the answer of the one run.
///
/// P3, with another client: that one is served in the meantime. P8, without:
/// 100 calls come first, one after another, and none is refused.
#[inline(never)]
pub fn runs_out(start: &mut Start<'_>, caller: &Calls<'_>, meanwhile: bool) {
    let k = &caller.kernel;
    let mut manager = manager(start, caller);
    let Some(own) = start.slot(start.block.self_.main_sc) else {
        panic!("the thread's context is in no slot");
    };
    let mut has = |budget, period| {
        let c = Configure {
            core: 0,
            budget,
            period,
            extra_refills: 0,
            badge: 0,
        };
        if let Err(e) = manager.configure(&own, c, limit()) {
            panic!("configure: {e:?}");
        }
    };
    let mut c = bound(start, caller);
    let calls = if meanwhile { 0 } else { 100 };
    if !meanwhile {
        // Enough for nearly all of them at once.
        has(30_000, 100_000);
    }
    for n in 1..=calls {
        assert_eq!(run(&mut c, 0).0, n, "a call ran twice, or not at all");
    }
    let first = counts(&mut c);
    let events = meanwhile.then(|| (named(start, "go"), named(start, "served")));
    if meanwhile {
        passes(caller, named(start, "here"), 1);
    }
    has(LITTLE, if meanwhile { 1_000_000 } else { 200_000 });
    if let Some((go, _)) = events {
        assert!(k.advance(go), "no other client");
    }
    let (runs, _) = run(&mut c, 5 * LITTLE as u32);
    assert_eq!(runs, calls + 1, "the call ran twice");
    if let Some((_, served)) = events {
        let n = k.count(served);
        assert!(n.is_some_and(|n| n > 0), "nobody was served meanwhile");
    }
    has(LITTLE, 10_000);
    let then = counts(&mut c);
    assert_eq!(then.runs, runs);
    assert!(then.rescues > first.rescues, "{first:?}, then {then:?}");
    // For the test's log.
    let n = u32::try_from(then.rescues).unwrap_or(u32::MAX);
    if let Err(e) = manager.report(Status::RUNNING, n, None, limit()) {
        panic!("report: {e:?}");
    }
}

/// P3's other client. It is served after the long method has begun, so
/// after the rescue ended it.
#[inline(never)]
pub fn meanwhile(start: &mut Start<'_>, caller: &Calls<'_>) {
    let mut c = bound(start, caller);
    let (go, served) = (named(start, "go"), named(start, "served"));
    let k = &caller.kernel;
    counts(&mut c);
    assert!(k.advance(named(start, "here")), "no first client");
    passes(caller, go, 1);
    let by = by();
    while counts(&mut c).runs == 0 {
        assert!(k.now() < by, "the first client's call never came");
        k.sleep_until(k.now() + counts_in(caller, 1_000));
    }
    assert!(k.advance(served), "no first client");
}

/// The period of R49's first client, in microseconds, and how many of them the
/// other one calls for.
const RARE: u64 = 100_000;
const PERIODS: u64 = 32;

/// Sleeps until the thread's own context, of 1 ms in each [`RARE`], has all of
/// its budget again in one piece, and then runs for this many microseconds.
fn spend(caller: &Calls<'_>, us: u64) {
    let k = &caller.kernel;
    k.sleep_until(k.now() + counts_in(caller, RARE + RARE / 8));
    let end = k.now() + counts_in(caller, us);
    while k.now() < end {}
}

/// Calls as its budget of 1 ms in each [`RARE`] ends, so that it ends between
/// the kernel's look at it, when the call traps, and the call's arrival at the
/// server. The server can't run on what comes then, and its guardian must hear
/// of it at once.
///
/// How long the trap and the call take depends on the host, so it finds the
/// moment, in ever smaller steps. When the kernel turned the call away, it
/// waited for a refill and nobody was rescued: it calls earlier the next time,
/// and else later.
#[inline(never)]
pub fn spends(start: &mut Start<'_>, caller: &Calls<'_>) {
    let mut manager = manager(start, caller);
    let Some(own) = start.slot(start.block.self_.main_sc) else {
        panic!("the thread's context is in no slot");
    };
    let mut has = |period| {
        let c = Configure {
            core: 0,
            budget: LITTLE,
            period,
            extra_refills: 0,
            badge: 0,
        };
        if let Err(e) = manager.configure(&own, c, limit()) {
            panic!("configure: {e:?}");
        }
    };
    let mut c = bound(start, caller);
    let k = &caller.kernel;
    has(RARE);
    assert!(k.advance(named(start, "here")), "no other client");
    let served = named(start, "served");
    let mut rescues = counts(&mut c).rescues;
    let (mut spent, mut step, mut later) = (LITTLE - 100, 16, false);
    while k.count(served) == Some(0) {
        spend(caller, spent);
        let from = k.now();
        let seen = counts(&mut c);
        let waited = k.now() - from > counts_in(caller, RARE / 4);
        let turned_away = waited && seen.rescues == rescues;
        if later == turned_away {
            step = (step / 2).max(2);
        }
        later = !turned_away;
        spent = if later { spent + step } else { spent - step };
        rescues = seen.rescues;
    }
    has(10_000);
    let n = u32::try_from(counts(&mut c).rescues).unwrap_or(u32::MAX);
    if let Err(e) = manager.report(Status::RUNNING, n, None, limit()) {
        panic!("report: {e:?}");
    }
}

/// The other client: its calls don't wait for the first one's refill. It rests
/// between them, so that its own budget lasts, and rarely brings a rescue of
/// its own. One call may take long because the host did.
#[inline(never)]
pub fn beside(start: &mut Start<'_>, caller: &Calls<'_>) {
    let mut c = bound(start, caller);
    let k = &caller.kernel;
    counts(&mut c);
    passes(caller, named(start, "here"), 1);
    let end = k.now() + counts_in(caller, PERIODS * RARE);
    let (mut slow, mut longest) = (0, 0);
    while k.now() < end {
        let from = k.now();
        counts(&mut c);
        let took = microseconds(caller, k.now() - from);
        slow += u32::from(took > RARE / 2);
        longest = longest.max(took);
        k.sleep_until(k.now() + counts_in(caller, 20_000));
    }
    assert!(k.advance(named(start, "served")), "no first client");
    assert!(slow < 2, "{slow} calls waited, the longest {longest} us");
}

/// P4: a method that needs more than its caller's budget and several of the
/// spare's.
#[inline(never)]
pub fn long(start: &mut Start<'_>, caller: &Calls<'_>) {
    let mut c = bound(start, caller);
    let first = counts(&mut c);
    let (runs, took) = run(&mut c, 20_000);
    assert_eq!(runs, 1, "the call ran twice");
    let then = counts(&mut c);
    assert!(then.rescues > first.rescues, "{first:?}, then {then:?}");
    // The client has 2 ms, so the spare gave some 18, in three refills or
    // more, even if the timer is late by several times the budget.
    let least = 2 * SPARE_PERIOD;
    assert!(took >= least, "the spare gave more than it has: {took} us");
}

/// P5: two clients that call without a pause. After each rescue the worker is
/// back on its callers' time within two calls.
#[inline(never)]
pub fn crowd(start: &mut Start<'_>, caller: &Calls<'_>) {
    let mut c = bound(start, caller);
    let k = &caller.kernel;
    let here = named(start, "here");
    assert!(k.advance(here), "no other client");
    passes(caller, here, 2);
    run(&mut c, 4_000);
    let by = by();
    let seen = loop {
        let seen = counts(&mut c);
        assert!(seen.late == 0, "the worker kept the spare: {seen:?}");
        if seen.settled >= 40 {
            break seen;
        }
        assert!(k.now() < by, "too few calls: {seen:?}");
    };
    assert!(seen.rescues > 0, "{seen:?}");
}

/// P7: the server's worker had a start longer than four of the spare's
/// budgets, and serves.
#[inline(never)]
pub fn first(start: &mut Start<'_>, caller: &Calls<'_>) {
    let mut c = bound(start, caller);
    assert_eq!(run(&mut c, 0).0, 1);
    assert_eq!(counts(&mut c).runs, 1);
}
