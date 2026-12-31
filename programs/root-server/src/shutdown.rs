// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The machine's power (ADR 0081; C72): who may ask for a shutdown, and the
//! shutdown itself.
//!
//! | Thread | Does | Never does |
//! |---|---|---|
//! | **P** | Serves `aspis.root`, for good. Starts the one shutdown | Calls a server |
//! | **W** | Runs the one shutdown, up to the power object | Asks another thread of the root server for anything |
//!
//! **They are two, since W may wait in a server's `stop` for a minute,** and
//! somebody may press the power key again meanwhile. P then turns the power
//! off at once ([`Root::press`]).
//!
//! **W takes nothing of the core before a shutdown.** It is made at the
//! start with a context that has no share, and so doesn't run. P starts it
//! ([`Root::begin`]): it suspends B, takes B's share but for a little, and
//! gives the rest to W. So a shutdown adds nothing to what the boot core
//! has promised. With B suspended, nothing starts, restarts or tears down an
//! entry any more, wherever B was.
//!
//! **B is never suspended with a lock.** The process has one lock,
//! `aspis_rt::cspace`'s, which each check of a capability's type takes. So P
//! holds it while it suspends B.
//!
//! **Why a shutdown ends when every server hangs.** W waits for two things
//! alone: a call with a deadline, and an operation of the kernel's on a job,
//! which what the job owns bounds. Its stack is resident and its share is
//! admitted, so no other program can hold it up. An answer can't either: W
//! deletes any capability that comes with one, unread.
//!
//! **A server that ends in its `stop` holds nothing up.** Its call would wait
//! until the deadline all the same, since a fault leaves a thread where it
//! is. So K, which hears of the end first, ends W's wait ([`ended`]).
//!
//! **Nobody keeps the power key's call from P.** Both groups of `aspis.root`
//! come in on one endpoint, whose callers wait by priority. The manifest's
//! checks see to it that the key's driver calls above everyone who may ask
//! for a shutdown.
//!
//! **The pages with keys are cleared last** ([`KeyPage`]), once the jobs of
//! the storage server and the key service have ended and nobody maps them any
//! more. Only a shutdown that W runs does that: a second press of the power
//! key, a panic and a watchdog go straight to the power or to a reset, and a
//! page keeps its key until the memory loses it or something else is written
//! there.
//!
//! What comes next is `aspis_boot::shutdown::Order`'s to say, which goes by
//! the manifest and not by the boot's plan. **An entry without a process is
//! never asked:** its endpoint outlives its runs, so the question would wait
//! there until its deadline.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering::Acquire, Ordering::Release};

use aspis_boot::ENTRIES;
use aspis_boot::badge::Run;
use aspis_boot::cells::Work;
use aspis_boot::check::{BOOT_LEFT, MAX_ROOT_HOLDERS, RUNNER_SHARE, SHUTDOWN_SHARE};
#[cfg(aspis_test_build)]
use aspis_boot::command::Part;
use aspis_boot::manifest::types::{Entry, Manifest, Resource};
use aspis_boot::shutdown::{
    How, Inside, Kind, Order, PASSPHRASE_NEXT, Pressed, Question, Reason, Request as Asked,
    Requests, Step, Stops, slow_clear_ms,
};
use aspis_call::accounts::Payer;
use aspis_call::authorize::Objects;
use aspis_call::grants::Groups;
use aspis_call::limits::{Bound, Limits, Served, Table};
use aspis_call::port::Port;
use aspis_call::server::{Host, Issue, Service};
use aspis_call::session::Object as Named;
use aspis_call::stream::BatchWriter;
use aspis_call::streams::{Pulled, Source};
use aspis_interfaces::aspis::lifecycle::v1::{self as lifecycle, errors::Error as NotStopped};
use aspis_interfaces::aspis::root::v1::{
    self as root,
    errors::{Error, detail},
    methods,
    types::Press,
};
use aspis_rt::handoff::Handoff;
use aspis_rt::interfaces::{job::v1 as job, power::v1 as power, thread::v1 as thread};
use aspis_rt::kernel::{Job, Memory, Power, SchedContext, SchedControl, Thread};
use aspis_rt::slots::{CSlot, Slots};
use aspis_rt::time::Deadline;
use aspis_rt::untyped::{Object, Pool};
use aspis_rt::window::{Area, Rw};
use aspis_rt::{cspace, time};
use aspis_session::Space;
use idl_rt::channel::{Ctx, Fail, Request, Responder};
use idl_rt::error::{CallError, RpcError};
use idl_rt::kernel::Slot;
use idl_rt::view::Unknown;

use crate::ask::{self, Ask, Asker};
use crate::boot::{after_ms, now, now_ms};
use crate::entry::{Names, names};
#[cfg(aspis_test_build)]
use crate::monitor;
use crate::routes::Answer;
use crate::serve::{self, Desked, Tables};
use crate::slots::{Place, Rows, SHUTDOWN_SLOTS, delete};
use crate::threads::{HIGH, Idle, Maker, Seat, Spec, share};
use crate::{cells, slots, supervise};

/// What the boot gives the two threads.
pub struct Given {
    /// B's own thread and context.
    pub boot: Thread,
    pub boot_context: SchedContext,
    /// The boot core's scheduling control.
    pub control: SchedControl,
    /// The power object's one capability. It can't be copied, so both
    /// threads name the boot's slot.
    pub power: Power,
    pub rows: Rows,
}

/// W's slots of the [`SHUTDOWN_SLOTS`]: three that an answer's capabilities
/// would arrive in, three more while one is read, and one for
/// [`Shutdown::clear`].
const RUNNER_SLOTS: u64 = 8;
/// P's.
const ROOT_SLOTS: u64 = SHUTDOWN_SLOTS - RUNNER_SLOTS;

/// B: makes both threads. P serves on an endpoint of its own, in `slots`,
/// with the desk [`cells::SHUTDOWN`]. The other arguments are as
/// [`crate::devices::start_server`]'s.
pub fn start_server(
    maker: &mut Maker,
    given: Given,
    mut slots: Slots,
    own: &mut Slots,
    memory: &mut Pool<1>,
) {
    debug_assert_eq!(slots.remaining(), SHUTDOWN_SLOTS);
    let Some(few) = slots.split_off(RUNNER_SLOTS) else {
        panic!("the shutdown has too few slots");
    };
    let Given {
        boot,
        boot_context,
        control,
        power,
        rows,
    } = given;
    let runner = maker.start_without_share(&RUNNER, own, memory, |me| {
        WAITS.store(me.slot().0, Release);
        let with = Runner {
            me,
            rows,
            slots: few,
            power,
        };
        if RUN.put(with).is_err() {
            panic!("the shutdown's thread was made twice");
        }
    });
    let start = Start {
        seat: maker.seat(slots, memory),
        boot,
        boot_context,
        runner,
        control,
        power,
    };
    if START.put(start).is_err() {
        panic!("the thread that serves the power was started twice");
    }
    let bell = maker.bell(own, memory);
    maker.start(&SPEC, Some((&cells::SHUTDOWN, bell)), own, memory);
}

/// B: tells both what the manifest says, before the first entry starts.
/// `scale` is the deadline scale. `disk` and `slot` are the pages with the
/// disk's key and with the genesis slot's, if the boot stub handed them over,
/// each with an address of its own to clear it at. `asks` is whether the next start
/// waits for a passphrase before the kernel runs.
pub fn know(m: &Manifest<'static>, scale: u32, asks: bool, disk: Option<Page>, slot: Option<Page>) {
    ASKS_SOMEBODY.store(asks, Release);
    let of = |page: Option<Page>, whose| {
        page.map(|(slot, area)| KeyPage {
            whose,
            memory: Memory::from(Slot(slot.address)),
            area,
        })
    };
    let pages = [of(disk, "the disk's"), of(slot, "the slot's")];
    if KEY_PAGES.put(pages).is_err() {
        panic!("the shutdown was told of the pages with keys twice");
    }
    let names = names(m);
    let mut entries = [(Ask::default(), 0); ENTRIES];
    let mut groups = [None; ENTRIES];
    let all = m.entries.iter().zip(&mut entries).zip(&mut groups);
    for ((e, ask), groups) in all {
        *ask = (Ask::of(m, &e), slow_clear_ms(&e));
        *groups = groups_of(&e);
    }
    let known = Known {
        stops: Stops::of(m, scale),
        names,
        entries,
    };
    let told = KNOWN.put(known).is_ok() && HOLDERS.put(Holders { names, groups }).is_ok();
    if !told {
        panic!("the shutdown was told the manifest twice");
    }
}

/// A request of the root server's own, for P.
static INSIDE: Inside = Inside::new();

/// Asks for a shutdown, from any thread of the root server. It waits for
/// nobody: P starts the shutdown, and the first request wins. B asks this way
/// when it gives the node up.
pub fn request(kind: Kind, reason: Reason) {
    INSIDE.ask(kind, reason);
    cells::SHUTDOWN.ring();
}

/// The count at which the boot monitor says that the power key was pressed,
/// or 0.
#[cfg(aspis_test_build)]
static PRESSED: AtomicU64 = AtomicU64::new(0);

/// The boot monitor: the power key was pressed `ms` milliseconds ago.
#[cfg(aspis_test_build)]
pub fn press(ms: u32) {
    let ago = time::to_counts(u64::from(ms) * 1_000_000).unwrap_or(0);
    PRESSED.store(now().saturating_sub(ago).max(1), Release);
    cells::SHUTDOWN.ring();
}

/// Whether the next boot asks somebody for the disk's passphrase: whether the
/// boot stub did in this one, and handed over a page for it. A disk that it
/// asked nobody for, or a node without one, is the same after a reset. A node with
/// the unlock service starts by itself, and only its storage waits (ADR 0110).
static ASKS_SOMEBODY: AtomicBool = AtomicBool::new(false);

/// The last line before the node resets, if the next boot waits for somebody.
/// **Whoever resets the node calls this right before.**
pub fn before_reset() {
    if ASKS_SOMEBODY.load(Acquire) {
        log!(NOTICE, "{PASSPHRASE_NEXT}");
    }
}

/// The kernel's call. It returns only if the kernel refuses it, which it
/// has no reason to. Then nothing is left to do but to stop the node. P's and
/// W's, and B's when P doesn't answer it.
pub fn go(power: &Power, kind: Kind, reason: Reason) -> ! {
    if kind == Kind::Reset {
        before_reset();
    }
    let reason = reason.0.into();
    let refused = match kind {
        Kind::Off => power::Calls::system_off(power, reason),
        Kind::Reset => power::Calls::system_reset(power, reason),
    };
    panic!("the power object refuses: {refused:?}");
}

/// A reason for the log.
fn why(reason: Reason) -> &'static str {
    match reason {
        Reason::OPERATOR => "an operator",
        Reason::POWER_KEY => "the power key",
        Reason::UPDATE => "another version",
        Reason::FAILURE => "a failure",
        Reason::MACHINE_COPIED => "the machine was copied",
        Reason::TEST => "a test",
        Reason::POWER_KEY_AGAIN => "the power key again",
        _ => "?",
    }
}

/// How long P waits for B to let go of the record of the process's CNodes.
/// B reads some 16 rows there, or makes one, and has its share of the core
/// for it, but every entry's thread on the core may run before it.
const HOLD_NS: u64 = 500_000_000;

/// The run that W asks to finish.
static ASKING: Question = Question::new();
/// W's thread, by its capability's address.
static WAITS: AtomicU64 = AtomicU64::new(0);

/// K: `run` has ended, and its row says so. If W waits for its answer, that
/// wait ends. False if W is just about to wait: then K asks again soon.
pub fn ended(run: Run) -> bool {
    ASKING.cut(run, || {
        let w = Thread::from(Slot(WAITS.load(Acquire)));
        // Refused while W waits for nothing.
        thread::Calls::cancel(&w).is_ok()
    })
}

// P.

/// What P starts with.
struct Start {
    seat: Seat,
    boot: Thread,
    boot_context: SchedContext,
    runner: SchedContext,
    control: SchedControl,
    power: Power,
}

static START: Handoff<Start> = Handoff::new();

/// P.
const SPEC: Spec = Spec {
    name: "power",
    stack: serve::STACK,
    priority: HIGH,
    share: match SHUTDOWN_SHARE {
        Some(s) => s,
        None => panic!("no share for the thread that serves the power"),
    },
    entry: serve_root,
};

static SERVED: [Served; 1] = [Served {
    meta: &root::META,
    highest_minor: root::MINOR,
}];

/// An account for each entry that may have a session, and one duplicate of
/// each session.
const LIMITS: Limits = Limits {
    slots: ROOT_SLOTS as u16,
    runtime_slots: 20,
    grants: 0,
    issued: MAX_ROOT_HOLDERS as u8,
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

/// Which entries get a session, and for what.
#[derive(Clone, Copy)]
struct Holders {
    names: Names,
    groups: [Option<Groups>; ENTRIES],
}

static HOLDERS: Handoff<Holders> = Handoff::new();

/// The resources whose routes give a session of `aspis.root`, each with the
/// action group that it allows.
const GROUPS: [(Resource, &str); 2] = [
    (Resource::RootInterface, "shutdown"),
    (Resource::PowerKey, "power_key"),
];

/// The resources alone, for B to know whom to ask P about.
pub const RESOURCES: [Resource; 2] = [Resource::RootInterface, Resource::PowerKey];

/// The groups of an entry's session. None for one that gets none.
fn groups_of(e: &Entry<'_>) -> Option<Groups> {
    let has = |r| e.routes.iter().any(|x| x.resource == r);
    let mut named = GROUPS.iter().filter(|(r, _)| has(*r)).peekable();
    named.peek()?;
    Groups::named(&root::META, named.map(|(_, group)| *group))
}

/// The address of the session of each entry's run, or 0.
static SESSIONS: [AtomicU64; ENTRIES] = [const { AtomicU64::new(0) }; ENTRIES];

/// The route of a session of `aspis.root`, for a run whose session P has
/// made ([`Work::Issue`]).
pub fn session(run: Run) -> Answer {
    match SESSIONS.get(run.entry).map(|s| s.load(Acquire)) {
        None | Some(0) => Answer::NotYet,
        Some(address) => Answer::Given {
            address,
            rights: slots::ALL,
            badge: 0,
        },
    }
}

extern "C" fn serve_root(_: u64) -> ! {
    let (Some(start), Ok(hz)) = (START.take(), time::frequency()) else {
        panic!("the thread that serves the power starts with nothing");
    };
    let Start {
        seat,
        boot,
        boot_context,
        runner,
        control,
        power,
    } = start;
    let service = Root {
        boot,
        boot_context,
        runner,
        control,
        power,
        requests: Requests::new(hz),
        holders: None,
        lives: [const { Live::NEW }; ENTRIES],
        asks: None,
        begins: None,
    };
    serve::run(seat, &SERVED, LIMITS, service, &cells::SHUTDOWN)
}

/// What P keeps of an entry.
struct Live {
    /// Whose account pays for its sessions: one for all its runs.
    payer: Option<Payer>,
    /// The run that has a session now, or 0.
    run: u16,
    session: Option<CSlot>,
}

impl Live {
    const NEW: Live = Live {
        payer: None,
        run: 0,
        session: None,
    };
}

/// The service.
struct Root {
    boot: Thread,
    boot_context: SchedContext,
    runner: SchedContext,
    control: SchedControl,
    power: Power,
    requests: Requests,
    holders: Option<Holders>,
    lives: [Live; ENTRIES],
    /// Whose request is being answered.
    asks: Option<usize>,
    /// The shutdown to begin once the turn is over.
    begins: Option<Asked>,
}

impl Root {
    /// Makes the run's session.
    fn issue(&mut self, server: &mut Tables<'_>, run: Run) -> bool {
        self.holders = self.holders.or_else(|| HOLDERS.take());
        let of = self.holders.as_ref();
        let (Some(live), Some(to), Some(label), Some(groups)) = (
            self.lives.get_mut(run.entry),
            SESSIONS.get(run.entry),
            of.and_then(|h| h.names.get(run.entry)),
            of.and_then(|h| h.groups.get(run.entry).copied().flatten()),
        ) else {
            return false;
        };
        let (core, port) = server.split();
        let Some(payer) = live.payer.or_else(|| core.open_account()) else {
            log!(ERROR, "no account for {label}'s session of the power");
            return false;
        };
        live.payer = Some(payer);
        let issue = Issue {
            served: 0,
            groups,
            object: Named::Unnamed,
            label,
        };
        match core.issue(payer, issue, port) {
            Ok(s) => {
                to.store(s.cap.address, Release);
                (live.run, live.session) = (run.run, Some(s.cap));
                true
            }
            Err(e) => {
                log!(ERROR, "no session of the power for {label}: {e:?}");
                false
            }
        }
    }

    /// Ends a run's session. There is nothing to do for a run that has none.
    fn end(&mut self, server: &mut Tables<'_>, run: Run) {
        let Some(live) = self.lives.get_mut(run.entry).filter(|l| l.run == run.run) else {
            return;
        };
        live.run = 0;
        let (payer, session) = (live.payer, live.session.take());
        if let Some(to) = SESSIONS.get(run.entry) {
            to.store(0, Release);
        }
        let (core, port) = server.split();
        if let Some(payer) = payer {
            core.end_sessions_of(payer, self, port);
        }
        // The end emptied its slot, which is still P's to give back.
        if let Some(s) = session {
            port.delete(s);
        }
    }

    /// The entry `by`, or the boot monitor, says that the power key was
    /// pressed at the count `at`.
    fn press(&mut self, at: u64, by: Option<usize>) -> Press {
        match self.requests.press(at, now(), by) {
            Pressed::Begins(r) => {
                self.begins = Some(r);
                Press::BEGUN
            }
            Pressed::Same => Press::SAME,
            Pressed::Noted => {
                log!(
                    NOTICE,
                    "the power key was pressed: a shutdown runs already, and the next press \
                     turns the power off at once"
                );
                Press::NOTED
            }
            // Before anything else, a line of P's own too: the kernel's says
            // why. What no manager committed is lost, as at a power cut.
            Pressed::Off => go(&self.power, Kind::Off, Reason::POWER_KEY_AGAIN),
        }
    }

    /// Starts W on the shutdown. It waits only while B is in the process's
    /// record of its CNodes, and at most [`HOLD_NS`]. If W can't run, the
    /// node still has to stop, so P goes straight to the power.
    fn begin(&self, r: Asked) {
        let start = || {
            let held = Deadline::after(HOLD_NS).ok().and_then(cspace::hold);
            if held.is_none() {
                log!(WARNING, "the boot thread is suspended with a lock");
            }
            thread::Calls::suspend(&self.boot).map_err(|e| {
                log!(ERROR, "the boot thread can't be suspended: {e:?}");
            })?;
            drop(held);
            let shares = |context, of| {
                share(&self.control, context, of).map_err(|e| {
                    log!(ERROR, "the shutdown's thread gets no share: {e:?}");
                })
            };
            shares(self.boot_context, BOOT_LEFT)?;
            REQUEST.put((r, now())).map_err(|_| {
                log!(ERROR, "a shutdown runs already");
            })?;
            shares(self.runner, RUNNER_SHARE)
        };
        if start().is_err() {
            go(&self.power, r.kind, r.reason);
        }
    }
}

impl Desked for Root {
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

    /// Whoever asked has its answer by now, so a shutdown may begin.
    fn after(&mut self) {
        if let Some(r) = INSIDE.take() {
            match self.requests.ask(r) {
                Ok(()) => self.begins = Some(r),
                Err(_) => log!(INFO, "a shutdown runs already: nothing changes"),
            }
        }
        #[cfg(aspis_test_build)]
        monitor::hang_here(Part::Shutdown);
        #[cfg(aspis_test_build)]
        match PRESSED.swap(0, Acquire) {
            0 => {}
            at => {
                self.press(at, None);
            }
        }
        if let Some(r) = self.begins.take() {
            self.begin(r);
        }
    }
}

impl Objects for Root {
    fn resolve(&self, _: Option<&[u8; 32]>) -> Option<Named> {
        // No grant is ever made, so nothing binds.
        None
    }
}

impl Source for Root {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        Pulled::Batch
    }

    fn ended(&mut self, _: u64) {}
}

impl Service<CSlot> for Root {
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
        root::dispatch(self, req, resp);
    }
}

impl root::Server for Root {
    type Cap = CSlot;

    fn shutdown<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: methods::shutdown::Request<'a>,
    ) -> Result<methods::shutdown::Reply<'a>, Fail<'a, Error<'a>>> {
        let asked = Asked {
            kind: req.kind,
            reason: req.reason,
            within_ms: req.within_ms,
            by: self.asks,
        };
        let unknown_ = Unknown::default();
        match self.requests.ask(asked) {
            Ok(()) => {
                self.begins = Some(asked);
                Ok(methods::shutdown::Reply { unknown_ })
            }
            Err(Asked { kind, reason, .. }) => Err(Fail::app(Error::UnderWay(detail::UnderWay {
                kind,
                reason,
                unknown_,
            }))),
        }
    }

    fn pressed<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: methods::pressed::Request<'a>,
    ) -> Result<methods::pressed::Reply<'a>, Fail<'a, Error<'a>>> {
        Ok(methods::pressed::Reply {
            result: self.press(req.at, self.asks),
            unknown_: Unknown::default(),
        })
    }
}

// W.

/// What W starts with, as soon as it is made.
struct Runner {
    me: Thread,
    rows: Rows,
    slots: Slots,
    power: Power,
}

static RUN: Handoff<Runner> = Handoff::new();
/// The one shutdown, and when P began it.
static REQUEST: Handoff<(Asked, u64)> = Handoff::new();

/// W.
const RUNNER: Idle = Idle {
    name: "shutdown",
    // It used under 40 KiB of it in the boot test's shutdowns.
    stack: 128 << 10,
    entry: run,
};

/// What W has to know of the manifest.
#[derive(Clone, Copy)]
struct Known {
    stops: Stops,
    names: Names,
    /// How to ask an entry to finish, and how long the end of its jobs may take
    /// before a line says so ([`slow_clear_ms`]).
    entries: [(Ask, u64); ENTRIES],
}

static KNOWN: Handoff<Known> = Handoff::new();

/// The flags of a job whose threads don't run: dying, ended or stopped
/// (`aspis.kernel.job`'s `job_details`).
const OVER: u64 = 0b111;
/// How often W looks whether K is done with its wait, 1 ms apart.
const CUT_TRIES: u32 = 100;
/// How far a shutdown may pass its longest time before a line says so.
const LATE_MS: u64 = 4_000;

extern "C" fn run(_: u64) -> ! {
    let (Some(with), Some((asked, began))) = (RUN.take(), REQUEST.take()) else {
        panic!("a shutdown runs that nobody asked for");
    };
    let Runner {
        me,
        rows,
        mut slots,
        power,
    } = with;
    // The first entry starts after B has told this. So without it there is
    // nothing to stop.
    let known = KNOWN.take();
    let mut order = match &known {
        Some(k) => k.stops.begin(asked.within_ms, now_ms()),
        None => Order::without_manifest(1, now_ms()),
    };
    let longest = order.longest_ms();
    let space = Space::new(&mut slots);
    let asker = Asker {
        me: &me,
        space: &space,
        own: HIGH,
    };
    supervise::began(&asker, &rows, asked.reason, longest);
    let by = match (asked.by, &known) {
        (Some(n), Some(k)) => k.names.get(n).copied().unwrap_or("?"),
        _ => "the root server",
    };
    log!(
        NOTICE,
        "shutdown: {}, reason {} ({}), asked for by {by}; it takes {longest} ms at the most",
        asked.kind.name(),
        asked.reason.0,
        why(asked.reason),
    );
    match known {
        None => log!(NOTICE, "shutdown: before any entry, straight to the power"),
        Some(known) => {
            let mut shutdown = Shutdown {
                me,
                rows,
                space,
                known,
                asking_ms: 0,
                stopped: 0,
            };
            shutdown.run(&mut order);
            for page in KEY_PAGES.take().into_iter().flatten().flatten() {
                page.clear();
            }
            let all = ms_since(began);
            let a = order.answers();
            log!(
                NOTICE,
                "shutdown: {all} ms, {} of them for its own work; {} finished, {} unfinished, \
                 {} no answer, {} bad answer, {} not running; {} stopped",
                all.saturating_sub(shutdown.asking_ms),
                a.finished,
                a.unfinished,
                a.silent,
                a.bad,
                a.not_running,
                shutdown.stopped,
            );
            if let Some(over) = all.checked_sub(longest).filter(|&n| n > LATE_MS) {
                log!(ERROR, "shutdown: over its time by {over} ms");
            }
        }
    }
    go(&power, asked.kind, asked.reason)
}

/// The capability to a page with a key, and an address for it.
pub type Page = (CSlot, Area);

/// A page with a key, of which each run of one entry got a copy of the
/// capability (ADR 0073, rule 5): the storage server's has the disk's key, and
/// the key service's the genesis slot's.
struct KeyPage {
    /// Whose key it has, for the log.
    whose: &'static str,
    memory: Memory,
    /// Where it is mapped, once.
    area: Area,
}

static KEY_PAGES: Handoff<[Option<KeyPage>; 2]> = Handoff::new();

impl KeyPage {
    /// Writes zeros over the page, and looks that they are there. The kernel
    /// maps it non-cacheable for everybody, so the zeros are in memory and not
    /// in a cache, at the latest once the kernel has unmapped the page. What
    /// goes wrong is logged and holds nothing up, and nothing of the page is.
    fn clear(self) {
        let whose = self.whose;
        let window = match Rw::map_in(self.area, self.memory, 0) {
            Ok(w) => w,
            Err((_, e)) => {
                log!(
                    ERROR,
                    "shutdown: the page with {whose} key can't be cleared: {e:?}"
                );
                return;
            }
        };
        let len = window.len();
        let written = window.zero(0, len);
        let mut words = (0..len / 8).map(|n| window.read_word(8 * n));
        let is_clear = written && words.all(|w| w == Some(0));
        let unmapped = window.unmap();
        match (is_clear, unmapped) {
            (true, Ok(_)) => log!(INFO, "shutdown: the page with {whose} key is cleared"),
            (true, Err(e)) => log!(
                ERROR,
                "shutdown: the page with {whose} key is cleared, and stays mapped: {e:?}"
            ),
            (false, _) => log!(ERROR, "shutdown: the page with {whose} key isn't cleared"),
        }
    }
}

/// The milliseconds since a count of the clock.
fn ms_since(count: u64) -> u64 {
    time::to_nanos(now().saturating_sub(count)).unwrap_or(0) / 1_000_000
}

/// A shutdown that runs.
struct Shutdown {
    me: Thread,
    rows: Rows,
    space: Space,
    known: Known,
    /// How long the questions took, so far.
    asking_ms: u64,
    /// How many service jobs were stopped.
    stopped: usize,
}

impl Shutdown {
    /// Takes every step but the last. It says little: the log takes some
    /// 80 lines at once from the root server, and more would be dropped.
    fn run(&mut self, order: &mut Order) {
        loop {
            match order.next(now_ms()) {
                Step::Phase { phase, .. } => {
                    log!(INFO, "shutdown: phase {} {phase}", phase as u8);
                }
                Step::Ask { entry, until } => {
                    let began = now();
                    let how = self.ask(entry, until);
                    order.answered(entry, how);
                    let took = ms_since(began);
                    self.asking_ms += took;
                    log!(
                        INFO,
                        "shutdown: {}: {how}, after {took} ms",
                        self.name(entry)
                    );
                }
                Step::Stop { entry } => self.stop(entry),
                Step::Clear { entry } => self.clear(entry),
                Step::Power => return,
            }
        }
    }

    fn name(&self, entry: usize) -> &'static str {
        self.known.names.get(entry).copied().unwrap_or("?")
    }

    /// Asks the entry to finish, until the time `until` in milliseconds.
    fn ask(&self, entry: usize, until: u64) -> How {
        let running = || {
            let (ask, _) = self.known.entries.get(entry)?;
            let offer = ask.offer?;
            let row = cells::TABLE.row(entry)?;
            let run = row.answers(offer)?;
            // B may have stopped the run, and not have come to its end.
            let instance = self.rows.slot(entry, Place::InstanceJob).address;
            let info = job::Calls::info(&Job::from(Slot(instance))).ok()?;
            (info.details.flags & OVER == 0).then_some((*ask, offer, row, run))
        };
        let Some((ask, offer, row, run)) = running() else {
            return How::NotRunning;
        };
        let deadline = after_ms(until.saturating_sub(now_ms()));
        let run = Run { entry, run };
        ASKING.begin(run);
        // K ends the wait of a question that comes before the run's end. One
        // that comes after it isn't asked.
        let how = if row.has_ended(run.run) {
            How::NoAnswer
        } else {
            self.call(self.rows.offer(entry, offer.into()), ask.at, deadline)
        };
        // K is above every entry, and in one call of the kernel's.
        for _ in 0..CUT_TRIES {
            if ASKING.end() {
                break;
            }
            let _ = time::sleep(1_000_000);
        }
        match how {
            // It ended with the question, so nobody was left to answer.
            How::NoAnswer if row.has_ended(run.run) => How::NotRunning,
            how => how,
        }
    }

    /// `stop` on the session, at the priority `at` and until the count
    /// `deadline`.
    fn call(&self, session: CSlot, at: u8, deadline: u64) -> How {
        let by = Asker {
            me: &self.me,
            space: &self.space,
            own: HIGH,
        };
        let session = (session, lifecycle::MINOR);
        ask::call(&by, session, at, deadline, |channel, opts| {
            let unknown_ = Unknown::default();
            let mut server = lifecycle::Client { channel };
            match server.stop(opts, lifecycle::methods::stop::Request { unknown_ }) {
                Ok(_) => How::Finished,
                Err(e) => how(&e),
            }
        })
    }

    /// Stops every thread of the entry's service job, which holds each of its
    /// runs and a start under way. That gives back no memory: the power goes
    /// next.
    fn stop(&mut self, entry: usize) {
        match job::Calls::stop(&self.service(entry)) {
            Ok(()) => self.stopped += 1,
            // None of its threads runs any more.
            Err(e) if matches!(e.app(), Some(job::errors::Error::JobDying(_))) => {
                self.stopped += 1;
            }
            Err(e) => {
                let name = self.name(entry);
                log!(ERROR, "shutdown: {name} can't be stopped: {e:?}");
            }
        }
    }

    /// Ends the entry's service job, and so has the kernel clear its memory.
    /// The job's piece, with the threads' saved registers in it, is cleared
    /// when its giver is next retyped from: hence the small object.
    fn clear(&self, entry: usize) {
        let name = self.name(entry);
        let began = now();
        if let Err(e) = job::Calls::end(&self.service(entry)) {
            log!(ERROR, "shutdown: {name}'s job can't be ended: {e:?}");
        }
        let cleared = self.space.alloc().map(|slot| {
            let giver = self.rows.slot(entry, Place::ServiceGiver);
            let mut from = Pool::<1>::new();
            // It only bounds what the pool tries.
            from.add(giver.address, LARGEST_PIECE, false);
            let made = from.retype(Object::Endpoint, 1, &slot);
            delete(&slot);
            self.space.free(slot);
            made
        });
        if !matches!(cleared, Some(Ok(_))) {
            log!(ERROR, "shutdown: {name}'s piece isn't cleared: {cleared:?}");
        }
        let took = ms_since(began);
        log!(
            INFO,
            "shutdown: {name}'s memory is cleared, after {took} ms"
        );
        let slow = self.known.entries.get(entry);
        if slow.is_some_and(|(_, ms)| took > *ms) {
            log!(WARNING, "shutdown: {name}'s memory was slow to clear");
        }
    }

    fn service(&self, entry: usize) -> Job {
        Job::from(Slot(self.rows.slot(entry, Place::ServiceJob).address))
    }
}

/// The largest piece there is, as a power of two in octets (kernel
/// specification, K04).
const LARGEST_PIECE: u8 = 26;

/// What an error of `stop` says.
fn how(e: &CallError<'_, NotStopped<'_>>) -> How {
    match (e.app(), e.rpc()) {
        (Some(NotStopped::Unfinished(d)), _) => How::Unfinished(d.detail),
        // K cancels a call to a run that has ended ([`ended`]).
        (_, Some(RpcError::DeadlinePassed(_) | RpcError::Canceled(_))) => How::NoAnswer,
        _ => How::BadAnswer,
    }
}
