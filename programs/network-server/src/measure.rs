// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a test build says about its own work (C29): how long things took, and
//! how much of each limit was used. The threads count, and the main thread
//! says it all in one go, once everything between this node and another one
//! has begun and ended ([`Says::look`]).
//!
//! The lines begin with `measured` and `rests`. Tests read the last one.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};

use aspis_driver::{Calls, Process};
use aspis_log::fixed;
use aspis_rpc::calls::{Held, Repeats, Trips, What};
use aspis_rpc::peers::{Ask, LinkId, Quic};
use aspis_rpc::threads::Engine;
use aspis_rt::handoff::Handoff;
use aspis_rt::interfaces::sched_context::v1 as sched_context;
use aspis_rt::ipc::Delivered;
use aspis_rt::kernel::{Memory, SchedContext};
use aspis_rt::slots::CSlot;
use aspis_rt::window::{Area, Shared};

use aspis_session::{Kernel, Rt};
use idl_rt::kernel::Slot;

use crate::record::LOG;
use crate::shared::{ARENAS, HEAP, IN, OUT};
use crate::threads::PAGE;

/// The threads beside the main one, in the order that it starts them: the
/// engine's, the network's, the asker, and the workers.
const MADE: usize = 7;
const ENGINE: usize = 0;
const ASKER: usize = 2;

/// Of each: the slots of its context and of its stack's memory, and that
/// one's octets.
static THREADS: [[AtomicU64; 3]; MADE] = [const { [const { AtomicU64::new(0) }; 3] }; MADE];

/// The thread that was made after `before` others.
pub fn made(before: u64, context: CSlot, stack: Memory, octets: u64) {
    let thread = usize::try_from(before).ok().and_then(|n| THREADS.get(n));
    if let Some([c, s, o]) = thread {
        c.store(context.address, Relaxed);
        s.store(stack.slot().0, Relaxed);
        o.store(octets, Relaxed);
    }
}

/// The counts that a thread has run since this was asked last.
fn ran(thread: usize) -> u64 {
    let Some([context, ..]) = THREADS.get(thread) else {
        return 0;
    };
    let context = SchedContext::from(Slot(context.load(Relaxed)));
    sched_context::Calls::consumed(&context).unwrap_or(0)
}

/// How long one kind of work took, in counts.
struct Took {
    n: AtomicU64,
    all: AtomicU64,
    most: AtomicU64,
}

impl Took {
    const fn new() -> Took {
        Took {
            n: AtomicU64::new(0),
            all: AtomicU64::new(0),
            most: AtomicU64::new(0),
        }
    }

    fn add(&self, counts: u64) {
        self.n.fetch_add(1, Relaxed);
        self.all.fetch_add(counts, Relaxed);
        self.most.fetch_max(counts, Relaxed);
    }

    /// How often, and the mean and the most in microseconds.
    fn of(&self, us: impl Fn(u64) -> u64) -> (u64, u64, u64) {
        let n = self.n.load(Relaxed);
        let mean = self.all.load(Relaxed) / n.max(1);
        (n, us(mean), us(self.most.load(Relaxed)))
    }
}

/// The asker's: signatures, dates, and what the tree says.
static ANSWERS: [Took; 3] = [const { Took::new() }; 3];
/// The workers': calls, marks and the rest.
static JOBS: [Took; 3] = [const { Took::new() }; 3];
/// How long a job waited for its worker.
static WAITED: Took = Took::new();
/// When each worker got its job.
static GIVEN: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
/// The jobs that are under way, and the most that ever were.
static WORKING: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

/// Another node has had a session of a manager here.
static BOUND: AtomicBool = AtomicBool::new(false);

pub fn answered(ask: &Ask, took: u64) {
    let [signature, date, tree] = &ANSWERS;
    match ask {
        Ask::Signature(_) => signature,
        Ask::Date => date,
        Ask::Tree(_) => tree,
    }
    .add(took);
}

pub fn assigned(worker: usize, kernel: &Rt) {
    if let Some(given) = GIVEN.get(worker) {
        given.store(kernel.now(), Relaxed);
    }
    let [now, most] = &WORKING;
    most.fetch_max(now.fetch_add(1, Relaxed) + 1, Relaxed);
}

/// A worker begins. It returns when that is.
pub fn taken(worker: usize, kernel: &Rt) -> u64 {
    let now = kernel.now();
    if let Some(given) = GIVEN.get(worker) {
        WAITED.add(now.saturating_sub(given.load(Relaxed)));
    }
    now
}

pub fn done(what: &What<CSlot>, start: u64, kernel: &Rt) {
    let [call, mark, other] = &JOBS;
    BOUND.fetch_or(matches!(what, What::Call { bind: true, .. }), Relaxed);
    match what {
        What::Call { .. } => call,
        What::Mark { .. } => mark,
        What::Dup { .. } | What::Close { .. } => other,
    }
    .add(kernel.now().saturating_sub(start));
    WORKING[0].fetch_sub(1, Relaxed);
}

/// What the engine's thread saw.
#[derive(Clone, Copy, Default)]
struct Report {
    /// Connections that there ever were.
    connections: u64,
    /// The first one's handshake, in counts, the processor time that the
    /// engine and the asker had meanwhile, and the datagrams out and in.
    handshake: [u64; 3],
    datagrams: [u64; 2],
    /// The smoothed round trip in microseconds: after the handshake, the
    /// shortest, the longest, and the last.
    rtt: [u64; 4],
    lost: u64,
    /// Messages of this node's programs, and the calls that were repeats.
    messages: u64,
    repeats: Repeats,
    trips: Trips,
    /// The fewest slots that it ever had left.
    slots: u64,
}

/// The engine's report at the last moment that it held nothing.
static REPORT: Handoff<Report> = Handoff::new();
/// Since when it has held nothing, or 0.
static RESTS: AtomicU64 = AtomicU64::new(0);

/// What it holds, after each of its turns.
static HOLDS: Handoff<Held> = Handoff::new();

/// What the engine's thread keeps.
pub struct Watch {
    kernel: Rt,
    report: Report,
    last: Option<LinkId>,
    began: u64,
}

impl Watch {
    pub fn new(caller: &Calls<'_>) -> Watch {
        Watch {
            kernel: caller.kernel,
            report: Report {
                slots: u64::MAX,
                ..Report::default()
            },
            last: None,
            began: 0,
        }
    }

    /// Looks at the engine after a turn, with what came for that.
    pub fn turn(&mut self, engine: &Engine<'_, Rt, Quic>, got: Option<&Delivered>, slots: u64) {
        let now = self.kernel.now();
        let r = &mut self.report;
        r.slots = r.slots.min(slots);
        r.messages += u64::from(got.is_some_and(|d| !d.advance));
        r.repeats = engine.repeats();
        r.trips = engine.trips();
        for l in engine.peers.links() {
            if self.last.is_none_or(|last| l.link > last) {
                self.last = Some(l.link);
                self.began = now;
                r.connections += 1;
                // Those are counted from here on.
                ran(ENGINE);
                ran(ASKER);
            }
            if !l.stage.is_confirmed() {
                continue;
            }
            let us = |d: core::time::Duration| u64::try_from(d.as_micros()).unwrap_or(u64::MAX);
            let rtt = us(l.stats.path.rtt);
            if r.handshake[0] == 0 {
                r.handshake = [now - self.began, ran(ENGINE), ran(ASKER)];
                r.datagrams = [l.stats.udp_tx.datagrams, l.stats.udp_rx.datagrams];
                r.rtt = [rtt; 4];
            }
            let [first, least, most, _] = r.rtt;
            r.rtt = [first, least.min(rtt), most.max(rtt), rtt];
            r.lost = l.stats.path.lost_packets;
        }
        let held = engine.held();
        HOLDS.take();
        let _ = HOLDS.put(held);
        if !BOUND.load(Relaxed) || held != Held::default() {
            RESTS.store(0, Relaxed);
        } else if RESTS.load(Relaxed) == 0 {
            // Nobody else puts one, so there is room once the last is gone.
            REPORT.take();
            let _ = REPORT.put(self.report);
            RESTS.store(now, Relaxed);
        }
    }
}

/// How often the main thread looks.
const LOOK_MS: u64 = 500;
/// How long the engine must have held nothing.
const RESTS_MS: u64 = 2_000;
/// How often it says what the engine still holds.
const HOLDS_MS: u64 = 20_000;

/// What the main thread keeps.
pub struct Says {
    /// Where it maps a stack, to see how deep it went.
    area: Option<Area>,
    report: Option<Report>,
    /// When it last said what the engine holds.
    said: u64,
    is_done: bool,
}

/// How deep a stack went: what was never written is 0.
fn deepest(area: Area, stack: Memory, octets: u64) -> (Option<Area>, u64) {
    let Ok((part, rest)) = area.split(octets / PAGE) else {
        return (None, 0);
    };
    let window = match Shared::map_in(part, stack, 0) {
        Ok(w) => w,
        Err((part, _)) => return (rejoined(part, rest), 0),
    };
    let mut block = [0; 256];
    let blocks = 0..octets / 256;
    let mut written = blocks.filter(|n| {
        let read = window.read(n * 256, &mut block);
        !read || block.iter().any(|o| *o != 0)
    });
    let deepest = written.next().map_or(0, |n| octets - n * 256);
    let part = window.unmap().ok();
    (part.and_then(|p| rejoined(p, rest)), deepest)
}

fn rejoined(part: Area, rest: Option<Area>) -> Option<Area> {
    match rest {
        Some(rest) => part.join(rest).ok(),
        None => Some(part),
    }
}

impl Says {
    pub fn new(p: &mut Process<'_, '_>) -> Says {
        let largest = crate::engine::STACK.max(crate::identity::STACK);
        Says {
            area: Some(p.addresses(largest / PAGE)),
            report: None,
            said: p.caller.kernel.now(),
            is_done: false,
        }
    }

    /// Says what was measured, once everything rests. It returns the count at
    /// which it wants to look again.
    pub fn look(&mut self, p: &Process<'_, '_>) -> Option<u64> {
        if self.is_done {
            return None;
        }
        let counts = |ms: u64| p.caller.timing.counts(ms * 1_000_000);
        let now = p.caller.kernel.now();
        if let Some(r) = REPORT.take() {
            self.report = Some(r);
        }
        let since = RESTS.load(Relaxed);
        match self.report {
            Some(r) if since != 0 && now.saturating_sub(since) >= counts(RESTS_MS) => {
                self.says(p, &r);
                self.is_done = true;
                None
            }
            _ => {
                if now.saturating_sub(self.said) >= counts(HOLDS_MS)
                    && let Some(held) = HOLDS.take()
                {
                    self.said = now;
                    holds(&held);
                }
                Some(now.saturating_add(counts(LOOK_MS)))
            }
        }
    }

    fn says(&mut self, p: &Process<'_, '_>, r: &Report) {
        let us = |counts: u64| p.caller.timing.nanoseconds(counts) / 1_000;
        let [wall, engine, asker] = r.handshake.map(us);
        let [sent, came] = r.datagrams;
        fixed!(
            LOG,
            INFO,
            "measured handshake: {} us, of which the engine ran {} and the asker {}; {} datagrams \
             out and {} in",
            wall,
            engine,
            asker,
            sent,
            came
        );
        let [first, least, most, last] = r.rtt;
        fixed!(
            LOG,
            INFO,
            "measured round trip in us: {} after the handshake, {} at least, {} at most, {} at \
             the end; {} packets lost",
            first,
            least,
            most,
            last,
            r.lost
        );
        fixed!(
            LOG,
            INFO,
            "measured answers to this node: {}, of which {} came sooner than the round trip that \
             was taken off the deadline, by {} us at most",
            r.trips.answered,
            r.trips.sooner,
            r.trips.by / 1_000
        );
        macro_rules! took {
            ($text:literal, $took:expr) => {{
                let (n, mean, most) = $took.of(us);
                fixed!(LOG, INFO, $text, n, mean, most);
            }};
        }
        let [signatures, dates, statuses] = &ANSWERS;
        let [calls, marks, others] = &JOBS;
        took!(
            "measured signatures: {}, in us: mean {}, most {}",
            signatures
        );
        took!("measured dates: {}, in us: mean {}, most {}", dates);
        took!("measured statuses: {}, in us: mean {}, most {}", statuses);
        took!(
            "measured managers' calls: {}, in us: mean {}, most {}",
            calls
        );
        took!("measured marks: {}, in us: mean {}, most {}", marks);
        took!("measured other jobs: {}, in us: mean {}, most {}", others);
        took!(
            "measured waits of a job: {}, in us: mean {}, most {}",
            WAITED
        );
        fixed!(
            LOG,
            INFO,
            "measured workers: {} at once at most",
            WORKING[1].load(Relaxed)
        );
        fixed!(
            LOG,
            INFO,
            "measured messages of this node's programs to the engine: {}, of which {} asked again, \
             {} us after the first at most",
            r.messages,
            r.repeats.calls,
            r.repeats.after / 1_000
        );
        for (n, [_, stack, octets]) in THREADS.iter().enumerate() {
            let (stack, octets) = (stack.load(Relaxed), octets.load(Relaxed));
            let mut deep = 0;
            if let Some(area) = self.area.take() {
                (self.area, deep) = deepest(area, Memory::from(Slot(stack)), octets);
            }
            fixed!(
                LOG,
                INFO,
                "measured thread {}: ran {} us since the handshake or its start; stack {} of {}",
                n,
                us(ran(n)),
                deep,
                octets
            );
        }
        let heap = HEAP.inner();
        for arena in 0..ARENAS {
            fixed!(
                LOG,
                INFO,
                "measured heap of arena {}: {} at most",
                arena,
                heap.most(arena)
            );
        }
        fixed!(
            LOG,
            INFO,
            "measured slots left: {} of the engine's {}, {} of main's",
            r.slots,
            crate::engine::SLOTS,
            p.caller.space.available()
        );
        let (out, came) = (OUT.counts(), IN.counts());
        fixed!(
            LOG,
            INFO,
            "measured rings: out {} at most and {} dropped, in {} and {}",
            out.most,
            out.dropped,
            came.most,
            came.dropped
        );
        fixed!(
            LOG,
            INFO,
            "rests: {} connection, and nothing is left of it",
            r.connections
        );
    }
}

/// Says what the engine still holds, by [`Held`]'s names.
fn holds(h: &Held) {
    fixed!(
        LOG,
        INFO,
        "the engine holds calls: {} waiting, {} left, {} coming, {} remembered; first {} and {}; \
         workers {}",
        h.waiting,
        h.left,
        h.coming,
        h.remembered,
        h.first[0],
        h.first[1],
        h.workers
    );
    fixed!(
        LOG,
        INFO,
        "the engine holds sessions: {} proxies, {} binds, {} imports, {} exports, {} returned; \
         places {}, closing {}, notes {}, releases {}",
        h.proxies,
        h.binds,
        h.imports,
        h.exports,
        h.returned,
        h.places,
        h.closing,
        h.notes,
        h.releases
    );
}
