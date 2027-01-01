// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a test build says about its own work (C45a, step D3): how long things
//! took, the processor time of its threads, and how deep their stacks went.
//!
//! The boot test's stand-in asks for it with a key, [`ASKS`], which no desk
//! hears of. The program then logs lines that begin with `measured`, and counts
//! anew. Nothing judges the numbers, but for one: a thread that takes keys and is
//! often at one thing for long fails the run.
//!
//! **A context's processor time** is what the kernel added to it when its thread
//! last left the core, or made a call that begins with that ([`counted`]). So the
//! stand-in asks while nothing is drawn.
//!
//! **The thread that draws is always at one [`Part`],** and each has its time on
//! the clock and on the core. What the first is longer than the second the thread
//! waited: for its share, for the thread that takes keys, or, in
//! [`Part::Driver`], for the driver. Each change of the part is two calls to the
//! kernel, whose time is in both numbers.
//!
//! **A stack's depth** is where its last page's worth of zeros ends. What was
//! overwritten with zeros after a key ([`crate::keys`]) counts as untouched.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};

use aspis_display_svg::shares::KEYS;
use aspis_driver::Process;
use aspis_driver::process::Log;
use aspis_log::fixed;
use aspis_rt::interfaces::eventcount::v1 as eventcount;
use aspis_rt::interfaces::sched_context::v1 as sched_context;
use aspis_rt::kernel::{Eventcount, Memory, SchedContext};
use aspis_rt::time;
use aspis_rt::window::{Area, Shared};
use idl_rt::kernel::Slot;

use crate::shared::{DRAWING_ARENA, FONTS_ARENA, HEAP, KEYS_ARENA, now};
use crate::{drawing, fonts, keys};

/// F24, which no keyboard here has.
pub const ASKS: u16 = 0x73;

const PAGE: u64 = 4096;

/// In this time the thread that takes keys has its budget four times.
const LONG_PASS_US: u64 = 4 * KEYS.period_us as u64;
/// So many of those are no accident. In the run `screen-flood` there were none,
/// and with the check of each batch on that thread 107.
const LONG_PASSES_MOST: u64 = 20;

/// A sum, or the most, of what a thread counts.
struct Count(AtomicU64);

impl Count {
    const fn new() -> Count {
        Count(AtomicU64::new(0))
    }

    fn add(&self, n: u64) {
        self.0.fetch_add(n, Relaxed);
    }

    fn most(&self, n: u64) {
        self.0.fetch_max(n, Relaxed);
    }

    fn take(&self) -> u64 {
        self.0.swap(0, Relaxed)
    }
}

/// The turns of the studio, the units of work in them, their time, and that of
/// the longest.
static TURNS: Count = Count::new();
static UNITS: Count = Count::new();
static TURNING: Count = Count::new();
static LONGEST: Count = Count::new();
static MOST_UNITS: Count = Count::new();
/// The longest that the thread that draws was at one pass.
static PASS: Count = Count::new();
/// The longest that the thread that takes keys was at one, without the wait
/// for what comes next, and how many took over [`LONG_PASS_US`].
static KEYS_PASS: Count = Count::new();
static LONG_PASSES: Count = Count::new();
/// All its passes together, and how many there were.
static KEYS_PASSES: Count = Count::new();
static KEYS_TIMES: Count = Count::new();
/// The frames on the screen, and how often the arrow moved on a layer of the
/// display's.
static FRAMES: Count = Count::new();
static LAYERED: Count = Count::new();

/// What the thread that draws is at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    /// Messages, whose turn it is, and all that has no part of its own.
    Rest,
    /// Reading a batch, checking it, and working out what it changes.
    Checks,
    /// A surface's document into its canvas.
    Drawing,
    /// The root document into the back, with all surfaces.
    Composing,
    /// The canvas's new pixels into the shown picture.
    Shown,
    /// The back's into the front.
    Front,
    /// The front's into the buffer.
    Glass,
    /// The driver's call, until the buffer is back.
    Driver,
    /// Nothing is to be done.
    Idle,
}
const PARTS: usize = Part::Idle as usize + 1;

/// Of each part the time on the clock and on the core, in nanoseconds.
static ON_THE_CLOCK: [Count; PARTS] = [const { Count::new() }; PARTS];
static ON_THE_CORE: [Count; PARTS] = [const { Count::new() }; PARTS];
/// The part now, and since when. The thread that draws alone writes them.
static AT: AtomicU64 = AtomicU64::new(Part::Rest as u64);
static SINCE_WHEN: AtomicU64 = AtomicU64::new(0);

/// When the pointer moved last, and the same once the thread that draws knows of
/// it. And how long each movement took to the screen, in nanoseconds.
static MOVED: AtomicU64 = AtomicU64::new(0);
static MOVES: AtomicU64 = AtomicU64::new(0);
static MOVEMENTS: [AtomicU64; 32] = [const { AtomicU64::new(0) }; 32];
static MOVEMENT: Count = Count::new();

/// What happens after the attention key, one after the other: the thread that
/// draws sees it, and the first and the second frame after it are whole, and on
/// the screen.
const STEPS: usize = 5;
/// When the key came, in nanoseconds, and which step comes next.
static PRESSED: AtomicU64 = AtomicU64::new(0);
static STEP: AtomicU64 = AtomicU64::new(0);
/// The units of work when it was seen.
static BEFORE: AtomicU64 = AtomicU64::new(0);
static PRESSES: Count = Count::new();
/// Of each step the time since the key, and the units since it was seen.
static SINCE: [Count; STEPS] = [const { Count::new() }; STEPS];
static WORKED: [Count; STEPS] = [const { Count::new() }; STEPS];

/// Of the thread that draws: the slots of its context and its stack.
static DRAWING: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
/// The same of the thread that fetches letters. Zeros without one.
static FETCHING: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
/// The eventcount with which [`counted`] calls the kernel.
static BELL: AtomicU64 = AtomicU64::new(0);

/// Of each letter since the last answer: when its driver took it from the device,
/// and when it was here, in nanoseconds. Never which letter it was. The run
/// `screen-echo` joins them with what the stand-in says.
static LETTERS: [[AtomicU64; 2]; 32] = [const { [const { AtomicU64::new(0) }; 2] }; 32];
static LETTERED: Count = Count::new();

/// See [`letters_came`].
static CAME: AtomicBool = AtomicBool::new(false);

/// The stand-in asks.
static ASKED: AtomicBool = AtomicBool::new(false);

pub fn ask() {
    ASKED.store(true, Relaxed);
}

/// A letter went down, which its driver took from the device at this count.
pub fn letter(at: u64) {
    let place = LETTERED.0.fetch_add(1, Relaxed) as usize;
    if let Some([taken, here]) = LETTERS.get(place) {
        taken.store(time::to_nanos(at).unwrap_or(0), Relaxed);
        here.store(now(), Relaxed);
    }
}

pub fn drawing_thread(made: [u64; 2]) {
    let [c, s] = &DRAWING;
    let [context, stack] = made;
    c.store(context, Relaxed);
    s.store(stack, Relaxed);
}

pub fn fetching_thread(made: [u64; 2]) {
    let [c, s] = &FETCHING;
    let [context, stack] = made;
    c.store(context, Relaxed);
    s.store(stack, Relaxed);
}

/// Letters came, and documents had to look again.
pub fn letters_came(did: bool) {
    CAME.fetch_or(did, Relaxed);
}

/// All that there is to draw is on the screen, with every letter. The log hears it
/// once after some came, so that a run of the boot test knows when to look.
pub fn has_its_letters(log: &Log) {
    if CAME.swap(false, Relaxed) {
        fixed!(
            log,
            INFO,
            "every letter that was asked for is on the screen"
        );
    }
}

/// The thread that draws begins. The eventcount is one that it may read.
pub fn draws(bell: u64) {
    BELL.store(bell, Relaxed);
    SINCE_WHEN.store(now(), Relaxed);
}

/// The attention key.
pub fn pressed() {
    PRESSED.store(now(), Relaxed);
    STEP.store(0, Relaxed);
    PRESSES.add(1);
}

fn step(n: usize, units: u64) {
    let pressed = PRESSED.load(Relaxed);
    if pressed == 0 || STEP.load(Relaxed) != n as u64 {
        return;
    }
    STEP.store(n as u64 + 1, Relaxed);
    if n == 0 {
        BEFORE.store(units, Relaxed);
    }
    if let (Some(since), Some(worked)) = (SINCE.get(n), WORKED.get(n)) {
        since.add(now().saturating_sub(pressed));
        worked.add(units.saturating_sub(BEFORE.load(Relaxed)));
    }
}

/// The thread that draws has its messages, after so many units in all.
pub fn seen(units: u64) {
    let moved = MOVED.swap(0, Relaxed);
    if moved != 0 {
        MOVES.store(moved, Relaxed);
    }
    step(0, units);
}

/// A turn since `from` that took so many units, of so many in all, and whether
/// a frame is whole.
pub fn turned(from: u64, took: u64, units: u64, frame: bool) {
    let ns = now().saturating_sub(from);
    TURNS.add(1);
    UNITS.add(took);
    TURNING.add(ns);
    LONGEST.most(ns);
    MOST_UNITS.most(took);
    if frame {
        step(1, units);
        step(3, units);
    }
}

/// A frame that the studio made is on the screen.
pub fn presented(units: u64) {
    FRAMES.add(1);
    step(2, units);
    step(4, units);
}

/// The arrow has another place on the display's own layer.
pub fn layered() {
    LAYERED.add(1);
}

/// The thread that draws goes on to this part. Which one it was at.
pub fn begins(part: Part) -> Part {
    let was = AT.swap(part as u64, Relaxed) as usize;
    let time = now();
    let since = SINCE_WHEN.swap(time, Relaxed);
    if let (Some(clock), Some(core)) = (ON_THE_CLOCK.get(was), ON_THE_CORE.get(was)) {
        clock.add(time.saturating_sub(since));
        core.add(counted());
    }
    ALL.get(was).copied().unwrap_or(Part::Rest)
}

const ALL: [Part; PARTS] = [
    Part::Rest,
    Part::Checks,
    Part::Drawing,
    Part::Composing,
    Part::Shown,
    Part::Front,
    Part::Glass,
    Part::Driver,
    Part::Idle,
];
const _: () = {
    let mut at = 0;
    while at < PARTS {
        assert!(ALL[at] as usize == at);
        at += 1;
    }
};

/// Does this as that part of the thread's work.
pub fn during<R>(part: Part, does: impl FnOnce() -> R) -> R {
    let was = begins(part);
    let r = does();
    begins(was);
    r
}

/// The processor time of the calling thread, which is the one that draws, since
/// this was asked last. A wait for a count that is there already has the kernel
/// add what the thread used so far.
fn counted() -> u64 {
    let bell = Eventcount::from(Slot(BELL.load(Relaxed)));
    let _ = eventcount::Calls::wait(&bell, 0, None);
    ran_ns(DRAWING[0].load(Relaxed))
}

/// The pointer has moved.
pub fn moved() {
    MOVED.store(now(), Relaxed);
}

/// The screen has all that is to be there now, and the arrow at this place.
pub fn on_the_glass(arrow: Option<(i32, i32)>) {
    if arrow.is_none() {
        return;
    }
    let since = MOVES.swap(0, Relaxed);
    if since != 0 {
        let place = MOVEMENT.0.fetch_add(1, Relaxed) as usize;
        if let Some(took) = MOVEMENTS.get(place) {
            took.store(now().saturating_sub(since), Relaxed);
        }
    }
}

/// A pass, or a part of one, that began at `from`, if there was one.
pub fn passed(from: Option<u64>) {
    if let Some(from) = from {
        PASS.most(now().saturating_sub(from));
    }
}

/// The thread that takes keys has done all that a message or a bell brought.
pub fn keys_passed(from: u64) {
    let ns = now().saturating_sub(from);
    KEYS_PASS.most(ns);
    KEYS_PASSES.add(ns);
    KEYS_TIMES.add(1);
    LONG_PASSES.add(u64::from(us(ns) > LONG_PASS_US));
}

/// The processor time of a context since this was asked last, in nanoseconds.
fn ran_ns(context: u64) -> u64 {
    let context = SchedContext::from(Slot(context));
    let counts = sched_context::Calls::consumed(&context).unwrap_or(0);
    time::to_nanos(counts).unwrap_or(0)
}

/// The same in microseconds.
fn ran(context: u64) -> u64 {
    us(ran_ns(context))
}

const fn us(ns: u64) -> u64 {
    ns / 1_000
}

/// Where the program maps a stack to look at it.
pub struct Meter {
    area: Option<Area>,
    /// The main thread's context, and those of the two others with their
    /// stacks.
    main: u64,
    log: Log,
}

impl Meter {
    pub fn new(p: &mut Process<'_, '_>) -> Meter {
        let most = keys::STACK.max(drawing::STACK);
        Meter {
            area: Some(p.addresses(most / PAGE)),
            main: p.start.block.self_.main_sc,
            log: p.log(),
        }
    }

    /// How deep a stack went, in octets.
    fn deepest(&mut self, stack: u64, octets: u64) -> u64 {
        let Some(area) = self.area.take() else {
            return 0;
        };
        let Ok((part, rest)) = area.split(octets / PAGE) else {
            return 0;
        };
        let join = |part: Area, rest: Option<Area>| match rest {
            Some(rest) => part.join(rest).ok(),
            None => Some(part),
        };
        let window = match Shared::map_in(part, Memory::from(Slot(stack)), 0) {
            Ok(w) => w,
            Err((part, _)) => {
                self.area = join(part, rest);
                return 0;
            }
        };
        let mut block = [0; 256];
        let mut written = (0..octets / 256).filter(|n| {
            let read = window.read(n * 256, &mut block);
            !read || block.iter().any(|o| *o != 0)
        });
        let deepest = written.next().map_or(0, |n| octets - n * 256);
        self.area = window.unmap().ok().and_then(|part| join(part, rest));
        deepest
    }

    /// Says it all, if the stand-in has asked. Whether it had.
    pub fn look(&mut self) -> bool {
        if !ASKED.swap(false, Relaxed) {
            return false;
        }
        let log = self.log;
        let [_, stack] = &DRAWING;
        // A part that isn't over is in the next answer.
        let clock = ON_THE_CLOCK.each_ref().map(|c| us(c.take()));
        let core = ON_THE_CORE.each_ref().map(|c| us(c.take()));
        let [worker, workers] = aspis_driver::worker::made();
        fixed!(
            log,
            INFO,
            "measured: {} frames, {} moves of a pointer's layer, {} turns with {} units in {} us; \
             the longest {} us, the most {} units; the longest pass {} us",
            FRAMES.take(),
            LAYERED.take(),
            TURNS.take(),
            UNITS.take(),
            us(TURNING.take()),
            us(LONGEST.take()),
            MOST_UNITS.take(),
            us(PASS.take())
        );
        fixed!(
            log,
            INFO,
            "measured: processor time: keys {} us, drawing {} us, the log's waker {} us; the \
             thread that takes keys had {} passes, of {} us",
            ran(worker),
            core.iter().sum::<u64>(),
            ran(self.main),
            KEYS_TIMES.take(),
            us(KEYS_PASSES.take())
        );
        let [
            rest,
            checks,
            drawing,
            composing,
            shown,
            front,
            glass,
            driver,
            _,
        ] = clock;
        fixed!(
            log,
            INFO,
            "measured: on the clock, in us: checks {}, drawing {}, composing {}, to the shown \
             pictures {}, to the front {}, to the buffer {}, the driver's calls {}, the rest {}",
            checks,
            drawing,
            composing,
            shown,
            front,
            glass,
            driver,
            rest
        );
        let [
            rest,
            checks,
            drawing,
            composing,
            shown,
            front,
            glass,
            driver,
            idle,
        ] = core;
        fixed!(
            log,
            INFO,
            "measured: on the core, in us: checks {}, drawing {}, composing {}, to the shown \
             pictures {}, to the front {}, to the buffer {}, the driver's calls {}, the rest {}",
            checks,
            drawing,
            composing,
            shown,
            front,
            glass,
            driver,
            rest + idle
        );
        let count = (MOVEMENT.take() as usize).min(MOVEMENTS.len());
        let mut took = MOVEMENTS.each_ref().map(|t| t.load(Relaxed));
        if let Some(took) = took.get_mut(..count).filter(|t| !t.is_empty()) {
            took.sort_unstable();
            fixed!(
                log,
                INFO,
                "measured: {} movements of the pointer, each on the screen after {} us in the \
                 middle, and {} us at the most",
                count,
                us(took.get(count / 2).copied().unwrap_or(0)),
                us(took.last().copied().unwrap_or(0))
            );
        }
        let [seen, whole, shown, whole2, shown2] = SINCE.each_ref().map(|c| us(c.take()));
        let [_, units, _, units2, _] = WORKED.each_ref().map(Count::take);
        fixed!(
            log,
            INFO,
            "measured: {} attention keys, all together seen after {} us, a frame whole after \
             {} us and {} units and shown after {} us, the next whole after {} us and {} \
             units and shown after {} us",
            PRESSES.take(),
            seen,
            whole,
            units,
            shown,
            whole2,
            units2,
            shown2
        );
        for [taken, here] in LETTERS.iter().take(LETTERED.take() as usize) {
            let (taken, here) = (taken.load(Relaxed), here.load(Relaxed));
            fixed!(
                log,
                INFO,
                "measured: a letter came from its device at {} us, and was here after {} us",
                us(taken),
                us(here.saturating_sub(taken))
            );
        }
        let (longest, long) = (us(KEYS_PASS.take()), LONG_PASSES.take());
        fixed!(
            log,
            INFO,
            "measured: the thread that takes keys was at one pass for {} us at the most, and {} \
             times for over {} us",
            longest,
            long,
            LONG_PASS_US
        );
        if long > LONG_PASSES_MOST {
            fixed!(log, WARNING, "the thread that takes keys is held up");
        }
        let [context, fetches] = FETCHING.each_ref().map(|slot| slot.load(Relaxed));
        if context != 0 {
            fixed!(
                log,
                INFO,
                "measured: the thread that fetches letters: {} us of processor time, a \
                 stack of {} of {}, and {} of its heap at its fullest",
                ran(context),
                self.deepest(fetches, fonts::STACK),
                fonts::STACK,
                HEAP.inner().most(FONTS_ARENA)
            );
        }
        let deep = [
            self.deepest(workers, keys::STACK),
            self.deepest(stack.load(Relaxed), drawing::STACK),
        ];
        let heap = HEAP.inner();
        fixed!(
            log,
            INFO,
            "measured: stacks: keys {} of {}, drawing {} of {}; heaps at their fullest: keys \
             {}, drawing {}",
            deep[0],
            keys::STACK,
            deep[1],
            drawing::STACK,
            heap.most(KEYS_ARENA),
            heap.most(DRAWING_ARENA)
        );
        true
    }
}
