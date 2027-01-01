// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Lines that only a test build has, for the boot test's stand-in for dm:
//!
//! | Line | Does |
//! |---|---|
//! | `test-loop` | takes its thread for good, and calls nobody |
//! | `test-die` | the process ends in the middle of the next line's first call of a command's: the manager has done it, and nobody here hears of it |
//! | `test-call N HOW` | after N more of the commands' calls, one goes wrong, or only tells that it begins ([`crate::spoiled`]) |
//! | `test-measure` | logs how full the heap and the stacks were |
//!
//! **What it tells the test.** The stand-in for dm presses its keys at the moment
//! that it means, on any machine, since the pad's title says that it has come:
//! `asks`, `in a call`, `loops` or `measured`, each with a number of its own. No
//! person's shell sets a title.
//!
//! **A stack's depth** is where the zeros that nobody touched begin. What was
//! overwritten with zeros after a line counts as untouched, so what is said is
//! at least [`crate::first`]'s bound of that if it went deeper.

use core::sync::atomic::{
    AtomicBool, AtomicU8, AtomicU64,
    Ordering::{AcqRel, Acquire, Relaxed, Release},
};

use alloc::format;

use aspis_driver::process::Log;
use aspis_driver::worker::made;
use aspis_driver::{Process, opts, waker};
use aspis_interfaces::aspis::pad::v1 as pad;
use aspis_log::fixed;
use aspis_names::resolve::Variables;
use aspis_rt::interfaces::{eventcount::v1 as eventcount, sched_context::v1 as sched_context};
use aspis_rt::kernel::{Eventcount, Memory, SchedContext};
use aspis_rt::slots::CSlot;
use aspis_rt::time;
use aspis_rt::window::{Area, Shared};
use aspis_session::{Rt, Session};
use idl_rt::kernel::Slot;
use idl_rt::view::Unknown;

use crate::first::PAGE;
use crate::shared::{FIRST_ARENA, HEAP, SECOND_ARENA};
use crate::{first, second};

/// The list of typed lines is for a node with this name.
pub const VARIABLES: Variables<'static> = Variables {
    systype: None,
    node: Some(b"first"),
    realm: None,
};

/// `test-die` was typed.
static ARMED: AtomicBool = AtomicBool::new(false);
/// And that line's call is over.
static DIES: AtomicBool = AtomicBool::new(false);
static MEASURES: AtomicBool = AtomicBool::new(false);

/// Of the second thread: the slots of its context and its stack.
static SECOND: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

pub fn second_thread(context: u64, stack: u64, bell: CSlot) {
    let [c, s] = &SECOND;
    c.store(context, Relaxed);
    s.store(stack, Relaxed);
    BELL.store(bell.address, Relaxed);
}

/// The first thread's bell, for the second one.
static BELL: AtomicU64 = AtomicU64::new(0);

/// What the first thread is to tell next: one of [`TOLD`], and one more. 0 is
/// nothing.
static TELLS: AtomicU8 = AtomicU8::new(0);
const TOLD: [&str; 2] = ["in a call", "loops"];
pub const IN_A_CALL: u8 = 1;
const LOOPS: u8 = 2;

/// The second thread is about to do this.
pub fn tells(what: u8) {
    TELLS.store(what, Release);
    ring();
}

fn ring() {
    let bell = Eventcount::from(Slot(BELL.load(Relaxed)));
    assert!(
        eventcount::Calls::advance(&bell).is_ok(),
        "the first thread's bell"
    );
}

/// The second thread, after each call of a command's. Behind the one that
/// `test-die` means it goes no further.
pub fn called() {
    if ARMED.load(Relaxed) {
        DIES.store(true, Release);
        ring();
        loop {
            core::hint::spin_loop();
        }
    }
}

/// The second thread, with each line. True if it was one of these.
pub fn line(text: &str) -> bool {
    match text.trim() {
        "test-loop" => {
            tells(LOOPS);
            loop {
                core::hint::spin_loop();
            }
        }
        "test-die" => ARMED.store(true, Relaxed),
        "test-measure" => MEASURES.store(true, Relaxed),
        other if let Some(words) = other.strip_prefix("test-call ") => {
            assert!(
                crate::spoiled::arrange(words),
                "nothing goes wrong like that"
            );
        }
        _ => return false,
    }
    true
}

/// The first thread's part.
pub struct First<'s> {
    log: Log,
    area: Option<Area>,
    main: u64,
    main_thread: CSlot,
    /// The first thread's session with dm once more, for the title.
    pad: pad::Client<Session<'s, Rt>>,
    /// How much it has told.
    told: u32,
    was_asked: bool,
}

impl<'s> First<'s> {
    pub fn new(p: &mut Process<'s, '_>, main_thread: CSlot, dm: CSlot) -> First<'s> {
        First {
            log: p.log(),
            area: Some(p.addresses(first::STACK.max(second::STACK) / PAGE)),
            main: p.start.block.self_.main_sc,
            main_thread,
            pad: pad::Client {
                channel: Session::borrowed(p.caller, dm, pad::MINOR),
            },
            told: 0,
            was_asked: false,
        }
    }

    fn says(&mut self, what: &str) {
        self.told += 1;
        let text = format!("{what} {}", self.told);
        let req = pad::methods::title::Request {
            text: text.as_bytes().into(),
            unknown_: Unknown::default(),
        };
        // It is refused if the pad is gone, and then nobody waits for it.
        let _ = self.pad.title(&opts(), req);
    }

    /// After each turn of the watch.
    pub fn turn(&mut self, is_busy: bool, is_asked: bool) {
        if DIES.load(Acquire) {
            waker::end(self.main_thread, 1);
        }
        if !is_busy && MEASURES.swap(false, Relaxed) {
            self.measure();
            self.says("measured");
        }
        let was_asked = core::mem::replace(&mut self.was_asked, is_asked);
        if is_asked && !was_asked {
            self.says("asks");
        }
        let what = usize::from(TELLS.swap(0, AcqRel));
        if let Some(what) = what.checked_sub(1).and_then(|n| TOLD.get(n)) {
            self.says(what);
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

    fn measure(&mut self) {
        let [context, stack] = SECOND.each_ref().map(|n| n.load(Relaxed));
        let [worker, workers] = made();
        let deep = [
            self.deepest(workers, first::STACK),
            self.deepest(stack, second::STACK),
        ];
        let heap = HEAP.inner();
        fixed!(
            self.log,
            INFO,
            "measured: stacks: first {} of {}, second {} of {}; heaps at their fullest: first {}, \
             second {}",
            deep[0],
            first::STACK,
            deep[1],
            second::STACK,
            heap.most(FIRST_ARENA),
            heap.most(SECOND_ARENA)
        );
        fixed!(
            self.log,
            INFO,
            "measured: processor time: first {} us, second {} us, dm's waker {} us",
            ran(worker),
            ran(context),
            ran(self.main)
        );
    }
}

/// The processor time of a context since this was asked last, in microseconds.
fn ran(context: u64) -> u64 {
    let context = SchedContext::from(Slot(context));
    let counts = sched_context::Calls::consumed(&context).unwrap_or(0);
    time::to_nanos(counts).unwrap_or(0) / 1_000
}
