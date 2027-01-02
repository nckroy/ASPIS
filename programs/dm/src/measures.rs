// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a test build says of itself in the log, once a minute: how full its heaps
//! were, how deep its stacks went, and how long each thread ran since it said so
//! last. At rest that is next to nothing.

use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

use aspis_driver::worker::made;
use aspis_driver::{Log, Process};
use aspis_log::fixed;
use aspis_rt::interfaces::sched_context::v1 as sched_context;
use aspis_rt::kernel::{Memory, SchedContext};
use aspis_rt::time;
use aspis_rt::window::{Area, Shared};
use idl_rt::kernel::Slot;

use crate::shared::{BINDS, HEAP, PAGE, WORKS, now};
use crate::{person, work};

/// Of the binder: the slots of its context and its stack.
static BINDER: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

pub fn binder(context: u64, stack: u64) {
    let [c, s] = &BINDER;
    c.store(context, Relaxed);
    s.store(stack, Relaxed);
}

const EVERY: u64 = 60_000_000_000;
/// How often it says what the heap has in use, where a test asks for that.
const HEAP_EVERY: u64 = 500_000_000;

pub struct Measures {
    log: Log,
    main: u64,
    /// The addresses at which it looks at a stack.
    area: Option<Area>,
    next: u64,
    /// Only with the kernel argument `root.dm.heap`.
    heap: Option<u64>,
}

impl Measures {
    pub fn new(p: &mut Process<'_, '_>) -> Measures {
        let pages = work::STACK.max(person::STACK) / PAGE;
        let main = p.start.block.self_.main_sc;
        Measures {
            log: p.log(),
            main: p.start.slot(main).map_or(0, |s| s.address),
            area: Some(p.addresses(pages)),
            next: now().saturating_add(EVERY),
            heap: (!p.text("heap").is_empty()).then_some(0),
        }
    }

    /// It wakes nobody for this: it comes with whatever else is due. But what the heap
    /// has in use is said on time, also while nobody types: when it is due next, in
    /// nanoseconds, if a test asks for it.
    pub fn turn(&mut self) -> Option<u64> {
        let now = now();
        if let Some(next) = self.heap.as_mut().filter(|next| now >= **next) {
            *next = now.saturating_add(HEAP_EVERY);
            let used = HEAP.inner().used(WORKS);
            fixed!(self.log, INFO, "measured: heap in use: {} octets", used);
        }
        if now < self.next {
            return self.heap;
        }
        self.next = now.saturating_add(EVERY);
        let [context, stack] = BINDER.each_ref().map(|n| n.load(Relaxed));
        let [worker, workers] = made();
        fixed!(
            self.log,
            INFO,
            "measured: in the last minute: worker {} us, binder {} us, waker {} us",
            ran(worker),
            ran(context),
            ran(self.main)
        );
        let deep = [
            self.deepest(workers, work::STACK),
            self.deepest(stack, person::STACK),
        ];
        let heap = HEAP.inner();
        fixed!(
            self.log,
            INFO,
            "measured: heaps at their fullest: {} and {} octets; stacks: {} and {}",
            heap.most(WORKS),
            heap.most(BINDS),
            deep[0],
            deep[1]
        );
        // Looking at the stacks takes most of what a quiet dm needs, and none of
        // it in a build that ships.
        ran(worker);
        self.heap
    }

    /// How deep a stack went, in octets.
    fn deepest(&mut self, stack: u64, octets: u64) -> u64 {
        let Some(area) = self.area.take() else {
            return 0;
        };
        let (part, rest) = match area.split(octets / PAGE) {
            Ok(parts) => parts,
            Err(area) => {
                self.area = Some(area);
                return 0;
            }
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
}

/// What of a login or of a command the binder measures.
#[derive(Clone, Copy, Debug)]
pub enum Part {
    /// A call of the login pad's: with a passphrase, that is the check of it.
    Pad,
    /// New tokens, or the look whether the login stands.
    Tokens,
    Bind,
}

/// How long the binder took for something since `began`, if that was long enough to
/// see. It is a time on the clock, with whatever it waited for.
pub fn took(log: Log, part: Part, began: u64) {
    let ms = now().saturating_sub(began) / 1_000_000;
    if ms == 0 {
        return;
    }
    match part {
        Part::Pad => fixed!(log, INFO, "measured: a call of the pad: {} ms", ms),
        Part::Tokens => fixed!(log, INFO, "measured: the tokens: {} ms", ms),
        Part::Bind => fixed!(log, INFO, "measured: a bind: {} ms", ms),
    }
}

/// The processor time of a context since this was asked last, in microseconds.
fn ran(context: u64) -> u64 {
    let context = SchedContext::from(Slot(context));
    let counts = sched_context::Calls::consumed(&context).unwrap_or(0);
    time::to_nanos(counts).unwrap_or(0) / 1_000
}
