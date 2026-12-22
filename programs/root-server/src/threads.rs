// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How B makes the root server's other threads.
//!
//! Everything a thread is made of comes from the root server's half of the
//! bank ([`crate::memory`]), never from an entry's job: whoever ends that
//! job would end the thread. Its stack is touched to the last page before it
//! runs, so none of its own pages is ever missing. It has no fault endpoint,
//! as the first thread has none (the crate's docs).

use aspis_boot::check::BOOT_PRIORITY;
use aspis_rt::interfaces::{sched_control::v1 as sched_control, thread::v1 as thread};
use aspis_rt::kernel::{SchedContext, SchedControl, Thread};
use aspis_rt::slots::{CSlot, Slots};
use aspis_rt::thread::{Builder, Made};
use aspis_rt::untyped::{Object, Pool};
use aspis_rt::window::Area;
use aspis_startup_block::SelfRecord;
use idl_rt::error::CallError;
use idl_rt::kernel::Slot;

use crate::cells::Desk;
use crate::cores::Core;

/// The priority of the threads that wait for nobody: above every entry's.
pub const HIGH: u8 = 255;

const PAGE: u64 = 4096;

/// A thread to make.
pub struct Spec {
    /// Its name, for a failure's line.
    pub name: &'static str,
    /// Its stack, in octets.
    pub stack: u64,
    pub priority: u8,
    /// Its budget and its period on the boot core, in microseconds: one of
    /// `aspis_boot::check`'s shares.
    pub share: (u32, u32),
    /// Where it starts. It takes what it needs from its module's
    /// [`Handoff`](aspis_rt::handoff::Handoff).
    pub entry: extern "C" fn(u64) -> !,
}

/// A thread to make whose share comes later. It has the priority [`HIGH`].
pub struct Idle {
    pub name: &'static str,
    pub stack: u64,
    pub entry: extern "C" fn(u64) -> !,
}

/// What a serving thread starts with.
pub struct Seat {
    /// What it receives on, unbadged and with every right.
    pub endpoint: CSlot,
    /// A reply object of its own.
    pub reply: CSlot,
    /// Its other slots, all its own.
    pub slots: Slots,
}

/// What B makes threads from.
pub struct Maker {
    self_: SelfRecord,
    core: Core,
    /// The addresses nobody uses yet. None once they are used up.
    area: Option<Area>,
}

/// Why the kernel gives a context no share.
pub type NoShare = CallError<'static, sched_control::errors::Error<'static>>;

/// Gives a context a share of the core of `control`: a budget and a period
/// in microseconds. A thread that has waited for its first one runs from
/// here on ([`Maker::start_without_share`]).
pub fn share(
    control: &SchedControl,
    context: SchedContext,
    (budget, period): (u32, u32),
) -> Result<(), NoShare> {
    let (budget, period) = (budget.into(), period.into());
    sched_control::Calls::configure(control, context.slot(), budget, period, 0, 0, 0)
}

/// Gives a context a share of a core.
fn configure(core: Core, context: SchedContext, budget: (u32, u32)) {
    if let Err(e) = share(&core.control, context, budget) {
        panic!("can't give a thread its share: {e:?}");
    }
}

/// Cuts B's own context down to its share, and takes B's priority. The boot
/// gave B the whole core, and no entry can have a share of it before this.
/// B keeps its maximum controlled priority, which every start of an entry is
/// checked against.
pub fn cut_own(self_: &SelfRecord, core: Core, share: (u32, u32)) {
    configure(core, SchedContext::from(Slot(self_.main_sc)), share);
    let me = Thread::from(Slot(self_.main_thread));
    if let Err(e) = thread::Calls::set_priority(&me, me.slot(), BOOT_PRIORITY) {
        panic!("can't set the boot thread's priority: {e:?}");
    }
}

impl Maker {
    /// For threads on `core`, at addresses of `area`.
    pub fn new(self_: SelfRecord, core: Core, area: Area) -> Maker {
        Maker {
            self_,
            core,
            area: Some(area),
        }
    }

    /// `pages` pages of free addresses, with a page before them that nothing
    /// is ever mapped at.
    pub fn addresses(&mut self, pages: u64) -> Area {
        let guarded = self.area.take().and_then(|a| {
            let (_, rest) = a.split(1).ok()?;
            let (mine, rest) = rest?.split(pages).ok()?;
            self.area = rest;
            Some(mine)
        });
        match guarded {
            Some(a) => a,
            None => panic!("no {pages} pages of addresses are left"),
        }
    }

    /// Makes what a serving thread receives with, from its own `slots`.
    pub fn seat<const N: usize>(&self, mut slots: Slots, memory: &mut Pool<N>) -> Seat {
        let mut make = |what: Object| {
            let Some(s) = slots.alloc() else {
                panic!("a thread has too few slots for its {what:?}");
            };
            if let Err(e) = memory.retype(what, 1, &s) {
                panic!("can't make a thread's {what:?}: {e:?}");
            }
            s
        };
        Seat {
            endpoint: make(Object::Endpoint),
            reply: make(Object::Reply),
            slots,
        }
    }

    /// Makes an eventcount for a desk's bell, or for B's own, in one of B's
    /// slots.
    pub fn bell<const N: usize>(&self, slots: &mut Slots, memory: &mut Pool<N>) -> CSlot {
        let Some(s) = slots.alloc() else {
            panic!("no slot for a bell");
        };
        if let Err(e) = memory.retype(Object::Eventcount, 1, &s) {
            panic!("can't make a bell: {e:?}");
        }
        s
    }

    /// Makes a thread and starts it. `slots` are B's own, and hold its
    /// capabilities. With a desk, `bell` is the eventcount in one of them:
    /// it is bound to the thread, and the desk opens.
    pub fn start<const N: usize>(
        &mut self,
        spec: &Spec,
        desk: Option<(&Desk, CSlot)>,
        slots: &mut Slots,
        memory: &mut Pool<N>,
    ) {
        let name = spec.name;
        let made = self.make(name, spec.stack, spec.priority, spec.entry, slots, memory);
        configure(self.core, made.sc, spec.share);
        if let Some((desk, bell)) = desk {
            let r = thread::Calls::bind_eventcount(&made.thread, Slot(bell.address));
            if let Err(e) = r {
                panic!("can't bind the bell of the thread {name}: {e:?}");
            }
            desk.open(bell.address);
        }
        if let Err(e) = made.bind_and_resume() {
            panic!("can't start the thread {name}: {e:?}");
        }
    }

    /// Makes a thread that may run, and gives its context no share: it takes
    /// nothing of the core, and waits until somebody gives it one with
    /// [`share`]. `before` gets it first, to leave what it starts with.
    pub fn start_without_share<const N: usize>(
        &mut self,
        what: &Idle,
        slots: &mut Slots,
        memory: &mut Pool<N>,
        before: impl FnOnce(Thread),
    ) -> SchedContext {
        let Idle { name, stack, entry } = *what;
        let made = self.make(name, stack, HIGH, entry, slots, memory);
        before(made.thread);
        if let Err(e) = made.bind_and_resume() {
            panic!("can't start the thread {name}: {e:?}");
        }
        made.sc
    }

    /// Makes a thread with every page of its stack, not running yet.
    fn make<const N: usize>(
        &mut self,
        name: &str,
        stack: u64,
        priority: u8,
        entry: extern "C" fn(u64) -> !,
        slots: &mut Slots,
        memory: &mut Pool<N>,
    ) -> Made {
        let builder = Builder::new(self.self_, 0)
            .stack(stack)
            .priority(priority, priority)
            .resident();
        let pages = match builder.span() {
            Ok(octets) => octets.div_ceil(PAGE),
            Err(e) => panic!("the thread {name}: {e:?}"),
        };
        let area = self.addresses(pages);
        match builder.make_in(area, memory, slots, entry, 0) {
            Ok(m) => m,
            Err(e) => panic!("can't make the thread {name}: {e:?}"),
        }
    }
}
