// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! W, the first thread: starts the server, and then does S's tasks.
//!
//! A task takes as long as the memory it is about is large, or as a job made
//! things from it: the kernel clears a used original before it is given
//! away, and a revoke deletes one capability after another. S does nothing
//! of that kind, so the kernel's requests never wait for it.
//!
//! **It is the main thread because it has no eventcount of its own to be
//! bound to.** A process has no capability to its main thread that binds
//! one. W only waits for its bell.

use core::sync::atomic::Ordering;

use aspis_boot::check::{KEEP, KEEP_MEMORY};
use aspis_call::limits::Timing;
use aspis_interfaces::aspis::manager::v1::types::Status;
use aspis_interfaces::aspis::memory::manage::v1 as manage;
use aspis_memory::handover::{self, Handover};
use aspis_memory::pieces::{Ended, Task};
use aspis_memory::rows::{Fixed, PAGERS};
use aspis_rt::interfaces::job_memory::v1::{Calls as _, errors::Error as Refused, types::Unit};
use aspis_rt::interfaces::{memory::v1 as memory, thread::v1 as thread};
use aspis_rt::kernel::{JobMemory, Memory};
use aspis_rt::slots::CSlot;
use aspis_rt::start::Start;
use aspis_rt::thread::{Builder, Made};
use aspis_rt::untyped::Object;
use aspis_rt::window::{Area, Rw};
use aspis_rt::{id, time};
use aspis_session::manager::Configure;
use aspis_session::{Caller, Kernel, Manager, Rt, Space, Until};
use idl_rt::cap::CapArg;
use idl_rt::kernel::Slot;

use crate::table::{self, CALLS, Keep, STATE, Table};
use crate::{Bells, SHARED, calls, log, release, state, us};

const PAGE: u64 = 4096;

/// The names of what the root server gives this entry, as its row in the
/// boot manifest has them: the log, the root job's memory, and the two
/// endpoints.
const LOG: &str = "log";
const POOL: &str = "pool";
const MANAGE: &str = "manage";
const MEMORY: &str = "memory";

/// The priority of S and C, which is that of the highest of their callers
/// (kernel specification, "Priorities and bands").
const HIGH: u8 = 191;
/// E's.
const LOW: u8 = 128;

/// Each thread's budget and period, in microseconds. With W's own, which its
/// row gives, they are 17% of a core.
const OFTEN: (u64, u64) = (1_000, 20_000);
const SELDOM: (u64, u64) = (1_000, 50_000);

/// How long a call to the root server may take.
const MANAGER_NS: u64 = 30_000_000_000;

fn limit() -> Until {
    match time::Deadline::after(MANAGER_NS) {
        Ok(d) => Until::At(d.counts()),
        Err(e) => panic!("no clock: {e:?}"),
    }
}

/// What W makes the others from.
struct Maker<'p, 's, 'c> {
    start: &'p mut Start<'s>,
    caller: &'c Caller<'c, Rt>,
    /// The addresses that nothing uses yet.
    area: Option<Area>,
    /// The core that the entry has a share of, once the page has said it.
    core: u16,
}

impl<'s> Maker<'_, 's, '_> {
    /// What the root server gave under this name.
    fn named(&self, name: &str) -> CSlot {
        match self.start.cap(name).and_then(|a| self.start.slot(a)) {
            Some(s) => s,
            None => panic!("the root server gave no {name}"),
        }
    }

    fn slot(&self) -> CSlot {
        match self.caller.space.alloc() {
            Some(s) => s,
            None => panic!("too few slots"),
        }
    }

    fn make(&mut self, what: Object) -> CSlot {
        let s = self.slot();
        match self.start.untyped.retype(what, 1, &s) {
            Ok(_) => s,
            Err(e) => panic!("can't make {what:?}: {e:?}"),
        }
    }

    fn addresses(&mut self, pages: u64) -> Area {
        match self.area.take().map(|a| a.split(pages)) {
            Some(Ok((there, rest))) => {
                self.area = rest;
                there
            }
            _ => panic!("no addresses for {pages} pages"),
        }
    }

    /// Reads the root server's page.
    fn handover(&mut self) -> Handover {
        let object = Memory::from(Slot(self.named(KEEP_MEMORY).address));
        let area = self.addresses(handover::PAGE / PAGE);
        let page = match Rw::map_in(area, object, 0) {
            Ok(p) => p,
            Err((_, e)) => panic!("can't map the hand-over page: {e:?}"),
        };
        let read = match Handover::read(|at| page.read_word(at)) {
            Ok(h) => h,
            Err(e) => panic!("the hand-over page is wrong: {e:?}"),
        };
        if let Err(e) = page.unmap() {
            panic!("can't unmap the hand-over page: {e:?}");
        }
        read
    }

    /// Makes a thread with a share of the core. It has all of its stack now,
    /// so it never waits for a page of it. In a test build it gets each page
    /// as it touches it, so [`Stacks`] sees how many it needs.
    fn thread(
        &mut self,
        stack: u64,
        priority: u8,
        (budget, period): (u64, u64),
        entry: extern "C" fn(u64) -> !,
    ) -> Made {
        let mut b = Builder::new(self.start.block.self_, 0)
            .stack(stack)
            .priority(priority, priority);
        if !cfg!(aspis_test_build) {
            b = b.resident();
        }
        let pages = match b.span() {
            Ok(octets) => octets.div_ceil(PAGE),
            Err(e) => panic!("a thread's addresses: {e:?}"),
        };
        let area = self.addresses(pages);
        let pool = &mut *self.start.untyped;
        let space = self.caller.space;
        let made = match space.with(|slots| b.make_in(area, pool, slots, entry, 0)) {
            Ok(m) => m,
            Err(e) => panic!("can't make a thread: {e:?}"),
        };
        let Some(context) = self.start.slot(made.sc.address()) else {
            panic!("a thread's context is in no slot");
        };
        let share = Configure {
            core: self.core,
            budget,
            period,
            extra_refills: 0,
            badge: 0,
        };
        if let Err(e) = manager(self.start, self.caller).configure(&context, share, limit()) {
            panic!("a thread gets no share: {e:?}");
        }
        made
    }
}

/// The other threads' stacks: the release thread's, S's and C's.
struct Stacks([Memory; 3]);

impl Stacks {
    /// In a test build, whether each has [`SPARE_PAGES`] that its thread never
    /// touched.
    fn check(&self) {
        if !cfg!(aspis_test_build) {
            return;
        }
        for (n, stack) in self.0.iter().enumerate() {
            match memory::Calls::info(stack) {
                Ok(i) if i.resident + SPARE_PAGES <= i.pages => {}
                Ok(i) => panic!("the stack {n} has used {} of {} pages", i.resident, i.pages),
                Err(e) => panic!("the stack {n}: {e:?}"),
            }
        }
    }
}

/// 32 KiB.
const SPARE_PAGES: u64 = 8;
/// What is left of the memory for kernel objects once all are made. Nothing
/// makes one later.
const SPARE_OCTETS: u64 = 32 << 10;

/// The session with the root server.
fn manager<'c>(start: &Start<'_>, caller: &'c Caller<'c, Rt>) -> Manager<'c, Rt> {
    match Manager::of(start, caller) {
        Some(m) => m,
        None => panic!("no session with the root server"),
    }
}

/// Binds an eventcount to a thread, unless it needs none, and starts it.
fn go(made: &Made, bell: Option<CSlot>) {
    if let Some(b) = bell
        && let Err(e) = thread::Calls::bind_eventcount(&made.thread, Slot(b.address))
    {
        panic!("can't bind a thread's eventcount: {e:?}");
    }
    if let Err(e) = made.bind_and_resume() {
        panic!("can't start a thread: {e:?}");
    }
}

/// Leaves a new thread what it starts with.
fn leave<T>(at: &aspis_rt::handoff::Handoff<T>, what: T) {
    if at.put(what).is_err() {
        panic!("a thread is made twice");
    }
}

pub fn run(start: &mut Start<'_>) -> ! {
    if let Some(ring) = start.cap(LOG) {
        log::open(ring);
    }
    let (Some(kernel), Ok(hz)) = (Rt::new(), time::frequency()) else {
        panic!("no IPC buffer, or no clock");
    };
    // The table's fixed part, and the other threads' slots, before anything
    // takes one.
    let free = &mut start.slots;
    let all = free.available();
    let (Some(table), Some(of_calls), Some(of_state)) = (
        Table::cut(free),
        free.split_off(CALLS),
        free.split_off(STATE),
    ) else {
        panic!("{all} free slots are too few");
    };
    let space = Space::new(free);
    let caller = Caller {
        kernel,
        space: &space,
        prefix: id::request_prefix,
        timing: Timing::at(hz),
    };
    let mut maker = Maker {
        area: start.area(),
        start,
        caller: &caller,
        core: 0,
    };
    let m = &mut maker;
    let handover = m.handover();
    m.core = handover.core;
    let originals = handover.originals().len();
    let keep = Keep::new(m.named(KEEP));
    let pool = JobMemory::from(Slot(m.named(POOL).address));
    let bells = Bells {
        state: m.make(Object::Eventcount),
        calls: m.make(Object::Eventcount),
        answer: m.make(Object::Eventcount),
        helper: m.make(Object::Eventcount),
        release: m.make(Object::Eventcount),
        pressure: m.make(Object::Eventcount),
    };
    let Some((releases, releaser)) = release::RING.split(bells.release) else {
        panic!("the release thread is made twice");
    };

    let made = m.thread(release::STACK, LOW, SELDOM, release::entry);
    let release_stack = made.stack;
    leave(&release::START, releaser);
    go(&made, None);
    let made = m.thread(state::STACK, HIGH, OFTEN, state::entry);
    let state_stack = made.stack;
    let state = state::Start {
        endpoint: m.named(MANAGE),
        reply: m.make(Object::Reply),
        slots: of_state,
        table: table.clone(),
        bells,
        context: made.sc,
        pool,
        keep,
        handover,
    };
    leave(&state::START, state);
    go(&made, Some(bells.state));
    let made = m.thread(calls::STACK, HIGH, OFTEN, calls::entry);
    let calls_stack = made.stack;
    let calls = calls::Start {
        endpoint: m.named(MEMORY),
        reply: m.make(Object::Reply),
        slots: of_calls,
        table: table.clone(),
        bells,
        context: made.sc,
        releases,
    };
    leave(&calls::START, calls);
    go(&made, Some(bells.calls));

    let spare = m.slot();
    let moving = m.slot();
    let left = space.available();
    let mut helper = Helper {
        kernel,
        table,
        bells,
        pool,
        keep,
        spare,
        moving,
        stacks: Stacks([release_stack, state_stack, calls_stack]),
        manager: manager(m.start, &caller),
    };
    helper.wait_for(2);
    let Some(session) = state::OFFER.take() else {
        panic!("the memory thread made no session for the root server");
    };
    let (n, session) = (state::NUMBER, CapArg::Move(session));
    if let Err(e) = helper.manager.offer(n, &manage::META, session, limit()) {
        panic!("the root server doesn't take the offer {n}: {e:?}");
    }
    let room = m.start.untyped.free();
    log!(
        INFO,
        "has {originals} originals, and {left} of its {all} slots and {} KiB for objects left",
        room >> 10
    );
    if cfg!(aspis_test_build) {
        assert!(room >= SPARE_OCTETS, "{room} octets are too few");
    }
    if let Err(e) = helper.manager.ready(limit()) {
        panic!("ready: {e:?}");
    }
    helper.serve()
}

/// W's state, once the server runs.
struct Helper<'c> {
    kernel: Rt,
    table: Table,
    bells: Bells,
    pool: JobMemory,
    keep: Keep,
    /// Two empty slots: for a piece that a reset makes and deletes, and for
    /// an original on its way out of the keep node.
    spare: CSlot,
    moving: CSlot,
    stacks: Stacks,
    manager: Manager<'c, Rt>,
}

impl Helper<'_> {
    /// Waits until the bell has rung `n` times.
    fn wait_for(&self, n: u64) {
        if let Err(e) = self.kernel.wait_count(self.bells.helper, n, None) {
            panic!("the helper can't wait: {e:?}");
        }
    }

    fn serve(&mut self) -> ! {
        loop {
            // Read first, so a task that comes after the look ends the wait
            // at once.
            let Some(seen) = self.kernel.count(self.bells.helper) else {
                panic!("the helper has no bell");
            };
            self.stacks.check();
            if let Some(task) = SHARED.work.asked() {
                let how = self.work(task);
                if how == Ended::Failed {
                    log!(ERROR, "the kernel refused {task:?}: a bug");
                }
                if SHARED.work.answer(how).is_err() {
                    panic!("a task has two ends");
                }
                state::advance(&self.kernel, &self.bells.state);
            } else if let n @ 1.. = calls::CUT_OFF.swap(0, Ordering::Relaxed) {
                // The log has it already, so a report that fails isn't tried
                // again.
                let _ = self.manager.report(Status::DEGRADED, n, None, limit());
            } else {
                self.wait_for(seen + 1);
            }
        }
    }

    /// Clears what is in the slot, from which nothing is made any more. The
    /// kernel does that as it makes the first piece again, which then goes.
    fn reset(&self, s: &CSlot) -> bool {
        let began = self.kernel.now();
        let ok = table::carve(s, 12, &self.spare) && table::delete(&self.spare);
        if cfg!(aspis_test_build) {
            let took = us(began, self.kernel.now());
            log!(INFO, "a piece was cleared in {took} us");
        }
        ok
    }

    fn work(&self, task: Task) -> Ended {
        let ok = match task {
            Task::Give { original, out } => {
                let from = out.map_or(self.moving, |s| self.table.piece(s));
                let there = match out {
                    Some(_) => table::revoke(&from),
                    None => self.keep.take(original, &from),
                };
                // The kernel clears it first, if it was used.
                let began = self.kernel.now();
                let given = there && self.pool.give_root(Slot(from.address)).is_ok();
                if given {
                    let took = us(began, self.kernel.now());
                    log!(INFO, "gave the store {original:?} in {took} us");
                }
                if there && !given && out.is_none() && !self.keep.put(original, &from) {
                    panic!("{original:?} can't be put back");
                }
                given
            }
            Task::KeepOriginal {
                original,
                out,
                reset,
            } => {
                let from = out.map_or(self.moving, |s| self.table.piece(s));
                let there = match out {
                    Some(_) => table::revoke(&from),
                    None => self.keep.take(original, &from),
                };
                let clean = there && (!reset || self.reset(&from));
                let kept = there && self.keep.put(original, &from);
                clean && kept
            }
            Task::Merge { piece, reset } => {
                let s = self.table.piece(piece);
                table::revoke(&s) && (!reset || self.reset(&s))
            }
            Task::TakeBack { row, base, .. } => return self.take_back(row, base),
            Task::Drop { piece } => {
                let s = self.table.piece(piece);
                table::revoke(&s) && table::delete(&s)
            }
            Task::Delete(Fixed::Pager(row, place)) => table::delete(&self.table.pager(row, place)),
            Task::Delete(Fixed::Row(row)) => {
                // All of them, though one can't be deleted.
                let mut ok = table::delete(&self.table.job_slot(row));
                for p in 0..PAGERS {
                    ok &= table::delete(&self.table.pager(row, p));
                }
                ok
            }
        };
        if ok { Ended::Done } else { Ended::Failed }
    }

    /// Takes the piece at this address back from the row's job, if it is
    /// certainly empty. The kernel would take back one whose capability the
    /// job still has: that is what makes a piece reclaimable.
    fn take_back(&self, row: usize, base: u64) -> Ended {
        let job = self.table.job(row);
        let listed = state::pieces(&job, base);
        let found = listed.and_then(|(all, n, _)| {
            let mut all = all.into_iter().take(n);
            all.find(|p| p.base == base && p.is_borrowed)
        });
        match found {
            Some(p) if !p.is_empty => return Ended::InUse,
            Some(_) => {}
            // The job's end gave it back, or the capability is dead, which S
            // finds out too.
            None if state::accounts(&job).is_none_or(|is| is.dying || is.ended) => {
                return Ended::Dying;
            }
            None => return Ended::Failed,
        }
        match job.take_back(Unit::PIECE, base) {
            Ok(_) => Ended::Done,
            Err(e) => match e.app() {
                Some(Refused::Busy(_)) => Ended::InUse,
                Some(Refused::JobDying(_)) => Ended::Dying,
                _ => Ended::Failed,
            },
        }
    }
}
