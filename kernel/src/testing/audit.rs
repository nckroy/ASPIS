// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The audit: the kernel logic crates' invariants, checked on the live
//! kernel's own records (test builds only; C71; kernel specification,
//! "Invariants the prototype checks").
//!
//! The logic crates have checkers that their host tests run after every
//! step. [`audit`] runs the same checkers on what the kernel really holds,
//! and adds the checks a host test makes of its own model, or nothing made
//! until now. A check that fails panics with its name and what it found
//! broken, so the panic report shows the recent calls ([`super::ring`]).
//!
//! **Finding every object.** Every object has a capability or a zombie, so
//! the audit starts from the slots that no capability leads to: the boot
//! originals page, the root CNode, every slot page of the store's boot
//! pieces and the ITS's header slots. It reads each of those slots. A full slot with none
//! before it heads a list of the derivation tree; the audit walks the list,
//! and each object it meets with slots of its own adds them to the slots to
//! read: CNodes, threads, wait sets, address spaces with their mapping
//! records, memory objects, jobs with their piece records, interrupt
//! handlers and devices. At the end, as many slots have been read full as the walks
//! have reached, so no list is cut, joined to another or closed on itself.
//!
//! **What is checked** ([`audit`]), each by the name a failure gives:
//!
//! - `links`, `depths`: each list's links go both ways, and each
//!   capability's depth and barrier fit what is before it ([`kcap::mdb`]);
//! - `derivation`: each capability relates to its nearest ancestor; with
//!   untyped memory above it, its object lies below the watermark;
//! - `rights`, `badge`: a capability to its ancestor's object has no right
//!   the ancestor lacks, and a badged endpoint's or log ring's badge (ADR
//!   0049, rules 2 and 3). This catches a right that grew. A copy that kept
//!   a right it was asked to drop has no more than its parent, so it
//!   passes: the postcondition of `cnode/copy` catches that
//!   ([`super::post`]);
//! - `piece`: a job's piece is its giver's only child, and its giver is
//!   full ([`kcap::ops`], `bind_piece`);
//! - `zombie`: a zombie's slots from its count on are empty;
//! - `binding`: the kernel's own copies lie only in their own slots;
//! - `anchor`: a thread's or a job's anchor is its first capability;
//! - `overlap`: objects don't overlap, and lie in the run of the untyped
//!   capability whose memory they are in;
//! - `donation`, `refills`, `endpoints`, `eventcounts`, `spaces`,
//!   `memory objects`, `shares`, `word waits`, `jobs`: the crates'
//!   checkers, over every object there is;
//! - `devices`, `pins`: each device object's records, tables and pins
//!   agree, its stream's entry names it while it runs and not once it has
//!   stopped, and each memory object's pins are its registered IPC buffers
//!   and the pages devices reach (C20a);
//! - `scheduler`: each core's run queue, release tree and deadline tree
//!   agree with the threads' and contexts' states, no thread that may run is
//!   forgotten, no core idled with work, and no batch did more than its
//!   bound. So does each *other* core's running thread. This core's isn't
//!   checked: the call that stopped here may have just destroyed or stopped
//!   it, and after a test there is none;
//! - `frames`: each frame is held by one memory object or one share, and
//!   lies in the store's memory (K47), and none is one of the store's slot
//!   pages (C19a).
//!
//! [`full`] adds what costs more: every empty slot's words are all zero;
//! the store's list holds as many pages as it counts, and no frame or page
//! twice; and the kernel's own tables (ADR 0048, rules 4 and 6).
//!
//! **When.** The runner calls [`audit`] after every test and [`full`] after
//! the last ([`super::run`]), and the entry from EL0 calls it at every
//! preemption point a test forces ([`after_call`]), where a long call has
//! stopped half done and other threads may run. Tests that drive a long
//! operation from the kernel's side, with a budget that stops it at every
//! preemption point, call [`audit`] between its restarts. The kernel lock
//! is held, and the audit changes nothing.
//!
//! **Its memory** is static, since an entry stack is 64 KiB. A list that is
//! full is a panic that names it, never a check cut short.
//!
//! **That it ran.** When every test ran (no `test.only`), the runner's last
//! step fails the run unless every test was followed by an audit, some audit
//! was at a forced preemption point, and the dispatch checked each of the
//! three postconditions at least once ([`report`]). Otherwise the kernel
//! could stop checking itself with every test still passing.
//!
//! Each check has a test that breaks a record by hand and expects the audit
//! to name it (`super::audit_tests`).

use crate::cap::DirectSlots;
use crate::job::KJobs;
use crate::mm::BootCell;
use crate::sched::donation::KStore;
use crate::sched::object::{Sc, Tcb, flag, sc_flag};
use crate::sched::{percore, run};
use crate::vm::KStore as Vm;
use core::cmp::Reverse;
use core::fmt::{Arguments, Debug};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use kcap::cap::{Binding, Cap, JOB_PIECE_SLOT, SlotArray, ZombieKind};
use kcap::mdb;
use kcap::rights::Rights;
use kcap::slot::{self, Mem, Slot};
use kcap::{SLOT_SIZE, SlotRef};
use kipc::{Ec, Ep, Ws};
use kirq::MAX_CORES;
use kjob::tree::Which;
use kmem::PAGE_SIZE;
use ksched::donation as d;
use kvm::dma::Dev;
use kvm::index::Entry;
use kvm::{Obj, Share};

/// A failed check: its name, and what it found.
#[track_caller]
fn broken(check: &str, what: Arguments<'_>) -> ! {
    panic!("audit: {check}: {what}")
}

/// A fixed list. Pushing past its end panics with what it holds: nothing
/// is ever left out of a check.
struct List<T: 'static, const N: usize> {
    len: usize,
    v: [T; N],
}

impl<T: Copy, const N: usize> List<T, N> {
    const fn new(zero: T) -> Self {
        Self {
            len: 0,
            v: [zero; N],
        }
    }

    fn push(&mut self, x: T) -> usize {
        let i = self.len;
        let Some(at) = self.v.get_mut(i) else {
            panic!(
                "audit: no room for more than {N} {}",
                core::any::type_name::<T>()
            );
        };
        *at = x;
        self.len += 1;
        i
    }

    fn all(&self) -> &[T] {
        &self.v[..self.len]
    }

    fn all_mut(&mut self) -> &mut [T] {
        &mut self.v[..self.len]
    }
}

/// What an array of slots belongs to, which says what bindings it may hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Home {
    /// The kernel's own: the boot originals and the store's boot pieces.
    Kernel,
    CNode,
    Space,
    Mapping,
    Thread,
    WaitSet,
    Memory,
    Job,
    Piece,
    Handler,
    /// The ITS's shared tables, in the interrupt table's header.
    Its,
    /// A device (C20a): its DMA mappings' copies.
    Device,
}

#[derive(Clone, Copy)]
struct Slots {
    base: u64,
    count: u64,
    home: Home,
}

/// Memory a capability names: an object's, or an untyped piece's.
#[derive(Clone, Copy)]
struct Range {
    base: u64,
    end: u64,
    untyped: bool,
    slot: SlotRef,
    /// The place of its first capability in the order the walks go, and for
    /// untyped memory the end of that capability's run of descendants.
    at: u32,
    run_end: u32,
}

/// An ancestor of the capability being walked.
#[derive(Clone, Copy)]
struct Above {
    slot: SlotRef,
    s: Slot,
    /// Its range's index, if it is the first capability to untyped memory.
    range: Option<usize>,
    /// A job's piece was made from it, so it has no other child.
    gave: bool,
}

/// Everything one audit finds. The sizes are well past what the in-QEMU
/// tests reach, which [`report`] prints.
struct Found {
    slots: List<Slots, 16384>,
    above: List<Above, 4096>,
    ranges: List<Range, 16384>,
    threads: List<d::Tcb, 1024>,
    replies: List<d::Reply, 2048>,
    contexts: List<d::Sc, 1024>,
    endpoints: List<Ep, 1024>,
    eventcounts: List<Ec, 2048>,
    sets: List<Ws, 512>,
    spaces: List<u64, 1024>,
    objects: List<Obj, 4096>,
    devices: List<Dev, 256>,
    jobs: List<kjob::Job, 1024>,
    frames: List<u64, 65536>,
    shares: [(u64, u64); 4096],
    /// Slots read full, and slots the walks reached.
    full: u32,
    reached: u32,
}

/// Every zero here is a zero word, so the lists lie in `.bss` and add
/// nothing to the image.
static FOUND: BootCell<Found> = BootCell::new(Found {
    slots: List::new(Slots {
        base: 0,
        count: 0,
        home: Home::Kernel,
    }),
    above: List::new(Above {
        slot: SlotRef(0),
        s: Slot::EMPTY,
        range: None,
        gave: false,
    }),
    ranges: List::new(Range {
        base: 0,
        end: 0,
        untyped: false,
        slot: SlotRef(0),
        at: 0,
        run_end: 0,
    }),
    threads: List::new(d::Tcb(0)),
    replies: List::new(d::Reply(0)),
    contexts: List::new(d::Sc(0)),
    endpoints: List::new(Ep(0)),
    eventcounts: List::new(Ec(0)),
    sets: List::new(Ws(0)),
    spaces: List::new(0),
    objects: List::new(Obj(0)),
    devices: List::new(Dev(0)),
    jobs: List::new(kjob::Job(0)),
    frames: List::new(0),
    shares: [(0, 0); 4096],
    full: 0,
    reached: 0,
});

/// How many audits have run, and the time they took, in counter ticks.
static AUDITS: AtomicU64 = AtomicU64::new(0);
static TICKS: AtomicU64 = AtomicU64::new(0);
/// How many of them were at a forced preemption point, and how many the
/// runner made after a test.
static AT_POINTS: AtomicU64 = AtomicU64::new(0);
static AFTER_TESTS: AtomicU64 = AtomicU64::new(0);
/// The most each list held: slot arrays, full slots, objects, frames.
static MOST: [AtomicUsize; 4] = [const { AtomicUsize::new(0) }; 4];

/// Checks every live object (module docs). The caller holds the kernel
/// lock, or is the only core running.
pub fn audit() {
    timed(false);
}

/// [`audit`], and the checks that cost more (module docs).
pub fn full() {
    timed(true);
}

/// The runner's audit after a test, the fuller one after the `last`.
pub fn after_test(last: bool) {
    timed(last);
    AFTER_TESTS.fetch_add(1, Relaxed);
}

/// After an entry from EL0 that began with `restarts` restarts on this
/// core: if a preemption point a test forced has stopped `t`'s call, the
/// audit of what it left half done. In fuzz mode, only for the calls the
/// fuzzer wants audited (`super::fuzz`).
pub fn after_call(t: crate::sched::object::Tcb, restarts: u64) {
    if super::trap::FORCE_PREEMPT.load(Relaxed)
        && percore::this_core().stats.restarts != restarts
        && super::fuzz::audits_points(t)
    {
        audit();
        AT_POINTS.fetch_add(1, Relaxed);
    }
}

/// How many audits have run, and how many microseconds each took, on
/// average.
pub fn cost() -> (u64, u64) {
    let n = AUDITS.load(Relaxed);
    let us = TICKS.load(Relaxed) * 1_000_000 / crate::timer::frequency();
    (n, us / n.max(1))
}

/// Prints what the audits and the postconditions covered, and the audits'
/// cost, for the runner's last step. In a full run of `tests` tests, fails
/// if any of them didn't run where it should (module docs).
pub fn report(tests: usize) {
    let (n, each) = cost();
    let (after, points) = (AFTER_TESTS.load(Relaxed), AT_POINTS.load(Relaxed));
    let [targets, copies, advances] = super::post::checked();
    let most = |i: usize| MOST[i].load(Relaxed);
    let mut line = crate::log::Line::new();
    let _ = core::fmt::write(
        &mut line,
        format_args!(
            "audits: {n}, {after} of them after a test and {points} at forced preemption points, \
             {each} us each; at most {} slot arrays, {} capabilities, {} objects, {} frames\n",
            most(0),
            most(1),
            most(2),
            most(3),
        ),
    );
    crate::uart::write(line.as_str());
    let mut line = crate::log::Line::new();
    let _ = core::fmt::write(
        &mut line,
        format_args!(
            "postconditions: {targets} targets, {copies} copies and {advances} advances checked\n"
        ),
    );
    crate::uart::write(line.as_str());
    if super::only().is_none() {
        assert!(
            after == tests as u64 && points != 0,
            "{after} audits after {tests} tests, and {points} at forced preemption points: \
             the kernel doesn't audit itself where it should"
        );
        assert!(
            targets != 0 && copies != 0 && advances != 0,
            "the dispatch checked {targets} targets, {copies} copies and {advances} advances \
             in a full run: a postcondition didn't run"
        );
    }
}

fn timed(full: bool) {
    assert!(
        crate::smp::lock::in_kernel_state() || crate::smp::online_count() <= 1,
        "an audit without the kernel lock"
    );
    let from = crate::timer::now();
    // SAFETY: the kernel lock is held, this module alone uses the cell, and
    // nothing below calls back here. A caught panic leaves no reference.
    let f = unsafe { FOUND.get_mut() };
    f.find(full);
    f.ranges();
    f.sched();
    f.ipc();
    f.memory(full);
    f.devices(full);
    f.jobs();
    if full {
        crate::mm::tests::check_kernel_mappings();
        crate::mm::tests::check_direct_map();
    }
    let sizes = [f.slots.len, f.full as usize, f.ranges.len, f.frames.len];
    for (m, n) in MOST.iter().zip(sizes) {
        m.fetch_max(n, Relaxed);
    }
    AUDITS.fetch_add(1, Relaxed);
    TICKS.fetch_add(crate::timer::now() - from, Relaxed);
}

/// Fails the check `name` if `r` is an error, with what it is about.
fn checked<T, E: Debug>(name: &str, what: Arguments<'_>, r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => broken(name, format_args!("{what}: {e:?}")),
    }
}

impl Found {
    /// Finds every object, and checks the derivation tree on the way
    /// (module docs).
    fn find(&mut self, full: bool) {
        self.slots.len = 0;
        self.ranges.len = 0;
        self.threads.len = 0;
        self.replies.len = 0;
        self.contexts.len = 0;
        self.endpoints.len = 0;
        self.eventcounts.len = 0;
        self.sets.len = 0;
        self.spaces.len = 0;
        self.objects.len = 0;
        self.devices.len = 0;
        self.jobs.len = 0;
        self.frames.len = 0;
        self.full = 0;
        self.reached = 0;
        // The log ring's eventcount has no capability of its own (C17a).
        self.eventcounts.push(crate::log_ring::eventcount());
        let root = crate::vm::pool::root_job();
        let root = kjob::Job(root.0);
        for (first, count, home) in [
            (
                crate::cap::boot::original(0),
                crate::cap::boot::SLOTS,
                Home::Kernel,
            ),
            (
                crate::irq::its::slot_for_tests(kirq::its::Role::CommandQueue),
                ITS_TABLES,
                Home::Its,
            ),
        ] {
            self.slots.push(Slots {
                base: first.0,
                count,
                home,
            });
        }
        // Every page of the store's boot pieces' slots (C19a). A later
        // page's slot 0 is its link, which `kjob::store::check` checks with
        // the jobs' accounts.
        let slots = &mut self.slots;
        kjob::store::for_each_slot_page(&KJobs, root, |page, first, count| {
            slots.push(Slots {
                base: page + first * SLOT_SIZE,
                count,
                home: Home::Kernel,
            });
        });
        let mut i = 0;
        while i < self.slots.len {
            let a = self.slots.v[i];
            i += 1;
            for k in 0..a.count {
                let s = SlotRef(a.base + k * SLOT_SIZE);
                if DirectSlots.read_word(s.0) == 0 {
                    if full && DirectSlots.read(s) != [0; 4] {
                        broken(
                            "links",
                            format_args!("the empty slot {:#x} isn't zero", s.0),
                        );
                    }
                    continue;
                }
                let c = slot::read(&DirectSlots, s);
                self.full += 1;
                home(&a, k, s, &c.cap);
                if c.prev.is_none() {
                    self.walk(s);
                }
            }
        }
        if self.full != self.reached {
            broken(
                "links",
                format_args!(
                    "{} slots are full, and the lists reach {}",
                    self.full, self.reached
                ),
            );
        }
    }

    /// Walks the list `head` begins, checking each capability against its
    /// nearest ancestor, and finds its objects.
    fn walk(&mut self, head: SlotRef) {
        self.above.len = 0;
        let mut prev: Option<(SlotRef, Slot)> = None;
        let mut next = Some(head);
        while let Some(s) = next {
            let c = slot::read(&DirectSlots, s);
            let at = self.reached;
            self.reached += 1;
            if c.is_empty() || c.prev != prev.map(|p| p.0) || at == u32::MAX {
                broken(
                    "links",
                    format_args!(
                        "slot {:#x}, after {:x?}, holds {c:x?}",
                        s.0,
                        prev.map(|p| p.0.0)
                    ),
                );
            }
            // A capability is at most one level below the one before it,
            // unless what was between them is gone: then its barrier says
            // so (`kcap::mdb`).
            let level = prev.map_or(0, |p| u32::from(p.1.depth) + 1);
            let gap = u32::from(c.depth) > level;
            if c.barrier.is_some_and(|b| b >= c.depth)
                || (gap && c.barrier.is_none_or(|b| u32::from(b) > level))
            {
                broken(
                    "depths",
                    format_args!(
                        "slot {:#x} is at depth {} with barrier {:?}, after depth {:?}",
                        s.0,
                        c.depth,
                        c.barrier,
                        prev.map(|p| p.1.depth)
                    ),
                );
            }
            while let Some(top) = self.above.all().last().copied() {
                let d = top.s.depth;
                if d < c.depth && c.barrier.is_none_or(|b| b > d) {
                    break;
                }
                self.pop(at);
            }
            if let Some(top) = self.above.all_mut().last_mut() {
                related(top, s, &c);
            }
            let first = prev.is_none_or(|p| !p.1.cap.same_object(&c.cap));
            let range = if first {
                self.object(s, &c.cap, at)
            } else {
                None
            };
            self.above.push(Above {
                slot: s,
                s: c,
                range,
                gave: false,
            });
            prev = Some((s, c));
            next = c.next;
        }
        while self.above.len != 0 {
            self.pop(self.reached);
        }
    }

    /// Takes the last ancestor off: its run ends at place `at`.
    fn pop(&mut self, at: u32) {
        self.above.len -= 1;
        let top = &self.above.v[self.above.len];
        if let Some(r) = top.range {
            self.ranges.v[r].run_end = at;
        }
    }

    /// The object whose first capability is `c`, in slot `s`: its range,
    /// its kind's list, and its slots. Returns its range's index if it is
    /// untyped memory.
    fn object(&mut self, s: SlotRef, c: &Cap, at: u32) -> Option<usize> {
        let untyped = matches!(c, Cap::Untyped { .. });
        let range = c.object().map(|(base, size)| {
            self.ranges.push(Range {
                base,
                end: base + size,
                untyped,
                slot: s,
                at,
                run_end: 0,
            })
        });
        let slots = match *c {
            Cap::CNode { ptr, radix, .. } => {
                self.add(
                    SlotArray {
                        base: ptr,
                        count: 1 << radix,
                    },
                    Home::CNode,
                );
                None
            }
            Cap::AddressSpace { base, .. } => Some((ZombieKind::AddressSpace, base)),
            Cap::Thread { ptr, .. } => Some((ZombieKind::Thread, ptr)),
            Cap::WaitSet { ptr, bits, .. } => Some((ZombieKind::WaitSet { bits }, ptr)),
            Cap::MemoryObject { ptr, .. } | Cap::Pager { ptr, .. } => {
                Some((ZombieKind::MemoryObject, ptr))
            }
            Cap::Job { ptr, .. } | Cap::JobMemory { ptr } => Some((ZombieKind::Job, ptr)),
            Cap::IrqHandler { ptr } => Some((ZombieKind::IrqHandler, ptr)),
            Cap::Device { ptr, bits } => Some((ZombieKind::Device { bits }, ptr)),
            Cap::Endpoint { ptr, .. } => Some((ZombieKind::Endpoint, ptr)),
            Cap::Eventcount { ptr, .. } => Some((ZombieKind::Eventcount, ptr)),
            Cap::Reply { ptr, .. } => {
                self.replies.push(d::Reply(ptr));
                None
            }
            Cap::SchedContext { ptr, .. } => {
                self.contexts.push(d::Sc(ptr));
                None
            }
            Cap::Zombie { kind, ptr, n } => {
                zombie(s, kind, ptr, n);
                Some((kind, ptr))
            }
            _ => None,
        };
        if let Some((kind, ptr)) = slots {
            self.with_slots(s, kind, ptr);
        }
        range.filter(|_| untyped)
    }

    fn add(&mut self, a: SlotArray, home: Home) {
        self.slots.push(Slots {
            base: a.base,
            count: a.count,
            home,
        });
    }

    /// An object that may be a zombie's: its list, its slots, and the slots
    /// of the records it owns. `s` holds its first capability.
    fn with_slots(&mut self, s: SlotRef, kind: ZombieKind, ptr: u64) {
        let home = match kind {
            ZombieKind::CNode { .. } => Home::CNode,
            ZombieKind::AddressSpace => {
                self.spaces.push(ptr);
                let mut m = kvm::space::first(&Vm, ptr);
                while let Some(r) = m {
                    self.add(
                        SlotArray {
                            base: r.0,
                            count: 1,
                        },
                        Home::Mapping,
                    );
                    m = kvm::space::next(&Vm, r);
                }
                Home::Space
            }
            ZombieKind::Thread => {
                self.threads.push(d::Tcb(ptr));
                anchored(s, "thread", ptr, mdb::anchor(&DirectSlots, ptr));
                Home::Thread
            }
            ZombieKind::WaitSet { bits } => {
                self.sets.push(Ws(crate::ipc::object::ws_name(ptr, bits)));
                Home::WaitSet
            }
            ZombieKind::MemoryObject => {
                self.objects.push(Obj(ptr));
                Home::Memory
            }
            ZombieKind::Job => {
                let j = kjob::Job(ptr);
                self.jobs.push(j);
                anchored(s, "job", ptr, mdb::job_anchor(&DirectSlots, ptr));
                let w = Which::Pieces(j);
                let mut n = kjob::tree::first(&KJobs, j, w);
                while n != kjob::NIL {
                    if !kjob::piece::is_inline(j, n) {
                        self.add(SlotArray { base: n, count: 1 }, Home::Piece);
                    }
                    n = kjob::tree::next(&KJobs, w, n);
                }
                Home::Job
            }
            ZombieKind::IrqHandler => Home::Handler,
            ZombieKind::Device { .. } => {
                self.devices.push(Dev(ptr));
                Home::Device
            }
            ZombieKind::Endpoint => {
                self.endpoints.push(Ep(ptr));
                return;
            }
            ZombieKind::Eventcount => {
                self.eventcounts.push(Ec(ptr));
                return;
            }
        };
        if let Some(a) = SlotArray::of(kind, ptr) {
            self.add(a, home);
        }
    }

    /// Objects don't overlap, and each lies in the run of the tightest
    /// untyped piece around it (module docs, `overlap`).
    fn ranges(&mut self) {
        self.above.len = 0;
        let all = self.ranges.all_mut();
        all.sort_unstable_by_key(|r| (r.base, Reverse(r.end), !r.untyped, r.at));
        // The untyped pieces around the range at hand, the tightest last.
        // Pieces halve at least, so at most one per size, less a page's.
        let mut around = [0usize; 64];
        let mut n = 0;
        let mut object: Option<Range> = None;
        for (i, r) in all.iter().enumerate() {
            while n != 0 && all[around[n - 1]].end <= r.base {
                n -= 1;
            }
            if let Some(o) = object.filter(|o| r.base < o.end) {
                broken(
                    "overlap",
                    format_args!(
                        "the object of slot {:#x} at {:#x} is inside that of slot {:#x} at {:#x}",
                        r.slot.0, r.base, o.slot.0, o.base
                    ),
                );
            }
            if n != 0 {
                let u = &all[around[n - 1]];
                if r.end > u.end || r.at <= u.at || r.at >= u.run_end {
                    broken(
                        "overlap",
                        format_args!(
                            "the object of slot {:#x} at {:#x} lies in the untyped memory of slot \
                             {:#x} at {:#x}, and not in its run",
                            r.slot.0, r.base, u.slot.0, u.base
                        ),
                    );
                }
            }
            if r.untyped {
                around[n] = i;
                n += 1;
            } else {
                object = Some(*r);
            }
        }
    }

    /// The scheduler's records (module docs).
    fn sched(&mut self) {
        checked(
            "donation",
            format_args!("the reply objects' chains"),
            d::check(
                &mut KStore,
                self.threads.all(),
                self.replies.all(),
                self.contexts.all(),
            ),
        );
        for &c in self.contexts.all() {
            let c = Sc(c.0);
            if c.is_configured() && !c.refills(|r| r.check()) {
                broken("refills", format_args!("context {:#x}", c.0));
            }
        }
        // What each core's structures hold, by its count.
        let (mut queued, mut waiting, mut releasing) = (0i64, 0i64, 0i64);
        let (threads, contexts) = (self.threads.len, self.contexts.len);
        let mut running = [0u64; MAX_CORES];
        let this = percore::index();
        for (i, at) in running.iter_mut().enumerate() {
            if !percore::is_ready(i) {
                continue;
            }
            let c = percore::core(i);
            let fail = |what: &str, n: u64| -> ! {
                broken("scheduler", format_args!("core {i}: {what}: {n:#x}"))
            };
            *at = c.current;
            // This core's own call may have just destroyed or stopped its
            // thread, which leaves the core at the exit.
            if c.current != 0 && i != this {
                let s = Tcb(c.current).state();
                if s.flags & (flag::DEAD | flag::QUEUED) != 0 || s.sc == 0 {
                    fail("its thread is dead, queued or without a context", c.current);
                }
                if Sc(s.sc).header().core as usize != i {
                    fail("it runs a thread on another core's context", c.current);
                }
            }
            let queue = c.runq.check(&run::Threads, threads, |p, t| {
                let s = Tcb(t).state();
                if s.flags & (flag::QUEUED | flag::DEAD) != flag::QUEUED
                    || s.priority != p
                    || s.core as usize != i
                {
                    fail("a queued thread says otherwise", t);
                }
            });
            let n = checked("scheduler", format_args!("core {i}'s run queue"), queue);
            queued += n as i64;
            let tree = ksched::tree::check(&run::Deadlines, c.deadline_root, threads);
            let n = checked("scheduler", format_args!("core {i}'s deadline tree"), tree);
            waiting += n as i64;
            let mut n = ksched::tree::first(&run::Deadlines, c.deadline_root);
            while n != ksched::NIL {
                let s = Tcb(n).state();
                if s.flags & flag::DEADLINE == 0 || s.core as usize != i || s.wait == 0 {
                    fail("a thread in its deadline tree says otherwise", n);
                }
                n = ksched::tree::next(&run::Deadlines, n);
            }
            let tree = ksched::tree::check(&run::Releases, c.release_root, contexts);
            let n = checked("scheduler", format_args!("core {i}'s release tree"), tree);
            releasing += n as i64;
            let mut n = ksched::tree::first(&run::Releases, c.release_root);
            while n != ksched::NIL {
                let h = Sc(n).header();
                if h.flags & sc_flag::RELEASE == 0 || h.core as usize != i {
                    fail("a context in its release tree says otherwise", n);
                }
                n = ksched::tree::next(&run::Releases, n);
            }
            if c.stats.idle_with_work != 0 {
                fail("it idled with work left, times", c.stats.idle_with_work);
            }
            if c.stats.batch_max > u64::from(ksched::BATCH_UNITS) {
                fail("a batch past its bound, of units", c.stats.batch_max);
            }
        }
        for &t in self.threads.all() {
            let t = Tcb(t.0);
            let s = t.state();
            let on = running.contains(&t.0);
            queued -= i64::from(s.flags & flag::QUEUED != 0);
            waiting -= i64::from(s.flags & flag::DEADLINE != 0);
            let forgotten = run::eligible(t)
                && !on
                && s.flags & flag::QUEUED == 0
                && Sc(s.sc).header().flags & sc_flag::RELEASE == 0;
            if forgotten {
                broken(
                    "scheduler",
                    format_args!("thread {:#x} may run, and no core knows it", t.0),
                );
            }
        }
        for &c in self.contexts.all() {
            releasing -= i64::from(Sc(c.0).header().flags & sc_flag::RELEASE != 0);
        }
        if (queued, waiting, releasing) != (0, 0, 0) {
            broken(
                "scheduler",
                format_args!(
                    "the queues and trees hold {queued} threads, {waiting} deadlines and \
                     {releasing} contexts more than say so"
                ),
            );
        }
    }

    fn ipc(&mut self) {
        let t = self.threads.all();
        checked(
            "endpoints",
            format_args!("their queues and threads"),
            kipc::endpoint::check(&mut KStore, self.endpoints.all(), t),
        );
        checked(
            "eventcounts",
            format_args!("their waiters and wait sets"),
            kipc::eventcount::check(&mut KStore, self.eventcounts.all(), self.sets.all(), t),
        );
    }

    /// The devices and their streams, and the pins of the objects they
    /// reach.
    fn devices(&self, full: bool) {
        let mut live = 0;
        for &d in self.devices.all() {
            let what = format_args!("{:#x}", d.0);
            checked("devices", what, kvm::check::device(&Vm, d));
            checked("devices", what, crate::smmu::device::check_stream(d));
            live += usize::from(
                kvm::dma::header(&Vm, d).is_some_and(|h| h.stream.is_some() && !h.stopped),
            );
        }
        if full {
            let streams = crate::smmu::device::live_streams();
            if streams != live {
                broken(
                    "devices",
                    format_args!("{live} translated devices run, and {streams} streams translate"),
                );
            }
        }
        for &o in self.objects.all() {
            let Some(r) = kvm::object::read(&Vm, o) else {
                continue;
            };
            let dma: u64 = self
                .devices
                .all()
                .iter()
                .map(|&d| kvm::dma::pins_on(&Vm, d, o))
                .sum();
            if r.pinned != r.buffers.count + dma {
                broken(
                    "pins",
                    format_args!(
                        "{:#x} has {} pins, with {} IPC buffers and {dma} pages devices reach",
                        o.0, r.pinned, r.buffers.count
                    ),
                );
            }
        }
    }

    /// The memory objects, the address spaces, and the frames they hold.
    fn memory(&mut self, full: bool) {
        for &a in self.spaces.all() {
            checked("spaces", format_args!("{a:#x}"), kvm::check::space(&Vm, a));
        }
        for &o in self.objects.all() {
            let r = kvm::check::object(&Vm, o);
            checked("memory objects", format_args!("{:#x}", o.0), r);
        }
        checked(
            "shares",
            format_args!("the clones' share records"),
            kvm::check::shares(&Vm, self.objects.all(), &mut self.shares),
        );
        checked(
            "word waits",
            format_args!("the buckets"),
            kvm::check::words(&Vm),
        );
        for &o in self.objects.all() {
            let Some(r) = kvm::object::read(&Vm, o) else {
                continue;
            };
            let mut from = 0;
            while let Some((page, e)) =
                kvm::index::next(&Vm, &r.index, from, kvm::MAX_PAGES, u32::MAX).found
            {
                if let Entry::Resident { frame, .. } = e {
                    self.frames.push(frame);
                }
                from = page + 1;
            }
        }
        for &(rec, n) in &self.shares {
            if n != 0 {
                self.frames.push(kvm::share::read(&Vm, Share(rec)).frame);
            }
        }
        if full {
            let root = kjob::Job(crate::vm::pool::root_job().0);
            let given = kjob::store::given(&KJobs, root);
            let r = kjob::store::walk_with(&KJobs, root, given, |pa| {
                self.frames.push(pa);
            });
            checked("frames", format_args!("the store's list"), r);
        }
        // The store's later slot pages lie in its pieces too, and are no
        // one's frames (C19a).
        let pages = &mut self.frames;
        kjob::store::for_each_slot_page(
            &KJobs,
            kjob::Job(crate::vm::pool::root_job().0),
            |page, first, _| {
                if first != 0 {
                    pages.push(page);
                }
            },
        );
        let frames = self.frames.all_mut();
        frames.sort_unstable();
        for w in frames.windows(2) {
            if w[0] == w[1] {
                broken("frames", format_args!("{:#x} is held twice", w[0]));
            }
        }
        // The store's pieces are the roots of their own lists, so they
        // don't overlap; the frames must all lie in them.
        let mut held = 0;
        crate::vm::pool::for_each_piece(|c| {
            if let Some((base, size)) = c.object() {
                held += frames.partition_point(|&f| f < base + size)
                    - frames.partition_point(|&f| f < base);
            }
        });
        if held != frames.len() || frames.iter().any(|f| !f.is_multiple_of(PAGE_SIZE)) {
            broken(
                "frames",
                format_args!("{} of {} lie in the store", held, frames.len()),
            );
        }
    }

    fn jobs(&mut self) {
        let root = kjob::Job(crate::vm::pool::root_job().0);
        // Ended jobs hold nothing, and the root job is counted apart.
        let all = self.jobs.all_mut();
        let mut n = 0;
        for i in 0..all.len() {
            let j = all[i];
            if j != root && kjob::object::is_live(&KJobs, j) {
                all[n] = j;
                n += 1;
            }
        }
        checked(
            "jobs",
            format_args!("their accounts"),
            kjob::check::counts(&mut KJobs, root, &all[..n]),
        );
    }
}

/// Checks the capability `c`, in slot `s`, against its nearest ancestor.
fn related(top: &mut Above, s: SlotRef, c: &Slot) {
    let (above, cap) = (&top.s.cap, &c.cap);
    let at = |check: &str, what: &str| -> ! {
        broken(
            check,
            format_args!(
                "slot {:#x}, {cap:x?}, below slot {:#x}, {above:x?}: {what}",
                s.0, top.slot.0
            ),
        )
    };
    if let (Cap::Endpoint { badge: a, .. }, Cap::Endpoint { badge: b, .. })
    | (Cap::LogRing { badge: a, .. }, Cap::LogRing { badge: b, .. }) = (above, cap)
        && above.same_object(cap)
        && *a != 0
        && a != b
    {
        at("badge", "its badge isn't its parent's");
    }
    // The ancestors were chosen by the barrier, so it is out of the way.
    if !mdb::derives_from(
        &top.s,
        &Slot {
            barrier: None,
            ..*c
        },
    ) {
        at("derivation", "they aren't related");
    }
    if above.same_object(cap) && !cap.rights().is_subset(above.rights()) {
        at("rights", "it has a right its parent lacks");
    }
    let Cap::Untyped {
        base,
        bits,
        watermark,
        piece,
        ..
    } = *above
    else {
        return;
    };
    if top.gave {
        at(
            "piece",
            "the memory is a job's piece, and has another child",
        );
    }
    if cap.is_object_piece() && piece.is_none() && cap.object() == above.object() {
        if watermark != 1 << bits || c.prev != Some(top.slot) {
            at(
                "piece",
                "the giver isn't full, or the piece isn't its first child",
            );
        }
        top.gave = true;
    }
    if let Some((b, size)) = cap.object()
        && b + size > base + watermark
    {
        at("derivation", "its object is above the watermark");
    }
}

/// Checks a zombie's slots from its count on: the deletion has emptied
/// them. Its own slot may be one of them.
fn zombie(s: SlotRef, kind: ZombieKind, ptr: u64, n: u64) {
    let bad = match SlotArray::of(kind, ptr) {
        Some(a) => (n..a.count)
            .map(|i| a.slot(i))
            .find(|&x| x != s && DirectSlots.read_word(x.0) != 0),
        None => (n > 1).then_some(s),
    };
    if let Some(x) = bad {
        broken(
            "zombie",
            format_args!(
                "slot {:#x}'s, {kind:?} at {ptr:#x} with {n} left, has slot {:#x} full",
                s.0, x.0
            ),
        );
    }
}

/// Checks that the object's anchor names `s`, its first capability.
fn anchored(s: SlotRef, what: &str, ptr: u64, anchor: Option<SlotRef>) {
    if anchor != Some(s) {
        broken(
            "anchor",
            format_args!(
                "{what} {ptr:#x}'s is {:x?}, and its first capability is in {:#x}",
                anchor.map(|a| a.0),
                s.0
            ),
        );
    }
}

/// The ITS's shared tables' slots in the interrupt table's header, one a
/// role.
const ITS_TABLES: u64 = 3;

/// Checks that a copy the kernel keeps lies where its role's does, in slot
/// `k` of the array `a`.
fn home(a: &Slots, k: u64, s: SlotRef, c: &Cap) {
    let ok = match c.binding() {
        _ if matches!(c, Cap::ItsTable { .. }) => a.home == Home::Its,
        // An SMMU table lies in its own slot of the originals page (C20a).
        _ if matches!(c, Cap::SmmuTable { .. }) => {
            a.home == Home::Kernel && crate::smmu::is_table_slot(s, c)
        }
        Some(Binding::Dma) => a.home == Home::Device && k != 0,
        Some(Binding::WaitSetEntry) => a.home == Home::WaitSet && k != 0,
        Some(Binding::Mapping) => a.home == Home::Mapping,
        Some(Binding::PagerEndpoint) => a.home == Home::Memory && k == 1,
        Some(Binding::ReadThrough) => {
            a.home == Home::Memory && k == 1 && c.rights() == Rights::READ
        }
        Some(Binding::MemoryEndpoint) => a.home == Home::Job && k == 1,
        Some(role) => a.home == Home::Thread && k == role.thread_slot(),
        None if c.piece_role().is_some() => {
            a.home == Home::Piece || (a.home == Home::Job && k >= JOB_PIECE_SLOT)
        }
        // Any other capability lies in a CNode, in the kernel's own slots,
        // in a thread's slots for its spaces, or is a zombie on its way
        // out, which may be parked anywhere.
        None => {
            c.is_zombie()
                || matches!(a.home, Home::CNode | Home::Kernel)
                || (a.home == Home::Thread && (k == 1 || k == 2))
                || (a.home == Home::Handler && k == 1)
        }
    };
    if !ok {
        broken(
            "binding",
            format_args!("slot {:#x}, {k} of {:?}, holds {c:x?}", s.0, a.home),
        );
    }
}
