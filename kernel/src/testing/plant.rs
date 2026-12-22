// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The kernel-call fuzzer's planted bugs, for its self-test (C71;
//! docs/design/call-language.md, "The kernel-call fuzzer"; `cargo xtask
//! fuzz kernel self-test`).
//!
//! `test.fuzz-plant=<name>` on a fuzz-mode kernel's command line arms one
//! of them ([`arm`]). Each plays a kernel bug of a kind the fuzzer's oracle
//! must catch, and the self-test checks that the fuzzer finds it, by the
//! right finding, and that the program it found fails again and shrinks.
//!
//! | Plant | The bug | What must catch it |
//! |---|---|---|
//! | `status` | `wait_set/remove` of an empty entry returns "at limit", which it doesn't declare | The declared-status check |
//! | `rights-mask` | `cnode/mint` ignores the rights mask | The postcondition of a copy |
//! | `rights-grow` | `cnode/copy` takes from the source the rights it gives the copy, so the copy has rights its parent lacks | The audit's `rights` |
//! | `link` | `cnode/copy` leaves the copy with no back link | The audit's `links` |
//! | `charge` | `memory/decommit` that gave a resident page back leaves a page charged to the root job | The leak check |
//! | `wake` | `eventcount/advance` with a victim that waits for good ([`waits_for_good`]) raises the count and wakes no one | The audit's `eventcounts`, a lost wakeup |
//! | `overflow` | `memory/map` adds the fetch timeout to the count unchecked, even the `u64::MAX` that means the default | The overflow check |
//! | `deadline` | `eventcount/wait` drops its deadline when the target is more than one away | The supervisor: a call stuck past its deadline |
//! | `hang` | `cnode/delete` of any slot spins with the kernel lock held | The host: no heartbeat, a core's program counter in [`spin`] |
//!
//! **Where they sit.** No plant is in the code it plays a bug of: each
//! sits at one of the test build's two hooks around a call, [`before`] at
//! the `svc`, before the dispatch reads the registers, and [`after`] right
//! after the call, under the same hold of the kernel lock, before the
//! postconditions are checked (`super::post`). A plant changes the call's
//! registers on its way in, or writes the state its bug would leave on its
//! way out. So a production image holds no trace of them, and its code is
//! the same with or without this module: it is test-build code, and carries
//! the fuzz marker, which the production check looks for.
//!
//! **Each shows early, and shows again.** The self-test gives the fuzzer a
//! bounded time to find each bug, and replays the program it found. So a
//! plant's trigger is one that most seeds make in their first programs, and
//! that hangs on the program, not on a race between its threads: a copy of
//! a capability, say, and not a move of one that has a child by then.
//!
//! **Only an executor's calls** set one off ([`super::fuzz`]): the
//! supervisor's own calls, such as its teardown's revokes, never do.

use super::fuzz;
use crate::cap::DirectSlots;
use crate::ipc::{eventcount, store::entry_slot};
use crate::job::KJobs;
use crate::sched::donation::KStore;
use crate::sched::object::{Tcb, Wait, flag};
use crate::sched::percore::this_core;
use core::sync::atomic::{AtomicU8, AtomicU64, Ordering::Relaxed};
use kabi::call::{
    CNODE_COPY, CNODE_DELETE, CNODE_MINT, EVENTCOUNT_ADVANCE, EVENTCOUNT_WAIT, MEMORY_DECOMMIT,
    MEMORY_MAP, WAIT_SET_REMOVE,
};
use kcap::SlotRef;
use kcap::cap::Cap;
use kcap::rights::Rights;
use kcap::slot;
use kipc::Ec;
use kipc::msg::{Status, regs};
use kipc::store::{IpcStore, Owner};
use kirq::MAX_CORES;
use ksched::tree::{self, Links, TreeStore};

/// Marks a kernel with the planted bugs; CI checks that production images
/// never contain it (ADR 0036, rule 8).
#[used]
#[unsafe(link_section = ".aspis_test_marker")]
static PLANT_MARKER: [u8; 16] = *b"ASPIS-FUZZ-MODE!";

/// A planted bug (module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Plant {
    None,
    Status,
    RightsMask,
    RightsGrow,
    Link,
    Charge,
    Wake,
    Overflow,
    Deadline,
    Hang,
}

/// Every plant, by its name on the command line.
pub const ALL: [(&str, Plant); 9] = [
    ("status", Plant::Status),
    ("rights-mask", Plant::RightsMask),
    ("rights-grow", Plant::RightsGrow),
    ("link", Plant::Link),
    ("charge", Plant::Charge),
    ("wake", Plant::Wake),
    ("overflow", Plant::Overflow),
    ("deadline", Plant::Deadline),
    ("hang", Plant::Hang),
];

/// The plant armed.
static ARMED: AtomicU8 = AtomicU8::new(Plant::None as u8);
/// What [`before`] noted of this core's call for [`after`]; 0 for nothing.
static NOTED: [AtomicU64; MAX_CORES] = [const { AtomicU64::new(0) }; MAX_CORES];

/// Arms the plant named `name`, and returns its name; None for a name no
/// plant has.
pub fn arm(name: &str) -> Option<&'static str> {
    let (n, p) = ALL.iter().find(|(n, _)| *n == name)?;
    ARMED.store(*p as u8, Relaxed);
    Some(n)
}

/// Whether `p` is armed and `t` an executor of this program.
fn armed(p: Plant, t: Tcb) -> bool {
    ARMED.load(Relaxed) == p as u8 && fuzz::is_executor(t)
}

/// The capability at `address` in `t`'s space, or Null.
fn cap_at(t: Tcb, address: u64) -> Cap {
    crate::ipc::syscall::lookup(t, address).map_or(Cap::Null, |(_, c)| c)
}

/// An eventcount's waiters, in the order of their targets.
struct Waiters;

impl TreeStore for Waiters {
    type Key = (u64, u64);
    fn key(&self, n: u64) -> (u64, u64) {
        (KStore.node(n).target, n)
    }
    fn links(&self, n: u64) -> Links {
        KStore.node(n).links
    }
    fn set_links(&mut self, _: u64, _: Links) {}
}

/// Whether a thread waits on `e` that will still wait when the program runs
/// again, up to executor `t`'s advance: a wait with no deadline, by a thread
/// whose root CNode isn't the executors'. That is the first wait of a victim
/// that waits, which the supervisor lets begin before it starts the
/// executors. A waiter in the executors' space, one of them or a victim that
/// makes random calls, waits when the cores' race has it wait. A bug that
/// needed one would show, but its program would seldom show it again, and
/// the self-test checks that a program replays.
fn waits_for_good(t: Tcb, e: Ec) -> bool {
    let mut n = tree::first(&Waiters, KStore.ec(e).root);
    while n != kipc::NIL {
        if let Owner::Thread(w) = KStore.owner(n) {
            let w = Tcb(w.0);
            if w.wait() == Wait::Eventcount
                && !w.has(flag::DEADLINE)
                && w.slot_cap(1) != t.slot_cap(1)
            {
                return true;
            }
        }
        n = tree::next(&Waiters, n);
    }
    false
}

/// The slot `t`'s registers `x[i..i + 3]` name, as the CNode calls do.
fn slot_at(t: Tcb, x: &[u64; 8], i: usize) -> Option<SlotRef> {
    crate::syscall::cnode::slot(t, x[i], x[i + 1], x[i + 2]).ok()
}

/// The root job, as the job crate names it.
fn root_job() -> kjob::Job {
    kjob::Job(crate::vm::pool::root_job().0)
}

/// Spins for ever with the kernel lock held: [`Plant::Hang`]. Its own
/// function, so the host can tell a core that spins here by its program
/// counter.
#[inline(never)]
pub fn spin() -> ! {
    loop {
        core::hint::spin_loop();
    }
}

/// At the `svc` of call `number`, before the dispatch reads `t`'s
/// registers (module docs). Returns true when the plant made the call
/// itself, so the dispatch must not.
pub fn before(t: Tcb, number: u16) -> bool {
    if ARMED.load(Relaxed) == Plant::None as u8 {
        return false;
    }
    let note = &NOTED[this_core().index];
    note.store(0, Relaxed);
    let x: [u64; 8] = t.with(|b| core::array::from_fn(|i| b.ctx.x[i]));
    match number {
        WAIT_SET_REMOVE if armed(Plant::Status, t) => {
            if let Ok((w, _)) = crate::ipc::waitset::ws_cap(&cap_at(t, x[0])) {
                let empty = x[1] < crate::ipc::waitset::entries(w) as u64
                    && crate::cap::cap(entry_slot(w, x[1] as usize)).is_null();
                note.store(u64::from(empty), Relaxed);
            }
        }
        MEMORY_DECOMMIT if armed(Plant::Charge, t) => {
            // The store's pages before: a decommit of a resident page gives
            // one back.
            note.store(1 + kjob::store::size(&KJobs, root_job()), Relaxed);
        }
        EVENTCOUNT_ADVANCE if armed(Plant::Wake, t) => {
            if let Cap::Eventcount { ptr, rights, .. } = cap_at(t, x[0]) {
                let e = Ec(ptr);
                let count = eventcount::count(e);
                if waits_for_good(t, e) && rights.contains(Rights::WRITE) && count < u64::MAX {
                    // The count goes up, and no wake is set going.
                    eventcount::set_count(e, count + 1);
                    t.with(|b| {
                        b.ctx.x[0] = Status::Ok.word(false);
                        b.ctx.x[1] = count + 1;
                    });
                    return true;
                }
            }
        }
        MEMORY_MAP if armed(Plant::Overflow, t) => {
            let timeout = core::hint::black_box(x[6]);
            // When a fetch would time out, as a careless map would work it
            // out from a word that may say "the object's default".
            core::hint::black_box(crate::timer::now() + timeout);
        }
        EVENTCOUNT_WAIT if armed(Plant::Deadline, t) => {
            if let Cap::Eventcount { ptr, .. } = cap_at(t, x[0])
                && x[1] > eventcount::count(Ec(ptr)).saturating_add(1)
            {
                t.with(|b| b.ctx.x[regs::DEADLINE] = 0);
            }
        }
        CNODE_DELETE if armed(Plant::Hang, t) => {
            // A deletion whose loop never ends. Any slot the call names
            // will do. A delete, since most programs make one early, so a
            // slow runner finds it well inside its time: a revoke comes late
            // in a program, and in few programs.
            if slot_at(t, &x, 0).is_some() {
                spin();
            }
        }
        _ => {}
    }
    false
}

/// `c` with its rights set to `r`; unchanged for a kind with none.
fn with_rights(mut c: Cap, r: Rights) -> Cap {
    match &mut c {
        Cap::Frame { rights, .. }
        | Cap::AddressSpace { rights, .. }
        | Cap::Endpoint { rights, .. }
        | Cap::Thread { rights, .. }
        | Cap::Reply { rights, .. }
        | Cap::Eventcount { rights, .. }
        | Cap::WaitSet { rights, .. }
        | Cap::MemoryObject { rights, .. }
        | Cap::Pager { rights, .. }
        | Cap::DeviceMemory { rights, .. }
        | Cap::Job { rights, .. }
        | Cap::LogRing { rights, .. } => *rights = r,
        _ => {}
    }
    c
}

/// Changes the capability in `s` with `f`.
fn change(s: SlotRef, f: impl FnOnce(&mut slot::Slot)) {
    let mut now = slot::read(&DirectSlots, s);
    f(&mut now);
    slot::write(&mut DirectSlots, s, &now);
}

/// Right after call `number` of `t`, which returned ok if `ok`, with `copy`
/// the destination, source and source capability of a copy (module docs;
/// `super::post`).
pub fn after(t: Tcb, number: u16, ok: bool, copy: Option<(SlotRef, SlotRef, Cap)>) {
    if ARMED.load(Relaxed) == Plant::None as u8 {
        return;
    }
    let noted = NOTED[this_core().index].swap(0, Relaxed);
    if !ok {
        return;
    }
    match number {
        WAIT_SET_REMOVE if noted == 1 && armed(Plant::Status, t) => {
            crate::ipc::endpoint::set_status(t, Status::AtLimit);
        }
        CNODE_MINT if armed(Plant::RightsMask, t) => {
            if let Some((dst, _, from)) = copy {
                change(dst, |s| s.cap = with_rights(s.cap, from.rights()));
            }
        }
        CNODE_COPY if armed(Plant::RightsGrow, t) => {
            if let Some((dst, src, _)) = copy {
                let held = slot::read(&DirectSlots, dst).cap.rights().bits();
                change(src, |s| {
                    s.cap = with_rights(s.cap, Rights::from_bits(s.cap.rights().bits() & !held));
                });
            }
        }
        CNODE_COPY if armed(Plant::Link, t) => {
            if let Some((dst, _, _)) = copy {
                change(dst, |s| s.prev = None);
            }
        }
        MEMORY_DECOMMIT if noted != 0 && armed(Plant::Charge, t) => {
            let root = root_job();
            if kjob::store::size(&KJobs, root) > noted - 1 {
                // A page the decommit should have left free, charged to
                // the root job and held by nothing.
                let _ = kjob::accounts::take_page(&mut KJobs, root, root, kjob::Use::Frame);
            }
        }
        _ => {}
    }
}
