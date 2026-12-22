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
//! | `status` | `wait_set/remove` that did its work returns "at limit", which it doesn't declare | The declared-status check |
//! | `rights-mask` | `cnode/mint` ignores the rights mask | The postcondition of a copy |
//! | `rights-grow` | `cnode/copy` takes from the source the rights it gives the copy, so the copy has rights its parent lacks | The audit's `rights` |
//! | `link` | `cnode/copy` leaves the copy with no back link | The audit's `links` |
//! | `charge` | `memory/decommit` leaves a page charged to the root job | The leak check |
//! | `wake` | `eventcount/advance` with a victim that waits for good ([`waits_for_good`]) raises the count and wakes no one | The audit's `eventcounts`, a lost wakeup |
//! | `overflow` | `memory/map` adds the fetch timeout to the count unchecked, even the `u64::MAX` that means the default | The overflow check |
//! | `deadline` | `eventcount/wait` drops its deadline when the target is [`FAR`] away | The supervisor: a call stuck past its deadline |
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
//! that hangs on the program, not on a race between its threads:
//!
//! - It asks for no capability that the program made ([`seeded`]). A
//!   program's executors run at once, so one may name a slot that another
//!   fills, before or after it is full: a copy from there is made in one run
//!   and refused in the next. Each record puts what it makes in slots of its
//!   own, so the pool's first slots hold what they held at the start, unless
//!   a record deleted or moved it.
//! - It asks for no state that another executor's calls change: whether a
//!   wait set's entry is empty, say, whether a page is resident, or a count
//!   that is one or two from its target. The kernel mustn't ask for such
//!   state either, to make the call: it copies untyped memory only while
//!   that has no child, and another executor's retype gives it one. So a
//!   copy of untyped memory sets nothing off ([`copies_in_any_order`]).
//!
//! What is left is a program in which another executor deletes or moves the
//! very capability that the call names, ends the job its object belongs to,
//! or fills the slot a copy goes to, which few programs' records share.
//! `wake` alone needs more, a thread that waits ([`waits_for_good`]).
//!
//! **Only an executor's calls** set one off ([`super::fuzz`]): the
//! supervisor's own calls, such as its teardown's revokes, never do.

use super::fuzz;
use crate::cap::DirectSlots;
use crate::ipc::eventcount;
use crate::job::KJobs;
use crate::sched::donation::KStore;
use crate::sched::object::{Tcb, Wait, flag};
use core::sync::atomic::{AtomicU8, Ordering::Relaxed};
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
use ksched::tree::{self, Links, TreeStore};
use layout::{FIRST_MADE, POOL_CNODE};

/// Where a program's capabilities are. The fuzzer's crate has these numbers
/// too, so the two can't differ, and the kernel needn't depend on it.
#[path = "../../../crates/kfuzz/src/layout.rs"]
#[allow(dead_code)]
mod layout;

/// How far a wait's target is from the count for [`Plant::Deadline`]: more
/// than any program's advances add up to.
const FAR: u64 = 1 << 32;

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

/// Whether what is at `address` was there when the program started: a slot
/// the supervisor fills, or the pool's own capability, and no slot of a
/// record's or of a run (module docs).
fn seeded(address: u64) -> bool {
    address < FIRST_MADE || address == POOL_CNODE
}

/// Whether a copy made with `x`, whose source held `from`, is made whatever
/// the program's other executors have done by then, short of what the
/// module docs leave: the source is a pool slot that was full at the start,
/// by its index in the pool CNode, and no untyped memory, which can't be
/// copied once it has a child (`kcap::derive`). No other kind the pool
/// starts with has such a state.
fn copies_in_any_order(x: &[u64; 8], from: &Cap) -> bool {
    x[3] == POOL_CNODE && x[4] < FIRST_MADE && !matches!(from, Cap::Untyped { .. })
}

/// Whether the delete made with `x` never ends, for [`Plant::Hang`]. Any
/// slot the call names will do. A delete, since most programs make one
/// early, so a slow runner finds it well inside its time: a revoke comes
/// late in a program, and in few programs.
fn hangs(t: Tcb, x: &[u64; 8]) -> bool {
    seeded(x[0]) && slot_at(t, x, 0).is_some()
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
    let x: [u64; 8] = t.with(|b| core::array::from_fn(|i| b.ctx.x[i]));
    match number {
        EVENTCOUNT_ADVANCE if armed(Plant::Wake, t) && seeded(x[0]) => {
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
        EVENTCOUNT_WAIT if armed(Plant::Deadline, t) && seeded(x[0]) => {
            if let Cap::Eventcount { ptr, .. } = cap_at(t, x[0])
                && x[1] > eventcount::count(Ec(ptr)).saturating_add(FAR)
            {
                t.with(|b| b.ctx.x[regs::DEADLINE] = 0);
            }
        }
        CNODE_DELETE if armed(Plant::Hang, t) && hangs(t, &x) => {
            // A deletion whose loop never ends.
            spin();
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
        | Cap::LogRing { rights, .. }
        | Cap::BootFramebuffer { rights } => *rights = r,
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

/// Right after call `number` of `t`, made with `x` in its registers, which
/// returned ok if `ok`, with `copy` the destination, source and source
/// capability of a copy (module docs; `super::post`). Returns the page that
/// [`Plant::Charge`] left charged, if it did, for a test to give back.
pub fn after(
    t: Tcb,
    number: u16,
    ok: bool,
    x: &[u64; 8],
    copy: Option<(SlotRef, SlotRef, Cap)>,
) -> Option<u64> {
    if ARMED.load(Relaxed) == Plant::None as u8 || !ok || !seeded(x[0]) {
        return None;
    }
    let copy = copy.filter(|(_, _, from)| copies_in_any_order(x, from));
    match number {
        WAIT_SET_REMOVE if armed(Plant::Status, t) => {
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
        MEMORY_DECOMMIT if armed(Plant::Charge, t) => {
            // A page charged to the root job and held by nothing.
            let root = root_job();
            return kjob::accounts::take_page(&mut KJobs, root, root, kjob::Use::Frame);
        }
        _ => {}
    }
    None
}

mod tests {
    use super::*;
    use crate::cap;
    use crate::cap::testkit::Scratch;
    use crate::ipc::testkit::{
        ec_obj, endpoint_obj, idle_thread, on_this_core, scratch, status, tcb, ws_obj,
    };
    use crate::ipc::{syscall as ipc, waitset};
    use crate::syscall::{budget, cnode};
    use crate::vm::testkit::{anonymous, charges};
    use kcap::ops::{Guard, MintData};
    use kmem::untyped::ObjectType;
    use layout::*;

    /// A pool slot that was full when the program started, and one that a
    /// record of the program filled.
    const SEEDED: u64 = 1;
    const MADE: u64 = FIRST_MADE;

    /// An executor, whose capability space is laid out as the fuzzer lays
    /// out one, and its pool's first slot.
    struct Executor {
        t: Tcb,
        pool: SlotRef,
    }

    impl Executor {
        fn new(sc: &mut Scratch) -> Executor {
            let first = |s| match cap::cap(s) {
                Cap::CNode { ptr, .. } => SlotRef(ptr),
                c => panic!("{c:x?} is no CNode"),
            };
            let put = |from, to, size| {
                let guard = Guard {
                    size: size as u8,
                    value: 0,
                };
                cap::mint(from, to, Rights::ALL, MintData::Guard(guard)).unwrap();
            };
            let root = sc.make(ObjectType::CNode(ROOT_RADIX as u8));
            let handles = sc.make(ObjectType::CNode(HANDLES_RADIX as u8));
            let pool = sc.make(ObjectType::CNode(RADIX as u8));
            put(pool, first(root).offset(ROOT_POOL), 0);
            put(
                handles,
                first(root).offset(ROOT_HANDLES),
                HANDLES_GUARD_SIZE,
            );
            put(pool, first(handles).offset(HANDLE_POOL), 0);
            let t = tcb(sc.make(ObjectType::Thread));
            on_this_core(t);
            put(root, t.slot(1), ROOT_GUARD_SIZE);
            Executor {
                t,
                pool: first(pool),
            }
        }

        /// Pool slot `i`.
        fn slot(&self, i: u64) -> SlotRef {
            self.pool.offset(i)
        }

        /// Puts a copy of what `s` holds where the program started with it,
        /// and where a record made it.
        fn give(&self, s: SlotRef) {
            for i in [SEEDED, MADE] {
                cap::delete(self.slot(i));
                cap::copy(s, self.slot(i)).unwrap();
            }
        }

        /// Runs `f` with plant `name` armed, and this thread the program's
        /// one executor.
        fn with(&self, name: &str, f: impl FnOnce()) {
            fuzz::with_executor(self.t, || {
                arm(name).unwrap();
                f();
                ARMED.store(Plant::None as u8, Relaxed);
            });
        }

        /// [`before`]'s part of call `number`, made with `x`.
        fn enters(&self, number: u16, x: [u64; 8]) -> bool {
            self.t.with(|b| b.ctx.x[..8].copy_from_slice(&x));
            before(self.t, number)
        }

        /// [`after`]'s part of the same call, once the kernel made it,
        /// which must have gone well.
        fn ends(
            &self,
            number: u16,
            x: [u64; 8],
            copy: Option<(SlotRef, SlotRef, Cap)>,
        ) -> Option<u64> {
            assert_eq!(status(self.t).0, Status::Ok, "call {number:#x} of {x:x?}");
            after(self.t, number, true, &x, copy)
        }

        /// A copy or a mint, with the read right alone, of pool slot `from`
        /// to an empty one.
        fn copies(&self, number: u16, from: u64) -> (SlotRef, SlotRef) {
            const TO: u64 = MADE + PER_RECORD;
            let depth = u64::from(RADIX);
            let read = u64::from(Rights::READ.bits());
            let x = [POOL_CNODE, TO, depth, POOL_CNODE, from, depth, read, 0];
            let (dst, src) = (self.slot(TO), self.slot(from));
            let held = cap::cap(src);
            assert!(!self.enters(number, x));
            cnode::copy(self.t, &x, number == CNODE_MINT);
            self.ends(number, x, Some((dst, src, held)));
            (dst, src)
        }
    }

    // A program's executors run at once, so a call that names what another
    // executor's record makes is made in one run and refused in the next,
    // and the self-test's replay of what a plant did to it finds nothing
    // (`rights-mask`, nightly of 2026-12-23). So each plant that looks at a
    // capability fires on the one the program started with, and never on
    // the same one in a record's slot.
    crate::kernel_test!(a_plant_fires_on_what_a_program_starts_with, {
        let mut sc = scratch(18);
        let ex = Executor::new(&mut sc);
        let t = ex.t;
        let both = [(SEEDED, true), (MADE, false)];

        let (e, _) = endpoint_obj(&mut sc);
        ex.give(e);
        ex.with("rights-mask", || {
            for (from, fires) in both {
                let (dst, _) = ex.copies(CNODE_MINT, from);
                let kept = cap::cap(dst).rights() == Rights::ALL;
                assert_eq!(kept, fires, "rights-mask, from pool slot {from}");
                cap::delete(dst);
            }
        });
        ex.with("rights-grow", || {
            for (from, fires) in both {
                let (dst, src) = ex.copies(CNODE_COPY, from);
                let lost = !cap::cap(src).rights().contains(Rights::READ);
                assert_eq!(lost, fires, "rights-grow, from pool slot {from}");
                change(src, |s| s.cap = with_rights(s.cap, Rights::ALL));
                cap::delete(dst);
            }
        });
        ex.with("link", || {
            for (from, fires) in both {
                let (dst, src) = ex.copies(CNODE_COPY, from);
                let cut = slot::read(&DirectSlots, dst).prev.is_none();
                assert_eq!(cut, fires, "link, from pool slot {from}");
                change(dst, |s| s.prev = Some(src));
                cap::delete(dst);
            }
        });

        let (w, _) = ws_obj(&mut sc, 9);
        ex.give(w);
        ex.with("status", || {
            for (at, fires) in both {
                let x = [at, 0, 0, 0, 0, 0, 0, 0];
                assert!(!ex.enters(WAIT_SET_REMOVE, x));
                ipc::ws_remove(t, x[0], x[1], &mut budget()).unwrap();
                ex.ends(WAIT_SET_REMOVE, x, None);
                let wrong = status(t).0 == Status::AtLimit;
                assert_eq!(wrong, fires, "status, of the wait set at {at}");
            }
        });

        let m = anonymous(&mut sc, 1);
        ex.give(m);
        ex.with("charge", || {
            for (at, fires) in both {
                let x = [at, 0, 1, 0, 0, 0, 0, 0];
                let had = charges();
                assert!(!ex.enters(MEMORY_DECOMMIT, x));
                crate::vm::syscall::decommit(t, x[0], x[1], x[2], &mut budget()).unwrap();
                let page = ex.ends(MEMORY_DECOMMIT, x, None);
                assert_eq!(charges() != had, fires, "charge, of the memory at {at}");
                if let Some(pa) = page {
                    let root = root_job();
                    kjob::accounts::give_page(&mut KJobs, root, root, kjob::Use::Frame, pa);
                }
                assert_eq!(charges(), had);
            }
        });

        let (es, ec) = ec_obj(&mut sc);
        ex.give(es);
        ex.with("deadline", || {
            for (at, fires) in both {
                let mut x = [at, FAR + 1, 0, 0, 0, 0, 0, 0];
                x[regs::DEADLINE] = 0xdead;
                assert!(!ex.enters(EVENTCOUNT_WAIT, x));
                let dropped = t.with(|b| b.ctx.x[regs::DEADLINE]) == 0;
                assert_eq!(dropped, fires, "deadline, of the eventcount at {at}");
            }
        });

        // A victim's wait with no deadline, in a space of its own.
        let (_, victim) = idle_thread(&mut sc, 10);
        assert_eq!(
            eventcount::wait(victim, ec, Rights::ALL, 1, 0),
            Ok(kipc::Outcome::Blocked)
        );
        ex.with("wake", || {
            for (at, fires) in both {
                let lost = ex.enters(EVENTCOUNT_ADVANCE, [at, 0, 0, 0, 0, 0, 0, 0]);
                assert_eq!(lost, fires, "wake, of the eventcount at {at}");
                assert_eq!(eventcount::count(ec), u64::from(fires));
                eventcount::set_count(ec, 0);
            }
        });

        // The plant would spin, so only whether it would.
        ex.give(sc.make(ObjectType::CNode(1)));
        for (at, fires) in both {
            let x = [at, 1, 1, 0, 0, 0, 0, 0];
            assert!(slot_at(t, &x, 0).is_some());
            assert_eq!(hangs(t, &x), fires, "hang, of a slot of the CNode at {at}");
        }
        assert!(hangs(t, &[POOL_CNODE, MADE, RADIX.into(), 0, 0, 0, 0, 0]));
        sc.finish();
    });

    // Nor does a plant ask for state that another executor's calls change:
    // each call here is one that such a call may come before or after.
    crate::kernel_test!(a_plant_fires_whatever_another_executor_did, {
        let mut sc = scratch(18);
        let ex = Executor::new(&mut sc);
        let t = ex.t;

        // Untyped memory that has a child can't be copied, and another
        // executor's retype gives it one. So a copy of it, though made,
        // sets nothing off: the first copy here is the child that has the
        // second refused.
        let u = sc.make(ObjectType::Untyped(12));
        cap::copy(u, ex.slot(SEEDED)).unwrap();
        ex.with("link", || {
            let (dst, src) = ex.copies(CNODE_COPY, SEEDED);
            assert_eq!(slot::read(&DirectSlots, dst).prev, Some(src));
            let (to, depth) = (MADE + 2 * PER_RECORD, u64::from(RADIX));
            let x = [POOL_CNODE, to, depth, POOL_CNODE, SEEDED, depth, 15, 0];
            cnode::copy(t, &x, false);
            assert_eq!(status(t).0, Status::NotDerivable);
        });

        // A wait set's entry that is full, then the same one empty.
        let (ws, w) = ws_obj(&mut sc, 9);
        let (es, ec) = ec_obj(&mut sc);
        ex.give(ws);
        waitset::add(w, Rights::ALL, 0, es, 1).unwrap();
        ex.with("status", || {
            for entry in ["full", "empty"] {
                let x = [SEEDED, 0, 0, 0, 0, 0, 0, 0];
                assert!(!ex.enters(WAIT_SET_REMOVE, x));
                ipc::ws_remove(t, x[0], x[1], &mut budget()).unwrap();
                ex.ends(WAIT_SET_REMOVE, x, None);
                assert_eq!(status(t).0, Status::AtLimit, "of an entry that is {entry}");
            }
        });

        // A target that other executors' advances may reach first, however
        // far the count is by now, and one they can't.
        ex.give(es);
        ex.with("deadline", || {
            for (target, count, fires) in [
                (2, 0, false),
                (4, 0, false),
                (FAR, 0, false),
                (1 << 40, 0, true),
                (1 << 40, 64, true),
            ] {
                eventcount::set_count(ec, count);
                let mut x = [SEEDED, target, 0, 0, 0, 0, 0, 0];
                x[regs::DEADLINE] = 0xdead;
                assert!(!ex.enters(EVENTCOUNT_WAIT, x));
                let dropped = t.with(|b| b.ctx.x[regs::DEADLINE]) == 0;
                assert_eq!(dropped, fires, "a wait for {target} at {count}");
            }
        });
        sc.finish();
    });
}
