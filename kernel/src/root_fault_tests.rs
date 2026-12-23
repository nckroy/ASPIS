// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! In-QEMU tests of a fault of the root server's that a handler holds and
//! then lets go (C85; ADR 0098, rule 10; kernel specification, "Fault
//! delivery"; K50, K81).
//!
//! The crash copier is to be the root server's fault handler: it copies the
//! root server while the faulting thread waits, and then the node must end by
//! the panic that it would have had without a handler (ADR 0082, rule 6). It
//! owns the fault endpoint, revokes its original, and only then lets the
//! thread go: the instruction runs again and faults again, and no endpoint is
//! there to take it. These tests ask whether the kernel does that as it is.
//! The copier itself isn't built.
//!
//! **What they show, and what they don't.** Two kinds of thread fault here:
//!
//! - A thread that never runs, in the root server's address space. The test
//!   raises its fault, and raises it again where a running thread's
//!   instruction would. Every order of the copier's steps is tried so.
//! - A thread that runs at EL0. Its own instruction faults, waits, runs again
//!   and faults again. One is in the root server's address space, and its
//!   second fault is the panic, from the kernel's entry: it fetches from an
//!   address where nothing is mapped, since the root server's program isn't
//!   the test's to change. The others, a load and a `brk`, are in a space of
//!   the test's, so each ends suspended, with its line in the log.
//!
//! Each runs on the boot core alone. No test has the root server's own
//! program fault, or the copier's steps race a thread that runs on another
//! core, or a node that really stops: the panic is caught (`testing::catch`).

use crate::cap::testkit::Scratch;
use crate::cap::{self, boot as cboot};
use crate::ipc::endpoint;
use crate::ipc::testkit::{
    caller_of, check, copy_with, epc, idle_thread_in, on_this_core, queue_len, rpc, scratch,
    status, tcb,
};
use crate::log::Line;
use crate::root;
use crate::sched::fault::{self, Kind};
use crate::sched::object::{FaultRecord, Tcb, UserContext, Wait, flag};
use crate::sched::testkit::{self, Spec, UNMAPPED_VA, User, ms, spawn_in};
use crate::sched::thread;
use crate::testing::user::Program;
use crate::testing::{catch, driver};
use crate::vm::KStore;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
use kcap::SlotRef;
use kcap::cap::Binding;
use kcap::rights::Rights;
use kipc::Outcome::{Blocked, Done};
use kipc::msg::Status;
use kmem::untyped::ObjectType;
use ksched::donation::Reply;

/// What the functions below work on, which capture nothing: the faulting
/// thread, the copier's thread, and the copier's memory.
static FAULTING: AtomicU64 = AtomicU64::new(0);
static HANDLER: AtomicU64 = AtomicU64::new(0);
static MEMORY: AtomicU64 = AtomicU64::new(0);

fn faulting() -> Tcb {
    Tcb(FAULTING.load(Relaxed))
}

fn suspended() -> bool {
    !faulting().has(flag::RESUMED)
}

fn fault_came() -> bool {
    Tcb(HANDLER.load(Relaxed)).wait() != Wait::Receive
}

/// How long a thread that runs may take to fault. It takes microseconds: this
/// is for a slow host.
const SOON: u64 = 5_000;

/// The copier, as far as these tests need it. Everything is from its own
/// memory, so that its end takes all of it.
struct Copier {
    memory: SlotRef,
    /// The endpoint's original capability.
    original: SlotRef,
    reply_slot: SlotRef,
    reply: Reply,
    /// Its thread, which never runs: the test receives and replies for it.
    thread: Tcb,
}

fn copier(sc: &mut Scratch) -> Copier {
    let memory = sc.make(ObjectType::Untyped(13));
    let original = sc.make_from(memory, ObjectType::Endpoint);
    let reply_slot = sc.make_from(memory, ObjectType::Reply);
    let thread = tcb(sc.make_from(memory, ObjectType::Thread));
    on_this_core(thread);
    cap::copy(cboot::root_slot(cboot::ROOT_SELF), thread.slot(1)).unwrap();
    MEMORY.store(memory.0, Relaxed);
    HANDLER.store(thread.0, Relaxed);
    Copier {
        memory,
        original,
        reply_slot,
        reply: rpc(reply_slot).0,
        thread,
    }
}

impl Copier {
    fn receive(&self) -> endpoint::Ret {
        endpoint::recv(self.thread, epc(self.original), self.reply, 0)
    }

    /// Checks that it holds `t`'s fault, which waits for the reply.
    fn holds(&self, t: Tcb) {
        assert_eq!(status(self.thread), (Status::Ok, false));
        assert_eq!((t.wait(), caller_of(self.reply)), (Wait::Call, Some(t)));
        assert_eq!(queue_len(self.original), 0);
        check(&[self.original], &[t, self.thread], &[self.reply]);
    }

    /// Revokes the endpoint's original, as the first of its last two steps.
    /// `t` has no endpoint then, and waits all the same.
    fn revoke(&self, t: Tcb) {
        assert!(fault::has_endpoint(t, Binding::FaultEndpoint));
        cap::revoke(self.original);
        assert!(!fault::has_endpoint(t, Binding::FaultEndpoint));
        self.holds(t);
    }

    /// Lets the thread go, as the second.
    fn let_go(&self, how: LetGo) {
        match how {
            LetGo::Reply => {
                assert_eq!(endpoint::reply(self.thread, self.reply, false, 0), Ok(()));
            }
            LetGo::Destroy => {
                cap::delete(self.reply_slot);
                assert!(cap::cap(self.reply_slot).is_null());
            }
        }
    }
}

/// How the copier drops the reply that it owes.
#[derive(Clone, Copy, Debug)]
enum LetGo {
    /// An empty reply.
    Reply,
    /// The reply object goes.
    Destroy,
}

/// Where the thread's copy of the endpoint comes from.
#[derive(Clone, Copy, Debug)]
enum Bound {
    /// The copier's original.
    Original,
    /// A capability that was derived from it for the root server's thread S,
    /// as `aspis.crash`'s `root` is to give it.
    Derived,
}

/// Gives the thread in `thread` its fault endpoint. Returns S's capability,
/// if it is bound through one.
fn bind(sc: &mut Scratch, c: &Copier, thread: SlotRef, how: Bound) -> Option<SlotRef> {
    let derived = match how {
        Bound::Original => None,
        Bound::Derived => Some(copy_with(
            sc,
            c.original,
            Rights::WRITE.union(Rights::GRANT_REPLY),
        )),
    };
    let from = derived.unwrap_or(c.original);
    thread::set_endpoint(thread, Binding::FaultEndpoint, Some(from)).unwrap();
    derived
}

/// A fault that the test raises for a thread that never runs: its kind,
/// syndrome and address.
type Raised = (Kind, u64, u64);

/// Where the threads that never run are said to fault.
const PC: u64 = 0x40_0120;
/// A bad access, and a `brk`, how a Rust panic ends a program (K81). A
/// `brk`'s address is its PC (`crate::sched::entry`).
const RAISED: [Raised; 2] = [
    (Kind::Unmapped, 0x9200_0046, 0x1000_0000),
    (Kind::Debug, 0xf200_0001, PC),
];

/// Raises the fault that the faulting thread's record has, once more, as its
/// instruction would.
fn fault_again() {
    let t = faulting();
    let f = t.state().fault;
    fault::raise(t, Kind::from_record(f.kind).unwrap(), f.esr, f.addr);
}

/// The text of the panic at the fault in `f`, a root-server thread `t`'s.
fn text(t: Tcb, f: &FaultRecord) -> Line {
    let mut line = Line::new();
    let _ = write!(
        line,
        "root server thread {:#x}: {} fault at PC {:#x}, ESR {:#x}, address {:#x}",
        t.0,
        Kind::from_record(f.kind).unwrap().name(),
        f.pc,
        f.esr,
        f.addr
    );
    line
}

/// Expects `run` to end the node for the fault that the faulting thread's
/// record has now.
fn ends_the_node(run: fn()) {
    let t = faulting();
    let want = text(t, &t.state().fault);
    assert_eq!(catch::panics(run).as_str(), want.as_str());
}

/// A thread of the root server's that never runs, at [`PC`].
fn root_thread(sc: &mut Scratch) -> (SlotRef, Tcb) {
    let (s, t) = idle_thread_in(sc, cboot::root_slot(cboot::ROOT_SPACE), 10);
    assert!(root::owns_thread(t));
    let regs = UserContext {
        pc: PC,
        ..Default::default()
    };
    thread::write_registers(s, &regs).unwrap();
    FAULTING.store(t.0, Relaxed);
    (s, t)
}

/// Every way of the faults, the endpoint's and the reply's.
fn each_way(mut f: impl FnMut(Raised, Bound, LetGo)) {
    for raised in RAISED {
        for bound in [Bound::Original, Bound::Derived] {
            for how in [LetGo::Reply, LetGo::Destroy] {
                f(raised, bound, how);
            }
        }
    }
}

crate::kernel_test!(a_held_root_server_fault_ends_the_node_when_let_go, {
    // The copier's two last steps in their right order: first the
    // endpoint's original, then the reply.
    each_way(|(kind, esr, address), bound, how| {
        let mut sc = scratch(20);
        let (s, t) = root_thread(&mut sc);
        // Without any endpoint: the panic of today, whose text is the one
        // that must come after a copy too.
        t.update(|b| {
            b.fault = FaultRecord {
                kind: kind as u64,
                esr,
                pc: PC,
                addr: address,
                extra: 0,
            }
        });
        ends_the_node(fault_again);
        let c = copier(&mut sc);
        let derived = bind(&mut sc, &c, s, bound);
        assert_eq!(c.receive(), Ok(Blocked));
        fault::raise(t, kind, esr, address);
        c.holds(t);
        c.revoke(t);
        assert!(derived.is_none_or(|d| cap::cap(d).is_null()));
        c.let_go(how);
        assert_eq!(t.wait(), Wait::None);
        // The same words as without the copier.
        ends_the_node(fault_again);
        testkit::finish(sc);
    });
});

crate::kernel_test!(a_root_server_fault_let_go_too_early_comes_again, {
    // The wrong way round. While the thread has the endpoint, its fault goes
    // there and never ends the node: so the copier must own the endpoint,
    // and revoke it first.
    each_way(|(kind, esr, address), bound, how| {
        let mut sc = scratch(20);
        let (s, t) = root_thread(&mut sc);
        let c = copier(&mut sc);
        let derived = bind(&mut sc, &c, s, bound);
        assert_eq!(c.receive(), Ok(Blocked));
        fault::raise(t, kind, esr, address);
        c.holds(t);
        // Another capability of the endpoint is revoked, and deleted, and
        // not the one that the thread's comes from.
        let sibling = copy_with(&mut sc, c.original, Rights::ALL);
        cap::revoke(sibling);
        cap::delete(sibling);
        assert!(derived.is_none_or(|d| !cap::cap(d).is_null()));
        assert!(fault::has_endpoint(t, Binding::FaultEndpoint));
        c.holds(t);
        // The reply first. The thread faults again, and its fault waits.
        c.let_go(how);
        fault_again();
        assert_eq!((t.wait(), queue_len(c.original)), (Wait::FaultSend, 1));
        if let LetGo::Reply = how {
            // The copier gets it a second time.
            assert_eq!(c.receive(), Ok(Done));
            c.holds(t);
            c.revoke(t);
            c.let_go(how);
            ends_the_node(fault_again);
        } else {
            // It has nothing to take it with. The endpoint's end is the
            // node's, with the fault still queued.
            ends_the_node(|| cap::revoke(SlotRef(MEMORY.load(Relaxed))));
        }
        testkit::finish(sc);
    });
});

crate::kernel_test!(the_copiers_end_lets_a_root_server_fault_end_the_node, {
    // The copier crashes, or is taken down, while it holds the fault: its
    // memory is revoked, and the endpoint and the reply object with it.
    for (kind, esr, address) in RAISED {
        for bound in [Bound::Original, Bound::Derived] {
            let mut sc = scratch(20);
            let (s, t) = root_thread(&mut sc);
            let c = copier(&mut sc);
            let derived = bind(&mut sc, &c, s, bound);
            assert_eq!(c.receive(), Ok(Blocked));
            fault::raise(t, kind, esr, address);
            c.holds(t);
            cap::revoke(c.memory);
            for gone in [Some(c.original), Some(c.reply_slot), derived] {
                assert!(gone.is_none_or(|s| cap::cap(s).is_null()));
            }
            assert!(!fault::has_endpoint(t, Binding::FaultEndpoint));
            assert_eq!(t.wait(), Wait::None);
            ends_the_node(fault_again);
            testkit::finish(sc);
        }
    }
});

/// Checks that the fault of `u`, which ran, came to the copier.
fn came(c: &Copier, u: &User) {
    assert!(driver::run_until(fault_came, ms(SOON)), "no fault came");
    c.holds(u.tcb);
}

/// The lines in the log that say `f` suspended `t`.
fn lines_of(t: Tcb, f: &FaultRecord) -> usize {
    let whole = text(t, f);
    let Some(want) = whole.as_str().strip_prefix("root server ") else {
        panic!("another text: {}", whole.as_str());
    };
    let mut n = 0;
    crate::log::for_each(|r| {
        let rest = (r.tag == "fault").then(|| r.text.strip_prefix(want));
        n += usize::from(rest.flatten() == Some("; no fault endpoint, so it is suspended"));
    });
    n
}

crate::kernel_test!(a_running_root_server_fault_ends_the_node, {
    // A thread that really runs in the root server's address space. It
    // fetches its first instruction where nothing is mapped, so nothing of
    // the root server's is touched.
    let space = cboot::root_slot(cboot::ROOT_SPACE);
    let base = crate::vm::testkit::space_of(space);
    assert!(kvm::space::find(&KStore, base, UNMAPPED_VA).is_none());
    for how in [LetGo::Reply, LetGo::Destroy] {
        let mut sc = scratch(20);
        let c = copier(&mut sc);
        let u = spawn_in(&mut sc, space, Spec::of(Program::Spin));
        thread::suspend(u.thread).unwrap();
        let regs = UserContext {
            pc: UNMAPPED_VA,
            ..Default::default()
        };
        thread::write_registers(u.thread, &regs).unwrap();
        assert!(root::owns_thread(u.tcb));
        FAULTING.store(u.tcb.0, Relaxed);
        bind(&mut sc, &c, u.thread, Bound::Derived);
        assert_eq!(c.receive(), Ok(Blocked));
        thread::resume(u.thread).unwrap();
        came(&c, &u);
        let first = u.tcb.state().fault;
        assert_eq!(
            (first.kind, first.pc, first.addr, first.esr >> 26),
            (Kind::Unmapped as u64, UNMAPPED_VA, UNMAPPED_VA, 0x20)
        );
        // The reply first: the instruction runs again, and the fault comes to
        // the copier again.
        c.let_go(LetGo::Reply);
        assert_eq!(c.receive(), Ok(Blocked));
        came(&c, &u);
        // Then the right order. The panic comes from the kernel's entry, as
        // it would on a node, with the first fault's words.
        c.revoke(u.tcb);
        c.let_go(how);
        ends_the_node(|| {
            driver::run_until(suspended, ms(SOON));
        });
        driver::abandoned();
        assert_eq!((u.tcb.wait(), suspended()), (Wait::None, true));
        testkit::finish(sc);
    }
});

crate::kernel_test!(a_running_threads_held_fault_comes_again_when_let_go, {
    // In a space of the test's, a load and a `brk`: the same instruction
    // runs again, and faults again.
    for (program, kind) in [(Program::Load, Kind::Unmapped), (Program::Brk, Kind::Debug)] {
        for how in [LetGo::Reply, LetGo::Destroy] {
            let mut sc = scratch(20);
            let c = copier(&mut sc);
            let mut spec = Spec::of(program);
            spec.args[0] = UNMAPPED_VA;
            let space = testkit::space(&mut sc);
            let u = spawn_in(&mut sc, space, spec);
            assert!(!root::owns_thread(u.tcb));
            FAULTING.store(u.tcb.0, Relaxed);
            bind(&mut sc, &c, u.thread, Bound::Derived);
            assert_eq!(c.receive(), Ok(Blocked));
            came(&c, &u);
            let first = u.tcb.state().fault;
            assert_eq!(first.kind, kind as u64);
            assert_eq!(first.pc, testkit::CODE_VA + program.offset());
            c.revoke(u.tcb);
            // Whatever the record says after this, the second fault wrote.
            u.tcb.update(|b| b.fault = FaultRecord::default());
            let before = lines_of(u.tcb, &first);
            c.let_go(how);
            assert!(!suspended());
            assert!(driver::run_until(suspended, ms(SOON)), "no second fault");
            assert_eq!(u.tcb.wait(), Wait::None);
            assert_eq!(u.tcb.state().fault, first);
            assert_eq!(lines_of(u.tcb, &first), before + 1);
            testkit::finish(sc);
        }
    }
});
