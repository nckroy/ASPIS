// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! In-QEMU tests of the real path (C17a; kernel specification, "The kernel
//! interface library"; ADR 0059, rules 2 to 4): an EL0 thread calls the
//! library's functions, which make the system calls, and the kernel
//! checks each `svc`'s place and dispatches on its number
//! ([`super::testkit`]).

use super::testkit::{
    BUF_VA, LIB_VA, MAX_CALLS, Proc, abi, code_offset, code_size, own, rpc, wait, words,
};
use crate::cap::testkit::{Scratch, base};
use crate::cap::{self, boot as cboot};
use crate::ipc::testkit::{ec_obj, idle_thread_in, scratch};
use crate::log::{At, Level};
use crate::sched::fault::Kind;
use crate::sched::object::{Tcb, Wait, flag};
use crate::sched::percore::this_core;
use crate::sched::testkit::{self, Spec, ms, space, spawn_in};
use crate::testing::driver::run_until;
use crate::testing::trap::FORCE_PREEMPT;
use crate::testing::user::Program;
use crate::vm::store::KStore;
use crate::vm::testkit as vm;
use aspis_kil_format::word::rpc as rpcs;
use core::sync::atomic::{AtomicU64, Ordering};
use kabi::{Impl, call, iface};
use kcap::SlotRef;
use kcap::cap::Cap;
use kcap::ops::MintData;
use kcap::preempt::Preempted;
use kcap::rights::Rights;
use kipc::msg::{Status, buffer::BUFFER_WORDS};
use kmem::untyped::ObjectType;

/// A scratch with room for the tests' objects and the entries' pages.
fn sc() -> Scratch {
    scratch(20)
}

/// The slots of the CNode whose capability is in `s`.
fn slots(s: SlotRef) -> SlotRef {
    match cap::cap(s) {
        Cap::CNode { ptr, .. } => SlotRef(ptr),
        c => panic!("{c:x?} isn't a CNode"),
    }
}

/// The library word of the address space in `s`: the address of its
/// executable library mapping, or 0 (`kvm::space::library`).
fn library_word(s: SlotRef) -> u64 {
    kvm::space::library(&KStore, vm::space_of(s))
}

/// Checks that `t` was suspended by an unknown-system-call fault carrying
/// `number` (ADR 0059, rule 4; kernel specification, "The call check").
fn faulted_with(t: Tcb, number: u64) {
    assert!(!t.has(flag::RESUMED), "the thread wasn't suspended");
    let f = t.state().fault;
    assert_eq!(
        (f.kind, f.addr),
        (Kind::UnknownSyscall as u64, number),
        "fault {f:x?}"
    );
    assert_eq!(f.esr & 0xffff, number, "the immediate, in the syndrome");
}

crate::kernel_test!(a_call_through_the_library_succeeds, {
    // An eventcount read, advanced and read again, through the library's
    // table functions: each returns 0, and writes its result.
    let mut sc = sc();
    let (e, ec) = ec_obj(&mut sc);
    let ea = sc.addr_of(e);
    let mut p = Proc::new(&mut sc);
    use abi::eventcount_v1 as ev;
    let none = [0; 16];
    let r0 = p.push(iface::EVENTCOUNT, ev::read::INDEX, ea, &none);
    let a = p.push(iface::EVENTCOUNT, ev::advance::INDEX, ea, &none);
    let r1 = p.push(iface::EVENTCOUNT, ev::read::INDEX, ea, &none);
    let u = p.run(&mut sc);
    for i in [r0, a, r1] {
        assert_eq!(p.ret(i), 0, "call {i}");
    }
    assert_eq!(p.out::<ev::read::Out>(r0).result, 0);
    assert_eq!(p.out::<ev::advance::Out>(a).result, 1);
    assert_eq!(p.out::<ev::read::Out>(r1).result, 1);
    assert_eq!(crate::ipc::eventcount::count(ec), 1);
    assert!(
        crate::testing::report::values_of(u.tcb.0).eq([0, 0, 0]),
        "each call's word, reported"
    );
    testkit::finish(sc);
});

crate::kernel_test!(svc_from_outside_the_library_faults_with_its_number, {
    // The call check comes before the dispatch: an `svc` outside the
    // thread's mapping of the library's code is an unknown-system-call
    // fault carrying its immediate, whether the number is a real call's or
    // not, and whether the space maps the library or not.
    let mut sc = sc();
    let with = Proc::new(&mut sc).space;
    let without = space(&mut sc);
    assert_ne!(library_word(with), 0);
    assert_eq!(library_word(without), 0);
    for (s, program, number) in [
        (with, Program::SvcUnknown, 1),
        (with, Program::SvcReal, u64::from(call::EVENTCOUNT_READ)),
        (without, Program::SvcUnknown, 1),
        (without, Program::SvcReal, u64::from(call::EVENTCOUNT_READ)),
    ] {
        let u = spawn_in(&mut sc, s, Spec::of(program));
        wait(u.tcb);
        faulted_with(u.tcb, number);
    }
    testkit::finish(sc);
});

/// A clone of `pages` pages of the object in `src`, made from the
/// scratch's RAM, of the root job, as CLONE makes one (C15).
fn clone(sc: &mut Scratch, src: SlotRef, pages: u64) -> SlotRef {
    let root = crate::vm::pool::root_job();
    let plan = kvm::clone::check(&KStore, src, root, 0, pages)
        .unwrap_or_else(|e| panic!("can't clone: {e:?}"));
    let d = sc.take();
    loop {
        match crate::vm::syscall::retype_into(
            sc.ram,
            ObjectType::MemoryObject,
            d,
            &mut cap::budget(),
        ) {
            Ok(r) => break r.unwrap_or_else(|e| panic!("no clone record: {e:?}")),
            Err(Preempted) => continue,
        }
    }
    let x = kvm::Obj(base(d));
    let mut r = kvm::clone::start(&mut KStore, x, &plan, root, 0, pages, &mut cap::budget());
    while r.is_err() {
        r = kvm::clone::continue_clone(&mut KStore, plan.source, x, 0, pages, &mut cap::budget());
    }
    assert_eq!(r.ok(), Some(Status::Ok));
    d
}

crate::kernel_test!(the_library_map_rules_hold, {
    // Kernel specification, "Mapping the library"; ADR 0059, rule 3.
    let mut sc = sc();
    let (data, pages) = (code_offset() / 4096, code_size() / 4096);
    let code_va = LIB_VA + code_offset();
    let copy = |sc: &mut Scratch| {
        let s = sc.take();
        cap::mint(
            cboot::root_slot(cboot::LIBRARY),
            s,
            Rights::READ,
            MintData::None,
        )
        .unwrap();
        s
    };
    let (a, b) = (copy(&mut sc), copy(&mut sc));
    let s = space(&mut sc);
    // An executable map must be exactly the code segment, at a nonzero
    // address; never writable and executable at once; and a writable map
    // is refused, since the copies carry the read right only.
    let refused = [
        (0, data, pages, vm::RX, Status::InvalidArgument),
        (code_va, data - 1, pages, vm::RX, Status::InvalidArgument),
        (code_va, data, pages - 1, vm::RX, Status::InvalidArgument),
        (code_va, 0, data + pages, vm::RX, Status::InvalidArgument),
        (code_va, data, pages, vm::RX | 2, Status::InvalidArgument),
        (code_va, data, pages, vm::RW, Status::MissingRight),
    ];
    for (va, offset, n, rights, why) in refused {
        assert_eq!(
            vm::map(a, s, va, offset, n, rights),
            Err(why),
            "{va:#x}+{offset}"
        );
    }
    assert_eq!(library_word(s), 0);
    // The table and data through `b`, the code through `a`; the space
    // records the code's address.
    vm::map(b, s, LIB_VA, 0, data, vm::R).unwrap();
    vm::map(a, s, code_va, data, pages, vm::RX).unwrap();
    assert_eq!(library_word(s), code_va);
    // At most one executable library mapping a space.
    let elsewhere = LIB_VA + 0x100_0000;
    assert_eq!(
        vm::map(a, s, elsewhere + code_offset(), data, pages, vm::RX),
        Err(Status::Busy)
    );
    // A read-only map of the table through `a` is an ordinary mapping.
    vm::map(a, s, elsewhere, 0, data, vm::R).unwrap();
    // Unmap refuses any range that touches the code.
    assert_eq!(vm::unmap(s, code_va, pages), Err(Status::InvalidArgument));
    assert_eq!(vm::unmap(s, LIB_VA, data + 1), Err(Status::InvalidArgument));
    assert_eq!(
        vm::unmap(s, code_va + (pages - 1) * 4096, 1),
        Err(Status::InvalidArgument)
    );
    vm::check(s);
    // Revoking `a`, the capability the code was mapped through, takes the
    // ordinary mapping made from it, and leaves the code's: its copy is a
    // child of the library's original.
    let before = vm::mappings(s);
    cap::revoke(a);
    assert_eq!(vm::mappings(s), before - 1);
    assert_eq!(library_word(s), code_va);
    vm::check(s);
    // A call through the library still succeeds.
    let (e, _) = ec_obj(&mut sc);
    let ea = sc.addr_of(e);
    let mut p = Proc::mapped(&mut sc, s);
    use abi::eventcount_v1 as ev;
    let i = p.push(iface::EVENTCOUNT, ev::advance::INDEX, ea, &[0; 16]);
    p.run(&mut sc);
    assert_eq!((p.ret(i), p.out::<ev::advance::Out>(i).result), (0, 1));
    // A clone of the library is a new object, without the library's
    // flag: its code maps executable as any object's, sets no library
    // word, and an `svc` in it is a call from outside the library.
    let total = data + pages;
    let c = clone(&mut sc, b, total);
    let s2 = space(&mut sc);
    vm::map(c, s2, LIB_VA, 0, data, vm::R).unwrap();
    vm::map(c, s2, code_va, data, pages, vm::RX).unwrap();
    assert_eq!(library_word(s2), 0);
    let mut q = Proc::mapped(&mut sc, s2);
    q.push(iface::EVENTCOUNT, ev::read::INDEX, ea, &[0; 16]);
    let u = q.spawn(&mut sc, Spec::of(Program::LibraryCalls));
    wait(u.tcb);
    faulted_with(u.tcb, u64::from(call::EVENTCOUNT_READ));
    vm::check(s2);
    testkit::finish(sc);
});

crate::kernel_test!(a_preempted_long_call_restarts_through_the_library, {
    // ADR 0059, rule 2; kernel specification, "The kernel lock and long
    // operations": a long call that a preemption point stops is made
    // again from the stub's `svc`, with its registers as the stub loaded
    // them, until it ends. FORCE_PREEMPT makes every point find an
    // interrupt pending.
    let mut sc = sc();
    let restarts = || this_core().stats.restarts;

    // cnode/delete of a CNode that holds 128 capabilities.
    let c = sc.make(ObjectType::CNode(7));
    cap::retype(sc.ram, ObjectType::CNode(7), c, 0, 1).unwrap();
    let d = slots(slots(c));
    let ep = sc.make(ObjectType::Endpoint);
    for i in 0..128 {
        cap::copy(ep, d.offset(i)).unwrap();
    }
    let mut p = Proc::new(&mut sc);
    use abi::cnode_v1 as cn;
    let del = cn::delete::In { index: 0, depth: 7 };
    let i = p.push(iface::CNODE, cn::delete::INDEX, sc.addr_of(c), &words(&del));
    let before = restarts();
    FORCE_PREEMPT.store(true, Ordering::Relaxed);
    let u = p.spawn(&mut sc, Spec::of(Program::LibraryCalls));
    wait(u.tcb);
    FORCE_PREEMPT.store(false, Ordering::Relaxed);
    assert!(u.tcb.has(flag::DONE), "fault {:x?}", u.tcb.state().fault);
    assert_eq!(p.ret(i), 0);
    assert!(cap::cap(slots(c)).is_null(), "the CNode wasn't deleted");
    assert!(restarts() > before, "no restart");

    // thread/configure_space replacing another thread's root CNode, the
    // last capability to a CNode of 128 capabilities, and its address
    // space: made again until it ends, after which neither the caller's
    // restart mark nor the target's half-configured mark is left (K23-a).
    let old = space(&mut sc);
    let (ts, target) = idle_thread_in(&mut sc, old, 10);
    let full = sc.make(ObjectType::CNode(7));
    for i in 0..128 {
        cap::copy(ep, slots(full).offset(i)).unwrap();
    }
    crate::sched::thread::configure_space(ts, full, old).unwrap();
    cap::delete(full);
    cap::delete(old);
    let new = space(&mut sc);
    let root = sc.make(ObjectType::CNode(4));
    let mut q = Proc::new(&mut sc);
    use abi::thread_v1 as th;
    let cfg = th::configure_space::In {
        cnode: sc.addr_of(root),
        space: sc.addr_of(new),
    };
    let i = q.push(
        iface::THREAD,
        th::configure_space::INDEX,
        sc.addr_of(ts),
        &words(&cfg),
    );
    let before = restarts();
    FORCE_PREEMPT.store(true, Ordering::Relaxed);
    let u = q.spawn(&mut sc, Spec::of(Program::LibraryCalls));
    wait(u.tcb);
    FORCE_PREEMPT.store(false, Ordering::Relaxed);
    assert!(u.tcb.has(flag::DONE), "fault {:x?}", u.tcb.state().fault);
    assert_eq!(q.ret(i), 0);
    assert!(restarts() > before, "no restart");
    assert_eq!(target.slot_cap(2).object().map(|o| o.0), Some(base(new)));
    assert!(!u.tcb.has(flag::RESTART) && u.tcb.state().mark == 0);
    assert!(!target.has(flag::CONFIGURING));

    // A thread that replaces its own address space, held nowhere else:
    // once a preemption point stops the old space's deletion, its slot 2
    // holds the zombie, so it has no space to run in and doesn't run
    // again, and its manager's revocation finishes the rest (K23-b's
    // limit; `crate::sched::thread::configure_space_with`).
    let mut r = Proc::new(&mut sc);
    // 300 mappings, which the deletion drains one a step, past the units
    // a preemption point checks after (`kcap::UNITS_PER_CHECK`).
    let page = vm::anonymous(&mut sc, 1);
    for k in 0..300 {
        vm::map(page, r.space, 0x3000_0000 + k * 4096, 0, 1, vm::RW).unwrap();
    }
    let other = space(&mut sc);
    let u = r.spawn(&mut sc, Spec::of(Program::LibraryCalls));
    let cfg = th::configure_space::In {
        cnode: sc.addr_of(root),
        space: sc.addr_of(other),
    };
    r.push(
        iface::THREAD,
        th::configure_space::INDEX,
        sc.addr_of(u.thread),
        &words(&cfg),
    );
    cap::delete(r.space);
    WAITER.store(u.tcb.0, Ordering::Relaxed);
    FORCE_PREEMPT.store(true, Ordering::Relaxed);
    let stopped = run_until(zombie_space, ms(5_000));
    FORCE_PREEMPT.store(false, Ordering::Relaxed);
    assert!(stopped, "slot 2 holds {:x?}", u.tcb.slot_cap(2));
    testkit::run_ms(20);
    assert!(u.tcb.has(flag::RESUMED) && !u.tcb.has(flag::DONE));
    assert!(matches!(u.tcb.slot_cap(2), Cap::Zombie { .. }));
    testkit::finish(sc);
});

/// What a call in [`every_kernel_method_is_called_once`] makes: its target,
/// its request, and the word it must return.
struct Case {
    target: u64,
    input: [u64; 16],
    want: u64,
}

crate::kernel_test!(every_kernel_method_is_called_once, {
    // Every method the library carries, built ones included, is called
    // once through its table function, each with arguments that make a
    // declared error or succeed, and the return word is checked: an
    // undeclared status would come back as `aspis.rpc`'s `internal` (K30).
    // Most name an empty slot: "invalid capability" (4); those that check
    // their arguments first find a zero length invalid (7). A send on an
    // empty slot is a session's end (K30); the clock's, the yield and a
    // wake succeed; a word wait whose deadline has passed is
    // `deadline_passed`, as aspis-rt's sleep is (K19).
    let mut sc = sc();
    let empty = {
        let s = sc.take();
        sc.addr_of(s)
    };
    let word = BUF_VA + kipc::msg::buffer::USER_DATA;
    let mut p = Proc::new(&mut sc);
    let mut made = [(0u16, 0u16, 0usize, 0u64); MAX_CALLS];
    let mut n = 0;
    for m in kabi::METHODS.iter().filter(|m| m.major == 1) {
        if let Impl::Unbuilt(_) = m.implementation {
            continue;
        }
        let mut case = Case {
            target: empty,
            input: [0; 16],
            want: own(Status::InvalidCapability as u16),
        };
        let name = kabi::iface::ALL
            .iter()
            .find(|(i, _)| *i == m.interface)
            .map_or("?", |(_, n)| n);
        match (name, m.name) {
            ("endpoint", "send" | "nb_send" | "call") => {
                case.want = rpc(rpcs::SESSION_ENDED, rpcs::SESSION_END_UNKNOWN);
            }
            ("thread", "yield") | ("clock", _) => case.want = 0,
            ("address_space", "word_wait") => {
                let w = abi::address_space_v1::word_wait::In {
                    address: word,
                    size: 8,
                    expected: 0,
                    deadline: 1,
                };
                case.input = words(&w);
                case.want = rpc(rpcs::DEADLINE_PASSED, 0);
            }
            ("address_space", "word_wake") => {
                let w = abi::address_space_v1::word_wake::In {
                    address: word,
                    count: 1,
                };
                case.input = words(&w);
                case.want = 0;
            }
            // These check their arguments before their capabilities, and
            // a length, a count or a size of 0 is invalid.
            ("cnode", "copy_table")
            | ("untyped", "make_memory" | "make_pager")
            | ("address_space", "unmap")
            | ("memory" | "device_memory", "map")
            | ("pager_object", "fail") => {
                case.want = own(Status::InvalidArgument as u16);
            }
            ("untyped", "retype") => {
                // Untyped memory, a kind retype makes, so the call is made.
                case.input[0] = u64::from(kabi::iface::UNTYPED);
            }
            _ => {}
        }
        let i = p.push(m.interface, m.method, case.target, &case.input);
        made[n] = (m.interface, m.method, i, case.want);
        n += 1;
    }
    p.run(&mut sc);
    let mut wrong = 0;
    for &(interface, method, i, want) in &made[..n] {
        let got = p.ret(i);
        if got != want {
            wrong += 1;
            let mut line = crate::log::Line::new();
            let _ = core::fmt::write(
                &mut line,
                format_args!("  {interface:#06x}/{method}: returned {got:#x}, not {want:#x}\n"),
            );
            crate::uart::write(line.as_str());
        }
    }
    assert_eq!(wrong, 0, "{wrong} of {n} calls returned another word");
    // Every method but the unbuilt ones was called once.
    let built = kabi::METHODS
        .iter()
        .filter(|m| m.major == 1 && !matches!(m.implementation, Impl::Unbuilt(_)))
        .count();
    assert_eq!(n, built);
    for (k, a) in made[..n].iter().enumerate() {
        assert!(!made[..k].iter().any(|b| (b.0, b.1) == (a.0, a.1)));
    }
    // The clock's results: the frequency, and the word wait's word.
    use abi::clock_v1 as ck;
    let f = made[..n]
        .iter()
        .find(|c| (c.0, c.1) == (kabi::iface::CLOCK, ck::frequency::INDEX))
        .unwrap();
    assert_eq!(
        p.out::<ck::frequency::Out>(f.2).result,
        crate::timer::frequency()
    );
    testkit::finish(sc);
});

crate::kernel_test!(stopping_or_ending_the_callers_own_job_is_refused, {
    // K23-d: stop and end refuse a job that contains their caller, its own
    // job or an ancestor, "contains caller" (23), before anything changes,
    // even the root job's own refusal; resume isn't checked. The test's thread is the root job's, which
    // contains every thread; a child job, which doesn't contain it, stops,
    // resumes and ends.
    let mut sc = sc();
    let root = sc.take();
    cap::copy(cboot::root_slot(cboot::ROOT_JOB), root).unwrap();
    let child = sc.take();
    let made = loop {
        let r = crate::job::ops::make_child(&cap::cap(root), sc.ram, child, 64, &mut cap::budget());
        if let Ok(r) = r {
            break r;
        }
    };
    made.unwrap_or_else(|e| panic!("can't make a child: {e:?}"));
    let (ra, ca) = (sc.addr_of(root), sc.addr_of(child));
    let mut p = Proc::new(&mut sc);
    use abi::job_v1 as jb;
    let none = [0; 16];
    let refused = [
        p.push(iface::JOB, jb::stop::INDEX, ra, &none),
        p.push(iface::JOB, jb::end::INDEX, ra, &none),
    ];
    // Resuming the root job passes the check, and the root job's own
    // check refuses it (C16).
    let root_resume = p.push(iface::JOB, jb::resume::INDEX, ra, &none);
    let allowed = [
        p.push(iface::JOB, jb::stop::INDEX, ca, &none),
        p.push(iface::JOB, jb::resume::INDEX, ca, &none),
        p.push(iface::JOB, jb::end::INDEX, ca, &none),
    ];
    p.run(&mut sc);
    for i in refused {
        assert_eq!(p.ret(i), own(Status::ContainsCaller as u16), "call {i}");
    }
    assert_eq!(p.ret(root_resume), own(Status::InvalidArgument as u16));
    for i in allowed {
        assert_eq!(p.ret(i), 0, "call {i}");
    }
    assert!(
        !kjob::tree::stopped(&crate::job::KJobs, crate::job::root()),
        "the root job stopped"
    );
    testkit::finish(sc);
});

crate::kernel_test!(
    a_caller_in_a_grandchild_job_stops_neither_its_job_nor_an_ancestor,
    {
        // K23-d, below the root job: a caller in k, a child of j, a child of
        // the root job, is refused "contains caller" for stop and end on k,
        // its own job, and on j, an ancestor between it and the root; k's
        // sibling k2, which doesn't contain it, stops, resumes and ends.
        let mut sc = sc();
        use crate::job::ops;
        let pieces = |sc: &mut Scratch, bits: u8| sc.make(ObjectType::Untyped(bits));
        let child = |sc: &mut Scratch, parent: SlotRef, ut: SlotRef| {
            let d = sc.take();
            let made = loop {
                if let Ok(r) = ops::make_child(&cap::cap(parent), ut, d, 64, &mut cap::budget()) {
                    break r;
                }
            };
            made.unwrap_or_else(|e| panic!("can't make a child: {e:?}"));
            d
        };
        let rc = sc.take();
        cap::copy(cboot::root_slot(cboot::ROOT_JOB), rc).unwrap();
        let ram = sc.ram;
        let j = child(&mut sc, rc, ram);
        // A piece carved into j, which j's children are made from.
        let carve = |sc: &mut Scratch| {
            let (g, d) = (pieces(sc, 12), sc.take());
            ops::carve(&cap::cap(rc), &cap::cap(j), Some((g, d)), 0)
                .unwrap_or_else(|e| panic!("can't carve: {e:?}"));
            d
        };
        let q = carve(&mut sc);
        let k = child(&mut sc, j, q);
        let q2 = carve(&mut sc);
        let k2 = child(&mut sc, j, q2);
        // Memory lent to k, which the caller is made from, so it joins k.
        let (g, kp) = (pieces(&mut sc, 15), sc.take());
        ops::lend(&cap::cap(rc), &cap::cap(k), Some((g, kp)), 0)
            .unwrap_or_else(|e| panic!("can't lend: {e:?}"));
        let (ja, ka, k2a) = (sc.addr_of(j), sc.addr_of(k), sc.addr_of(k2));
        let mut p = Proc::new(&mut sc);
        use abi::job_v1 as jb;
        let none = [0; 16];
        let refused = [
            p.push(iface::JOB, jb::stop::INDEX, ka, &none),
            p.push(iface::JOB, jb::end::INDEX, ka, &none),
            p.push(iface::JOB, jb::stop::INDEX, ja, &none),
            p.push(iface::JOB, jb::end::INDEX, ja, &none),
        ];
        let allowed = [
            p.push(iface::JOB, jb::stop::INDEX, k2a, &none),
            p.push(iface::JOB, jb::resume::INDEX, k2a, &none),
            p.push(iface::JOB, jb::end::INDEX, k2a, &none),
        ];
        let u = p.spawn_from(&mut sc, kp, Spec::of(Program::LibraryCalls));
        wait(u.tcb);
        assert!(u.tcb.has(flag::DONE), "fault {:x?}", u.tcb.state().fault);
        for i in refused {
            assert_eq!(p.ret(i), own(Status::ContainsCaller as u16), "call {i}");
        }
        for i in allowed {
            assert_eq!(p.ret(i), 0, "call {i}");
        }
        let of = |s: SlotRef| ops::job_of(&cap::cap(s), ops::Need::Accounts).unwrap();
        for s in [j, k] {
            assert!(
                !kjob::tree::stopped(&crate::job::KJobs, of(s)),
                "a caller's job stopped"
            );
        }
        testkit::finish(sc);
    }
);

crate::kernel_test!(the_log_ring_reads_and_waits, {
    // Kernel specification, "The log ring": reads by position, resumed
    // from each item's position, losses reported, and waits on the ring's
    // event count.
    let mut sc = sc();
    let ring = cboot::address(cboot::LOG_RING, 0);
    use abi::log_ring_v1 as lr;
    let read = |after: Option<u64>| {
        words(&lr::read::In {
            after_present: u64::from(after.is_some()),
            after: after.unwrap_or(0),
            offset: 0,
        })
    };
    // The record at `pos`, past any pad there, and the position after it.
    let at = |mut pos: u64| loop {
        match crate::log::read_at(pos) {
            At::Record(r, next) => break (r.seq, next),
            At::Pad(next) => pos = next,
            _ => panic!("no record at {pos:#x}"),
        }
    };
    crate::log::push(Level::Debug, "c17a", "a record to read");
    // No `after`: the oldest record.
    let mut p = Proc::new(&mut sc);
    let i = p.push(iface::LOG_RING, lr::read::INDEX, ring, &read(None));
    let (oldest, _) = crate::log::bounds();
    let (seq, next) = at(oldest);
    p.run(&mut sc);
    let o = p.out::<lr::read::Out>(i);
    assert_eq!(p.ret(i), 0);
    assert_eq!((o.present, o.lost, o.position), (1, 0, next));
    assert_eq!(p.buffer_word(BUFFER_WORDS), seq);
    // Resumed from its position: the next record.
    let mut p = Proc::new(&mut sc);
    let i = p.push(iface::LOG_RING, lr::read::INDEX, ring, &read(Some(next)));
    let (seq2, next2) = at(next);
    p.run(&mut sc);
    let o = p.out::<lr::read::Out>(i);
    assert_eq!((p.ret(i), o.present, o.position), (0, 1, next2));
    assert_eq!(p.buffer_word(BUFFER_WORDS), seq2);
    // A position the ring has overwritten reads the oldest, and reports
    // the loss; one past the head is refused.
    let (_, head) = crate::log::bounds();
    let text = core::str::from_utf8(&[b'x'; 200]).unwrap();
    for _ in 0..crate::log::size() / 200 + 10 {
        crate::log::push(Level::Debug, "c17a", text);
    }
    let (oldest, head2) = crate::log::bounds();
    assert!(oldest > head, "the ring didn't wrap");
    let mut p = Proc::new(&mut sc);
    let lost = p.push(iface::LOG_RING, lr::read::INDEX, ring, &read(Some(head)));
    let past = p.push(
        iface::LOG_RING,
        lr::read::INDEX,
        ring,
        &read(Some(head2 + 4096)),
    );
    // A wait for a count far ahead, with a deadline passed.
    let ec = crate::log_ring::eventcount();
    let far = lr::wait::In {
        count: crate::ipc::eventcount::count(ec) + 1_000_000,
        deadline: 1,
    };
    let timed = p.push(iface::LOG_RING, lr::wait::INDEX, ring, &words(&far));
    p.run(&mut sc);
    let o = p.out::<lr::read::Out>(lost);
    assert_eq!((p.ret(lost), o.present, o.lost), (0, 1, 1));
    assert_eq!(p.ret(past), own(Status::InvalidArgument as u16));
    assert_eq!(p.ret(timed), rpc(rpcs::DEADLINE_PASSED, 0));
    // A waiter wakes once a record is committed and published.
    crate::log_ring::publish();
    let count = crate::ipc::eventcount::count(ec);
    let mut p = Proc::new(&mut sc);
    let w = lr::wait::In {
        count,
        deadline: crate::timer::now() + ms(5_000),
    };
    let i = p.push(iface::LOG_RING, lr::wait::INDEX, ring, &words(&w));
    let u = p.spawn(&mut sc, Spec::of(Program::LibraryCalls));
    WAITER.store(u.tcb.0, Ordering::Relaxed);
    assert!(run_until(waits_or_ends, ms(5_000)));
    crate::log::push(Level::Debug, "c17a", "wake the waiter");
    wait(u.tcb);
    assert!(u.tcb.has(flag::DONE));
    assert_eq!(p.ret(i), 0);
    assert!(p.out::<lr::wait::Out>(i).result > count);
    testkit::finish(sc);
});

/// `n` octets of `x`, as text.
fn xs(n: usize) -> &'static str {
    static X: [u8; crate::log::MAX_TEXT] = [b'x'; crate::log::MAX_TEXT];
    core::str::from_utf8(&X[..n]).unwrap()
}

/// Pushes records, none past the ring's end, until the head is `left`
/// octets before it. Each takes 40 octets and its text, a multiple of 8:
/// the head moves by exactly what it is asked to.
fn fill_to(left: u64) {
    const TAG: &str = "c17a-pad";
    let size = crate::log::size() as u64;
    let rest = || size - crate::log::bounds().1 % size;
    if rest() != left && rest() < left + 40 {
        // Past the end with the longest record, onto the next lap.
        crate::log::push(Level::Debug, TAG, xs(crate::log::MAX_TEXT));
    }
    while rest() != left {
        let d = rest() - left;
        let step = match d {
            ..=1064 => d,
            1065..1104 => d - 40,
            _ => 1064,
        };
        crate::log::push(Level::Debug, TAG, xs(step as usize - 40));
    }
}

crate::kernel_test!(a_long_record_is_read_in_pieces, {
    // Kernel specification, "The log ring", and the module docs of
    // `crate::syscall::log`: a record longer than the buffer's room is
    // read in pieces, each after the same prefix, from the offset the last
    // left; joined, the generated decoder of `read`'s items reads it whole.
    let mut sc = sc();
    let ring = cboot::address(cboot::LOG_RING, 0);
    use abi::log_ring_v1 as lr;
    use aspis_interfaces::aspis::kernel::log_ring::v1 as api;
    let text: [u8; 1000] = core::array::from_fn(|i| b'a' + (i % 26) as u8);
    let text = core::str::from_utf8(&text).unwrap();
    let (_, at) = crate::log::bounds();
    let seq = crate::log::push(Level::Notice, "c17a-long", text);
    let read = |offset: u64| {
        words(&lr::read::In {
            after_present: 1,
            after: at,
            offset,
        })
    };
    // The prefix: four words, the tag's length word and two words of tag,
    // and the text's length word. 928 octets of room leave 864 for text.
    let prefix = 8 * 8;
    let first = 928 - prefix;
    let mut p = Proc::new(&mut sc);
    let a = p.push(iface::LOG_RING, lr::read::INDEX, ring, &read(0));
    p.run(&mut sc);
    let oa = p.out::<lr::read::Out>(a);
    assert_eq!(p.ret(a), 0);
    assert_eq!(
        (oa.present, oa.written, oa.length, oa.lost),
        (1, first, 1000, 0)
    );
    let mut whole = [0u8; 1088];
    p.buffer_octets(BUFFER_WORDS, &mut whole[..928]);
    assert_eq!(
        api::buffer::read_item_prefix(&whole).ok(),
        Some(prefix as usize)
    );
    let mut q = Proc::new(&mut sc);
    let b = q.push(iface::LOG_RING, lr::read::INDEX, ring, &read(first));
    q.run(&mut sc);
    let ob = q.out::<lr::read::Out>(b);
    assert_eq!(q.ret(b), 0);
    assert_eq!((ob.present, ob.written, ob.length), (1, 1000 - first, 1000));
    assert_eq!(ob.position, oa.position, "the pieces' positions differ");
    let mut second = [0u8; 928];
    q.buffer_octets(BUFFER_WORDS, &mut second);
    assert_eq!(
        second[..prefix as usize],
        whole[..prefix as usize],
        "the prefixes differ"
    );
    let rest = (1000 - first) as usize;
    let end = (prefix + first) as usize;
    whole[end..end + rest].copy_from_slice(&second[prefix as usize..prefix as usize + rest]);
    let rec = api::buffer::decode_read_item(&whole[..(end + rest).next_multiple_of(8)])
        .unwrap_or_else(|e| panic!("the joined record doesn't decode: {e:?}"));
    assert_eq!(rec.sequence, seq);
    assert_eq!(rec.level, api::types::Level::NOTICE);
    assert_eq!(rec.tag.as_str(), "c17a-long");
    assert_eq!(rec.text.as_str(), text);
    // An offset past the text's end writes the record with none of its
    // text, so a stream whose record was overwritten by a shorter one
    // between pieces sees the change and starts again, rather than being
    // refused (`klog::Ring::read`).
    let mut r = Proc::new(&mut sc);
    let c = r.push(iface::LOG_RING, lr::read::INDEX, ring, &read(1001));
    r.run(&mut sc);
    assert_eq!(r.ret(c), 0);
    let oc = r.out::<lr::read::Out>(c);
    assert_eq!(
        (oc.present, oc.written, oc.length, oc.position),
        (1, 0, 1000, oa.position)
    );
    let mut third = [0u8; 928];
    r.buffer_octets(BUFFER_WORDS, &mut third);
    assert_eq!(third[..prefix as usize], whole[..prefix as usize]);
    testkit::finish(sc);
});

crate::kernel_test!(a_read_at_a_pad_reads_the_next_lap_and_loses_nothing, {
    // The module docs of `crate::syscall::log`: a read at a pad's position
    // skips it to the next lap's first record. A reader that read a lap's
    // last record holds that position; once a writer drops the pad alone,
    // the position is before the oldest, but no record was lost, and the
    // read says so. Then one record more is a loss.
    let mut sc = sc();
    let ring = cboot::address(cboot::LOG_RING, 0);
    use abi::log_ring_v1 as lr;
    let read = |at: u64| {
        words(&lr::read::In {
            after_present: 1,
            after: at,
            offset: 0,
        })
    };
    // A pad of 64 octets at `pad`, and a record of 240 at the next lap's
    // start.
    fill_to(64);
    let (_, pad) = crate::log::bounds();
    let seq = crate::log::push(Level::Debug, "c17a-pad", xs(200));
    let lap = pad + 64;
    assert!(matches!(crate::log::read_at(pad), At::Pad(n) if n == lap));
    let reads = |sc: &mut Scratch| {
        let mut p = Proc::new(sc);
        let i = p.push(iface::LOG_RING, lr::read::INDEX, ring, &read(pad));
        let before = crate::log::bounds();
        p.run(sc);
        assert_eq!(
            crate::log::bounds(),
            before,
            "a record was written during the read"
        );
        (
            p.ret(i),
            p.out::<lr::read::Out>(i),
            p.buffer_word(BUFFER_WORDS),
        )
    };
    let (ret, o, got) = reads(&mut sc);
    assert_eq!((ret, o.present, o.lost, o.position), (0, 1, 0, lap + 240));
    assert_eq!(got, seq, "not the next lap's first record");
    // A lap on, ending 32 octets before the ring's end: past the pad, short
    // of the record after it. Only the pad is dropped.
    fill_to(32);
    assert_eq!(crate::log::bounds().0, lap, "more than the pad was dropped");
    let (ret, o, got) = reads(&mut sc);
    assert_eq!(
        (ret, o.present, o.lost, o.position),
        (0, 1, 0, lap + 240),
        "a false loss"
    );
    assert_eq!(got, seq);
    // The record after the pad dropped too: now a loss.
    crate::log::push(Level::Debug, "c17a-pad", xs(0));
    assert!(crate::log::bounds().0 > lap);
    let (ret, o, _) = reads(&mut sc);
    assert_eq!(
        (ret, o.present, o.lost),
        (0, 1, 1),
        "the loss wasn't reported"
    );
    testkit::finish(sc);
});

crate::kernel_smp_test!(a_record_published_late_wakes_a_waiter_on_another_core, {
    // Kernel specification, "The log ring", "Publishing"; ADR 0052, rule 2;
    // K24: a record committed late in a pass, after its batch, is
    // published by the second publish before the core leaves the kernel.
    // Its wake is left pending, as a batch's leftover work is, so the lock
    // is held for one batch at a time; it runs at the next batch, and
    // wakes a waiter on another core, or on this one if it is alone.
    // Twice: with a thread current on this core, which returns to EL0 with
    // the compare value set again, and with none, so the core gives the
    // lock up and runs the next batch.
    let me = this_core().index;
    let other = (0..kirq::MAX_CORES).find(|&k| k != me && crate::smp::is_online(k));
    let ring = cboot::address(cboot::LOG_RING, 0);
    use abi::log_ring_v1 as lr;
    for with_current in [true, false] {
        let mut sc = sc();
        let spinner = with_current.then(|| {
            // Most of each period, so it is likely current at the pass.
            // With one core, the waiter's 200 us of each 1,000 count
            // against the same core's share, so the spinner takes less.
            let mut spec = Spec::of(Program::Spin);
            spec.priority = 5;
            spec.budget_us = if other.is_some() { 900 } else { 700 };
            spec.period_us = 1_000;
            crate::sched::testkit::spawn(&mut sc, spec.on(me))
        });
        let ec = crate::log_ring::eventcount();
        crate::log_ring::publish();
        let count = crate::ipc::eventcount::count(ec);
        let mut p = Proc::new(&mut sc);
        let w = lr::wait::In {
            count,
            deadline: crate::timer::now() + ms(5_000),
        };
        let i = p.push(iface::LOG_RING, lr::wait::INDEX, ring, &words(&w));
        let spec = Spec::of(Program::LibraryCalls);
        let u = p.spawn(&mut sc, other.map_or(spec, |k| spec.on(k)));
        WAITER.store(u.tcb.0, Ordering::Relaxed);
        assert!(run_until(waits_or_ends, ms(5_000)), "no wait");
        assert_eq!(u.tcb.wait(), Wait::Eventcount, "not waiting on the ring");
        let left = this_core().stats.batches_left;
        LATE.store(0, Ordering::Relaxed);
        assert!(
            run_until(push_late_then_waiter_done, ms(5_000)),
            "the waiter didn't wake (with a current thread: {with_current})"
        );
        assert!(LATE.load(Ordering::Relaxed) >= 2, "no late record");
        // A record another core logged may have woken the waiter first,
        // and then the late one found no waiter to wake.
        if LATE.load(Ordering::Relaxed) == 3 {
            assert!(
                this_core().stats.batches_left > left,
                "the late publish left no work pending"
            );
        }
        assert_eq!(p.ret(i), 0);
        assert!(p.out::<lr::wait::Out>(i).result > count);
        let _ = spinner;
        testkit::finish(sc);
    }
});

/// How far [`push_late_then_waiter_done`] has got: 0 before its first
/// check, 1 after that check, made by [`run_until`] in the test body, and
/// once it has pushed its record from the exit path, 3 if the waiter was
/// still waiting then, else 2.
static LATE: AtomicU64 = AtomicU64::new(0);

/// [`run_until`]'s condition. Its first check is the test body's, before
/// any pass. Its second is the exit path's, after the pass's batch: it
/// commits a record there, which only the pass's second publish can see.
/// Later checks say whether the waiter has ended.
fn push_late_then_waiter_done() -> bool {
    match LATE.load(Ordering::Relaxed) {
        0 => {
            LATE.store(1, Ordering::Relaxed);
            false
        }
        1 => {
            let waiting = Tcb(WAITER.load(Ordering::Relaxed)).wait() == Wait::Eventcount;
            LATE.store(if waiting { 3 } else { 2 }, Ordering::Relaxed);
            crate::log::push(Level::Debug, "c17a", "a record late in the pass");
            false
        }
        _ => Tcb(WAITER.load(Ordering::Relaxed)).has(flag::DONE),
    }
}

/// The thread [`waits_or_ends`] and [`zombie_space`] watch.
static WAITER: AtomicU64 = AtomicU64::new(0);

fn zombie_space() -> bool {
    matches!(
        Tcb(WAITER.load(Ordering::Relaxed)).slot_cap(2),
        Cap::Zombie { .. }
    )
}

fn waits_or_ends() -> bool {
    let t = Tcb(WAITER.load(Ordering::Relaxed));
    t.wait() != Wait::None || t.has(flag::DONE)
}

/// A job memory capability, of the root job, in a new slot.
fn job_memory(sc: &mut Scratch) -> SlotRef {
    let d = sc.take();
    crate::job::ops::derive_memory(cboot::root_slot(cboot::ROOT_JOB), d).unwrap();
    d
}

crate::kernel_test!(identify_reports_every_kind, {
    // K75: `cnode/identify` reports a capability's kind, as its interface's
    // ADR 0070 number, and its rights, never a badge or an ID; an empty
    // slot is `none`, and so are a frame, which has no interface,
    // and a zombie.
    let mut sc = Scratch::with_device(20);
    crate::sched::testkit::make_room();
    crate::testing::report::clear();
    let c = sc.make(ObjectType::CNode(7));
    let at = slots(c);
    let ep = sc.make(ObjectType::Endpoint);
    let made = [
        (sc.make(ObjectType::Untyped(12)), iface::UNTYPED),
        (sc.make(ObjectType::CNode(4)), iface::CNODE),
        (sc.make(ObjectType::AddressSpace), iface::ADDRESS_SPACE),
        (ep, iface::ENDPOINT),
        (sc.make(ObjectType::Thread), iface::THREAD),
        (sc.make(ObjectType::SchedContext(8)), iface::SCHED_CONTEXT),
        (sc.make(ObjectType::Reply), iface::REPLY),
        (sc.make(ObjectType::Eventcount), iface::EVENTCOUNT),
        (sc.make(ObjectType::WaitSet(7)), iface::WAIT_SET),
        (vm::anonymous(&mut sc, 1), iface::MEMORY),
        (
            vm::pager_object(&mut sc, 1, ep, vm::TIMEOUT),
            iface::PAGER_OBJECT,
        ),
        (vm::device(&mut sc, 12), iface::DEVICE_MEMORY),
        (cboot::root_slot(cboot::ROOT_JOB), iface::JOB),
        (testkit::control(), iface::SCHED_CONTROL),
        (cboot::root_slot(cboot::LOG_RING), iface::LOG_RING),
        (cboot::root_slot(cboot::LIBRARY), iface::MEMORY),
        (job_memory(&mut sc), iface::JOB_MEMORY),
        (sc.make(ObjectType::Frame4K), 0),
        (cboot::root_slot(cboot::DEVICE_CONTROL), iface::DEVICE),
        // A machine with no framebuffer has none: the ring again.
        if crate::framebuffer::present() {
            (
                cboot::root_slot(cboot::BOOT_FRAMEBUFFER),
                iface::BOOT_FRAMEBUFFER,
            )
        } else {
            (cboot::root_slot(cboot::LOG_RING), iface::LOG_RING)
        },
    ];
    for (k, &(s, _)) in made.iter().enumerate() {
        cap::copy(s, at.offset(k as u64)).unwrap();
    }
    // The interrupt control and power capabilities can't be copied: they are
    // moved in for the call, and back after.
    let irq = at.offset(made.len() as u64 + 1);
    cap::move_cap(cboot::root_slot(cboot::IRQ_CONTROL), irq).unwrap();
    let power = at.offset(made.len() as u64 + 3);
    cap::move_cap(cboot::root_slot(cboot::POWER), power).unwrap();
    // A zombie: a CNode's last capability, whose deletion a preemption
    // point stopped.
    let zombie = at.offset(made.len() as u64 + 2);
    let full = sc.make(ObjectType::CNode(7));
    for i in 0..128 {
        cap::copy(ep, slots(full).offset(i)).unwrap();
    }
    cap::move_cap(full, zombie).unwrap();
    FORCE_PREEMPT.store(true, Ordering::Relaxed);
    let stopped = cap::delete_with(zombie, &mut super::budget());
    FORCE_PREEMPT.store(false, Ordering::Relaxed);
    assert!(stopped.is_err(), "the delete wasn't stopped");
    assert!(matches!(cap::cap(zombie), Cap::Zombie { .. }));
    let mut p = Proc::new(&mut sc);
    use abi::cnode_v1::identify as id;
    let mut calls = [0usize; 32];
    for (k, call) in calls.iter_mut().enumerate().take(made.len() + 4) {
        let w = words(&id::In {
            index: k as u64,
            depth: 7,
        });
        *call = p.push(iface::CNODE, id::INDEX, sc.addr_of(c), &w);
    }
    p.run(&mut sc);
    cap::move_cap(irq, cboot::root_slot(cboot::IRQ_CONTROL)).unwrap();
    cap::move_cap(power, cboot::root_slot(cboot::POWER)).unwrap();
    let i = calls[made.len() + 1];
    let o = p.out::<id::Out>(i);
    assert_eq!((p.ret(i), o.kind), (0, u64::from(iface::INTERRUPT_CONTROL)));
    let i = calls[made.len() + 3];
    let o = p.out::<id::Out>(i);
    assert_eq!(
        (p.ret(i), o.kind, o.rights),
        (0, u64::from(iface::POWER), 0)
    );
    for (k, &(s, kind)) in made.iter().enumerate() {
        let o = p.out::<id::Out>(calls[k]);
        let held = cap::cap(at.offset(k as u64));
        assert_eq!(p.ret(calls[k]), 0, "slot {k}");
        assert_eq!(o.kind, u64::from(kind), "slot {k}: {:x?}", cap::cap(s));
        if kind != 0 {
            assert_eq!(
                o.rights,
                u64::from(held.rights().bits()),
                "slot {k}: {held:x?}"
            );
        }
    }
    let o = p.out::<id::Out>(calls[made.len()]);
    assert_eq!(
        (p.ret(calls[made.len()]), o.kind, o.rights),
        (0, 0, 0),
        "an empty slot"
    );
    let o = p.out::<id::Out>(calls[made.len() + 2]);
    assert_eq!(
        (p.ret(calls[made.len() + 2]), o.kind, o.rights),
        (0, 0, 0),
        "a zombie"
    );
    // An endpoint's rights, all four; the library's copy, read only.
    assert_eq!(
        p.out::<id::Out>(calls[3]).rights,
        u64::from(Rights::ALL.bits())
    );
    assert_eq!(
        p.out::<id::Out>(calls[15]).rights,
        u64::from(Rights::READ.bits())
    );
    testkit::finish(sc);
});
