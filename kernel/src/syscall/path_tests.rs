// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! More in-QEMU tests of the real path (C17a's review): each call goes
//! through the library's function, its stub's registers and the kernel's
//! decoder, as a program's runtime makes it ([`super::testkit`]).
//!
//! - The rights each method needs on its target, `kabi::NEEDS`, which
//!   `cargo xtask idl` checks against each method's `[requires(...)]`:
//!   every listed method, called through a capability without them, is
//!   refused "missing right".
//! - C17a's decoders on their success paths: the CNode calls, untyped
//!   retype, the thread calls and the scheduling calls, with their results
//!   and their effects checked.
//! - The capability-table copy (K09) as the library runs it, over a
//!   two-level tree with a guard, a frame and a zombie.
//! - K28's register mirror: a message of 40 octets crosses it both ways.
//! - The call check at the library's edges, and with no address space.
//! - The restart mark (K23-a): seen in the middle of a long call, whose
//!   caller is stopped at its stub's `svc` with the stub's registers
//!   unchanged; kept by a budget turn-away; cleared by any other
//!   synchronous entry, a register write and a cancel; and never sparing
//!   a first attempt its checks when another thread left a zombie in the
//!   target's slot; kept by an IRQ taken at the `svc`; and sparing a
//!   thread made at a destroyed target's address nothing.

use super::testkit::{
    BUF_VA, LIB_VA, Proc, abi, code_offset, code_size, function, map_library, own, wait, words,
};
use crate::cap::testkit::Scratch;
use crate::cap::{self, boot as cboot};
use crate::ipc::testkit::{ec_obj, idle_thread_in, scratch};
use crate::sched::fault::Kind;
use crate::sched::object::{Sc, Tcb, Wait, flag};
use crate::sched::percore::this_core;
use crate::sched::testkit::{self, Spec, ms, space, spawn_in};
use crate::testing::driver::run_until;
use crate::testing::trap::{FORCE_BUDGET_END, FORCE_PREEMPT, REGS_COUNT, REGS_MARK, REGS_WATCH};
use crate::testing::user::Program;
use crate::vm::testkit as vm;
use core::sync::atomic::{AtomicU64, Ordering};
use kabi::{Impl, iface};
use kcap::SlotRef;
use kcap::cap::Cap;
use kcap::ops::{Guard, MintData};
use kcap::rights::Rights;
use kipc::msg::{Status, buffer::BUFFER_WORDS};
use kmem::untyped::ObjectType;

/// The slots of the CNode whose capability is in `s`.
fn slots(s: SlotRef) -> SlotRef {
    match cap::cap(s) {
        Cap::CNode { ptr, .. } => SlotRef(ptr),
        c => panic!("{c:x?} isn't a CNode"),
    }
}

/// A child job of the root job, of 64 pages, in a new slot.
fn child_job(sc: &mut Scratch) -> SlotRef {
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
    child
}

/// A copy of the capability in `s`, without the rights `without`, in a
/// new slot: its address.
fn without(sc: &mut Scratch, s: SlotRef, without: u8) -> u64 {
    let d = sc.take();
    let rights = Rights::from_bits(Rights::ALL.bits() & !without);
    cap::mint(s, d, rights, MintData::None)
        .unwrap_or_else(|e| panic!("can't copy {:x?} without {without:#x}: {e:?}", cap::cap(s)));
    sc.addr_of(d)
}

/// A request of `w`'s words, the rest 0.
fn req(w: &[u64]) -> [u64; 16] {
    let mut out = [0; 16];
    out[..w.len()].copy_from_slice(w);
    out
}

/// Writes one line to the console.
fn say(args: core::fmt::Arguments<'_>) {
    let mut line = crate::log::Line::new();
    let _ = core::fmt::write(&mut line, args);
    crate::uart::write(line.as_str());
}

crate::kernel_test!(every_right_the_kernel_checks_is_needed, {
    // `kabi::NEEDS` lists the rights each method needs on its target, and
    // `cargo xtask idl` checks each method's `[requires(...)]` against it.
    // Here each listed method is called through a capability to a live
    // object of its kind that lacks exactly those rights, with arguments
    // that pass the checks a decoder makes before the target's rights,
    // and the kernel must refuse it "missing right" (ADR 0049, rule 2).
    // Waits carry a deadline already passed, so a missing check can't
    // block the test.
    crate::sched::testkit::make_room();
    crate::testing::report::clear();
    let mut sc = Scratch::with_device(20);
    let empty = {
        let s = sc.take();
        sc.addr_of(s)
    };
    let ep = sc.make(ObjectType::Endpoint);
    let ws = sc.make(ObjectType::WaitSet(7));
    let (ec, _) = ec_obj(&mut sc);
    let sp = space(&mut sc);
    let (ts, _) = idle_thread_in(&mut sc, sp, 10);
    let mo = vm::anonymous(&mut sc, 1);
    let dm = vm::device(&mut sc, 12);
    let job = child_job(&mut sc);
    let other = child_job(&mut sc);
    let jm = sc.take();
    crate::job::ops::derive_memory(other, jm).unwrap();
    let ut = sc.make(ObjectType::Untyped(12));
    let rp = sc.make(ObjectType::Reply);
    let cn = sc.make(ObjectType::CNode(4));
    let ctx = sc.make(ObjectType::SchedContext(8));
    let auth = sc.take();
    cap::copy(testkit::first_thread(), auth).unwrap();
    let a = |s: SlotRef| sc.addr_of(s);
    let (ec_a, rp_a, cn_a, sp_a, ctx_a, auth_a, ut_a, other_a, jm_a) = (
        a(ec),
        a(rp),
        a(cn),
        a(sp),
        a(ctx),
        a(auth),
        a(ut),
        a(other),
        a(jm),
    );
    let mut p = Proc::new(&mut sc);
    let mut made = [(0u16, 0u16, 0usize); 80];
    let mut n = 0;
    for &(interface, name, needs) in kabi::NEEDS {
        let Some(m) = kabi::METHODS
            .iter()
            .find(|m| m.interface == interface && m.name == name)
        else {
            panic!("kabi::NEEDS names {interface:#06x} {name}, which METHODS lacks");
        };
        if let Impl::Unbuilt(_) = m.implementation {
            continue;
        }
        let object = match interface {
            iface::ENDPOINT => ep,
            iface::WAIT_SET => ws,
            iface::EVENTCOUNT => ec,
            iface::THREAD => ts,
            iface::ADDRESS_SPACE => sp,
            iface::MEMORY => mo,
            iface::DEVICE_MEMORY => dm,
            iface::JOB => job,
            iface::LOG_RING => cboot::root_slot(cboot::LOG_RING),
            // A machine with no framebuffer has no such object.
            iface::BOOT_FRAMEBUFFER if !crate::framebuffer::present() => continue,
            iface::BOOT_FRAMEBUFFER => cboot::root_slot(cboot::BOOT_FRAMEBUFFER),
            _ => panic!("no object for {interface:#06x}"),
        };
        let target = without(&mut sc, object, needs);
        // The request's words, in its `In` order (the ABI modules).
        let input: &[u64] = match (interface, name) {
            (iface::ENDPOINT, "send" | "call") => &[0, 1],
            (iface::ENDPOINT, "recv") => &[rp_a, 1],
            (iface::ENDPOINT, "reply_recv") => &[rp_a, 0, 1],
            (iface::WAIT_SET, "add") => &[0, ec_a, 1],
            (iface::WAIT_SET, "wait") => &[1],
            (iface::EVENTCOUNT, "wait") => &[1 << 40, 1],
            (iface::THREAD, "bind_eventcount") => &[ec_a],
            (iface::THREAD, "configure_space") => &[cn_a, sp_a],
            (iface::THREAD, "set_priority" | "set_mcp") => &[auth_a, 1],
            (iface::THREAD, "bind_context") => &[ctx_a],
            (iface::ADDRESS_SPACE, "unmap") => &[0x1000_0000, 1],
            // A fetch timeout of 0 counts: "the pager's default" is
            // refused for an object with no pager before its rights.
            (iface::MEMORY | iface::DEVICE_MEMORY, "map") => &[sp_a, 0x1000_0000, 0, 1, 1, 0],
            (iface::MEMORY, "clone") => &[ut_a, 0, 1, empty],
            (iface::MEMORY, "decommit") => &[0, 1],
            (iface::JOB, "make_child") => &[ut_a, empty, 16],
            (iface::JOB, "carve" | "lend") => &[other_a, 0, 1, 0],
            (iface::JOB, "lend_memory") => &[jm_a, 0, 1, 0],
            (iface::JOB, "take_back") => &[0, 1],
            (iface::JOB, "give_device") => &[ut_a, empty],
            (iface::JOB, "set_limit") => &[other_a, 16],
            (iface::JOB, "set_share") => &[other_a, 0, 0, 0],
            (iface::JOB, "derive_memory") => &[empty],
            (iface::JOB, "answer") => &[0, 1],
            (iface::JOB, "owns" | "give_root") => &[ut_a],
            (iface::LOG_RING, "wait") => &[1 << 40, 1],
            _ => &[],
        };
        let i = p.push(interface, m.method, target, &req(input));
        made[n] = (interface, m.method, i);
        n += 1;
    }
    p.run(&mut sc);
    let want = own(Status::MissingRight as u16);
    let mut wrong = 0;
    for &(interface, method, i) in &made[..n] {
        let got = p.ret(i);
        if got != want {
            wrong += 1;
            say(format_args!(
                "  {interface:#06x}/{method}: returned {got:#x}, not missing_right\n"
            ));
        }
    }
    assert_eq!(
        wrong, 0,
        "{wrong} of {n} calls weren't refused for their rights"
    );
    assert!(n > 50, "only {n} calls");
    testkit::finish(sc);
});

crate::kernel_test!(the_new_decoders_succeed, {
    // C17a's decoders on their success paths, through the library: their
    // registers, as each stub row loads them, and their results.
    let mut sc = scratch(20);
    use abi::cnode_v1 as cn;
    use abi::untyped_v1 as un;

    // The CNode calls, on a CNode of radix 4: an endpoint in slot 1, and
    // in slot 6 a CNode of radix 2 with an eventcount in its slot 1.
    let c = sc.make(ObjectType::CNode(4));
    let (ca, at) = (sc.addr_of(c), slots(c));
    let ep = sc.make(ObjectType::Endpoint);
    cap::copy(ep, at.offset(1)).unwrap();
    let small = sc.make(ObjectType::CNode(2));
    let (e, _) = ec_obj(&mut sc);
    cap::copy(e, slots(small).offset(1)).unwrap();
    cap::move_cap(small, at.offset(6)).unwrap();
    let ut = sc.make(ObjectType::Untyped(12));
    let mut p = Proc::new(&mut sc);
    let copy = p.push(
        iface::CNODE,
        cn::copy::INDEX,
        ca,
        &words(&cn::copy::In {
            index: 0,
            depth: 4,
            source_cnode: ca,
            source_index: 1,
            source_depth: 4,
            rights: u64::from(Rights::READ.union(Rights::WRITE).bits()),
        }),
    );
    let mint = p.push(
        iface::CNODE,
        cn::mint::INDEX,
        ca,
        &words(&cn::mint::In {
            index: 2,
            depth: 4,
            source_cnode: ca,
            source_index: 1,
            source_depth: 4,
            rights: u64::from(Rights::ALL.bits()),
            data: 0x77,
        }),
    );
    // Slot 6's CNode into slot 3, with a 2-bit guard of 1: its size in
    // bits 0 to 5 and its value from bit 6.
    let mutate = p.push(
        iface::CNODE,
        cn::mutate::INDEX,
        ca,
        &words(&cn::mutate::In {
            index: 3,
            depth: 4,
            source_cnode: ca,
            source_index: 6,
            source_depth: 4,
            data: 2 | 1 << 6,
        }),
    );
    // The eventcount, looked up through the guard: slot 3, the guard 1,
    // then index 1.
    let through = p.push(
        iface::CNODE,
        cn::identify::INDEX,
        ca,
        &words(&cn::identify::In {
            index: (3 << 4) | (1 << 2) | 1,
            depth: 8,
        }),
    );
    let mv = p.push(
        iface::CNODE,
        cn::r#move::INDEX,
        ca,
        &words(&cn::r#move::In {
            index: 4,
            depth: 4,
            source_cnode: ca,
            source_index: 0,
            source_depth: 4,
        }),
    );
    // Untyped retype, with the public kinds: a CNode of radix 3 into slot
    // 8, and an endpoint into slot 9.
    let retype = |kind: u16, bits: u64, offset: u64| un::retype::In {
        r#type: u64::from(kind),
        size_bits: bits,
        root: ca,
        node_index: 0,
        node_depth: 0,
        offset,
        count: 1,
    };
    let uta = sc.addr_of(ut);
    let r8 = p.push(
        iface::UNTYPED,
        un::retype::INDEX,
        uta,
        &words(&retype(iface::CNODE, 3, 8)),
    );
    let r9 = p.push(
        iface::UNTYPED,
        un::retype::INDEX,
        uta,
        &words(&retype(iface::ENDPOINT, 0, 9)),
    );
    let id = |p: &mut Proc, index: u64| {
        p.push(
            iface::CNODE,
            cn::identify::INDEX,
            ca,
            &words(&cn::identify::In { index, depth: 4 }),
        )
    };
    let (id8, id9) = (id(&mut p, 8), id(&mut p, 9));
    p.run(&mut sc);
    for i in [copy, mint, mutate, through, mv, r8, r9, id8, id9] {
        assert_eq!(p.ret(i), 0, "call {i}");
    }
    let held = |i: u64| cap::cap(at.offset(i));
    // The copy, moved to slot 4, with read and write only; the mint, with
    // every right and the badge.
    assert!(held(0).is_null());
    match held(4) {
        c @ Cap::Endpoint {
            rights, badge: 0, ..
        } => {
            assert!(c.same_object(&cap::cap(ep)));
            assert_eq!(rights, Rights::READ.union(Rights::WRITE));
        }
        c => panic!("slot 4 holds {c:x?}"),
    }
    match held(2) {
        Cap::Endpoint { rights, badge, .. } => {
            assert_eq!((rights, badge), (Rights::ALL, 0x77));
        }
        c => panic!("slot 2 holds {c:x?}"),
    }
    // The mutated CNode, with its guard; the lookup through it.
    assert!(held(6).is_null());
    match held(3) {
        Cap::CNode {
            radix,
            guard_size,
            guard,
            ..
        } => assert_eq!((radix, guard_size, guard), (2, 2, 1)),
        c => panic!("slot 3 holds {c:x?}"),
    }
    let o = p.out::<cn::identify::Out>(through);
    assert_eq!(o.kind, u64::from(iface::EVENTCOUNT));
    // The retyped objects, and identify's public kinds.
    assert!(
        matches!(held(8), Cap::CNode { radix: 3, .. }),
        "{:x?}",
        held(8)
    );
    assert!(matches!(held(9), Cap::Endpoint { .. }), "{:x?}", held(9));
    assert_eq!(
        p.out::<cn::identify::Out>(id8).kind,
        u64::from(iface::CNODE)
    );
    assert_eq!(
        p.out::<cn::identify::Out>(id9).kind,
        u64::from(iface::ENDPOINT)
    );
    // Revoke, in the CNode form: the copy and the mint are the endpoint's
    // children, and go; the endpoint stays.
    let mut q = Proc::new(&mut sc);
    let rv = q.push(
        iface::CNODE,
        cn::revoke::INDEX,
        ca,
        &words(&cn::revoke::In { index: 1, depth: 4 }),
    );
    q.run(&mut sc);
    assert_eq!(q.ret(rv), 0);
    assert_eq!(q.out::<cn::revoke::Out>(rv).result, 0, "no ITS tables");
    assert!(held(2).is_null() && held(4).is_null());
    assert!(matches!(held(1), Cap::Endpoint { .. }));

    // The thread and scheduling calls, on an idle thread in a space with
    // the test programs, which a resume runs: the registers written put
    // its PC on the program that takes a BRK.
    use abi::sched_context_v1 as sx;
    use abi::sched_control_v1 as sk;
    use abi::thread_v1 as th;
    let tsp = space(&mut sc);
    let (ts, target) = idle_thread_in(&mut sc, tsp, 10);
    let ctx = sc.make(ObjectType::SchedContext(8));
    let ctl = sc.take();
    cap::copy(testkit::control(), ctl).unwrap();
    let auth = sc.take();
    cap::copy(testkit::first_thread(), auth).unwrap();
    let ep2 = sc.make(ObjectType::Endpoint);
    let (ta, xa) = (sc.addr_of(ts), sc.addr_of(ctx));
    let mut p = Proc::new(&mut sc);
    // The registers, in the `registers` struct's order: x0 to x30, SP_EL0,
    // the PC, SPSR_EL1 (its condition flags) and TPIDR_EL0, each word
    // distinct.
    let mut regs = [0u64; 35];
    for (i, r) in regs.iter_mut().enumerate() {
        *r = 0x5eed_0000 + i as u64;
    }
    regs[32] = crate::sched::testkit::CODE_VA + Program::Brk.offset();
    regs[33] = 0xf000_0000;
    for (i, r) in regs.iter().enumerate() {
        p.set_buffer_word(BUFFER_WORDS + 8 * i as u64, *r);
    }
    let none = [0; 16];
    let calls = [
        p.push(iface::THREAD, th::write_registers::INDEX, ta, &none),
        p.push(iface::THREAD, th::read_registers::INDEX, ta, &none),
        p.push(
            iface::THREAD,
            th::set_priority::INDEX,
            ta,
            &words(&th::set_priority::In {
                authority: sc.addr_of(auth),
                priority: 7,
            }),
        ),
        p.push(
            iface::THREAD,
            th::set_mcp::INDEX,
            ta,
            &words(&th::set_mcp::In {
                authority: sc.addr_of(auth),
                mcp: 9,
            }),
        ),
        p.push(
            iface::THREAD,
            th::set_endpoint::INDEX,
            ta,
            &words(&th::set_endpoint::In {
                role: 0,
                endpoint: sc.addr_of(ep2),
            }),
        ),
        p.push(
            iface::SCHED_CONTROL,
            sk::configure::INDEX,
            sc.addr_of(ctl),
            &words(&sk::configure::In {
                context: xa,
                budget: 100,
                period: 1_000,
                extra_refills: 0,
                badge: 0xbad,
                flags: 0,
            }),
        ),
        p.push(
            iface::THREAD,
            th::bind_context::INDEX,
            ta,
            &words(&th::bind_context::In { context: xa }),
        ),
        p.push(iface::THREAD, th::unbind_context::INDEX, ta, &none),
        p.push(
            iface::SCHED_CONTEXT,
            sx::bind::INDEX,
            xa,
            &words(&sx::bind::In { thread: ta }),
        ),
        p.push(
            iface::SCHED_CONTEXT,
            sx::unbind_object::INDEX,
            xa,
            &words(&sx::unbind_object::In { thread: ta }),
        ),
        p.push(
            iface::SCHED_CONTEXT,
            sx::bind::INDEX,
            xa,
            &words(&sx::bind::In { thread: ta }),
        ),
        p.push(iface::SCHED_CONTEXT, sx::unbind::INDEX, xa, &none),
        p.push(
            iface::SCHED_CONTEXT,
            sx::bind::INDEX,
            xa,
            &words(&sx::bind::In { thread: ta }),
        ),
        p.push(iface::SCHED_CONTEXT, sx::consumed::INDEX, xa, &none),
        p.push(iface::THREAD, th::suspend::INDEX, ta, &none),
    ];
    let consumed = calls[13];
    let first_user = p.run(&mut sc);
    for i in calls {
        assert_eq!(p.ret(i), 0, "call {i}");
    }
    // write_registers took the buffer's words in the struct's order, and
    // read_registers wrote them back in the same order.
    let ctx_now = target.with(|b| b.ctx);
    assert_eq!(&ctx_now.x[..], &regs[..31]);
    assert_eq!(
        (ctx_now.sp, ctx_now.pc, ctx_now.tpidr),
        (regs[31], regs[32], regs[34])
    );
    assert_eq!(ctx_now.spsr & 0xf000_0000, 0xf000_0000);
    for (i, r) in regs.iter().enumerate() {
        assert_eq!(p.buffer_word(BUFFER_WORDS + 8 * i as u64), *r, "word {i}");
    }
    let s = target.state();
    assert_eq!((s.priority, s.mcp), (7, 9));
    let role = kcap::cap::Binding::FaultEndpoint.thread_slot();
    assert!(target.slot_cap(role).same_object(&cap::cap(ep2)));
    let ctx_pa = match cap::cap(ctx) {
        Cap::SchedContext { ptr, .. } => ptr,
        c => panic!("{c:x?}"),
    };
    let h = Sc(ctx_pa).header();
    assert_eq!((h.budget_us, h.period_us, h.badge), (100, 1_000, 0xbad));
    assert_eq!(target.sc().map(|c| c.0), Some(ctx_pa));
    // Never run, so none used.
    assert_eq!(p.out::<sx::consumed::Out>(consumed).result, 0);
    assert!(!target.has(flag::RESUMED));
    // Resumed, the thread runs the BRK its PC names, and is suspended by
    // its fault, which goes to its fault endpoint, where nothing waits.
    let mut q = Proc::new(&mut sc);
    let r = q.push(iface::THREAD, th::resume::INDEX, ta, &none);
    let second_user = q.run(&mut sc);
    assert_eq!(q.ret(r), 0);
    WATCHED.store(target.0, Ordering::Relaxed);
    assert!(run_until(faulted, ms(5_000)), "the thread didn't fault");
    assert_eq!(target.state().fault.kind, Kind::Debug as u64);
    // C17a: `consumed` reads the use since the last read and resets it.
    // The thread has run, so the first read is more than 0; it is
    // suspended since, so the second is 0. The two ended callers' threads
    // and contexts go first, so a third caller's context fits the root
    // job's CPU share.
    for u in [first_user, second_user] {
        cap::delete(u.thread);
        cap::delete(u.context);
    }
    let mut q = Proc::new(&mut sc);
    let first = q.push(iface::SCHED_CONTEXT, sx::consumed::INDEX, xa, &none);
    let second = q.push(iface::SCHED_CONTEXT, sx::consumed::INDEX, xa, &none);
    q.run(&mut sc);
    assert_eq!((q.ret(first), q.ret(second)), (0, 0));
    let used = q.out::<sx::consumed::Out>(first).result;
    assert!(used > 0, "the thread ran, but used nothing");
    assert_eq!(q.out::<sx::consumed::Out>(second).result, 0);
    assert_eq!(
        Sc(ctx_pa).header().consumed_read,
        Sc(ctx_pa).header().consumed
    );
    testkit::finish(sc);
});

crate::kernel_test!(unbinding_a_context_refuses_another_thread_and_none, {
    // `aspis.kernel.sched_context/1`'s `unbind_object` unbinds the context
    // only from the thread it is bound to, named by any thread capability,
    // and `unbind` and `thread/unbind_context` need a binding: each
    // refusal is "invalid argument", and leaves the binding as it was
    // (`super::sched`'s module docs; `crate::sched::thread::
    // unbind_context_of`).
    use abi::sched_context_v1 as sx;
    use abi::thread_v1 as th;
    let mut sc = scratch(20);
    let tsp = space(&mut sc);
    let (tsa, a) = idle_thread_in(&mut sc, tsp, 10);
    let (tsb, _) = idle_thread_in(&mut sc, tsp, 10);
    let ctx = sc.make(ObjectType::SchedContext(8));
    crate::sched::context::configure(testkit::control(), ctx, 200, 1_000, 0, 0)
        .unwrap_or_else(|e| panic!("can't configure the context: {e:?}"));
    crate::sched::thread::bind_context(tsa, ctx).unwrap();
    let ctx_pa = match cap::cap(ctx) {
        Cap::SchedContext { ptr, .. } => ptr,
        c => panic!("{c:x?}"),
    };
    // A copy of A's capability with no rights names A as well.
    let bare = sc.take();
    cap::mint(tsa, bare, Rights::NONE, MintData::None).unwrap();
    let (xa, ta, tb) = (sc.addr_of(ctx), sc.addr_of(tsa), sc.addr_of(tsb));
    let none = [0u64; 16];
    let refused = own(Status::InvalidArgument as u16);
    let bound = |pa: u64| Sc(pa).header().home == a.0 && a.slot_cap(5).same_object(&cap::cap(ctx));

    // 1. Another thread: refused, and A keeps the context.
    let mut p = Proc::new(&mut sc);
    let other = p.push(
        iface::SCHED_CONTEXT,
        sx::unbind_object::INDEX,
        xa,
        &words(&sx::unbind_object::In { thread: tb }),
    );
    p.run(&mut sc);
    assert_eq!(p.ret(other), refused, "unbind_object from another thread");
    assert!(bound(ctx_pa), "a refusal unbound the context");

    // 2. A, through the rightless copy: unbound. Then, with no binding
    // left, both forms of the unbind are refused.
    let mut q = Proc::new(&mut sc);
    let calls = [
        q.push(
            iface::SCHED_CONTEXT,
            sx::unbind_object::INDEX,
            xa,
            &words(&sx::unbind_object::In {
                thread: sc.addr_of(bare),
            }),
        ),
        q.push(iface::SCHED_CONTEXT, sx::unbind::INDEX, xa, &none),
        q.push(
            iface::SCHED_CONTEXT,
            sx::unbind_object::INDEX,
            xa,
            &words(&sx::unbind_object::In { thread: ta }),
        ),
        q.push(iface::THREAD, th::unbind_context::INDEX, ta, &none),
    ];
    q.run(&mut sc);
    assert_eq!(
        calls.map(|i| q.ret(i)),
        [0, refused, refused, refused],
        "unbind_object, then unbind, unbind_object and unbind_context"
    );
    assert_eq!(Sc(ctx_pa).header().home, 0);
    assert!(a.slot_cap(5).is_null() && a.sc().is_none());
    testkit::finish(sc);
});

/// The thread [`faulted`], [`waits`] and [`marked`] watch.
static WATCHED: AtomicU64 = AtomicU64::new(0);

fn watched() -> Tcb {
    Tcb(WATCHED.load(Ordering::Relaxed))
}

fn faulted() -> bool {
    watched().state().fault.kind != 0
}

fn waits() -> bool {
    watched().wait() != Wait::None
}

fn marked() -> bool {
    watched().has(flag::RESTART)
}

/// The budget retries on this core, at the start of a wait for more.
static RETRIES: AtomicU64 = AtomicU64::new(0);

fn turned_away() -> bool {
    this_core().stats.budget_retries > RETRIES.load(Ordering::Relaxed)
}

crate::kernel_test!(copy_table_copies_a_tree_through_the_library, {
    // K09, as the library runs it: identify, retype, mutate, move and copy
    // through its own functions, the layout read from the IPC buffer. The
    // source: a root of radix 4 with an endpoint in slot 1, an eventcount
    // in 2, a frame in 3, CNode A in 5 (radix 2, a 2-bit guard of 1) with
    // an endpoint in its slot 1, and a zombie in 7.
    let mut sc = scratch(20);
    use abi::cnode_v1 as cn;
    let src = sc.make(ObjectType::CNode(4));
    let s = slots(src);
    let ep = sc.make(ObjectType::Endpoint);
    let (ec, _) = ec_obj(&mut sc);
    cap::copy(ep, s.offset(1)).unwrap();
    cap::copy(ec, s.offset(2)).unwrap();
    let frame = sc.make(ObjectType::Frame4K);
    cap::move_cap(frame, s.offset(3)).unwrap();
    let a_tmp = sc.make(ObjectType::CNode(2));
    cap::mutate(a_tmp, s.offset(5), Guard { size: 2, value: 1 }).unwrap();
    cap::copy(ep, slots(s.offset(5)).offset(1)).unwrap();
    let z = sc.make(ObjectType::CNode(7));
    for i in 0..128 {
        cap::copy(ep, slots(z).offset(i)).unwrap();
    }
    cap::move_cap(z, s.offset(7)).unwrap();
    FORCE_PREEMPT.store(true, Ordering::Relaxed);
    let stopped = cap::delete_with(s.offset(7), &mut super::budget());
    FORCE_PREEMPT.store(false, Ordering::Relaxed);
    assert!(stopped.is_err(), "the delete wasn't stopped");
    assert!(matches!(cap::cap(s.offset(7)), Cap::Zombie { .. }));
    let dest = sc.make(ObjectType::CNode(4));
    let refused = sc.make(ObjectType::CNode(4));
    let memory = sc.make(ObjectType::Untyped(12));
    let scr = sc.make(ObjectType::CNode(2));
    let mut p = Proc::new(&mut sc);
    // The layout, as aspis-rt's generated codec writes it: a count, then
    // address, depth, radix, guard size and guard for each CNode.
    let layout = [2, 0, 0, 4, 0, 0, 5, 4, 2, 2, 1];
    for (i, w) in layout.iter().enumerate() {
        p.set_buffer_word(BUFFER_WORDS + 8 * i as u64, *w);
    }
    let request = |dest: SlotRef, mode: u64| cn::copy_table::In {
        dest: sc.addr_of(dest),
        memory: sc.addr_of(memory),
        scratch_cnode: sc.addr_of(scr),
        scratch_index: 0,
        scratch_depth: 2,
        mode,
        limit: 1 << 10,
    };
    let src_a = sc.addr_of(src);
    let refuse = p.push(
        iface::CNODE,
        cn::copy_table::INDEX,
        src_a,
        &words(&request(refused, 0)),
    );
    let skip = p.push(
        iface::CNODE,
        cn::copy_table::INDEX,
        src_a,
        &words(&request(dest, 1)),
    );
    p.run(&mut sc);
    // Refuse: the endpoint, the eventcount and the frame, then the zombie.
    // It had copied three, so the word carries the delivered bit: failed,
    // not refused (kernel specification, "Copying a capability table").
    let o = p.out::<cn::copy_table::Out>(refuse);
    assert_eq!(
        p.ret(refuse),
        own(Status::NotDerivable as u16) | aspis_kil_format::word::DELIVERED
    );
    assert_eq!((o.result_copied, o.result_first_skipped), (3, 7));
    // Skip: those, and A's endpoint; the zombie skipped.
    let o = p.out::<cn::copy_table::Out>(skip);
    assert_eq!(p.ret(skip), 0);
    assert_eq!(
        (o.result_copied, o.result_skipped, o.result_first_skipped),
        (4, 1, 7)
    );
    let d = slots(dest);
    for i in [1, 2, 3] {
        let (from, to) = (cap::cap(s.offset(i)), cap::cap(d.offset(i)));
        assert!(from.same_object(&to), "slot {i}: {to:x?}");
        assert_eq!(from.rights(), to.rights(), "slot {i}");
    }
    match cap::cap(d.offset(5)) {
        c @ Cap::CNode {
            radix,
            guard_size,
            guard,
            ..
        } => {
            assert_eq!((radix, guard_size, guard), (2, 2, 1));
            assert!(!c.same_object(&cap::cap(s.offset(5))), "made anew");
        }
        c => panic!("dest slot 5 holds {c:x?}"),
    }
    assert!(cap::cap(slots(d.offset(5)).offset(1)).same_object(&cap::cap(ep)));
    assert!(cap::cap(d.offset(7)).is_null());
    assert!(cap::cap(slots(scr)).is_null(), "scratch left full");
    testkit::finish(sc);
});

/// `n` octets of a pattern from `first`.
fn pattern<const N: usize>(first: u8) -> [u8; N] {
    core::array::from_fn(|i| first.wrapping_add(i as u8))
}

crate::kernel_test!(a_message_crosses_the_register_mirror, {
    // K28: a message's first 32 octets travel in x2 to x5, which the
    // library loads from, and stores into, the IPC buffer's octets 0 to
    // 31, big-endian; the kernel copies the rest. C calls R with 40 octets
    // A; S sends 32 octets E; R receives both, then replies on C's reply
    // object with its buffer's first 32 octets, now E. So C's buffer, A
    // before, holds E after only if its stub stored the registers.
    let mut sc = scratch(20);
    use abi::endpoint_v1 as en;
    use abi::reply_v1 as rp;
    let ep = sc.make(ObjectType::Endpoint);
    let badged = |sc: &mut Scratch, badge: u64| {
        let d = sc.take();
        cap::mint(ep, d, Rights::ALL, MintData::Badge(badge)).unwrap();
        sc.addr_of(d)
    };
    let (ep_c, ep_s) = (badged(&mut sc, 0x5ab), badged(&mut sc, 0x6ab));
    let (ro, ro2) = (sc.make(ObjectType::Reply), sc.make(ObjectType::Reply));
    let (ro_a, ro2_a, ep_a) = (sc.addr_of(ro), sc.addr_of(ro2), sc.addr_of(ep));
    let info = |label: u64, len: u64| label << 16 | len;
    let a: [u8; 40] = pattern(0xa0);
    let e: [u8; 32] = pattern(0x20);
    let b: [u8; 64] = pattern(0x60);
    // C, then S, each blocked on the endpoint's queue before R runs.
    let mut c = Proc::new(&mut sc);
    c.set_buffer_octets(0, &a);
    let call = c.push(
        iface::ENDPOINT,
        en::call::INDEX,
        ep_c,
        &words(&en::call::In {
            msg_info: info(5, 40),
            deadline: 0,
        }),
    );
    let uc = c.spawn(&mut sc, Spec::of(Program::LibraryCalls));
    WATCHED.store(uc.tcb.0, Ordering::Relaxed);
    assert!(run_until(waits, ms(5_000)), "C didn't block");
    // The kernel's view of the words, as the stubs alone can't show: a
    // byte order wrong the same way on both sides would cancel out above,
    // but kernel-sent messages load x2 to x5 big-endian
    // (`kmsg::register_words`), so the mirror must too (K28).
    let be_words = |m: &[u8]| -> [u64; 4] {
        core::array::from_fn(|i| {
            let w: [u8; 8] = m[8 * i..8 * i + 8].try_into().expect("8 octets");
            u64::from_be_bytes(w)
        })
    };
    let regs = uc
        .tcb
        .with(|b| [b.ctx.x[2], b.ctx.x[3], b.ctx.x[4], b.ctx.x[5]]);
    assert_eq!(
        regs,
        be_words(&a[..32]),
        "C's x2 to x5 aren't A, big-endian"
    );
    let mut s = Proc::new(&mut sc);
    s.set_buffer_octets(0, &e);
    let send = s.push(
        iface::ENDPOINT,
        en::send::INDEX,
        ep_s,
        &words(&en::send::In {
            msg_info: info(6, 32),
            deadline: 0,
        }),
    );
    let us = s.spawn(&mut sc, Spec::of(Program::LibraryCalls));
    WATCHED.store(us.tcb.0, Ordering::Relaxed);
    assert!(run_until(waits, ms(5_000)), "S didn't block");
    let regs = us
        .tcb
        .with(|b| [b.ctx.x[2], b.ctx.x[3], b.ctx.x[4], b.ctx.x[5]]);
    assert_eq!(regs, be_words(&e[..]), "S's x2 to x5 aren't E, big-endian");
    let mut r = Proc::new(&mut sc);
    r.set_buffer_octets(0, &b);
    let recv = |reply: u64| en::recv::In { reply, deadline: 0 };
    let r1 = r.push(iface::ENDPOINT, en::recv::INDEX, ep_a, &words(&recv(ro_a)));
    let r2 = r.push(iface::ENDPOINT, en::recv::INDEX, ep_a, &words(&recv(ro2_a)));
    let rr = r.push(
        iface::REPLY,
        rp::reply::INDEX,
        ro_a,
        &words(&rp::reply::In {
            msg_info: info(0x77, 32),
        }),
    );
    r.run(&mut sc);
    for t in [uc.tcb, us.tcb] {
        wait(t);
        assert!(t.has(flag::DONE), "fault {:x?}", t.state().fault);
    }
    for (p, i) in [(&r, r1), (&r, r2), (&r, rr), (&c, call), (&s, send)] {
        assert_eq!(p.ret(i), 0, "call {i}");
    }
    // R's receives: label, length and badge.
    let o = r.out::<en::recv::Out>(r1);
    assert_eq!((o.result_info >> 16, o.result_info & 0x3ff), (5, 40));
    assert_eq!(o.result_badge, 0x5ab);
    let o = r.out::<en::recv::Out>(r2);
    assert_eq!((o.result_info >> 16, o.result_info & 0x3ff), (6, 32));
    assert_eq!(o.result_badge, 0x6ab);
    // R's buffer: E through the registers, A's last word as the kernel
    // copied it, and its own octets past the first message.
    let mut got = [0u8; 64];
    r.buffer_octets(0, &mut got);
    assert_eq!(&got[..32], &e[..]);
    assert_eq!(&got[32..40], &a[32..40]);
    assert_eq!(&got[40..], &b[40..]);
    // C's reply: its label, no badge, and E in its buffer's first 32
    // octets, which held A.
    let o = c.out::<en::call::Out>(call);
    assert_eq!((o.result_info >> 16, o.result_info & 0x3ff), (0x77, 32));
    assert_eq!(o.result_badge, 0);
    let mut got = [0u8; 40];
    c.buffer_octets(0, &mut got);
    assert_eq!(&got[..32], &e[..]);
    assert_eq!(&got[32..], &a[32..]);
    testkit::finish(sc);
});

crate::kernel_test!(the_call_check_holds_at_the_librarys_edges, {
    // ADR 0059, rule 4: an `svc` counts as the library's only inside its
    // code segment's mapping: its first and last words are in, the words
    // either side out. A thread whose slot 2 is empty, or a zombie, has no
    // library (`crate::library::called_from`).
    let mut sc = scratch(20);
    let s = space(&mut sc);
    map_library(&mut sc, s, LIB_VA);
    let (start, end) = (LIB_VA + code_offset(), LIB_VA + code_offset() + code_size());
    let at = |t: Tcb, svc: u64| {
        // The PC at entry is past the `svc`.
        t.with(|b| b.ctx.pc = svc + 4);
        crate::library::called_from(t)
    };
    let (_, t) = idle_thread_in(&mut sc, s, 10);
    assert!(!at(t, start - 4), "the word before the code");
    assert!(at(t, start), "the code's first word");
    assert!(at(t, end - 4), "the code's last word");
    assert!(!at(t, end), "the word after the code");
    assert!(!at(t, BUF_VA), "elsewhere");
    // Slot 2 empty.
    let (_, t2) = idle_thread_in(&mut sc, s, 10);
    assert!(at(t2, start));
    cap::delete(t2.slot(2));
    assert!(!at(t2, start), "an empty slot 2");
    // Slot 2 a zombie: a space held only by the thread, whose deletion a
    // preemption point stopped, with 300 mappings to drain.
    let s3 = space(&mut sc);
    map_library(&mut sc, s3, LIB_VA);
    let page = vm::anonymous(&mut sc, 1);
    for k in 0..300 {
        vm::map(page, s3, 0x3000_0000 + k * 4096, 0, 1, vm::RW).unwrap();
    }
    let (_, t3) = idle_thread_in(&mut sc, s3, 10);
    cap::delete(s3);
    assert!(at(t3, start));
    FORCE_PREEMPT.store(true, Ordering::Relaxed);
    let stopped = cap::delete_with(t3.slot(2), &mut super::budget());
    FORCE_PREEMPT.store(false, Ordering::Relaxed);
    assert!(stopped.is_err(), "the delete wasn't stopped");
    assert!(matches!(t3.slot_cap(2), Cap::Zombie { .. }));
    assert!(!at(t3, start), "a zombie in slot 2");
    testkit::finish(sc);
});

crate::kernel_test!(the_restart_mark_is_kept_and_cleared, {
    // K23-a; the module docs of `crate::sched::entry`.
    let mut sc = scratch(20);
    use abi::thread_v1 as th;
    let mark = |t: Tcb, target: u64| {
        t.update(|s| {
            s.flags |= flag::RESTART;
            s.mark = target;
        })
    };
    let unmarked = |t: Tcb| !t.has(flag::RESTART) && t.state().mark == 0;

    // 1. In the middle of a long configure_space, the caller holds the
    // mark, naming the target, and the target is half configured. The
    // mark reaches the decoder: while the call is stopped, the new root's
    // slot is given an endpoint instead, which the restart, having passed
    // its checks before it was stopped, checks only after it finishes the
    // deletions, and refuses "wrong kind" with slots 1 and 2 empty. A
    // first attempt would refuse it before any change, and leave the
    // zombie in slot 1 (part 5). The restart looks every capability up
    // again, as seL4's re-decode does, so an emptied slot would fail its
    // lookup instead.
    let old = space(&mut sc);
    let (ts, target) = idle_thread_in(&mut sc, old, 10);
    let ep = sc.make(ObjectType::Endpoint);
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
    FORCE_PREEMPT.store(true, Ordering::Relaxed);
    let u = q.spawn(&mut sc, Spec::of(Program::LibraryCalls));
    WATCHED.store(u.tcb.0, Ordering::Relaxed);
    let seen = run_until(marked, ms(5_000));
    let (m, half) = (u.tcb.state().mark, target.has(flag::CONFIGURING));
    let zombie = matches!(target.slot_cap(1), Cap::Zombie { .. });
    // The stopped caller's registers, and its PC.
    let (pc, x) = u.tcb.with(|b| (b.ctx.pc, b.ctx.x));
    if seen {
        cap::delete(root);
        cap::copy(ep, root).unwrap();
    }
    wait(u.tcb);
    FORCE_PREEMPT.store(false, Ordering::Relaxed);
    assert!(seen, "the caller was never marked");
    // The stub's argument registers are as it loaded them: x0 the target,
    // x1 and x2 the request's words, x3 to x7 the zeros it leaves. And the
    // PC is the stub's own `svc`, which the restart makes again: the word
    // there is `svc #THREAD_CONFIGURE_SPACE`, inside the function the entry
    // table names (ADR 0059, rule 4; kernel-interface's `calls.rs`).
    assert_eq!(
        x[..8],
        [sc.addr_of(ts), cfg.cnode, cfg.space, 0, 0, 0, 0, 0],
        "the stub's registers changed"
    );
    let start = LIB_VA + function(iface::THREAD, th::configure_space::INDEX);
    assert!(
        (start..start + 0x400).contains(&pc),
        "the PC {pc:#x} is outside the stub at {start:#x}"
    );
    let at = usize::try_from(pc - LIB_VA).unwrap_or(usize::MAX);
    let word = crate::library::image()
        .0
        .get(at..at + 4)
        .map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]));
    let svc = 0xd400_0001 | u32::from(kabi::call::THREAD_CONFIGURE_SPACE) << 5;
    assert_eq!(word, Some(svc), "the PC isn't the stub's svc");
    assert_eq!(m, target.0, "the mark names the target");
    assert!(half, "the target wasn't half configured");
    assert!(zombie, "no deletion in slot 1 to resume");
    assert!(u.tcb.has(flag::DONE), "fault {:x?}", u.tcb.state().fault);
    assert_eq!(
        q.ret(i),
        own(Status::WrongKind as u16),
        "the restart didn't reach the decoder"
    );
    assert!(unmarked(u.tcb) && !target.has(flag::CONFIGURING));
    assert!(
        target.slot_cap(1).is_null(),
        "a first attempt's refusal: slot 1 holds {:x?}",
        target.slot_cap(1)
    );
    assert!(target.slot_cap(2).is_null(), "{:x?}", target.slot_cap(2));

    // 2. A register write and a cancel clear a mark.
    let (ts2, t2) = idle_thread_in(&mut sc, new, 10);
    mark(t2, target.0);
    let regs = crate::sched::thread::read_registers(ts2).unwrap();
    crate::sched::thread::write_registers(ts2, &regs).unwrap();
    assert!(unmarked(t2), "a register write kept the mark");
    mark(t2, target.0);
    let _ = crate::sched::thread::cancel(ts2);
    assert!(unmarked(t2), "a cancel kept the mark");

    // 3. A synchronous entry other than an `svc`, a BRK, clears it.
    let brk = space(&mut sc);
    let u = spawn_in(&mut sc, brk, Spec::of(Program::Brk));
    mark(u.tcb, target.0);
    wait(u.tcb);
    assert_eq!(u.tcb.state().fault.kind, Kind::Debug as u64);
    assert!(unmarked(u.tcb), "a BRK kept the mark");

    // 4. A budget turn-away keeps it: nothing was made in that entry. A
    // configure_space stopped in the middle, as in part 1, has its restart
    // turned away once: its mark stays, naming the target, and the `svc`
    // it makes again consumes it and finishes the configuration. The mark
    // is the kernel's, set at the stop, since a thread's first run takes
    // other entries, such as its first touch of a page, which clear one.
    let old = space(&mut sc);
    let (ts4, t4) = idle_thread_in(&mut sc, old, 10);
    let full = sc.make(ObjectType::CNode(7));
    for i in 0..128 {
        cap::copy(ep, slots(full).offset(i)).unwrap();
    }
    crate::sched::thread::configure_space(ts4, full, old).unwrap();
    cap::delete(full);
    cap::delete(old);
    let new4 = space(&mut sc);
    let root4 = sc.make(ObjectType::CNode(4));
    let mut p = Proc::new(&mut sc);
    let cfg = th::configure_space::In {
        cnode: sc.addr_of(root4),
        space: sc.addr_of(new4),
    };
    let r = p.push(
        iface::THREAD,
        th::configure_space::INDEX,
        sc.addr_of(ts4),
        &words(&cfg),
    );
    FORCE_PREEMPT.store(true, Ordering::Relaxed);
    let u = p.spawn(&mut sc, Spec::of(Program::LibraryCalls));
    WATCHED.store(u.tcb.0, Ordering::Relaxed);
    let seen = run_until(marked, ms(5_000));
    RETRIES.store(this_core().stats.budget_retries, Ordering::Relaxed);
    FORCE_BUDGET_END.store(true, Ordering::Relaxed);
    let away = seen && run_until(turned_away, ms(5_000));
    let kept = (u.tcb.has(flag::RESTART), u.tcb.state().mark);
    FORCE_BUDGET_END.store(false, Ordering::Relaxed);
    FORCE_PREEMPT.store(false, Ordering::Relaxed);
    wait(u.tcb);
    assert!(seen, "the caller was never marked");
    assert!(away, "no budget turn-away");
    assert_eq!(kept, (true, t4.0), "the turn-away dropped the mark");
    assert!(u.tcb.has(flag::DONE), "fault {:x?}", u.tcb.state().fault);
    assert_eq!(p.ret(r), 0);
    assert!(unmarked(u.tcb) && !t4.has(flag::CONFIGURING));
    assert!(t4.slot_cap(2).same_object(&cap::cap(new4)));

    // 5. A stale mark spares a first attempt nothing. Another thread's
    // deletion of the target's root, stopped at a preemption point, leaves
    // a zombie in its slot 1, but no configuration is half done, so the
    // target isn't marked half configured. A caller whose mark names the
    // target makes a first attempt, whose check refuses the endpoint
    // given as its CNode before anything changes: the zombie stays. The
    // mark must reach the `svc`, and a thread's first run clears one at
    // its first touch of a page (part 4), so the caller is first turned
    // away at its `svc`, its pages touched, and marked only then; the
    // dispatch records the mark the decoder was handed.
    let old = space(&mut sc);
    let (ts3, t3) = idle_thread_in(&mut sc, old, 10);
    let full = sc.make(ObjectType::CNode(7));
    for i in 0..128 {
        cap::copy(ep, slots(full).offset(i)).unwrap();
    }
    crate::sched::thread::configure_space(ts3, full, old).unwrap();
    cap::delete(full);
    FORCE_PREEMPT.store(true, Ordering::Relaxed);
    let stopped = cap::delete_with(t3.slot(1), &mut super::budget());
    FORCE_PREEMPT.store(false, Ordering::Relaxed);
    assert!(stopped.is_err(), "the delete wasn't stopped");
    assert!(matches!(t3.slot_cap(1), Cap::Zombie { .. }));
    assert!(!t3.has(flag::CONFIGURING));
    let mut p = Proc::new(&mut sc);
    let cfg = th::configure_space::In {
        cnode: sc.addr_of(ep),
        space: sc.addr_of(old),
    };
    let i = p.push(
        iface::THREAD,
        th::configure_space::INDEX,
        sc.addr_of(ts3),
        &words(&cfg),
    );
    let u = p.spawn(&mut sc, Spec::of(Program::LibraryCalls));
    WATCHED.store(u.tcb.0, Ordering::Relaxed);
    REGS_COUNT.store(0, Ordering::Relaxed);
    REGS_WATCH.store(u.tcb.0, Ordering::Relaxed);
    RETRIES.store(this_core().stats.budget_retries, Ordering::Relaxed);
    FORCE_BUDGET_END.store(true, Ordering::Relaxed);
    let away = run_until(turned_away, ms(5_000));
    FORCE_BUDGET_END.store(false, Ordering::Relaxed);
    let early = REGS_COUNT.load(Ordering::Relaxed);
    mark(u.tcb, t3.0);
    wait(u.tcb);
    REGS_WATCH.store(0, Ordering::Relaxed);
    assert!(away, "no budget turn-away");
    assert_eq!(early, 0, "the call was dispatched before its mark was set");
    assert_eq!(REGS_COUNT.load(Ordering::Relaxed), 1, "calls dispatched");
    assert_eq!(
        REGS_MARK[0].load(Ordering::Relaxed),
        t3.0,
        "the mark didn't reach the decoder"
    );
    assert!(u.tcb.has(flag::DONE), "fault {:x?}", u.tcb.state().fault);
    assert_eq!(p.ret(i), own(Status::WrongKind as u16));
    assert!(unmarked(u.tcb));
    assert!(
        matches!(t3.slot_cap(1), Cap::Zombie { .. }),
        "a first attempt changed the target: slot 1 holds {:x?}",
        t3.slot_cap(1)
    );
    testkit::finish(sc);
});

crate::kernel_test!(a_mark_left_before_another_callers_stop_restarts_nothing, {
    // K23-a; the module docs of `crate::sched::entry`: a mark spares a
    // first attempt nothing once another caller's configuration is what
    // left the target half done. A's configuration of the target stops,
    // marking A and the target, and A is suspended. D's configuration of the same target, a first attempt, stops too:
    // the target is half configured again, now by D. A's CNode is given an
    // endpoint, and A resumed: its `svc`, made again with its mark naming
    // the target, is a first attempt, refused "wrong kind" with the target
    // as D left it. A restart would have finished the deletions first,
    // emptying slots 1 and 2. Its end clears the target's mark, as any
    // configuration's end does, so D, resumed, makes a first attempt too,
    // whose checks pass, and finishes the configuration.
    let mut sc = scratch(20);
    use abi::thread_v1 as th;
    let unmarked = |t: Tcb| !t.has(flag::RESTART) && t.state().mark == 0;
    let ep = sc.make(ObjectType::Endpoint);
    let old = space(&mut sc);
    let (ts6, t6) = idle_thread_in(&mut sc, old, 10);
    // 512 capabilities: a preemption point checks every 100 units
    // (`kcap::UNITS_PER_CHECK`), so each caller stops with work left.
    let full = sc.make(ObjectType::CNode(9));
    for i in 0..512 {
        cap::copy(ep, slots(full).offset(i)).unwrap();
    }
    crate::sched::thread::configure_space(ts6, full, old).unwrap();
    cap::delete(full);
    cap::delete(old);
    let configure = |sc: &mut Scratch, who: &str| {
        let new = space(sc);
        let root = sc.make(ObjectType::CNode(4));
        let mut p = Proc::new(sc);
        let cfg = th::configure_space::In {
            cnode: sc.addr_of(root),
            space: sc.addr_of(new),
        };
        let i = p.push(
            iface::THREAD,
            th::configure_space::INDEX,
            sc.addr_of(ts6),
            &words(&cfg),
        );
        FORCE_PREEMPT.store(true, Ordering::Relaxed);
        let u = p.spawn(sc, Spec::of(Program::LibraryCalls));
        WATCHED.store(u.tcb.0, Ordering::Relaxed);
        let seen = run_until(marked, ms(5_000));
        crate::sched::thread::suspend(u.thread).unwrap();
        FORCE_PREEMPT.store(false, Ordering::Relaxed);
        assert!(
            seen,
            "{who} was never marked: done {}, status {:#x}",
            u.tcb.has(flag::DONE),
            p.ret(i)
        );
        (p, i, u, root, new)
    };
    let (a, ai, ua, a_root, _) = configure(&mut sc, "A");
    assert_eq!(ua.tcb.state().mark, t6.0);
    assert_eq!(t6.state().configuring_by, ua.tcb.0);
    let (d, di, ud, _, d_space) = configure(&mut sc, "D");
    assert_eq!(
        (ua.tcb.has(flag::RESTART), ua.tcb.state().mark),
        (true, t6.0)
    );
    assert!(
        t6.has(flag::CONFIGURING),
        "D's configuration wasn't stopped"
    );
    assert_eq!(t6.state().configuring_by, ud.tcb.0);
    let left = (t6.slot_cap(1), t6.slot_cap(2));
    assert!(!left.0.is_null(), "D's stop left slot 1 empty");
    cap::delete(a_root);
    cap::copy(ep, a_root).unwrap();
    crate::sched::thread::resume(ua.thread).unwrap();
    wait(ua.tcb);
    assert!(ua.tcb.has(flag::DONE), "fault {:x?}", ua.tcb.state().fault);
    assert_eq!(a.ret(ai), own(Status::WrongKind as u16));
    assert!(unmarked(ua.tcb));
    assert_eq!(
        (t6.slot_cap(1), t6.slot_cap(2)),
        left,
        "A's call changed the target: a restart, not a first attempt"
    );
    assert!(!t6.has(flag::CONFIGURING) && t6.state().configuring_by == 0);
    crate::sched::thread::resume(ud.thread).unwrap();
    wait(ud.tcb);
    assert!(ud.tcb.has(flag::DONE), "fault {:x?}", ud.tcb.state().fault);
    assert_eq!(d.ret(di), 0);
    assert!(unmarked(ud.tcb) && !t6.has(flag::CONFIGURING));
    assert_eq!(t6.state().configuring_by, 0);
    assert!(t6.slot_cap(2).same_object(&cap::cap(d_space)));
    testkit::finish(sc);
});

/// A thread whose slot 1 holds a CNode of 128 endpoint copies, so that
/// deleting it is long, and a caller about to configure its space anew:
/// `(target's slot, target, caller's program, the call, the new root)`.
fn long_configuration(
    sc: &mut Scratch,
    ut: Option<SlotRef>,
) -> (SlotRef, Tcb, Proc, usize, SlotRef, SlotRef) {
    use abi::thread_v1 as th;
    let old = space(sc);
    let ts = match ut {
        Some(ut) => sc.make_from(ut, ObjectType::Thread),
        None => sc.make(ObjectType::Thread),
    };
    let target = crate::ipc::testkit::tcb(ts);
    crate::ipc::testkit::on_this_core(target);
    let ep = sc.make(ObjectType::Endpoint);
    let full = sc.make(ObjectType::CNode(7));
    for i in 0..128 {
        cap::copy(ep, slots(full).offset(i)).unwrap();
    }
    crate::sched::thread::configure_space(ts, full, old).unwrap();
    cap::delete(full);
    cap::delete(old);
    let new = space(sc);
    let root = sc.make(ObjectType::CNode(4));
    let mut q = Proc::new(sc);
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
    (ts, target, q, i, root, ep)
}

crate::kernel_test!(an_irq_at_the_svc_keeps_the_restart_mark, {
    // K23-a; the module docs of `crate::sched::entry`: "An IRQ keeps the
    // mark: it is taken at the `svc`, which the thread executes next". In
    // production a long call stops only for a pending interrupt, which is
    // then taken at the `svc` the restart makes again. Here the call is
    // stopped by FORCE_PREEMPT, and the exit path makes a reschedule SGI
    // pending as the marked caller returns to EL0, so its next entry is
    // that IRQ, at the `svc` (`crate::testing::trap::IRQ_AT_SVC`). The
    // IRQ entry must leave the mark, and the target half configured; the
    // `svc` after it then takes the restart path. As in
    // `the_restart_mark_is_kept_and_cleared`'s part 1, the new root's slot
    // is given an endpoint meanwhile, so only a restart, which finishes
    // the deletions first, leaves slots 1 and 2 empty.
    use crate::testing::trap::{IRQ_AT_SVC, IRQ_SAW};
    let mut sc = scratch(20);
    let (_, target, q, i, root, ep) = long_configuration(&mut sc, None);
    FORCE_PREEMPT.store(true, Ordering::Relaxed);
    let u = q.spawn(&mut sc, Spec::of(Program::LibraryCalls));
    WATCHED.store(u.tcb.0, Ordering::Relaxed);
    let seen = run_until(marked, ms(5_000));
    FORCE_PREEMPT.store(false, Ordering::Relaxed);
    assert!(seen, "the caller was never marked");
    let svc_pc = u.tcb.with(|b| b.ctx.pc);
    assert_eq!(u.tcb.state().mark, target.0);
    assert!(target.has(flag::CONFIGURING));
    assert_eq!(target.state().configuring_by, u.tcb.0);
    cap::delete(root);
    cap::copy(ep, root).unwrap();
    for w in &IRQ_SAW {
        w.store(0, Ordering::Relaxed);
    }
    IRQ_AT_SVC.store(u.tcb.0, Ordering::Relaxed);
    wait(u.tcb);
    IRQ_AT_SVC.store(0, Ordering::Relaxed);
    let saw: [u64; 3] = core::array::from_fn(|k| IRQ_SAW[k].load(Ordering::Relaxed));
    assert_eq!(saw[0], svc_pc, "no IRQ entry at the caller's svc: {saw:x?}");
    assert_eq!(saw[1], 1, "the IRQ entry dropped the mark");
    assert_eq!(saw[2], target.0, "the IRQ entry changed the mark");
    assert!(u.tcb.has(flag::DONE), "fault {:x?}", u.tcb.state().fault);
    assert_eq!(
        q.ret(i),
        own(Status::WrongKind as u16),
        "the restart didn't reach the decoder"
    );
    assert!(!u.tcb.has(flag::RESTART) && u.tcb.state().mark == 0);
    assert!(!target.has(flag::CONFIGURING) && target.state().configuring_by == 0);
    assert!(
        target.slot_cap(1).is_null() && target.slot_cap(2).is_null(),
        "a first attempt, not the restart: slots {:x?} and {:x?}",
        target.slot_cap(1),
        target.slot_cap(2)
    );
    testkit::finish(sc);
});

crate::kernel_test!(
    a_thread_made_at_a_destroyed_targets_address_takes_no_restart,
    {
        // K23-a; `crate::sched::object`'s CONFIGURING: "Retype makes a thread
        // with both clear, so a thread made at a destroyed one's address never
        // takes a stale mark's restart path". Caller C's configuration of T
        // stops, marking C with T's address and T half configured by C. T is
        // destroyed, and T2 made from the same untyped memory, at T's address
        // and in T's slot, then configured. C's `svc`, made again with its
        // mark naming that address, is a first attempt on T2: the endpoint now
        // given as its root is refused "wrong kind" before any change, so
        // T2's slots 1 and 2 keep what they held. A restart would have deleted
        // them first.
        let mut sc = scratch(20);
        let ut = sc.make(ObjectType::Untyped(12));
        let (ts, target, q, i, root, ep) = long_configuration(&mut sc, Some(ut));
        let at = target.0;
        FORCE_PREEMPT.store(true, Ordering::Relaxed);
        let u = q.spawn(&mut sc, Spec::of(Program::LibraryCalls));
        WATCHED.store(u.tcb.0, Ordering::Relaxed);
        let seen = run_until(marked, ms(5_000));
        FORCE_PREEMPT.store(false, Ordering::Relaxed);
        assert!(seen, "the caller was never marked");
        crate::sched::thread::suspend(u.thread).unwrap();
        assert_eq!(u.tcb.state().mark, at);
        assert_eq!(target.state().configuring_by, u.tcb.0);
        // T goes, and T2 is made at its address, in its slot.
        cap::delete(ts);
        cap::reset(ut).unwrap();
        cap::retype(ut, ObjectType::Thread, sc.cnode(), sc.index_of(ts), 1).unwrap();
        let t2 = crate::ipc::testkit::tcb(ts);
        assert_eq!(t2.0, at, "T2 isn't at T's address");
        assert!(!t2.has(flag::CONFIGURING) && t2.state().configuring_by == 0);
        crate::ipc::testkit::on_this_core(t2);
        let s2 = space(&mut sc);
        crate::sched::thread::configure_space(ts, cboot::root_slot(cboot::ROOT_SELF), s2).unwrap();
        let held = (t2.slot_cap(1), t2.slot_cap(2));
        assert!(!held.0.is_null() && !held.1.is_null());
        // C's root becomes an endpoint, and C goes on: still marked.
        cap::delete(root);
        cap::copy(ep, root).unwrap();
        assert!(u.tcb.has(flag::RESTART));
        crate::sched::thread::resume(u.thread).unwrap();
        wait(u.tcb);
        assert!(u.tcb.has(flag::DONE), "fault {:x?}", u.tcb.state().fault);
        assert_eq!(q.ret(i), own(Status::WrongKind as u16));
        assert!(!u.tcb.has(flag::RESTART) && u.tcb.state().mark == 0);
        assert_eq!(
            (t2.slot_cap(1), t2.slot_cap(2)),
            held,
            "C's call changed T2: a restart, not a first attempt"
        );
        assert!(!t2.has(flag::CONFIGURING) && t2.state().configuring_by == 0);
        testkit::finish(sc);
    }
);

crate::kernel_test!(non_canonical_values_are_refused, {
    // K28 and the private ABI: a value too wide for its slot, an enum or a
    // flag the interface doesn't define, or a word the call ignores set,
    // is "invalid argument", with nothing changed, so each call has one
    // encoding and a narrowing cast can't creep into a decoder unseen.
    let mut sc = scratch(20);
    use abi::cnode_v1 as cn;
    use abi::log_ring_v1 as lr;
    use abi::sched_control_v1 as sk;
    use abi::thread_v1 as th;
    use abi::untyped_v1 as un;
    let tsp = space(&mut sc);
    let (ts, target) = idle_thread_in(&mut sc, tsp, 10);
    let ctx = sc.make(ObjectType::SchedContext(8));
    let ctl = sc.take();
    cap::copy(testkit::control(), ctl).unwrap();
    let auth = sc.take();
    cap::copy(testkit::first_thread(), auth).unwrap();
    let ep = sc.make(ObjectType::Endpoint);
    let c = sc.make(ObjectType::CNode(4));
    let (ca, at) = (sc.addr_of(c), slots(c));
    cap::copy(ep, at.offset(1)).unwrap();
    let ut = sc.make(ObjectType::Untyped(12));
    let (ta, xa, uta) = (sc.addr_of(ts), sc.addr_of(ctx), sc.addr_of(ut));
    let ring = cboot::address(cboot::LOG_RING, 0);
    let before = target.state();
    let spsr = target.with(|b| b.ctx.spsr);
    let mut p = Proc::new(&mut sc);
    let set_priority = |priority: u64| th::set_priority::In {
        authority: sc.addr_of(auth),
        priority,
    };
    let retype = |kind: u16, bits: u64, node_index: u64, depth: u64| un::retype::In {
        r#type: u64::from(kind),
        size_bits: bits,
        root: ca,
        node_index,
        node_depth: depth,
        offset: 8,
        count: 1,
    };
    let copy = |depth: u64, rights: u64| cn::copy::In {
        index: 2,
        depth,
        source_cnode: ca,
        source_index: 1,
        source_depth: 4,
        rights,
    };
    let configure = sk::configure::In {
        context: xa,
        budget: 100,
        period: 1_000,
        extra_refills: 1 << 32,
        badge: 0,
        flags: 0,
    };
    let read = |present: u64, after: u64, offset: u64| lr::read::In {
        after_present: present,
        after,
        offset,
    };
    let mut regs = [0u64; 35];
    regs[33] = 0xf000_0000 | 1 << 6;
    for (i, r) in regs.iter().enumerate() {
        p.set_buffer_word(BUFFER_WORDS + 8 * i as u64, *r);
    }
    let calls = [
        p.push(
            iface::THREAD,
            th::set_priority::INDEX,
            ta,
            &words(&set_priority(256)),
        ),
        p.push(
            iface::THREAD,
            th::set_mcp::INDEX,
            ta,
            &words(&set_priority(u64::MAX)),
        ),
        p.push(
            iface::THREAD,
            th::set_endpoint::INDEX,
            ta,
            &words(&th::set_endpoint::In {
                role: 2,
                endpoint: 0,
            }),
        ),
        p.push(iface::THREAD, th::write_registers::INDEX, ta, &[0; 16]),
        p.push(
            iface::SCHED_CONTROL,
            sk::configure::INDEX,
            sc.addr_of(ctl),
            &words(&configure),
        ),
        p.push(
            iface::UNTYPED,
            un::retype::INDEX,
            uta,
            &words(&retype(iface::CNODE, 256, 0, 0)),
        ),
        p.push(
            iface::UNTYPED,
            un::retype::INDEX,
            uta,
            &words(&retype(iface::ENDPOINT, 4, 0, 0)),
        ),
        p.push(
            iface::UNTYPED,
            un::retype::INDEX,
            uta,
            &words(&retype(iface::ENDPOINT, 0, 5, 0)),
        ),
        p.push(iface::CNODE, cn::copy::INDEX, ca, &words(&copy(65, 0xf))),
        p.push(
            iface::CNODE,
            cn::copy::INDEX,
            ca,
            &words(&copy(1 << 32, 0xf)),
        ),
        p.push(iface::CNODE, cn::copy::INDEX, ca, &words(&copy(4, 0x1f))),
        p.push(
            iface::CNODE,
            cn::copy::INDEX,
            ca,
            &words(&copy(4, 1 << 63 | 0xf)),
        ),
        p.push(
            iface::LOG_RING,
            lr::read::INDEX,
            ring,
            &words(&read(2, 0, 0)),
        ),
        p.push(
            iface::LOG_RING,
            lr::read::INDEX,
            ring,
            &words(&read(0, 1, 0)),
        ),
    ];
    p.run(&mut sc);
    let want = own(Status::InvalidArgument as u16);
    for (n, i) in calls.into_iter().enumerate() {
        assert_eq!(p.ret(i), want, "call {n}");
    }
    // Nothing changed: the thread's priorities and registers, the
    // context, and the CNode's slots.
    let now = target.state();
    assert_eq!((now.priority, now.mcp), (before.priority, before.mcp));
    assert_eq!(
        target.with(|b| b.ctx.spsr),
        spsr,
        "the registers were written"
    );
    assert!(
        target
            .slot_cap(kcap::cap::Binding::FaultEndpoint.thread_slot())
            .is_null()
    );
    let ctx_pa = match cap::cap(ctx) {
        Cap::SchedContext { ptr, .. } => ptr,
        c => panic!("{c:x?}"),
    };
    assert_eq!(
        Sc(ctx_pa).header().budget_us,
        0,
        "the context was configured"
    );
    assert!(cap::cap(at.offset(2)).is_null(), "a copy was made");
    assert!(cap::cap(at.offset(8)).is_null(), "an object was made");
    testkit::finish(sc);
});

crate::kernel_test!(make_child_refuses_device_memory_with_not_ram, {
    // `aspis.kernel.job`'s make_child declares not_ram (C17a's second
    // review): device untyped memory given as a child's memory is refused
    // "not RAM", which the library passes on as the method's own error,
    // not as `aspis.rpc`'s `internal` (K30), and no child is made.
    let mut sc = Scratch::with_device(20);
    use abi::job_v1 as jb;
    let root = sc.take();
    cap::copy(cboot::root_slot(cboot::ROOT_JOB), root).unwrap();
    let dev = sc.take();
    cap::copy(sc.dev(), dev).unwrap();
    let child = sc.take();
    let (ra, da, ca) = (sc.addr_of(root), sc.addr_of(dev), sc.addr_of(child));
    let mut p = Proc::new(&mut sc);
    let i = p.push(
        iface::JOB,
        jb::make_child::INDEX,
        ra,
        &words(&jb::make_child::In {
            memory: da,
            destination: ca,
            limit: 16,
        }),
    );
    p.run(&mut sc);
    assert_eq!(p.ret(i), own(Status::NotRam as u16));
    assert!(cap::cap(child).is_null(), "a child was made");
    testkit::finish(sc);
});

crate::kernel_test!(give_root_through_job_memory_through_the_library, {
    // The give-to-store call (C19a; ADR 0074, rule 3), as the memory server
    // makes it: `job_memory/give_root` from EL0 through the library's stub.
    // Another job's memory is an invalid argument and changes nothing. The
    // root job's takes a used original, reset first, with every preemption
    // point stopping it, so it is made again until it ends; and the same
    // call again finds an empty slot.
    use crate::cap::testkit::{free_piece, watermark};
    use crate::job::KJobs;
    use abi::job_memory_v1 as jm;
    let mut sc = scratch(20);
    let ut = free_piece(false, 20);
    let half = sc.try_make(ut, ObjectType::Untyped(19), 2).unwrap();
    assert!(!cap::cap(half).is_null());
    cap::revoke(ut);
    assert_eq!(watermark(ut), 1 << 20);
    let Cap::Untyped { bits, .. } = cap::cap(ut) else {
        panic!("the original is {:x?}", cap::cap(ut));
    };
    let ua = vm::untyped_address(ut);
    let other = child_job(&mut sc);
    let (om, rm) = (sc.take(), sc.take());
    crate::job::ops::derive_memory(other, om).unwrap();
    crate::job::ops::derive_memory(cboot::root_slot(cboot::ROOT_JOB), rm).unwrap();
    let (oa, ra) = (sc.addr_of(om), sc.addr_of(rm));
    let store = || {
        let root = crate::job::root();
        (
            crate::vm::pool::pieces(),
            kjob::store::given(&KJobs, root),
            kjob::accounts::accounts(&KJobs, root).reserved,
        )
    };
    let input = words(&jm::give_root::In { piece: ua });

    let before = store();
    let mut p = Proc::new(&mut sc);
    let i = p.push(iface::JOB_MEMORY, jm::give_root::INDEX, oa, &input);
    p.run(&mut sc);
    assert_eq!(p.ret(i), own(Status::InvalidArgument as u16));
    assert_eq!(store(), before);
    assert_eq!(watermark(ut), 1 << 20, "a refused give reset the piece");

    let mut p = Proc::new(&mut sc);
    let i = p.push(iface::JOB_MEMORY, jm::give_root::INDEX, ra, &input);
    let restarts = this_core().stats.restarts;
    FORCE_PREEMPT.store(true, Ordering::Relaxed);
    let u = p.spawn(&mut sc, Spec::of(Program::LibraryCalls));
    super::testkit::wait(u.tcb);
    FORCE_PREEMPT.store(false, Ordering::Relaxed);
    assert!(u.tcb.has(flag::DONE), "fault {:x?}", u.tcb.state().fault);
    assert_eq!(p.ret(i), 0);
    assert!(this_core().stats.restarts > restarts, "no restart");
    assert!(cap::cap(ut).is_null(), "the capability stayed");
    let pages = 1u64 << (bits - 12);
    assert_eq!(
        store(),
        (before.0 + 1, before.1 + pages, before.2 + pages),
        "the store's pieces, its pages and the root job's reservation"
    );

    let mut p = Proc::new(&mut sc);
    let i = p.push(iface::JOB_MEMORY, jm::give_root::INDEX, ra, &input);
    p.run(&mut sc);
    assert_eq!(p.ret(i), own(Status::InvalidCapability as u16));
    testkit::finish(sc);
});
