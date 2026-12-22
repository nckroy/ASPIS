// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The register contract of every library stub that is one system call
//! (C17a's review; kernel specification, "The private ABI"; the test
//! trap's tables in `crate::testing::trap`).
//!
//! The stubs (`kernel-interface/src/calls.rs`) and the kernel's decoders
//! are two hand-written copies of one register map. The decoders are
//! pinned by the in-QEMU tests that call them through the test trap's
//! aliases, with the registers the trap's tables give. This test pins the
//! stubs: each is called through its table function with a distinct
//! sentinel in every request word, and in the IPC buffer's first 32
//! octets for the rows that mirror a message (K28), aimed at an empty
//! slot, so each call is refused before it reads anything else; a row
//! that mirrors a message in runs alone, since a stub that mirrors one
//! out rewrites the buffer after its call. The
//! dispatch records the registers each call arrives with
//! ([`crate::testing::trap::REGS_SEEN`]), and each must be what
//! [`ROWS`] says: the target, a request word, a mirrored word, or 0.
//! [`ROWS`] was checked by hand against the decoders and the trap's
//! tables (C17a's review, 2026-12-12), so a swapped register in a stub,
//! or a decoder whose registers move without its stub, fails here or in
//! the trap's tests. The word calls, `word_wait` and `word_wake`, put an
//! address in x0, which a sentinel can't stand for:
//! `every_kernel_method_is_called_once` calls them with real arguments.

use super::testkit::{Proc, abi, wait};
use crate::ipc::testkit::scratch;
use crate::sched::object::flag;
use crate::sched::testkit::{self, Spec};
use crate::testing::trap::{REGS_COUNT, REGS_SEEN, REGS_WATCH};
use crate::testing::user::Program;
use core::sync::atomic::Ordering;
use kabi::iface;

/// What a register must hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Src {
    /// 0: the stub leaves it.
    Z,
    /// The target's capability address.
    T,
    /// Request word `i`.
    W(usize),
    /// The IPC buffer's word `k` of its first four, read big-endian (K28).
    M(usize),
}
use Src::{M as Mk, T, W, Z};
const M0: Src = Mk(0);
const M1: Src = Mk(1);
const M2: Src = Mk(2);
const M3: Src = Mk(3);

/// Each stub's x0 to x7, by interface and method (module docs).
#[rustfmt::skip]
const ROWS: &[(u16, u16, [Src; 8])] = &[
    (iface::ENDPOINT, abi::endpoint_v1::send::INDEX, [T, W(0), M0, M1, M2, M3, Z, W(1)]),
    (iface::ENDPOINT, abi::endpoint_v1::nb_send::INDEX, [T, W(0), M0, M1, M2, M3, Z, Z]),
    (iface::ENDPOINT, abi::endpoint_v1::call::INDEX, [T, W(0), M0, M1, M2, M3, Z, W(1)]),
    (iface::ENDPOINT, abi::endpoint_v1::recv::INDEX, [T, Z, Z, Z, Z, Z, W(0), W(1)]),
    (iface::ENDPOINT, abi::endpoint_v1::reply_recv::INDEX, [T, W(1), M0, M1, M2, M3, W(0), W(2)]),
    (iface::ENDPOINT, abi::endpoint_v1::cancel_badged_sends::INDEX, [T, Z, Z, Z, Z, Z, Z, Z]),
    (iface::ENDPOINT, abi::endpoint_v1::set_calls_only::INDEX, [T, Z, Z, Z, Z, Z, Z, Z]),
    (iface::ENDPOINT, abi::endpoint_v1::calls_only::INDEX, [T, Z, Z, Z, Z, Z, Z, Z]),
    (iface::REPLY, abi::reply_v1::reply::INDEX, [T, W(0), M0, M1, M2, M3, Z, Z]),
    (iface::WAIT_SET, abi::wait_set_v1::add::INDEX, [T, W(0), W(1), W(2), Z, Z, Z, Z]),
    (iface::WAIT_SET, abi::wait_set_v1::remove::INDEX, [T, W(0), Z, Z, Z, Z, Z, Z]),
    (iface::WAIT_SET, abi::wait_set_v1::wait::INDEX, [T, Z, Z, Z, Z, Z, Z, W(0)]),
    (iface::EVENTCOUNT, abi::eventcount_v1::advance::INDEX, [T, Z, Z, Z, Z, Z, Z, Z]),
    (iface::EVENTCOUNT, abi::eventcount_v1::wait::INDEX, [T, W(0), Z, Z, Z, Z, Z, W(1)]),
    (iface::EVENTCOUNT, abi::eventcount_v1::read::INDEX, [T, Z, Z, Z, Z, Z, Z, Z]),
    (iface::THREAD, abi::thread_v1::cancel::INDEX, [T, Z, Z, Z, Z, Z, Z, Z]),
    (iface::THREAD, abi::thread_v1::bind_eventcount::INDEX, [T, W(0), Z, Z, Z, Z, Z, Z]),
    (iface::THREAD, abi::thread_v1::unbind_eventcount::INDEX, [T, Z, Z, Z, Z, Z, Z, Z]),
    (iface::THREAD, abi::thread_v1::set_ipc_buffer::INDEX, [T, W(0), W(1), Z, Z, Z, Z, Z]),
    (iface::THREAD, abi::thread_v1::configure_space::INDEX, [T, W(0), W(1), Z, Z, Z, Z, Z]),
    (iface::THREAD, abi::thread_v1::set_endpoint::INDEX, [T, W(0), W(1), Z, Z, Z, Z, Z]),
    (iface::THREAD, abi::thread_v1::set_priority::INDEX, [T, W(0), W(1), Z, Z, Z, Z, Z]),
    (iface::THREAD, abi::thread_v1::set_mcp::INDEX, [T, W(0), W(1), Z, Z, Z, Z, Z]),
    (iface::THREAD, abi::thread_v1::bind_context::INDEX, [T, W(0), Z, Z, Z, Z, Z, Z]),
    (iface::THREAD, abi::thread_v1::unbind_context::INDEX, [T, Z, Z, Z, Z, Z, Z, Z]),
    (iface::THREAD, abi::thread_v1::suspend::INDEX, [T, Z, Z, Z, Z, Z, Z, Z]),
    (iface::THREAD, abi::thread_v1::resume::INDEX, [T, Z, Z, Z, Z, Z, Z, Z]),
    (iface::THREAD, abi::thread_v1::read_registers::INDEX, [T, Z, Z, Z, Z, Z, Z, Z]),
    (iface::THREAD, abi::thread_v1::write_registers::INDEX, [T, Z, Z, Z, Z, Z, Z, Z]),
    (iface::THREAD, abi::thread_v1::read_state::INDEX, [T, Z, Z, Z, Z, Z, Z, Z]),
    (iface::THREAD, abi::thread_v1::read_fp_registers::INDEX, [T, Z, Z, Z, Z, Z, Z, Z]),
    (iface::THREAD, abi::thread_v1::write_fp_registers::INDEX, [T, Z, Z, Z, Z, Z, Z, Z]),
    (iface::THREAD, abi::thread_v1::read_debug::INDEX, [T, Z, Z, Z, Z, Z, Z, Z]),
    (iface::THREAD, abi::thread_v1::set_breakpoint::INDEX, [T, W(0), W(1), Z, Z, Z, Z, Z]),
    (iface::THREAD, abi::thread_v1::set_watchpoint::INDEX, [T, W(0), W(1), W(2), W(3), Z, Z, Z]),
    (iface::THREAD, abi::thread_v1::unset_breakpoint::INDEX, [T, W(0), W(1), Z, Z, Z, Z, Z]),
    (iface::THREAD, abi::thread_v1::configure_single_stepping::INDEX, [T, W(0), Z, Z, Z, Z, Z, Z]),
    (iface::SCHED_CONTEXT, abi::sched_context_v1::bind::INDEX, [T, W(0), Z, Z, Z, Z, Z, Z]),
    (iface::SCHED_CONTEXT, abi::sched_context_v1::unbind::INDEX, [T, Z, Z, Z, Z, Z, Z, Z]),
    (iface::SCHED_CONTEXT, abi::sched_context_v1::unbind_object::INDEX, [T, W(0), Z, Z, Z, Z, Z, Z]),
    (iface::SCHED_CONTEXT, abi::sched_context_v1::consumed::INDEX, [T, Z, Z, Z, Z, Z, Z, Z]),
    (iface::SCHED_CONTROL, abi::sched_control_v1::configure::INDEX, [T, W(0), W(1), W(2), W(3), W(4), W(5), Z]),
    (iface::CNODE, abi::cnode_v1::revoke::INDEX, [T, W(0), W(1), Z, Z, Z, Z, Z]),
    (iface::CNODE, abi::cnode_v1::delete::INDEX, [T, W(0), W(1), Z, Z, Z, Z, Z]),
    (iface::CNODE, abi::cnode_v1::copy::INDEX, [T, W(0), W(1), W(2), W(3), W(4), W(5), Z]),
    (iface::CNODE, abi::cnode_v1::mint::INDEX, [T, W(0), W(1), W(2), W(3), W(4), W(5), W(6)]),
    (iface::CNODE, abi::cnode_v1::mutate::INDEX, [T, W(0), W(1), W(2), W(3), W(4), W(5), Z]),
    (iface::UNTYPED, abi::untyped_v1::make_memory::INDEX, [T, W(0), W(1), Z, Z, Z, Z, Z]),
    (iface::UNTYPED, abi::untyped_v1::make_pager::INDEX, [T, W(0), W(1), W(2), W(3), W(4), Z, Z]),
    (iface::UNTYPED, abi::untyped_v1::make_device_memory::INDEX, [T, W(0), W(1), Z, Z, Z, Z, Z]),
    (iface::ADDRESS_SPACE, abi::address_space_v1::unmap::INDEX, [T, W(0), W(1), Z, Z, Z, Z, Z]),
    (iface::ADDRESS_SPACE, abi::address_space_v1::list::INDEX, [T, W(0), W(1), Z, Z, Z, Z, Z]),
    (iface::ADDRESS_SPACE, abi::address_space_v1::read_memory::INDEX, [T, W(0), W(1), Z, Z, Z, Z, Z]),
    (iface::ADDRESS_SPACE, abi::address_space_v1::write_memory::INDEX, [T, W(0), W(1), Z, Z, Z, Z, Z]),
    (iface::MEMORY, abi::memory_v1::map::INDEX, [T, W(0), W(1), W(2), W(3), W(4), W(5), Z]),
    (iface::DEVICE_MEMORY, abi::device_memory_v1::map::INDEX, [T, W(0), W(1), W(2), W(3), W(4), W(5), Z]),
    (iface::MEMORY, abi::memory_v1::clone::INDEX, [T, W(0), W(1), W(2), W(3), Z, Z, Z]),
    (iface::MEMORY, abi::memory_v1::decommit::INDEX, [T, W(0), W(1), Z, Z, Z, Z, Z]),
    (iface::MEMORY, abi::memory_v1::info::INDEX, [T, Z, Z, Z, Z, Z, Z, Z]),
    (iface::PAGER_OBJECT, abi::pager_object_v1::derive::INDEX, [T, W(0), W(1), Z, Z, Z, Z, Z]),
    (iface::PAGER_OBJECT, abi::pager_object_v1::supply::INDEX, [T, W(0), W(1), W(2), Z, Z, Z, Z]),
    (iface::PAGER_OBJECT, abi::pager_object_v1::fail::INDEX, [T, W(0), W(1), W(2), W(3), W(4), W(5), W(6)]),
    (iface::PAGER_OBJECT, abi::pager_object_v1::read_ahead::INDEX, [T, W(0), W(1), Z, Z, Z, Z, Z]),
    (iface::PAGER_OBJECT, abi::pager_object_v1::query::INDEX, [T, W(0), W(1), W(2), Z, Z, Z, Z]),
    (iface::PAGER_OBJECT, abi::pager_object_v1::clean::INDEX, [T, W(0), W(1), Z, Z, Z, Z, Z]),
    (iface::PAGER_OBJECT, abi::pager_object_v1::evict::INDEX, [T, W(0), W(1), Z, Z, Z, Z, Z]),
    (iface::PAGER_OBJECT, abi::pager_object_v1::info::INDEX, [T, Z, Z, Z, Z, Z, Z, Z]),
    (iface::JOB, abi::job_v1::make_child::INDEX, [T, W(0), W(1), W(2), Z, Z, Z, Z]),
    (iface::JOB, abi::job_v1::carve::INDEX, [T, W(0), W(1), W(2), W(3), Z, Z, Z]),
    (iface::JOB, abi::job_v1::lend::INDEX, [T, W(0), W(1), W(2), W(3), Z, Z, Z]),
    (iface::JOB, abi::job_v1::take_back::INDEX, [T, W(0), W(1), Z, Z, Z, Z, Z]),
    (iface::JOB, abi::job_v1::list_pieces::INDEX, [T, W(0), Z, Z, Z, Z, Z, Z]),
    (iface::JOB, abi::job_v1::give_device::INDEX, [T, W(0), W(1), Z, Z, Z, Z, Z]),
    (iface::JOB, abi::job_v1::set_limit::INDEX, [T, W(0), W(1), Z, Z, Z, Z, Z]),
    (iface::JOB, abi::job_v1::set_share::INDEX, [T, W(0), W(1), W(2), W(3), Z, Z, Z]),
    (iface::JOB, abi::job_v1::set_memory_endpoint::INDEX, [T, W(0), Z, Z, Z, Z, Z, Z]),
    (iface::JOB, abi::job_v1::stop::INDEX, [T, Z, Z, Z, Z, Z, Z, Z]),
    (iface::JOB, abi::job_v1::resume::INDEX, [T, Z, Z, Z, Z, Z, Z, Z]),
    (iface::JOB, abi::job_v1::end::INDEX, [T, Z, Z, Z, Z, Z, Z, Z]),
    (iface::JOB, abi::job_v1::list_threads::INDEX, [T, W(0), W(1), W(2), Z, Z, Z, Z]),
    (iface::JOB, abi::job_v1::list_children::INDEX, [T, W(0), W(1), Z, Z, Z, Z, Z]),
    (iface::JOB, abi::job_v1::info::INDEX, [T, Z, Z, Z, Z, Z, Z, Z]),
    (iface::JOB, abi::job_v1::derive_memory::INDEX, [T, W(0), Z, Z, Z, Z, Z, Z]),
    (iface::JOB, abi::job_v1::answer::INDEX, [T, W(0), W(1), Z, Z, Z, Z, Z]),
    (iface::JOB, abi::job_v1::owns::INDEX, [T, W(0), Z, Z, Z, Z, Z, Z]),
    (iface::JOB, abi::job_v1::give_root::INDEX, [T, W(0), Z, Z, Z, Z, Z, Z]),
    (iface::JOB, abi::job_v1::lend_memory::INDEX, [T, W(0), W(1), W(2), W(3), Z, Z, Z]),
    (iface::JOB_MEMORY, abi::job_memory_v1::lend::INDEX, [T, W(0), W(1), W(2), W(3), Z, Z, Z]),
    (iface::JOB_MEMORY, abi::job_memory_v1::lend_memory::INDEX, [T, W(0), W(1), W(2), W(3), Z, Z, Z]),
    (iface::JOB_MEMORY, abi::job_memory_v1::take_back::INDEX, [T, W(0), W(1), Z, Z, Z, Z, Z]),
    (iface::JOB_MEMORY, abi::job_memory_v1::list_pieces::INDEX, [T, W(0), Z, Z, Z, Z, Z, Z]),
    (iface::JOB_MEMORY, abi::job_memory_v1::info::INDEX, [T, Z, Z, Z, Z, Z, Z, Z]),
    (iface::JOB_MEMORY, abi::job_memory_v1::answer::INDEX, [T, W(0), W(1), Z, Z, Z, Z, Z]),
    (iface::JOB_MEMORY, abi::job_memory_v1::give_root::INDEX, [T, W(0), Z, Z, Z, Z, Z, Z]),
    (iface::INTERRUPT_CONTROL, abi::interrupt_control_v1::get::INDEX, [T, W(0), W(1), W(2), Z, Z, Z, Z]),
    (iface::INTERRUPT_CONTROL, abi::interrupt_control_v1::msi_alloc::INDEX, [T, W(0), W(1), W(2), W(3), Z, Z, Z]),
    (iface::INTERRUPT_CONTROL, abi::interrupt_control_v1::its_setup::INDEX, [T, W(0), Z, Z, Z, Z, Z, Z]),
    (iface::INTERRUPT_HANDLER, abi::interrupt_handler_v1::ack::INDEX, [T, Z, Z, Z, Z, Z, Z, Z]),
    (iface::INTERRUPT_HANDLER, abi::interrupt_handler_v1::set_eventcount::INDEX, [T, W(0), Z, Z, Z, Z, Z, Z]),
    (iface::INTERRUPT_HANDLER, abi::interrupt_handler_v1::clear::INDEX, [T, Z, Z, Z, Z, Z, Z, Z]),
    (iface::LOG_RING, abi::log_ring_v1::read::INDEX, [T, W(1), W(2), W(0), Z, Z, Z, Z]),
    (iface::LOG_RING, abi::log_ring_v1::wait::INDEX, [T, W(0), Z, Z, Z, Z, Z, W(1)]),
    (iface::LOG_RING, abi::log_ring_v1::write::INDEX, [T, W(0), Z, Z, Z, Z, Z, Z]),
    (iface::BOOT_FRAMEBUFFER, abi::boot_framebuffer_v1::claim::INDEX, [T, Z, Z, Z, Z, Z, Z, Z]),
    (iface::BOOT_FRAMEBUFFER, abi::boot_framebuffer_v1::retire::INDEX, [T, Z, Z, Z, Z, Z, Z, Z]),
    (iface::BOOT_FRAMEBUFFER, abi::boot_framebuffer_v1::state::INDEX, [T, Z, Z, Z, Z, Z, Z, Z]),
    (iface::BOOT_FRAMEBUFFER, abi::boot_framebuffer_v1::info::INDEX, [T, Z, Z, Z, Z, Z, Z, Z]),
    (iface::DEVICE, abi::device_v1::setup::INDEX, [T, W(0), Z, Z, Z, Z, Z, Z]),
    (iface::DEVICE, abi::device_v1::make_device::INDEX, [T, W(0), W(1), W(2), W(3), Z, Z, Z]),
    (iface::DEVICE, abi::device_v1::narrow::INDEX, [T, W(0), W(1), W(2), Z, Z, Z, Z]),
    (iface::DEVICE, abi::device_v1::info::INDEX, [T, Z, Z, Z, Z, Z, Z, Z]),
    (iface::DEVICE, abi::device_v1::map::INDEX, [T, W(0), W(1), W(2), W(3), W(4), Z, Z]),
    (iface::DEVICE, abi::device_v1::unmap::INDEX, [T, W(0), Z, Z, Z, Z, Z, Z]),
    (iface::DEVICE, abi::device_v1::resolve::INDEX, [T, W(0), Z, Z, Z, Z, Z, Z]),
    (iface::DEVICE, abi::device_v1::faults::INDEX, [T, Z, Z, Z, Z, Z, Z, Z]),
    (iface::POWER, abi::power_v1::system_off::INDEX, [T, W(0), Z, Z, Z, Z, Z, Z]),
    (iface::POWER, abi::power_v1::system_reset::INDEX, [T, W(0), Z, Z, Z, Z, Z, Z]),
    (iface::DEVICE, abi::device_v1::msi_alloc::INDEX, [T, W(0), W(1), W(2), Z, Z, Z, Z]),
];

/// Request word `i`'s sentinel.
const fn sentinel(i: usize) -> u64 {
    0x5e00_0000_0000_0000 | (i as u64 + 1) << 8
}

crate::kernel_test!(every_stub_loads_the_registers_its_row_names, {
    // A stub that mirrors a message out writes x2 to x5 back into the
    // buffer after its call, so each row that mirrors one in runs alone,
    // on a buffer that holds the sentinels; the rest run together.
    let mut sc = scratch(21);
    let empty = {
        let s = sc.take();
        sc.addr_of(s)
    };
    let mirror: [u64; 4] = core::array::from_fn(|k| 0x4d00_0000_0000_0000 | (k as u64 + 1) << 16);
    let input: [u64; 16] = core::array::from_fn(sentinel);
    let mirrors = |r: &(u16, u16, [Src; 8])| r.2.iter().any(|s| matches!(s, Mk(_)));
    let mut wrong = 0;
    let mut checked = 0;
    let alone = ROWS
        .iter()
        .filter(|r| mirrors(r))
        .map(core::slice::from_ref);
    let together: [&[(u16, u16, [Src; 8])]; 1] = [ROWS];
    for group in together.into_iter().chain(alone) {
        let mirrored = group.len() == 1;
        let mut p = Proc::new(&mut sc);
        for (k, w) in mirror.iter().enumerate() {
            p.set_buffer_octets(8 * k as u64, &w.to_be_bytes());
        }
        let rows = || group.iter().filter(|r| mirrored || !mirrors(r));
        for &(i, m, _) in rows() {
            p.push(i, m, empty, &input);
        }
        // Six threads stay made until the scratch space goes, so each
        // takes a twentieth of its core, not the default fifth: 500 us in
        // 10 ms, not 50 in 1 ms, since a call goes ahead only with the
        // minimum left of its slice (5 us on QEMU; K94) at its trap, and
        // on a slow host the time from a dispatch to the thread's first
        // call can take all of 50 us, in every period (ADR 0051, rule 1).
        let spec = Spec {
            budget_us: 500,
            period_us: 10_000,
            ..Spec::of(Program::LibraryCalls)
        };
        let u = p.spawn(&mut sc, spec);
        REGS_COUNT.store(0, Ordering::Relaxed);
        REGS_WATCH.store(u.tcb.0, Ordering::Relaxed);
        wait(u.tcb);
        REGS_WATCH.store(0, Ordering::Relaxed);
        assert!(u.tcb.has(flag::DONE), "fault {:x?}", u.tcb.state().fault);
        assert_eq!(
            REGS_COUNT.load(Ordering::Relaxed),
            rows().count(),
            "a call was made again, or not at all"
        );
        for (k, &(i, m, want)) in rows().enumerate() {
            checked += 1;
            let seen: [u64; 9] = core::array::from_fn(|r| REGS_SEEN[k][r].load(Ordering::Relaxed));
            let number = match kabi::method(i, 1, m).map(|r| r.implementation) {
                Some(kabi::Impl::Call(n)) => n,
                other => panic!("{i:#06x}/{m} isn't one call: {other:?}"),
            };
            assert_eq!(seen[0], u64::from(number), "{i:#06x}/{m}: the call made");
            for (r, src) in want.iter().enumerate() {
                let expect = match *src {
                    Z => 0,
                    T => empty,
                    W(w) => sentinel(w),
                    Mk(w) => mirror[w],
                };
                if seen[1 + r] != expect {
                    wrong += 1;
                    let mut line = crate::log::Line::new();
                    let _ = core::fmt::write(
                        &mut line,
                        format_args!(
                            "  {i:#06x}/{m}: x{r} is {:#x}, not {src:?} ({expect:#x})\n",
                            seen[1 + r]
                        ),
                    );
                    crate::uart::write(line.as_str());
                }
            }
        }
    }
    assert_eq!(checked, ROWS.len(), "every row was checked once");
    assert_eq!(wrong, 0, "registers differ from their rows");
    testkit::finish(sc);
});
